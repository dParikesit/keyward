//! OpenPGP signing over the private control socket.
//!
//! `kw agent unlock` sends, after the SSH part of its snapshot, one entry per
//! vault key that can sign: the label, the pinned certificate carrying the
//! signing keys the client unlocked, and why any are missing (a passphrase
//! that was not given, an unreachable fnox secret). After every vault change
//! (a key change, a pull, an import) the client sends the same full list in
//! a REFRESH, without prompts: each entry keeps the signing keys the agent
//! holds that can still sign under its certificate, and keys the vault no
//! longer has go. The agent never reads the vault (it only hashes the
//! ciphertext to mark keys loaded from an older vault) and never sees a
//! passphrase or fnox.
//!
//! A signature request is GPG_SIGN || label || signing key fingerprint. The
//! agent answers READY if it holds exactly that key for the label, then reads
//! 0x01 data frames and a 0x00 terminator and returns the detached signature.
//! Any failure is a FAILURE frame with the reason, after which it closes.
//!
//! No private key or state guard is held by a streaming worker. Only the final
//! cryptographic operation borrows the current generation's signer.
use super::*;
use crate::{error::Exit, gpg};
use pgp::{
    Cert, Fingerprint,
    crypto::{KeyPair, Signer, mpi},
    packet::{Key, key},
    serialize::stream,
    types::HashAlgorithm,
};
use sequoia_openpgp as pgp;

const CHUNK: usize = 64 * 1024;
const READY: u8 = 0;
const DATA: u8 = 1;
const END: u8 = 0;
// Marks the OpenPGP section of an unlock or refresh request; keyward
// 0.2.0's agent, which took label-to-fingerprint pins there, rejects it as
// an invalid section.
const SECTION: u32 = 0x4B57_4732;
const MAX_NOTE: usize = 1024;
// Leave control worker slots available for lock/stop, even if several signers
// are waiting on a slow input pipe.
const MAX_SIGNERS: usize = 3;
type Public = Key<key::PublicParts, key::UnspecifiedRole>;

/// Limits shared by all signing connections of one agent.
pub(super) struct Service {
    active: AtomicUsize,
    /// Deadline for each frame while a signing connection is open.
    timeout: Duration,
}

impl Default for Service {
    fn default() -> Self {
        Self::new(CLIENT_TIMEOUT)
    }
}

impl Service {
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            active: AtomicUsize::new(0),
            timeout,
        }
    }
}

/// One key: its pinned certificate and the signing keys loaded for it.
struct Entry {
    public: Cert,
    signers: Vec<Loaded>,
    /// Why signing keys are missing, from the client.
    note: String,
    /// The digest of the vault ciphertext it comes from (an unlock or a
    /// refresh).
    digest: [u8; 32],
}

struct Loaded {
    fingerprint: Fingerprint,
    pair: Mutex<KeyPair>,
}

impl Entry {
    /// A certificate whose secret keys, if any, are all unlocked signing
    /// keys that can sign now.
    fn parse(cert: &[u8], note: &str, digest: [u8; 32]) -> Result<Self> {
        let cert = gpg::parse(cert)?;
        let mut keys = Vec::new();
        for ka in cert.keys().secret() {
            let key = ka.key();
            ensure!(
                !key.secret().is_encrypted(),
                "expected only unlocked OpenPGP signing keys"
            );
            keys.push(key.clone());
        }
        let public = cert.strip_secret_key_material();
        let mut signers = Vec::new();
        for key in keys {
            let fingerprint = key.fingerprint();
            gpg::usable_signer(&public, &fingerprint)
                .with_context(|| format!("refused OpenPGP signing key {fingerprint}"))?;
            signers.push(Loaded {
                fingerprint,
                pair: Mutex::new(key.into_keypair()?),
            });
        }
        ensure!(note.len() <= MAX_NOTE, "OpenPGP note is too long");
        Ok(Self {
            public,
            signers,
            note: crate::cli::visible(note),
            digest,
        })
    }

    /// `self` updated by `new`: its certificate and note, the signing keys
    /// `new` carries, and the loaded ones that can still sign under it.
    fn merge(self, mut new: Entry) -> Entry {
        if self.public.fingerprint() != new.public.fingerprint() {
            return new;
        }
        for kept in self.signers {
            if !new
                .signers
                .iter()
                .any(|s| s.fingerprint == kept.fingerprint)
                && gpg::usable_signer(&new.public, &kept.fingerprint).is_ok()
            {
                new.signers.push(kept);
            }
        }
        new
    }
}

/// The OpenPGP keys of one unlock generation.
#[derive(Default)]
pub(super) struct Keys {
    entries: BTreeMap<String, Entry>,
}

fn take_digest(data: &mut &[u8]) -> Result<[u8; 32]> {
    let (digest, rest) = data
        .split_at_checked(32)
        .context("truncated OpenPGP request")?;
    *data = rest;
    Ok(digest.try_into()?)
}

fn take_label<'a>(data: &mut &'a [u8]) -> Result<&'a str> {
    let label = take_str(data)?;
    ensure!(vault::valid_label(label), "invalid GPG label");
    Ok(label)
}

impl Keys {
    /// The OpenPGP section of an unlock or refresh request, if `data` has
    /// one (none: the vault has no key that can sign).
    pub(super) fn parse_section(data: &mut &[u8]) -> Result<Self> {
        let mut keys = Self::default();
        if data.is_empty() {
            return Ok(keys);
        }
        ensure!(
            take_u32(data)? == SECTION as usize,
            "invalid OpenPGP section in unlock request"
        );
        let digest = take_digest(data)?;
        let count = take_u32(data)?;
        ensure!(
            count <= MAX_IDENTITIES,
            "too many OpenPGP keys in unlock request"
        );
        for _ in 0..count {
            let label = take_label(data)?;
            let entry = Entry::parse(take_string(data)?, take_str(data)?, digest)
                .with_context(|| format!("OpenPGP key {label}"))?;
            ensure!(
                keys.entries.insert(label.to_owned(), entry).is_none(),
                "duplicate GPG label in unlock request"
            );
        }
        Ok(keys)
    }

    /// The keys after a refresh: the vault's keys `new`, each keeping the
    /// signing keys loaded here that can still sign under its certificate
    /// (`Entry::merge`). Keys the vault no longer has, or that can no longer
    /// sign, are not in `new`, and go.
    pub(super) fn refresh(mut self, new: Keys) -> Keys {
        let entries = new
            .entries
            .into_iter()
            .map(|(label, entry)| {
                let merged = match self.entries.remove(&label) {
                    Some(old) => old.merge(entry),
                    None => entry,
                };
                (label, merged)
            })
            .collect();
        Keys { entries }
    }

    /// Public description of the keys, for `agent status`. A key is marked
    /// when the vault changed since the agent got it.
    pub(super) fn describe(&self, digest: Option<[u8; 32]>) -> String {
        let mut text = String::new();
        for (label, entry) in &self.entries {
            let stale = if digest.is_some_and(|d| d != entry.digest) {
                "; vault changed since unlock"
            } else {
                ""
            };
            let primary = entry.public.fingerprint();
            for signer in &entry.signers {
                text.push_str(&format!(
                    "\nOpenPGP signer {label}: signing key {} (primary {primary}){stale}",
                    signer.fingerprint
                ));
            }
            if entry.signers.is_empty() {
                let note = if entry.note.is_empty() {
                    "no signing key"
                } else {
                    &entry.note
                };
                text.push_str(&format!(
                    "\nOpenPGP key {label} not loaded (primary {primary}): {note}"
                ));
            }
        }
        text
    }
}

/// The size of the OpenPGP section `put_section` writes.
pub(super) fn section_size(snapshot: &gpg::Snapshot) -> usize {
    snapshot.entries.iter().fold(40usize, |size, e| {
        size.saturating_add(12)
            .saturating_add(e.label.len())
            .saturating_add(e.cert.len())
            .saturating_add(e.note.len())
    })
}

/// Writes the OpenPGP section of an unlock or refresh request.
pub(super) fn put_section(out: &mut Vec<u8>, snapshot: &gpg::Snapshot) {
    out.extend(SECTION.to_be_bytes());
    out.extend(snapshot.digest);
    out.extend((snapshot.entries.len() as u32).to_be_bytes());
    for entry in &snapshot.entries {
        put_string(out, entry.label.as_bytes());
        put_string(out, &entry.cert);
        put_string(out, entry.note.as_bytes());
    }
}

/// The agent's reason for a refusal; exit code 3 when it is locked.
fn refusal(reason: &[u8]) -> anyhow::Error {
    let reason = String::from_utf8_lossy(reason).into_owned();
    if reason.starts_with("keyward agent is locked")
        || reason.starts_with("agent locked or restarted")
    {
        Exit::locked(reason).into()
    } else if reason == "unsupported control request" {
        anyhow::anyhow!(
            "the running agent is older than this kw; restart it (kw agent stop, then kw agent \
             start)"
        )
    } else {
        anyhow::anyhow!(reason)
    }
}

fn response(s: &mut UnixStream) -> Result<Vec<u8>> {
    let msg = read_frame(s, MAX_AGENT)?;
    let (code, data) = msg.split_first().context("empty OpenPGP reply")?;
    if *code != SUCCESS {
        return Err(refusal(data));
    }
    Ok(data.to_vec())
}

/// The agent explains a refusal in a FAILURE frame and then closes, so a write
/// racing with that close fails with EPIPE. Report the agent's reason instead.
fn send(s: &mut UnixStream, frame: &[u8]) -> Result<()> {
    let Err(err) = send_frame(s, frame) else {
        return Ok(());
    };
    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
    match read_frame(s, MAX_AGENT) {
        Ok(reply) if reply.first() == Some(&FAILURE) => Err(refusal(&reply[1..])),
        _ => Err(err).context("agent closed the OpenPGP signing connection"),
    }
}

fn not_running() -> Exit {
    Exit::locked("keyward agent is not running; run kw agent start, then kw agent unlock")
}

/// Signs `input` with the agent's signing key `signer` of `label`.
pub(crate) fn gpg_sign(
    p: &Paths,
    label: &str,
    signer: &Fingerprint,
    input: &mut dyn Read,
) -> Result<Vec<u8>> {
    disable_core_dumps()?;
    let mut s = connect(&p.runtime.join(CONTROL_SOCKET))?.ok_or_else(not_running)?;
    deadlines(&s, CLIENT_TIMEOUT)?;
    let mut request = vec![GPG_SIGN];
    put_string(&mut request, label.as_bytes());
    put_string(&mut request, signer.to_hex().as_bytes());
    send(&mut s, &request)?;
    match response(&mut s)?.as_slice() {
        [READY] => (),
        _ => bail!("unexpected OpenPGP reply"),
    }
    let mut chunk = vec![DATA; CHUNK + 1];
    loop {
        let n = match input.read(&mut chunk[1..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("could not read the input to sign"),
        };
        if n == 0 {
            break;
        }
        send(&mut s, &chunk[..=n])?;
    }
    send(&mut s, &[END])?;
    response(&mut s)
}

struct Operation<'a> {
    server: &'a Server,
    label: &'a str,
    signer: Fingerprint,
    epoch: u64,
}

impl Operation<'_> {
    fn unlocked<'a>(&self, state: &'a State) -> Result<&'a Unlocked> {
        ensure!(
            state.epoch == self.epoch
                && !self.server.closing.load(Ordering::Acquire)
                && !self.server.stopping.load(Ordering::Acquire),
            "agent locked or restarted during signing"
        );
        state
            .unlocked
            .as_ref()
            .filter(|u| !self.server.policy.expired(u))
            .context("keyward agent is locked; run kw agent unlock")
    }

    fn key<'a>(&self, u: &'a Unlocked) -> Result<(&'a Entry, &'a Loaded)> {
        let entry = u.gpg.entries.get(self.label).with_context(|| {
            format!(
                "the agent has no OpenPGP key {}: it is new, public only, or gone; run kw agent \
                 unlock",
                self.label
            )
        })?;
        let loaded = entry
            .signers
            .iter()
            .find(|s| s.fingerprint == self.signer)
            .with_context(|| {
                format!(
                    "OpenPGP key {}: signing key {} is not loaded ({})",
                    self.label,
                    self.signer,
                    if entry.note.is_empty() {
                        "not a current signing key"
                    } else {
                        &entry.note
                    }
                )
            })?;
        Ok((entry, loaded))
    }
}

struct Guarded<'a> {
    op: &'a Operation<'a>,
    public: Public,
}

impl Signer for Guarded<'_> {
    fn public(&self) -> &Public {
        &self.public
    }
    fn sign(&mut self, hash: HashAlgorithm, digest: &[u8]) -> pgp::Result<mpi::Signature> {
        // The key must still be loaded, in the same unlock generation, and
        // able to sign under the certificate the agent holds now: a refresh
        // or lock takes the state lock exclusively.
        let state = self.op.server.state.read().unwrap();
        let u = self.op.unlocked(&state)?;
        let (entry, loaded) = self.op.key(u)?;
        let mut pair = loaded.pair.lock().unwrap();
        ensure!(
            pair.public().fingerprint() == self.public.fingerprint(),
            "signing key changed"
        );
        gpg::usable_signer(&entry.public, &self.public.fingerprint())?;
        let signature = pair.sign(hash, digest)?;
        self.op.unlocked(&state)?;
        *u.activity.lock().unwrap() = Instant::now();
        Ok(signature)
    }
}

pub(super) fn serve_sign(socket: &mut UnixStream, server: &Server, data: &[u8]) -> Result<()> {
    struct Slot<'a>(&'a AtomicUsize);
    impl Drop for Slot<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let result = (|| -> Result<Vec<u8>> {
        let count = server.gpg.active.fetch_add(1, Ordering::Relaxed);
        let _slot = Slot(&server.gpg.active);
        ensure!(
            count < MAX_SIGNERS,
            "too many concurrent OpenPGP signing requests"
        );
        let mut request = data;
        let label = take_label(&mut request).context("invalid signing request")?;
        let fingerprint = take_str(&mut request).context("invalid signing request")?;
        ensure!(request.is_empty(), "invalid signing request");
        let signer = Fingerprint::from_hex(fingerprint)
            .ok()
            .filter(|fp| !matches!(fp, Fingerprint::Unknown { .. }) && fp.to_hex() == fingerprint)
            .context("invalid signing key fingerprint")?;
        let op = Operation {
            server,
            label,
            signer,
            epoch: server.state.read().unwrap().epoch,
        };
        deadlines(socket, server.gpg.timeout)?;
        let public = {
            let state = server.state.read().unwrap();
            let (entry, loaded) = op.key(op.unlocked(&state)?)?;
            gpg::usable_signer(&entry.public, &op.signer)?;
            loaded.pair.lock().unwrap().public().clone()
        };
        let mut reply = vec![SUCCESS];
        let mut signer = stream::Signer::new(
            stream::Message::new(&mut reply),
            Guarded { op: &op, public },
        )?
        .detached()
        .build()?;
        send_frame(socket, &[SUCCESS, READY])?;
        loop {
            let chunk = read_frame(socket, CHUNK + 1)?;
            op.unlocked(&server.state.read().unwrap())?;
            match chunk.as_slice() {
                [END] => break,
                [DATA, bytes @ ..] if !bytes.is_empty() => signer.write_all(bytes)?,
                _ => bail!("invalid OpenPGP stream frame"),
            }
        }
        signer.finalize()?;
        Ok(reply)
    })();
    let reply = match result {
        Ok(reply) => reply,
        Err(e) => {
            let mut msg = vec![FAILURE];
            msg.extend(format!("{e:#}").as_bytes());
            msg
        }
    };
    Ok(send_frame(socket, &reply)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        error::Code,
        gpg::{AgentEntry, Snapshot},
    };
    use pgp::{
        cert::prelude::*, policy::StandardPolicy, serialize::Serialize as _,
        types::ReasonForRevocation,
    };
    use std::io::Cursor;

    const LABEL: &str = "release";

    /// A daemon without its event loop: a control socket served by the real
    /// `control_client`, and a stand-in OpenSSH agent that accepts CLEAR.
    struct Fixture {
        _temp: tempfile::TempDir,
        paths: Paths,
        server: Arc<Server>,
        done: Arc<AtomicBool>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Relaxed);
        }
    }

    fn serve_each(
        listener: UnixListener,
        done: Arc<AtomicBool>,
        handle: impl Fn(UnixStream) + Send + Sync + 'static,
    ) {
        let handle = Arc::new(handle);
        listener.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let handle = handle.clone();
                        thread::spawn(move || handle(stream));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                    Err(e) => panic!("{e}"),
                }
            }
        });
    }

    fn fixture(timeout: Duration) -> Result<Fixture> {
        // Keep socket paths short (macOS limits them to 104 bytes).
        let temp = tempfile::tempdir_in("/tmp")?;
        let paths = Paths {
            repo: temp.path().join("vault"),
            runtime: temp.path().join("run"),
        };
        paths.prepare_runtime()?;
        fs::create_dir(&paths.repo)?;
        // The agent only hashes the ciphertext for status; any file will do.
        fs::write(paths.repo.join("vault.toml"), b"fixture ciphertext")?;
        let done = Arc::new(AtomicBool::new(false));
        let backend = paths.runtime.join("backend.sock");
        serve_each(UnixListener::bind(&backend)?, done.clone(), |mut s| {
            while let Ok(request) = read_frame(&mut s, MAX_AGENT) {
                assert_eq!(request.as_slice(), [CLEAR]);
                send_frame(&mut s, &[SUCCESS]).unwrap();
            }
        });
        let server = Arc::new(Server {
            paths: paths.clone(),
            policy: Policy::Restart,
            backend,
            closing: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            state: RwLock::new(State::default()),
            gpg: Service::new(timeout),
        });
        let control = UnixListener::bind(paths.runtime.join(CONTROL_SOCKET))?;
        let worker = server.clone();
        serve_each(control, done.clone(), move |s| {
            let _ = control_client(s, &worker);
        });
        Ok(Fixture {
            _temp: temp,
            paths,
            server,
            done,
        })
    }

    /// What a client sends for `cert`: its current signing keys, unlocked.
    fn entry(label: &str, cert: &Cert) -> Result<AgentEntry> {
        let pinned = cert.clone().strip_secret_key_material();
        let unlocked = gpg::unlock_signers(cert.clone(), &pinned, &mut |_| {
            bail!("fixture key is not protected")
        })?;
        Ok(AgentEntry {
            label: label.into(),
            cert: unlocked.cert,
            note: unlocked.note.unwrap_or_default(),
        })
    }

    fn section(entries: Vec<AgentEntry>) -> Vec<u8> {
        let snapshot = Snapshot {
            digest: [7; 32],
            entries,
        };
        let mut out = Vec::new();
        put_section(&mut out, &snapshot);
        assert!(out.len() <= section_size(&snapshot));
        out
    }

    impl Fixture {
        fn unlock(&self, keys: &[(&str, &Cert)]) -> Result<()> {
            let entries = keys
                .iter()
                .map(|(label, cert)| entry(label, cert))
                .collect::<Result<_>>()?;
            let bytes = section(entries);
            let gpg = Keys::parse_section(&mut bytes.as_slice())?;
            let mut state = self.server.state.write().unwrap();
            state.epoch += 1;
            state.unlocked = Some(Unlocked {
                gpg,
                ticket: 0,
                types: HashMap::new(),
                identity_reply: Vec::new(),
                activity: Mutex::new(Instant::now()),
            });
            Ok(())
        }

        fn lock(&self) -> Result<()> {
            self.server.lock(&mut self.server.state.write().unwrap())
        }

        fn loaded(&self) -> Vec<String> {
            let state = self.server.state.read().unwrap();
            let mut loaded: Vec<_> = state
                .unlocked
                .iter()
                .flat_map(|u| u.gpg.entries.iter())
                .flat_map(|(label, e)| {
                    e.signers
                        .iter()
                        .map(move |s| format!("{label} {}", s.fingerprint))
                })
                .collect();
            loaded.sort();
            loaded
        }

        fn sign(&self, label: &str, signer: &Fingerprint, data: &[u8]) -> Result<Vec<u8>> {
            gpg_sign(&self.paths, label, signer, &mut Cursor::new(data))
        }

        fn raw(&self, label: &str, signer: &str) -> Result<UnixStream> {
            let mut s = connect(&self.paths.runtime.join(CONTROL_SOCKET))?.unwrap();
            let mut request = vec![GPG_SIGN];
            put_string(&mut request, label.as_bytes());
            put_string(&mut request, signer.as_bytes());
            send_frame(&mut s, &request)?;
            Ok(s)
        }
    }

    fn cert() -> Result<Cert> {
        Ok(CertBuilder::new()
            .set_creation_time(std::time::SystemTime::now() - Duration::from_secs(3600))
            .add_userid("Fixture <fixture@example.invalid>")
            .add_signing_subkey()
            .generate()?
            .0)
    }

    fn signing(cert: &Cert) -> Fingerprint {
        cert.keys().subkeys().next().unwrap().key().fingerprint()
    }

    fn verify(cert: &Cert, sig: &[u8], data: &[u8]) -> Result<Fingerprint> {
        gpg::check(
            cert.clone().strip_secret_key_material(),
            sig,
            Cursor::new(data.to_vec()),
        )
    }

    fn failure(s: &mut UnixStream) -> String {
        let reply = read_frame(s, MAX_AGENT).unwrap();
        assert_eq!(reply[0], FAILURE);
        String::from_utf8_lossy(&reply[1..]).into_owned()
    }

    #[test]
    fn keys_from_unlock_sign_a_streamed_input() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let subkey = signing(&release);
        // Several frames, with a partial final chunk.
        let data: Vec<u8> = (0..CHUNK * 3 + 17).map(|i| i as u8).collect();
        let sig = f.sign(LABEL, &subkey, &data)?;
        assert_eq!(verify(&release, &sig, &data)?, subkey);
        assert!(verify(&release, &sig, b"other data").is_err());
        let status = f.server.status()?;
        assert!(status.contains(&format!(
            "OpenPGP signer {LABEL}: signing key {subkey} (primary {})",
            release.fingerprint()
        )));
        assert!(!status.contains("PRIVATE"));
        Ok(())
    }

    #[test]
    fn framing_is_strict() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let subkey = signing(&release).to_hex();
        let cases: [(&str, &str, &[u8], &str); 4] = [
            (LABEL, &subkey, &[DATA], "invalid OpenPGP stream frame"),
            (LABEL, &subkey, &[2, 1], "invalid OpenPGP stream frame"),
            (LABEL, &subkey, &[END, 0], "invalid OpenPGP stream frame"),
            ("bad label!", &subkey, &[], "invalid GPG label"),
        ];
        for (label, signer, frame, error) in cases {
            let mut s = f.raw(label, signer)?;
            if label == LABEL {
                assert_eq!(response(&mut s)?, [READY]);
                send_frame(&mut s, frame)?;
            }
            assert!(failure(&mut s).contains(error), "{error}");
        }
        let lower = subkey.to_lowercase();
        assert!(failure(&mut f.raw(LABEL, &lower)?).contains("invalid signing key fingerprint"));
        let mut s = connect(&f.paths.runtime.join(CONTROL_SOCKET))?.unwrap();
        send_frame(&mut s, &[GPG_SIGN, 0])?;
        assert!(failure(&mut s).contains("invalid signing request"));
        Ok(())
    }

    #[test]
    fn only_loaded_signing_keys_of_the_named_key_sign() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let (release, other) = (cert()?, cert()?);
        f.unlock(&[(LABEL, &release)])?;
        // Another key's signing key under the label: refused.
        let err = f.sign(LABEL, &signing(&other), b"x").unwrap_err();
        assert!(format!("{err:#}").contains("is not loaded"), "{err:#}");
        // The certify-only primary key is never loaded.
        let err = f.sign(LABEL, &release.fingerprint(), b"x").unwrap_err();
        assert!(format!("{err:#}").contains("is not loaded"), "{err:#}");
        // A label the agent does not have.
        let err = f.sign("other", &signing(&other), b"x").unwrap_err();
        assert!(
            format!("{err:#}").contains("no OpenPGP key other"),
            "{err:#}"
        );
        // Neither protected nor non-signing secrets are accepted at unlock.
        let (protected, _) = CertBuilder::new()
            .add_userid("P")
            .add_signing_subkey()
            .set_password(Some("pw".into()))
            .generate()?;
        let mut tsk = Vec::new();
        protected.as_tsk().serialize(&mut tsk)?;
        let bad = section(vec![AgentEntry {
            label: "p".into(),
            cert: Zeroizing::new(tsk),
            note: String::new(),
        }]);
        let err = Keys::parse_section(&mut bad.as_slice()).err().unwrap();
        assert!(format!("{err:#}").contains("only unlocked"), "{err:#}");
        let mut whole = Vec::new();
        release.as_tsk().serialize(&mut whole)?;
        let bad = section(vec![AgentEntry {
            label: "w".into(),
            cert: Zeroizing::new(whole),
            note: String::new(),
        }]);
        let err = Keys::parse_section(&mut bad.as_slice()).err().unwrap();
        assert!(
            format!("{err:#}").contains("refused OpenPGP signing key"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn unlock_sections_are_strict() -> Result<()> {
        let release = cert()?;
        let good = section(vec![entry(LABEL, &release)?]);
        assert!(Keys::parse_section(&mut good.as_slice()).is_ok());
        let twice = section(vec![entry(LABEL, &release)?, entry(LABEL, &release)?]);
        assert!(Keys::parse_section(&mut twice.as_slice()).is_err());
        let bad_label = section(vec![entry("bad label", &release)?]);
        assert!(Keys::parse_section(&mut bad_label.as_slice()).is_err());
        let mut marker = good.clone();
        marker[0] ^= 1;
        assert!(Keys::parse_section(&mut marker.as_slice()).is_err());
        assert!(Keys::parse_section(&mut &good[..good.len() - 1]).is_err());
        Ok(())
    }

    fn public(cert: &Cert) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Vec::new();
        cert.clone()
            .strip_secret_key_material()
            .serialize(&mut bytes)?;
        Ok(Zeroizing::new(bytes))
    }

    /// What a client sends for a key whose secret it does not have (a fnox
    /// key, a protected key, or one that did not change).
    fn public_entry(label: &str, cert: Zeroizing<Vec<u8>>) -> AgentEntry {
        AgentEntry {
            label: label.into(),
            cert,
            note: String::new(),
        }
    }

    impl Fixture {
        /// The refresh a vault change sends (here without SSH keys), for a
        /// vault whose ciphertext has `digest`.
        fn refresh(&self, entries: Vec<AgentEntry>, digest: [u8; 32]) -> Refreshed {
            refresh(
                &self.paths,
                &vault::AgentSnapshot {
                    config: String::new(),
                    keys: Vec::new(),
                    gpg: Snapshot { digest, entries },
                },
            )
        }

        fn labels(&self) -> Vec<String> {
            let state = self.server.state.read().unwrap();
            state
                .unlocked
                .iter()
                .flat_map(|u| u.gpg.entries.keys().cloned())
                .collect()
        }
    }

    #[test]
    fn refreshes_add_remove_and_drop_keys_that_can_no_longer_sign() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let first = signing(&release);
        let policy = StandardPolicy::new();
        let grown = KeyBuilder::new(pgp::types::KeyFlags::signing())
            .subkey(release.with_policy(&policy, None)?)?
            .attach_cert()?;
        let second = grown
            .keys()
            .subkeys()
            .map(|k| k.key().fingerprint())
            .find(|fp| *fp != first)
            .unwrap();
        // A public certificate (a ★ move, a fnox key, an unchanged key)
        // keeps the loaded key.
        assert_eq!(
            f.refresh(vec![public_entry(LABEL, public(&grown)?)], [1; 32]),
            Refreshed::Updated(0)
        );
        assert_eq!(f.loaded(), [format!("{LABEL} {first}")]);
        // Secrets the client has (a new subkey) are added.
        f.refresh(vec![entry(LABEL, &grown)?], [1; 32]);
        let mut both = vec![format!("{LABEL} {first}"), format!("{LABEL} {second}")];
        both.sort();
        assert_eq!(f.loaded(), both);
        verify(&grown, &f.sign(LABEL, &second, b"x")?, b"x")?;
        // Revoking the first subkey drops it from the agent.
        let mut signer = grown
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()?
            .into_keypair()?;
        let first_key = grown
            .keys()
            .subkeys()
            .find(|k| k.key().fingerprint() == first)
            .unwrap()
            .key()
            .clone();
        let revocation = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyRetired, b"")?
            .build(&mut signer, &grown, &first_key, None)?;
        let revoked = grown.clone().insert_packets(revocation)?.0;
        f.refresh(vec![public_entry(LABEL, public(&revoked)?)], [2; 32]);
        assert_eq!(f.loaded(), [format!("{LABEL} {second}")]);
        assert!(f.sign(LABEL, &first, b"x").is_err());
        // A different key under the label replaces it.
        let other = cert()?;
        f.refresh(vec![public_entry(LABEL, public(&other)?)], [3; 32]);
        assert!(f.loaded().is_empty());
        // A key the vault no longer has goes, with its signing keys.
        f.refresh(vec![entry(LABEL, &release)?], [3; 32]);
        assert_eq!(f.loaded(), [format!("{LABEL} {first}")]);
        f.refresh(Vec::new(), [3; 32]);
        assert!(f.loaded().is_empty() && f.labels().is_empty());
        // A locked agent changes nothing.
        f.lock()?;
        assert_eq!(
            f.refresh(vec![entry(LABEL, &release)?], [4; 32]),
            Refreshed::Locked
        );
        assert!(f.server.state.read().unwrap().unlocked.is_none());
        Ok(())
    }

    #[test]
    fn a_refresh_makes_every_key_current() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let (a, b) = (cert()?, cert()?);
        f.unlock(&[("a", &a), ("b", &b)])?; // from a vault with digest [7; 32]
        let stale = |digest: [u8; 32]| -> Vec<String> {
            let state = f.server.state.read().unwrap();
            let text = state.unlocked.as_ref().unwrap().gpg.describe(Some(digest));
            let mut labels: Vec<_> = text
                .lines()
                .filter(|l| l.ends_with("vault changed since unlock"))
                .filter_map(|l| l.strip_prefix("OpenPGP signer "))
                .map(|l| l.split(':').next().unwrap().to_owned())
                .collect();
            labels.sort();
            labels
        };
        assert!(stale([7; 32]).is_empty());
        // The vault moved on (changed without a refresh): every key is stale.
        assert_eq!(stale([9; 32]), ["a", "b"]);
        // A refresh carries the whole vault: every key is current again, and
        // b keeps its loaded signing key under its public certificate.
        f.refresh(
            vec![entry("a", &a)?, public_entry("b", public(&b)?)],
            [9; 32],
        );
        assert!(stale([9; 32]).is_empty());
        let mut loaded = vec![format!("a {}", signing(&a)), format!("b {}", signing(&b))];
        loaded.sort();
        assert_eq!(f.loaded(), loaded);
        Ok(())
    }

    #[test]
    fn lock_drops_loaded_signers() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let subkey = signing(&release);
        f.sign(LABEL, &subkey, b"x")?;
        f.lock()?;
        assert!(f.server.state.read().unwrap().unlocked.is_none());
        assert!(!f.server.status()?.contains("OpenPGP signer"));
        let err = f.sign(LABEL, &subkey, b"x").unwrap_err();
        assert!(err.to_string().contains("keyward agent is locked"), "{err}");
        assert_eq!(crate::error::code(&err), Code::Locked);
        f.unlock(&[(LABEL, &release)])?;
        f.sign(LABEL, &subkey, b"x")?;
        Ok(())
    }

    #[test]
    fn lock_during_a_stream_reports_the_agents_reason() -> Result<()> {
        struct LockAfterFirstChunk<'a> {
            fixture: &'a Fixture,
            sent: usize,
        }
        impl Read for LockAfterFirstChunk<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.sent == CHUNK {
                    self.fixture.lock().unwrap();
                }
                // Keep writing well past the socket buffers after the agent
                // has failed and closed the connection.
                if self.sent >= 64 * CHUNK {
                    return Ok(0);
                }
                let n = buf.len().min(CHUNK);
                buf[..n].fill(7);
                self.sent += n;
                Ok(n)
            }
        }
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let mut input = LockAfterFirstChunk {
            fixture: &f,
            sent: 0,
        };
        let err = gpg_sign(&f.paths, LABEL, &signing(&release), &mut input).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "agent locked or restarted during signing"
        );
        assert_eq!(crate::error::code(&err), Code::Locked);
        Ok(())
    }

    #[test]
    fn concurrent_signing_is_limited() -> Result<()> {
        let f = fixture(Duration::from_secs(30))?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        let subkey = signing(&release).to_hex();
        let mut open = Vec::new();
        for _ in 0..MAX_SIGNERS {
            let mut s = f.raw(LABEL, &subkey)?;
            assert_eq!(response(&mut s)?, [READY]);
            open.push(s);
        }
        let mut refused = f.raw(LABEL, &subkey)?;
        assert!(failure(&mut refused).contains("too many concurrent"));
        // Finishing one stream frees its slot.
        let mut s = open.pop().unwrap();
        send_frame(&mut s, &[DATA, b'x'])?;
        send_frame(&mut s, &[END])?;
        let sig = response(&mut s)?;
        verify(&release, &sig, b"x")?;
        drop(s);
        let start = Instant::now();
        loop {
            let mut s = f.raw(LABEL, &subkey)?;
            match response(&mut s) {
                Ok(reply) => {
                    assert_eq!(reply, [READY]);
                    break;
                }
                Err(e) if start.elapsed() < IO_TIMEOUT => {
                    assert!(e.to_string().contains("too many concurrent"));
                    thread::sleep(TICK);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[test]
    fn an_older_agent_and_a_locked_one_are_reported_as_such() {
        let old = refusal(b"unsupported control request").to_string();
        assert!(old.contains("older than this kw; restart it"), "{old}");
        let locked = refusal(b"keyward agent is locked; run kw agent unlock");
        assert_eq!(crate::error::code(&locked), Code::Locked);
        let other = refusal(b"too many concurrent OpenPGP signing requests");
        assert_eq!(crate::error::code(&other), Code::Failed);
    }

    #[test]
    fn status_marks_keys_that_are_not_loaded_and_a_changed_vault() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        let pinned = release.clone().strip_secret_key_material();
        let mut public = Vec::new();
        pinned.serialize(&mut public)?;
        let bytes = section(vec![
            entry(LABEL, &release)?,
            AgentEntry {
                label: "guarded".into(),
                cert: Zeroizing::new(public),
                note: "it has a passphrase; run kw agent unlock in a terminal".into(),
            },
        ]);
        let keys = Keys::parse_section(&mut bytes.as_slice())?;
        let text = keys.describe(Some([7; 32]));
        assert!(text.contains(&format!(
            "OpenPGP key guarded not loaded (primary {}): it has a passphrase",
            release.fingerprint()
        )));
        assert!(!text.contains("vault changed"));
        assert!(
            keys.describe(Some([8; 32]))
                .contains("; vault changed since unlock")
        );
        drop(f);
        Ok(())
    }
}
