//! OpenPGP signing over the private control socket.
//!
//! A request is GPG_SIGN || mode || revision || label, where the revision is
//! the SHA-256 of the vault ciphertext the client works from. In SIGN mode the
//! agent answers READY if it holds a signer for that label and revision, or
//! NEED and closes. The client then resolves the key (fnox and passphrase
//! prompts) with no connection open, and reconnects in LOAD mode followed by
//! one frame holding only the unlocked signing key. The agent accepts that key
//! only if its primary fingerprint is the one the vault pinned for the label
//! when the agent was unlocked. After READY the client streams 0x01 data
//! frames and a 0x00 terminator, and receives the detached signature. Any
//! failure is a FAILURE frame with the reason, after which the agent closes.
//!
//! No private key or state guard is held by a streaming worker. Only the final
//! cryptographic operation borrows the current generation's cached signer.
use super::*;
use crate::{
    error::{Code, Exit},
    gpg,
};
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
const NEED: u8 = 1;
const MODE_SIGN: u8 = 1;
const MODE_LOAD: u8 = 2;
const DATA: u8 = 1;
const END: u8 = 0;
// Leave control worker slots available for lock/stop, even if several signers
// are waiting on a slow input pipe.
const MAX_SIGNERS: usize = 3;
// How long a signature waits for a vault edit or sync to finish.
const REPO_WAIT: Duration = Duration::from_secs(10);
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

/// OpenPGP state of one unlock generation: the primary fingerprint the vault
/// pinned for each signing label at unlock, and the signers loaded since.
#[derive(Default)]
pub(super) struct Keys {
    pins: HashMap<String, Fingerprint>,
    cache: HashMap<String, Cached>,
}

impl Keys {
    pub(super) fn pin(&mut self, label: &str, fingerprint: &str) -> Result<()> {
        ensure!(
            vault::valid_label(label),
            "invalid GPG label in unlock request"
        );
        let fp = Fingerprint::from_hex(fingerprint)
            .ok()
            .filter(|fp| !matches!(fp, Fingerprint::Unknown { .. }) && fp.to_hex() == fingerprint)
            .context("invalid pinned OpenPGP fingerprint")?;
        ensure!(
            self.pins.insert(label.to_owned(), fp).is_none(),
            "duplicate GPG label in unlock request"
        );
        Ok(())
    }

    /// Public description of the loaded signers, for `agent status`.
    pub(super) fn describe(&self, revision: Option<[u8; 32]>) -> String {
        let mut labels: Vec<_> = self.cache.iter().collect();
        labels.sort_by_key(|(label, _)| *label);
        labels
            .into_iter()
            .map(|(label, cached)| {
                format!(
                    "\nOpenPGP signer {label}: signing key {} (primary {}){}",
                    cached.signing,
                    cached.public.fingerprint(),
                    if revision == Some(cached.revision) {
                        ""
                    } else {
                        "; vault changed, reloads on next use"
                    }
                )
            })
            .collect()
    }
}

pub(super) struct Cached {
    revision: [u8; 32],
    signing: Fingerprint,
    public: Cert,
    pair: Mutex<KeyPair>,
}

impl Cached {
    fn parse(data: &[u8], revision: [u8; 32], pin: &Fingerprint) -> Result<Self> {
        let cert = gpg::parse(data)?;
        ensure!(
            cert.fingerprint() == *pin,
            "offered OpenPGP key {} is not {pin}, the key the vault pinned for this label at \
             unlock; run sshp agent unlock after changing GPG keys",
            cert.fingerprint()
        );
        ensure!(
            cert.keys().secret().count() == 1,
            "expected only the selected signing key"
        );
        let key = cert
            .keys()
            .unencrypted_secret()
            .next()
            .context("expected unlocked OpenPGP signing key")?
            .key()
            .clone();
        let public = cert.strip_secret_key_material();
        gpg::usable_signer(&public, &key.fingerprint())?;
        Ok(Self {
            revision,
            signing: key.fingerprint(),
            public,
            pair: Mutex::new(key.into_keypair()?),
        })
    }
}

/// The agent's reason for a refusal; exit code 3 when it is locked.
fn refusal(reason: &[u8]) -> anyhow::Error {
    let reason = String::from_utf8_lossy(reason).into_owned();
    if reason.starts_with("agent is locked") || reason.starts_with("agent locked or restarted") {
        Exit::locked(reason).into()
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

/// Opens a signing connection. `None` means the agent needs the key first.
fn request(
    p: &Paths,
    mode: u8,
    revision: &[u8; 32],
    label: &str,
    key: Option<&[u8]>,
) -> Result<Option<UnixStream>> {
    let mut s = connect(&p.runtime.join(CONTROL_SOCKET))?.ok_or_else(|| {
        Exit::locked("agent is not running; run `sshp agent start`, then `sshp agent unlock`")
    })?;
    deadlines(&s, CLIENT_TIMEOUT)?;
    let mut request = vec![GPG_SIGN, mode];
    request.extend(revision);
    request.extend(label.as_bytes());
    send(&mut s, &request)?;
    if let Some(key) = key {
        send(&mut s, key)?;
    }
    match response(&mut s)?.as_slice() {
        [READY] => Ok(Some(s)),
        [NEED] if key.is_none() => Ok(None),
        _ => bail!("unexpected OpenPGP reply"),
    }
}

/// Signs `input` with the agent's signer for `label` at vault `revision`. If
/// the agent has none, `load` runs with no control connection open (it may
/// prompt for as long as it likes) and returns the unlocked signer and the
/// vault revision it came from. If the agent is locked or not running before
/// any input is read, `locked` may fix that (by unlocking it) and asks for
/// one more try. Returns the signature and its revision.
pub(crate) fn gpg_sign(
    p: &Paths,
    label: &str,
    revision: [u8; 32],
    input: &mut dyn Read,
    load: impl FnOnce() -> Result<([u8; 32], Zeroizing<Vec<u8>>)>,
    locked: &mut dyn FnMut(&anyhow::Error) -> Result<bool>,
) -> Result<(Vec<u8>, [u8; 32])> {
    disable_core_dumps()?;
    let first = match request(p, MODE_SIGN, &revision, label, None) {
        Err(e) if crate::error::code(&e) == Code::Locked && locked(&e)? => {
            request(p, MODE_SIGN, &revision, label, None)
        }
        first => first,
    };
    let (mut s, revision) = match first? {
        Some(s) => (s, revision),
        None => {
            let (revision, key) = load()?;
            let s = request(p, MODE_LOAD, &revision, label, Some(&key))?
                .context("unexpected OpenPGP reply")?;
            (s, revision)
        }
    };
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
    Ok((response(&mut s)?, revision))
}

struct Operation<'a> {
    server: &'a Server,
    label: &'a str,
    revision: [u8; 32],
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
            .context("agent is locked; run sshp agent unlock")
    }
    fn key<'a>(&self, u: &'a Unlocked) -> Option<&'a Cached> {
        u.gpg
            .cache
            .get(self.label)
            .filter(|k| k.revision == self.revision)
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
        // Serialize the final decision with refresh/delete/pull, but never hold
        // the agent state lock while waiting on a repository operation, and
        // don't wait out a long sync. Only ciphertext is hashed here; fnox and
        // passphrases stay in the client.
        let server = self.op.server;
        let _repo = server
            .paths
            .lock_repo_within(server.gpg.timeout.min(REPO_WAIT))?;
        ensure!(
            vault::revision(&self.op.server.paths)? == self.op.revision,
            "vault changed while signing; retry"
        );
        let state = self.op.server.state.read().unwrap();
        let u = self.op.unlocked(&state)?;
        let cached = self.op.key(u).context("signing key changed; retry")?;
        let mut pair = cached.pair.lock().unwrap();
        ensure!(
            pair.public().fingerprint() == self.public.fingerprint(),
            "signing key changed"
        );
        gpg::usable_signer(&cached.public, &self.public.fingerprint())?;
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
    // Ok(None): the agent asked for the key and the exchange is over.
    let result = (|| -> Result<Option<Vec<u8>>> {
        let count = server.gpg.active.fetch_add(1, Ordering::Relaxed);
        let _slot = Slot(&server.gpg.active);
        ensure!(
            count < MAX_SIGNERS,
            "too many concurrent OpenPGP signing requests"
        );
        let (&mode, request) = data.split_first().context("invalid signing request")?;
        let (revision, label) = request
            .split_at_checked(32)
            .context("invalid signing request")?;
        let label = std::str::from_utf8(label)?;
        ensure!(vault::valid_label(label), "invalid GPG label");
        let op = Operation {
            server,
            label,
            revision: revision.try_into()?,
            epoch: server.state.read().unwrap().epoch,
        };
        deadlines(socket, server.gpg.timeout)?;
        let (pin, cached) = {
            let state = server.state.read().unwrap();
            let u = op.unlocked(&state)?;
            let pin = u.gpg.pins.get(label).cloned().with_context(|| {
                format!(
                    "no OpenPGP signing key was pinned for {label} at unlock: the label is \
                     unknown, public only, or new (then run sshp agent unlock)"
                )
            })?;
            (pin, op.key(u).is_some())
        };
        match mode {
            MODE_SIGN if !cached => {
                send_frame(socket, &[SUCCESS, NEED])?;
                return Ok(None);
            }
            MODE_SIGN => (),
            MODE_LOAD => {
                let key = read_frame(socket, gpg::MAX_CERT)?;
                let loaded = Cached::parse(&key, op.revision, &pin)
                    .with_context(|| format!("refused signing key for {label}"))?;
                drop(key);
                let mut state = server.state.write().unwrap();
                op.unlocked(&state)?;
                let cache = &mut state.unlocked.as_mut().unwrap().gpg.cache;
                cache.retain(|_, k| k.revision == op.revision);
                ensure!(
                    cache.len() < MAX_IDENTITIES || cache.contains_key(label),
                    "too many loaded GPG keys"
                );
                cache.insert(label.to_owned(), loaded);
            }
            _ => bail!("invalid signing request"),
        }
        let public = {
            let state = server.state.read().unwrap();
            op.key(op.unlocked(&state)?)
                .context("signing key changed")?
                .pair
                .lock()
                .unwrap()
                .public()
                .clone()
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
        Ok(Some(reply))
    })();
    let reply = match result {
        Ok(None) => return Ok(()),
        Ok(Some(reply)) => reply,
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
    use pgp::cert::CertBuilder;
    use std::io::Cursor;

    const LABEL: &str = "release";

    /// A daemon without its event loop: a control socket served by the real
    /// `control_client`, and a stand-in OpenSSH agent that accepts CLEAR.
    struct Fixture {
        _temp: tempfile::TempDir,
        paths: Paths,
        server: Arc<Server>,
        revision: [u8; 32],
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
        // The agent only hashes the ciphertext; any regular file will do.
        fs::write(paths.repo.join("vault.toml"), b"fixture ciphertext")?;
        let revision = vault::revision(&paths)?;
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
            revision,
            done,
        })
    }

    impl Fixture {
        fn unlock(&self, pins: &[(&str, &Cert)]) -> Result<()> {
            let mut gpg = Keys::default();
            for (label, cert) in pins {
                gpg.pin(label, &cert.fingerprint().to_hex())?;
            }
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

        fn cached(&self) -> Vec<String> {
            let state = self.server.state.read().unwrap();
            let mut labels: Vec<_> = state
                .unlocked
                .as_ref()
                .map(|u| u.gpg.cache.keys().cloned().collect())
                .unwrap_or_default();
            labels.sort();
            labels
        }

        /// Signs through the real client. `key` is uploaded if the agent asks.
        fn sign(&self, data: &[u8], key: Option<&Cert>) -> Result<Vec<u8>> {
            let load = || match key {
                Some(cert) => Ok((self.revision, upload(cert)?)),
                None => bail!("test expected a cached signer"),
            };
            let (sig, revision) = gpg_sign(
                &self.paths,
                LABEL,
                self.revision,
                &mut Cursor::new(data),
                load,
                &mut |_| Ok(false),
            )?;
            assert_eq!(revision, self.revision);
            Ok(sig)
        }

        fn raw(&self, mode: u8, label: &str) -> Result<UnixStream> {
            let mut s = connect(&self.paths.runtime.join(CONTROL_SOCKET))?.unwrap();
            let mut request = vec![GPG_SIGN, mode];
            request.extend(self.revision);
            request.extend(label.as_bytes());
            send_frame(&mut s, &request)?;
            Ok(s)
        }
    }

    fn cert() -> Result<Cert> {
        Ok(CertBuilder::new()
            .add_userid("Fixture <fixture@example.invalid>")
            .add_signing_subkey()
            .generate()?
            .0)
    }

    fn upload(cert: &Cert) -> Result<Zeroizing<Vec<u8>>> {
        gpg::signer(cert.clone(), cert, || bail!("fixture key is not protected"))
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
    fn need_then_ready_and_streamed_signature_verifies() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        // Several frames, with a partial final chunk.
        let data: Vec<u8> = (0..CHUNK * 3 + 17).map(|i| i as u8).collect();
        let sig = f.sign(&data, Some(&release))?;
        let signer = verify(&release, &sig, &data)?;
        assert_ne!(signer, release.fingerprint(), "prefers the signing subkey");
        assert!(verify(&release, &sig, b"other data").is_err());
        // Cached now: the client must not be asked for the key again.
        assert!(verify(&release, &f.sign(b"", None)?, b"").is_ok());
        let status = f.server.status()?;
        assert!(status.contains(&format!(
            "OpenPGP signer {LABEL}: signing key {signer} (primary {})",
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
        f.sign(b"load", Some(&release))?;
        let cases: [(u8, &str, &[u8], &str); 5] = [
            (MODE_SIGN, LABEL, &[DATA], "invalid OpenPGP stream frame"),
            (MODE_SIGN, LABEL, &[2, 1], "invalid OpenPGP stream frame"),
            (MODE_SIGN, LABEL, &[END, 0], "invalid OpenPGP stream frame"),
            (3, LABEL, &[], "invalid signing request"),
            (MODE_SIGN, "bad label!", &[], "invalid GPG label"),
        ];
        for (mode, label, frame, error) in cases {
            let mut s = f.raw(mode, label)?;
            if mode == MODE_SIGN && label == LABEL {
                assert_eq!(response(&mut s)?, [READY]);
                send_frame(&mut s, frame)?;
            }
            assert!(failure(&mut s).contains(error), "{error}");
        }
        let mut s = connect(&f.paths.runtime.join(CONTROL_SOCKET))?.unwrap();
        send_frame(&mut s, &[GPG_SIGN, MODE_SIGN, 0])?;
        assert!(failure(&mut s).contains("invalid signing request"));
        Ok(())
    }

    #[test]
    fn a_prompt_longer_than_the_agent_timeout_still_signs() -> Result<()> {
        let timeout = Duration::from_secs(1);
        let f = fixture(timeout)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        // The agent drops a connection that waits longer than its deadline,
        // which is why the client must not hold one while prompting.
        let mut held = f.raw(MODE_LOAD, LABEL)?;
        thread::sleep(timeout * 2);
        assert!(failure(&mut held).contains("Resource temporarily unavailable"));
        let mut prompted = false;
        let (sig, _) = gpg_sign(
            &f.paths,
            LABEL,
            f.revision,
            &mut Cursor::new(b"slow typist"),
            || {
                prompted = true;
                thread::sleep(timeout * 3);
                Ok((f.revision, upload(&release)?))
            },
            &mut |_| Ok(false),
        )?;
        assert!(prompted);
        verify(&release, &sig, b"slow typist")?;
        Ok(())
    }

    #[test]
    fn keys_not_pinned_at_unlock_are_refused() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let (release, other) = (cert()?, cert()?);
        f.unlock(&[(LABEL, &release)])?;
        // A different key offered under the pinned label: never cached.
        let err = f.sign(b"x", Some(&other)).unwrap_err().to_string();
        assert!(err.contains("refused signing key for release"), "{err}");
        assert!(
            err.contains(&format!("not {}", release.fingerprint())),
            "{err}"
        );
        assert!(f.cached().is_empty());
        // Even when the client skips asking first.
        let mut s = f.raw(MODE_LOAD, LABEL)?;
        send_frame(&mut s, &upload(&other)?)?;
        assert!(failure(&mut s).contains("pinned for this label"));
        assert!(f.cached().is_empty());
        // A label the vault did not pin is refused before any key is requested.
        let err = gpg_sign(
            &f.paths,
            "other",
            f.revision,
            &mut Cursor::new(b"x"),
            || panic!("must fail before loading a key"),
            &mut |_| Ok(false),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("no OpenPGP signing key was pinned for other"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn lock_drops_cached_signers() -> Result<()> {
        let f = fixture(IO_TIMEOUT)?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        f.sign(b"x", Some(&release))?;
        assert_eq!(f.cached(), [LABEL]);
        f.lock()?;
        assert!(f.server.state.read().unwrap().unlocked.is_none());
        assert!(!f.server.status()?.contains("OpenPGP signer"));
        let err = f.sign(b"x", Some(&release)).unwrap_err().to_string();
        assert!(err.contains("agent is locked"), "{err}");
        // A new generation starts empty and must load the key again.
        f.unlock(&[(LABEL, &release)])?;
        assert!(f.cached().is_empty());
        assert!(f.sign(b"x", None).is_err());
        f.sign(b"x", Some(&release))?;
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
        f.sign(b"x", Some(&release))?;
        let mut input = LockAfterFirstChunk {
            fixture: &f,
            sent: 0,
        };
        let err = gpg_sign(
            &f.paths,
            LABEL,
            f.revision,
            &mut input,
            || bail!("signer is cached"),
            &mut |_| panic!("input was already read; never retry"),
        )
        .unwrap_err();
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
        f.sign(b"x", Some(&release))?;
        let mut open = Vec::new();
        for _ in 0..MAX_SIGNERS {
            let mut s = f.raw(MODE_SIGN, LABEL)?;
            assert_eq!(response(&mut s)?, [READY]);
            open.push(s);
        }
        let mut refused = f.raw(MODE_SIGN, LABEL)?;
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
            let mut s = f.raw(MODE_SIGN, LABEL)?;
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
    fn a_long_vault_operation_fails_the_signature_instead_of_hanging() -> Result<()> {
        let f = fixture(Duration::from_secs(1))?;
        let release = cert()?;
        f.unlock(&[(LABEL, &release)])?;
        f.sign(b"x", Some(&release))?;
        let sync = f.paths.lock_repo()?;
        let err = f.sign(b"x", None).unwrap_err().to_string();
        assert!(err.contains("the vault is busy"), "{err}");
        drop(sync);
        f.sign(b"x", None)?;
        Ok(())
    }

    #[test]
    fn unlock_pins_are_validated() {
        let mut keys = Keys::default();
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert!(keys.pin("ok", fp).is_ok());
        assert!(keys.pin("ok", fp).is_err(), "duplicate label");
        assert!(keys.pin("bad label", fp).is_err());
        assert!(keys.pin("lower", &fp.to_lowercase()).is_err());
        assert!(keys.pin("short", "0123").is_err());
        assert!(
            keys.pin(
                "spaced",
                "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567"
            )
            .is_err()
        );
        assert_eq!(keys.pins.len(), 1);
    }
}
