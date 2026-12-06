//! Detached OpenPGP signatures. Public verification has no vault, keyring,
//! network, or agent dependency. Only the management client resolves fnox.
use crate::{
    Paths, agent,
    error::Exit,
    vault::{self, Secret},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use pgp::{
    Cert, KeyHandle, Packet,
    cert::prelude::*,
    parse::{Parse, stream::*},
    policy::StandardPolicy,
    serialize::Serialize as PgpSerialize,
    types::RevocationStatus,
};
use sequoia_openpgp as pgp;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::SpooledTempFile;
use zeroize::Zeroizing;

pub(crate) const MAX_CERT: usize = 1024 * 1024;
const PASSPHRASE_ATTEMPTS: usize = 3;
// Stdin or pipe input kept in memory up to this size, then in a deleted file.
const SPOOL: usize = 8 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) fingerprint: String,
    public: String,
    source: Source,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Source {
    Public,
    Vault { data: Secret },
    Fnox { secret: String },
}

fn open(path: &Path) -> Result<File> {
    match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            bail!(Exit::not_found(format!(
                "{} does not exist",
                path.display()
            )))
        }
        file => file.with_context(|| format!("open {}", path.display())),
    }
}

fn input(path: &Path) -> Result<Box<dyn Read + Send + Sync>> {
    if path == Path::new("-") {
        Ok(Box::new(io::stdin()))
    } else {
        Ok(Box::new(open(path)?))
    }
}

/// Reads one key, certificate or signature (up to 1 MiB); `-` is stdin.
pub fn read_small(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    vault::bounded_read(input(path)?, MAX_CERT, "OpenPGP input")
}

// Armor readers may stop at the first END marker. For commands taking one
// certificate/signature, don't silently ignore a second block or trailing text.
fn single_block(bytes: &[u8]) -> Result<()> {
    let bytes = bytes.trim_ascii();
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        return Ok(());
    }
    let mut lines = bytes.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    let first = lines.next().unwrap_or_default();
    let kind = first
        .strip_prefix(b"-----BEGIN PGP ")
        .and_then(|s| s.strip_suffix(b"-----"))
        .context("expected a single OpenPGP armor block or binary packets")?;
    let mut end = false;
    for line in lines {
        ensure!(
            !end && !line.starts_with(b"-----BEGIN "),
            "unexpected data after or inside OpenPGP armor"
        );
        if let Some(tail) = line.strip_prefix(b"-----END PGP ") {
            ensure!(
                tail.strip_suffix(b"-----") == Some(kind),
                "mismatched OpenPGP armor"
            );
            end = true;
        }
    }
    ensure!(end, "incomplete OpenPGP armor");
    Ok(())
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Cert> {
    ensure!(bytes.len() <= MAX_CERT, "OpenPGP certificate is too large");
    single_block(bytes)?;
    let cert = Cert::from_bytes(bytes).context("expected one transferable OpenPGP certificate")?;
    // Do not propagate opaque packets (which may contain unrecognized secret
    // key material) into a public export.
    ensure!(
        cert.unknowns().next().is_none(),
        "certificate contains unsupported packets"
    );
    Ok(cert)
}

fn public_armor(cert: &Cert) -> Result<String> {
    let mut public = Vec::new();
    cert.clone()
        .strip_secret_key_material()
        .armored()
        .serialize(&mut public)?;
    Ok(String::from_utf8(public)?)
}

fn live(cert: &Cert) -> Result<()> {
    let policy = StandardPolicy::new();
    let vc = cert
        .with_policy(&policy, None)
        .context("certificate violates OpenPGP policy")?;
    ensure!(
        matches!(vc.revocation_status(), RevocationStatus::NotAsFarAsWeKnow),
        "revoked certificate"
    );
    vc.alive().context("expired or not-yet-valid certificate")
}

impl Record {
    pub(crate) fn can_sign(&self) -> bool {
        !matches!(self.source, Source::Public)
    }
    fn public(&self) -> Result<Cert> {
        let cert = parse(self.public.as_bytes())?;
        ensure!(
            !cert.is_tsk() && cert.fingerprint().to_hex() == self.fingerprint,
            "invalid pinned OpenPGP certificate"
        );
        Ok(cert)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        self.public()?;
        match &self.source {
            Source::Public => (),
            Source::Fnox { secret } => vault::validate_secret_name(secret)?,
            Source::Vault { data } => {
                let cert = parse(&Zeroizing::new(STANDARD.decode(data.as_str())?))?;
                ensure!(
                    cert.is_tsk() && cert.fingerprint().to_hex() == self.fingerprint,
                    "OpenPGP secret does not match pinned certificate"
                );
            }
        }
        Ok(())
    }
}

fn register(p: &Paths, label: &str, cert: Cert, source: Source) -> Result<Info> {
    vault::check_label(label, "GPG")?;
    let record = Record {
        fingerprint: cert.fingerprint().to_hex(),
        public: public_armor(&cert)?,
        source,
    };
    let info = record.info(label, false)?;
    vault::mutate(p, |v| {
        ensure!(
            !v.gpg.contains_key(label),
            Exit::input(format!(
                "GPG label {label} already exists; remove it first, or add --refresh to \
                 merge an updated public certificate"
            ))
        );
        if let Some((other, _)) = v
            .gpg
            .iter()
            .find(|(_, r)| r.fingerprint == record.fingerprint)
        {
            bail!(Exit::input(format!(
                "OpenPGP key {} is already stored as {other}",
                record.fingerprint
            )));
        }
        v.gpg.insert(label.to_owned(), record);
        Ok(())
    })?;
    Ok(info)
}

fn unknown(label: &str) -> Exit {
    Exit::not_found(format!("no GPG key labelled {label}"))
}

fn record(p: &Paths, label: &str) -> Result<Record> {
    Ok(vault::load(p)?
        .gpg
        .remove(label)
        .ok_or_else(|| unknown(label))?)
}

/// The label's record, and the revision of the vault ciphertext it came from.
fn pinned(p: &Paths, label: &str) -> Result<(Record, [u8; 32])> {
    let (mut vault, revision) = vault::load_revision(p)?;
    vault::forget();
    let record = vault.gpg.remove(label).ok_or_else(|| unknown(label))?;
    Ok((record, revision))
}

/// A passphrase source for a protected OpenPGP signing key.
pub type Passphrase<'a> = &'a mut dyn FnMut() -> Result<Zeroizing<String>>;

fn load_signer(rec: &Record, passphrase: Passphrase) -> Result<Zeroizing<Vec<u8>>> {
    let public = rec.public()?;
    let source = match &rec.source {
        Source::Public => bail!("public-only certificate cannot sign"),
        Source::Vault { data } => {
            let source = parse(&Zeroizing::new(STANDARD.decode(data.as_str())?))?;
            ensure!(
                source.fingerprint() == public.fingerprint(),
                "vault-stored OpenPGP key does not match its pinned fingerprint {}",
                rec.fingerprint
            );
            source
        }
        Source::Fnox { secret } => {
            let source = parse(&vault::resolve_fnox_secret(secret, MAX_CERT)?)?;
            ensure!(
                source.fingerprint() == public.fingerprint(),
                "fnox secret holds OpenPGP key {}, not the pinned {}",
                source.fingerprint(),
                rec.fingerprint
            );
            source
        }
    };
    signer(source.merge_public(public.clone())?, &public, passphrase)
}

// The only secret packet handed to the agent is the selected signing key, one
// the pinned certificate contains (a secret source may carry newer subkeys).
// Prefer a signing subkey; never require the offline primary secret. A
// protected key gets a few passphrase attempts, read by `passphrase`.
pub(crate) fn signer(
    cert: Cert,
    pinned: &Cert,
    mut passphrase: impl FnMut() -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<Vec<u8>>> {
    live(&cert)?;
    let policy = StandardPolicy::new();
    let ka = cert
        .keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .filter(|k| {
            pinned
                .keys()
                .any(|p| p.key().fingerprint() == k.key().fingerprint())
        })
        .max_by_key(|k| (!k.primary(), k.key().creation_time()))
        .context(
            "no current software signing secret key in the vault's certificate \
             (sshp gpg import LABEL FILE --refresh adds new subkeys)",
        )?;
    let mut key = ka.key().clone();
    if key.secret().is_encrypted() {
        let mut attempt = 1;
        key = loop {
            let password = passphrase().context("could not read the OpenPGP key passphrase")?;
            // Wrong passphrases surface as checksum or MPI errors; a malformed
            // key fails every attempt the same way.
            match decrypt(&key, ka.primary(), &password.as_str().into()) {
                Ok(key) => break key,
                Err(e) if attempt < PASSPHRASE_ATTEMPTS => {
                    eprintln!("Could not unlock the OpenPGP signing key ({e:#}); try again.");
                    attempt += 1;
                }
                Err(e) => return Err(e.context("could not unlock OpenPGP signing key")),
            }
        };
    }
    let packet: Packet = if ka.primary() {
        key.role_into_primary().into()
    } else {
        key.role_into_subordinate().into()
    };
    let mut output = Zeroizing::new(Vec::new());
    cert.strip_secret_key_material()
        .insert_packets(packet)?
        .0
        .as_tsk()
        .serialize(&mut *output)?;
    ensure!(
        output.len() <= MAX_CERT,
        "loaded signing certificate too large"
    );
    Ok(output)
}

type SecretKey = pgp::packet::Key<pgp::packet::key::SecretParts, pgp::packet::key::UnspecifiedRole>;

fn decrypt(key: &SecretKey, primary: bool, password: &pgp::crypto::Password) -> Result<SecretKey> {
    // AEAD binds the packet tag, so restore the key role before decryption.
    let regular = if primary {
        key.clone()
            .role_into_primary()
            .decrypt_secret(password)
            .map(|k| k.role_into_unspecified())
    } else {
        key.clone()
            .role_into_subordinate()
            .decrypt_secret(password)
            .map(|k| k.role_into_unspecified())
    };
    match regular {
        Ok(key) => Ok(key),
        Err(e)
            if matches!(
                e.downcast_ref::<pgp::Error>(),
                Some(pgp::Error::MalformedMPI(_))
            ) =>
        {
            gnupg_ed25519(key, password)
        }
        Err(e) => Err(e),
    }
}

/// Some GnuPG exports encode a legacy Ed25519 seed as a fixed 256-bit MPI
/// even when its high bit is zero (Sequoia issue 1024). Narrowly accept that
/// encoding *only* after checking the original packet's integrity and deriving
/// exactly the pinned public key. All crypto still goes through Sequoia.
fn gnupg_ed25519(key: &SecretKey, password: &pgp::crypto::Password) -> Result<SecretKey> {
    use pgp::{
        crypto::{S2K, mem::secure_cmp, mpi, symmetric::*},
        packet::key::{Key4, SecretKeyMaterial},
        parse::buffered_reader::Memory,
        types::{Curve, HashAlgorithm},
    };
    let fail = || anyhow::anyhow!("invalid passphrase or malformed signing secret");
    let SecretKeyMaterial::Encrypted(enc) = key.secret() else {
        return Err(fail());
    };
    ensure!(
        key.version() == 4
            && matches!(
                key.mpis(),
                mpi::PublicKey::EdDSA {
                    curve: Curve::Ed25519,
                    ..
                }
            )
            && matches!(enc.s2k(), S2K::Iterated { .. })
            && enc.aead_algo().is_none()
            && enc.checksum() == Some(mpi::SecretKeyChecksum::SHA1),
        "invalid passphrase or unsupported secret encoding"
    );
    let (iv, data) = enc
        .ciphertext()?
        .split_at_checked(enc.algo().block_size()?)
        .ok_or_else(fail)?;
    ensure!(
        data.len() == 54,
        "invalid passphrase or malformed signing secret"
    );
    let derived = enc.s2k().derive_key(password, enc.algo().key_size()?)?;
    let mut bytes = Zeroizing::new([0u8; 54]);
    Decryptor::new(
        enc.algo(),
        BlockCipherMode::CFB,
        UnpaddingMode::None,
        &derived,
        Some(iv),
        Memory::with_cookie(data, Default::default()),
    )?
    .read_exact(&mut *bytes)?;
    let mut hash = HashAlgorithm::SHA1.context()?.for_digest();
    hash.update(&bytes[..34]);
    ensure!(
        secure_cmp(&hash.into_digest()?, &bytes[34..]).is_eq() && bytes[..2] == [1, 0],
        "invalid passphrase or malformed signing secret"
    );
    let recovered: SecretKey =
        Key4::import_secret_ed25519(&bytes[2..34], key.creation_time())?.into();
    ensure!(
        recovered.fingerprint() == key.fingerprint(),
        "secret does not match public key"
    );
    Ok(recovered)
}

pub(crate) fn usable_signer(cert: &Cert, fp: &pgp::Fingerprint) -> Result<()> {
    live(cert)?;
    let policy = StandardPolicy::new();
    let ka = cert
        .keys()
        .with_policy(&policy, None)
        .for_signing()
        .find(|k| k.key().fingerprint() == *fp)
        .context("key is not authorized for signing")?;
    ensure!(
        matches!(ka.revocation_status(), RevocationStatus::NotAsFarAsWeKnow),
        "revoked signing key"
    );
    ka.alive().context("expired or not-yet-valid signing key")
}

struct Expected {
    cert: Cert,
    actual: Option<pgp::Fingerprint>,
}

impl VerificationHelper for Expected {
    fn get_certs(&mut self, _: &[KeyHandle]) -> pgp::Result<Vec<Cert>> {
        Ok(vec![self.cert.clone()])
    }
    fn check(&mut self, structure: MessageStructure) -> pgp::Result<()> {
        for layer in structure {
            let MessageLayer::SignatureGroup { results } = layer else {
                bail!("expected detached signature")
            };
            for result in results {
                match result {
                    Ok(good) => {
                        ensure!(self.actual.is_none(), "expected exactly one signature");
                        let fp = good.ka.key().fingerprint();
                        usable_signer(&self.cert, &fp)?;
                        self.actual = Some(fp);
                    }
                    Err(VerificationError::MissingKey { .. }) => {
                        bail!("unexpected signer: signature is not from the expected certificate")
                    }
                    Err(err) => bail!("signature verification failed: {err}"),
                }
            }
        }
        ensure!(self.actual.is_some(), "missing detached signature");
        Ok(())
    }
}

/// Checks that `signature` is exactly one valid detached signature over `data`
/// by `cert` or its authorized signing subkey, and returns the signing key.
pub(crate) fn check(
    cert: Cert,
    signature: &[u8],
    data: impl Read + Send + Sync,
) -> Result<pgp::Fingerprint> {
    live(&cert)?;
    let policy = StandardPolicy::new();
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)?.with_policy(
        &policy,
        None,
        Expected { cert, actual: None },
    )?;
    verifier.verify_reader(data)?;
    verifier.into_helper().actual.context("missing signer")
}

/// A good signature: the key that made it, and its certificate's primary key.
#[derive(Debug, Serialize)]
pub struct Verified {
    pub signer: String,
    pub primary: String,
}

fn verify(cert: Cert, signature: &Path, file: &Path) -> Result<Verified> {
    ensure!(
        signature != Path::new("-") || file != Path::new("-"),
        Exit::input("only one input can be stdin")
    );
    let primary = cert.fingerprint();
    let bytes = read_small(signature)?;
    single_block(&bytes)?;
    let signer = check(cert, &bytes, input(file)?)?;
    Ok(Verified {
        signer: signer.to_hex(),
        primary: primary.to_hex(),
    })
}

/// Verifies against the certificate the vault pins for `label`.
pub fn verify_signer(p: &Paths, label: &str, signature: &Path, file: &Path) -> Result<Verified> {
    verify(record(p, label)?.public()?, signature, file)
}

/// The input of `gpg sign`, kept so the agent's signature can be checked
/// before anything is written: a regular file is read again through the same
/// descriptor, and any other input is copied while it streams to the agent.
enum Signed {
    File(File),
    Stream(Box<dyn Read + Send + Sync>, SpooledTempFile),
}

impl Signed {
    fn open(path: &Path) -> Result<Self> {
        let copy = tempfile::spooled_tempfile(SPOOL);
        if path == Path::new("-") {
            return Ok(Self::Stream(Box::new(io::stdin()), copy));
        }
        let file = open(path)?;
        Ok(if file.metadata()?.is_file() {
            Self::File(file)
        } else {
            Self::Stream(Box::new(file), copy)
        })
    }

    fn again(self) -> io::Result<Box<dyn Read + Send + Sync>> {
        Ok(match self {
            Self::File(mut file) => {
                file.rewind()?;
                Box::new(file)
            }
            Self::Stream(_, mut copy) => {
                copy.rewind()?;
                Box::new(copy)
            }
        })
    }
}

impl Read for Signed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.read(buf),
            Self::Stream(input, copy) => {
                let n = input.read(buf)?;
                copy.write_all(&buf[..n])?;
                Ok(n)
            }
        }
    }
}

fn sign(
    p: &Paths,
    label: &str,
    mut data: Signed,
    passphrase: Passphrase,
    locked: Locked,
) -> Result<(Vec<u8>, pgp::Fingerprint)> {
    let mut loaded = None;
    let load = || {
        let (record, revision) = pinned(p, label)?;
        let key = load_signer(&record, passphrase)?;
        loaded = Some(record);
        Ok((revision, key))
    };
    let (signature, revision) =
        agent::gpg_sign(p, label, vault::revision(p)?, &mut data, load, locked)?;
    // Check the signature against the record the vault pins for this label at
    // the revision the agent signed with, before anything is written.
    let record = match loaded {
        Some(record) => {
            ensure!(
                vault::revision(p)? == revision,
                "vault changed while signing; retry"
            );
            record
        }
        None => {
            let (record, current) = pinned(p, label)?;
            ensure!(current == revision, "vault changed while signing; retry");
            record
        }
    };
    let signer = check(record.public()?, &signature, data.again()?).context(
        "the agent's signature does not verify against the certificate the vault pins for this label",
    )?;
    Ok((signature, signer))
}

/// A Gregorian calendar date and time in UTC, without a time zone database.
fn utc(time: SystemTime) -> String {
    let (y, m, d, h, min, s) = civil(time);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC")
}

/// The same instant as RFC 3339, for JSON.
fn rfc3339(time: SystemTime) -> String {
    let (y, m, d, h, min, s) = civil(time);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

fn civil(time: SystemTime) -> (i64, i64, i64, i64, i64, i64) {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (days, day) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, day / 3600, day % 3600 / 60, day % 60)
}

/// Verifies against an independently obtained certificate file; needs no
/// vault, identity, fnox or agent.
pub fn verify_file(cert: &Path, signature: &Path, file: &Path) -> Result<Verified> {
    ensure!(
        [cert, signature, file]
            .iter()
            .filter(|p| **p == Path::new("-"))
            .count()
            <= 1,
        Exit::input("only one input can be stdin")
    );
    verify(
        parse(&read_small(cert)?)?.strip_secret_key_material(),
        signature,
        file,
    )
}

/// What `gpg list`, `gpg show` and `--json` report about an OpenPGP key.
#[derive(Debug, Serialize)]
pub struct Info {
    pub label: String,
    /// The pinned primary key fingerprint (hex).
    pub fingerprint: String,
    /// vault (secret key encrypted in the vault), fnox (external secret) or public.
    pub storage: &'static str,
    pub user_ids: Vec<String>,
    /// The certificate has a current signing key.
    pub signing_capable: bool,
    /// Why the certificate is unusable (revoked, expired, policy), else null.
    pub problem: Option<String>,
    /// Primary key expiry (RFC 3339, UTC), or null.
    pub expires: Option<String>,
    /// The subkeys (`gpg show` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subkeys: Option<Vec<Subkey>>,
    #[serde(skip)]
    expires_at: Option<SystemTime>,
}

#[derive(Debug, Serialize)]
pub struct Subkey {
    pub fingerprint: String,
    /// Valid now under the standard policy: bound, not revoked, not expired.
    pub valid: bool,
    pub signing: bool,
    pub revoked: bool,
    /// Creation time (RFC 3339, UTC).
    pub created: String,
    /// Expiry (RFC 3339, UTC), or null.
    pub expires: Option<String>,
}

impl Info {
    pub fn storage_text(&self) -> &'static str {
        match self.storage {
            "public" => "public only",
            other => other,
        }
    }

    pub fn usage_text(&self) -> String {
        match &self.problem {
            Some(problem) => problem.clone(),
            None if self.signing_capable => "signing-capable certificate".into(),
            None => "no current signing key".into(),
        }
    }

    pub fn expiry_text(&self) -> String {
        self.expires_at
            .map_or_else(|| "no expiry".into(), |t| format!("expires {}", utc(t)))
    }
}

impl Record {
    fn info(&self, label: &str, subkeys: bool) -> Result<Info> {
        let cert = self.public()?;
        let policy = StandardPolicy::new();
        let signing_capable = cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .next()
            .is_some();
        let expires_at = cert
            .with_policy(&policy, None)
            .ok()
            .and_then(|c| c.primary_key().key_expiration_time());
        let subkeys = subkeys.then(|| {
            cert.keys()
                .subkeys()
                .map(|ka| {
                    let valid = ka.clone().with_policy(&policy, None).ok();
                    Subkey {
                        fingerprint: ka.key().fingerprint().to_hex(),
                        valid: valid.as_ref().is_some_and(|v| {
                            v.alive().is_ok()
                                && matches!(
                                    v.revocation_status(),
                                    RevocationStatus::NotAsFarAsWeKnow
                                )
                        }),
                        signing: valid.as_ref().is_some_and(|v| v.for_signing()),
                        revoked: valid.as_ref().is_some_and(|v| {
                            !matches!(v.revocation_status(), RevocationStatus::NotAsFarAsWeKnow)
                        }),
                        created: rfc3339(ka.key().creation_time()),
                        expires: valid
                            .as_ref()
                            .and_then(|v| v.key_expiration_time())
                            .map(rfc3339),
                    }
                })
                .collect()
        });
        Ok(Info {
            label: label.to_owned(),
            fingerprint: self.fingerprint.clone(),
            storage: match self.source {
                Source::Public => "public",
                Source::Fnox { .. } => "fnox",
                Source::Vault { .. } => "vault",
            },
            user_ids: cert
                .userids()
                .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
                .collect(),
            signing_capable,
            problem: live(&cert).err().map(|e| e.to_string()),
            expires: expires_at.map(rfc3339),
            subkeys,
            expires_at,
        })
    }
}

/// Every OpenPGP key, ordered by label.
pub fn list(p: &Paths) -> Result<Vec<Info>> {
    vault::load(p)?
        .gpg
        .iter()
        .map(|(label, rec)| rec.info(label, false))
        .collect()
}

/// One OpenPGP key, with its subkeys.
pub fn show(p: &Paths, label: &str) -> Result<Info> {
    record(p, label)?.info(label, true)
}

/// The armored public certificate.
pub fn public(p: &Paths, label: &str) -> Result<String> {
    public_armor(&record(p, label)?.public()?)
}

/// Stores a secret key (kept encrypted in the vault) or a public certificate.
pub fn import(p: &Paths, label: &str, bytes: &[u8]) -> Result<Info> {
    vault::check_label(label, "GPG")?;
    let cert = parse(bytes).map_err(|e| Exit::input(format!("{e:#}")))?;
    let source = if cert.is_tsk() {
        Source::Vault {
            data: Secret(Zeroizing::new(STANDARD.encode(bytes))),
        }
    } else {
        Source::Public
    };
    register(p, label, cert, source)
}

/// Registers an armored signing key held in a named local fnox secret.
pub fn import_fnox(p: &Paths, label: &str, secret: &str) -> Result<Info> {
    vault::check_label(label, "GPG")?;
    vault::validate_secret_name(secret).map_err(|e| Exit::input(e.to_string()))?;
    let cert = parse(&vault::resolve_fnox_secret(secret, MAX_CERT)?)?;
    ensure!(
        cert.is_tsk(),
        Exit::input("fnox secret contains no OpenPGP secret key")
    );
    register(
        p,
        label,
        cert,
        Source::Fnox {
            secret: secret.to_owned(),
        },
    )
}

/// Merges an updated public certificate (new subkeys, expiry, revocations)
/// with the same primary fingerprint into an existing label.
pub fn refresh(p: &Paths, label: &str, bytes: &[u8]) -> Result<Info> {
    let updated = parse(bytes).map_err(|e| Exit::input(format!("{e:#}")))?;
    ensure!(
        !updated.is_tsk(),
        Exit::input("--refresh takes a public certificate, not a secret key")
    );
    let mut info = None;
    vault::mutate(p, |v| {
        let rec = v.gpg.get_mut(label).ok_or_else(|| unknown(label))?;
        let merged = rec
            .public()?
            .merge_public(updated)
            .map_err(|_| Exit::input("the update must have the pinned primary fingerprint"))?;
        rec.public = public_armor(&merged)?;
        info = Some(rec.info(label, false)?);
        Ok(())
    })?;
    Ok(info.expect("set by mutate"))
}

/// Removes a label after `confirm` accepts it; external items and old Git
/// history stay.
pub fn remove(p: &Paths, label: &str, confirm: impl FnOnce(&Info) -> Result<()>) -> Result<Info> {
    let mut info = None;
    vault::mutate(p, |v| {
        let removed = v
            .gpg
            .get(label)
            .ok_or_else(|| unknown(label))?
            .info(label, false)?;
        confirm(&removed)?;
        v.gpg.remove(label);
        info = Some(removed);
        Ok(())
    })?;
    Ok(info.expect("set by mutate"))
}

/// Called when the agent is locked or not running before signing starts;
/// returns whether to try again (after unlocking it).
pub type Locked<'a> = &'a mut dyn FnMut(&anyhow::Error) -> Result<bool>;

/// A detached signature written by `sign_file`.
#[derive(Debug, Serialize)]
pub struct Signature {
    /// The new signature file; null when written to stdout.
    pub file: Option<PathBuf>,
    pub signer: String,
    pub armor: bool,
}

/// Signs `file` (`-` is stdin) with the agent's key for `label`; the output
/// defaults to FILE.asc or FILE.sig (stdout for stdin) and is never replaced.
pub fn sign_file(
    p: &Paths,
    label: &str,
    armor: bool,
    output: Option<PathBuf>,
    file: &Path,
    passphrase: Passphrase,
    locked: Locked,
) -> Result<Signature> {
    vault::check_label(label, "GPG")?;
    let dst = output.unwrap_or_else(|| {
        if file == Path::new("-") {
            file.to_owned()
        } else {
            let mut s = file.as_os_str().to_owned();
            s.push(if armor { ".asc" } else { ".sig" });
            s.into()
        }
    });
    let stdout = dst == Path::new("-");
    ensure!(
        stdout || fs::symlink_metadata(&dst).is_err(),
        Exit::input(format!(
            "cannot create signature {}: file exists",
            dst.display()
        ))
    );
    let (sig, signer) = sign(p, label, Signed::open(file)?, passphrase, locked)
        .with_context(|| format!("no signature written for {label}"))?;
    let bytes = if armor {
        let mut w = pgp::armor::Writer::new(Vec::new(), pgp::armor::Kind::Signature)?;
        w.write_all(&sig)?;
        w.finalize()?
    } else {
        sig
    };
    if stdout {
        io::stdout().lock().write_all(&bytes)?;
    } else {
        let dir = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // Like any new file (0644 under the usual umask), but published
        // atomically and never over an existing file.
        let mut tmp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o666))
            .tempfile_in(dir)?;
        tmp.write_all(&bytes)?;
        tmp.persist_noclobber(&dst)
            .with_context(|| format!("cannot create signature {}", dst.display()))?;
    }
    Ok(Signature {
        file: (!stdout).then_some(dst),
        signer: signer.to_hex(),
        armor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::{
        crypto::{S2K, mpi, symmetric::*},
        packet::key::{Encrypted, Key4},
        types::{HashAlgorithm, SymmetricAlgorithm},
    };

    #[test]
    fn utc_dates() {
        let at = |secs| utc(UNIX_EPOCH + std::time::Duration::from_secs(secs));
        assert_eq!(at(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(at(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(at(1_798_761_599), "2026-12-31 23:59:59 UTC");
        assert_eq!(at(u32::MAX.into()), "2106-02-07 06:28:15 UTC");
    }

    #[test]
    fn passphrase_attempts_are_bounded() -> Result<()> {
        let (cert, _) = CertBuilder::new()
            .add_userid("Fixture <fixture@example.invalid>")
            .add_signing_subkey()
            .set_password(Some("right".into()))
            .generate()?;
        let attempt = |answers: &[&str]| {
            let mut answers = answers.iter();
            let mut asked = 0;
            let result = signer(cert.clone(), &cert, || {
                asked += 1;
                Ok(Zeroizing::new(
                    answers.next().context("no answer")?.to_string(),
                ))
            });
            (result, asked)
        };
        let (unlocked, asked) = attempt(&["wrong", "right"]);
        assert_eq!(asked, 2);
        let unlocked = parse(&unlocked?)?;
        assert_eq!(unlocked.keys().unencrypted_secret().count(), 1);
        let (refused, asked) = attempt(&["wrong", "wrong", "wrong", "right"]);
        assert_eq!(asked, PASSPHRASE_ATTEMPTS);
        assert!(format!("{:#}", refused.unwrap_err()).contains("could not unlock"));
        Ok(())
    }

    #[test]
    fn only_keys_in_the_pinned_certificate_are_loaded() -> Result<()> {
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let (cert, _) = CertBuilder::new()
            .set_creation_time(hour_ago)
            .add_userid("Fixture <fixture@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let pinned = cert.clone().strip_secret_key_material();
        let pinned_signer = cert.keys().subkeys().next().unwrap().key().fingerprint();
        // The secret source gained a newer signing subkey the vault lacks.
        let policy = StandardPolicy::new();
        let source = KeyBuilder::new(pgp::types::KeyFlags::signing())
            .subkey(cert.with_policy(&policy, None)?)?
            .attach_cert()?;
        let newer = source
            .keys()
            .subkeys()
            .map(|k| k.key().fingerprint())
            .find(|fp| *fp != pinned_signer)
            .unwrap();
        let no_prompt = || bail!("fixture key is not protected");
        let loaded = parse(&signer(source.clone(), &pinned, no_prompt)?)?;
        let chosen = loaded.keys().unencrypted_secret().next().unwrap();
        assert_eq!(chosen.key().fingerprint(), pinned_signer);
        // Without the pinned subkey there is nothing the vault would accept.
        let only_newer = source.retain_subkeys(|k| k.key().fingerprint() == newer);
        let err = signer(only_newer, &pinned, no_prompt).unwrap_err();
        assert!(err.to_string().contains("--refresh"), "{err}");
        Ok(())
    }

    #[test]
    fn legacy_gnupg_seed_requires_checksum_and_matching_public_key() -> Result<()> {
        let seed = [0x31; 32]; // leading zero bit, deliberately non-canonical MPI
        let mut key: SecretKey = Key4::import_secret_ed25519(&seed, None)?.into();
        let pw = "fixture".into();
        let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 1024)?;
        let algo = SymmetricAlgorithm::AES128;
        let k = s2k.derive_key(&pw, algo.key_size()?)?;
        let mut mpi = vec![1, 0];
        mpi.extend(seed);
        let mut hash = HashAlgorithm::SHA1.context()?.for_digest();
        hash.update(&mpi);
        mpi.extend(hash.into_digest()?);
        let iv = [42; 16];
        let mut encrypted = iv.to_vec();
        let mut enc = Encryptor::new(
            algo,
            BlockCipherMode::CFB,
            PaddingMode::None,
            &k,
            Some(&iv),
            &mut encrypted,
        )?;
        enc.write_all(&mpi)?;
        enc.finalize()?;
        let protected = |bytes: Vec<u8>| {
            Encrypted::new(
                s2k.clone(),
                algo,
                Some(mpi::SecretKeyChecksum::SHA1),
                bytes.into_boxed_slice(),
            )
            .into()
        };
        *key.secret_mut() = protected(encrypted.clone());
        assert!(key.clone().decrypt_secret(&pw).is_err());
        assert_eq!(gnupg_ed25519(&key, &pw)?.fingerprint(), key.fingerprint());
        assert!(gnupg_ed25519(&key, &"wrong".into()).is_err());
        let mut different: SecretKey = Key4::import_secret_ed25519(&[2; 32], None)?.into();
        *different.secret_mut() = protected(encrypted.clone());
        assert!(gnupg_ed25519(&different, &pw).is_err());
        *encrypted.last_mut().unwrap() ^= 1;
        *key.secret_mut() = protected(encrypted);
        assert!(gnupg_ed25519(&key, &pw).is_err());
        Ok(())
    }
}
