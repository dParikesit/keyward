//! OpenPGP keys in the vault, detached signatures and their verification.
//!
//! Public verification has no vault, keyring, network, or agent dependency.
//! Signing goes through the agent: `kw agent unlock` loads the signing keys
//! of every vault key into it (the client resolves fnox and passphrases) and
//! writes their public certificates to a cache on this machine ([`cache`]).
//! A signature then needs neither the vault nor a prompt, and is checked
//! against the cached certificate before anything is written. Every vault
//! change (a key change, a pull, an import) brings the cache and an unlocked
//! agent up to date.
mod cache;
mod keys;
mod load;
mod select;
pub mod status;

pub(crate) use cache::{Known, config_dir};
pub use keys::{
    Algorithm, Expiry, KeyType, NewKey, NewSubkey, Revoked, generate, revoke, subkey_new,
    subkey_revoke, subkey_use, user_id,
};
#[cfg(test)]
pub(crate) use load::AgentEntry;
pub(crate) use load::{
    Changed, Earlier, Snapshot, cache_needed, drop_cache, refresh_snapshot, unlock_snapshot,
    write_cache,
};
pub use select::Chosen;

use crate::{
    Paths, agent,
    error::Exit,
    ui::Waiting,
    vault::{self, Secret},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use pgp::{
    Cert, Fingerprint, KeyHandle, Packet, PacketPile,
    cert::prelude::*,
    packet::Signature as PgpSignature,
    parse::{Parse, stream::*},
    policy::StandardPolicy,
    serialize::Serialize as PgpSerialize,
    types::{RevocationStatus, SignatureType},
};
use sequoia_openpgp as pgp;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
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
    /// The signing subkey marked ★ (hex fingerprint): it signs for this key
    /// unless a program names another subkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    star: Option<String>,
    /// An armored revocation certificate for the whole key, for
    /// `kw gpg revoke`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation: Option<String>,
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
    // A path may name a pipe (`<(…)`, /dev/fd/N) as well as stdin.
    if path == Path::new("-") {
        Ok(Box::new(Waiting(io::stdin())))
    } else {
        Ok(Box::new(Waiting(open(path)?)))
    }
}

/// Reads one key, certificate or signature (up to 1 MiB); `-` is stdin.
pub fn read_small(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    vault::bounded_read(input(path)?, MAX_CERT, "OpenPGP input")
}

// Armor readers may stop at the first END marker. For commands taking one
// certificate/signature, don't silently ignore a second block or trailing text.
pub(crate) fn single_block(bytes: &[u8]) -> Result<()> {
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

fn tsk_bytes(cert: &Cert) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    cert.as_tsk().serialize(&mut *bytes)?;
    ensure!(bytes.len() <= MAX_CERT, "OpenPGP key is too large");
    Ok(bytes)
}

fn armor_signature(sig: &PgpSignature) -> Result<String> {
    let mut w = pgp::armor::Writer::new(Vec::new(), pgp::armor::Kind::Signature)?;
    Packet::from(sig.clone()).serialize(&mut w)?;
    Ok(String::from_utf8(w.finalize()?)?)
}

/// The revocation certificate `armored`, checked to revoke `cert`.
fn revocation_signature(cert: &Cert, armored: &str) -> Result<PgpSignature> {
    ensure!(
        armored.len() <= MAX_CERT,
        "revocation certificate is too large"
    );
    let pile = PacketPile::from_bytes(armored.as_bytes())
        .context("invalid stored revocation certificate")?;
    let mut packets = pile.into_children();
    let (Some(Packet::Signature(sig)), None) = (packets.next(), packets.next()) else {
        bail!("invalid stored revocation certificate");
    };
    ensure!(
        sig.typ() == SignatureType::KeyRevocation,
        "invalid stored revocation certificate"
    );
    let primary = cert.primary_key().key();
    sig.verify_primary_key_revocation(primary, primary)
        .context("the stored revocation certificate does not revoke this key")?;
    Ok(sig)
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

/// The keys of `cert` that can sign now, under the standard policy.
pub(crate) fn current_signers(cert: &Cert) -> Vec<(Fingerprint, bool, SystemTime)> {
    if live(cert).is_err() {
        return Vec::new();
    }
    let policy = StandardPolicy::new();
    cert.keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
        .map(|ka| {
            (
                ka.key().fingerprint(),
                ka.primary(),
                ka.key().creation_time(),
            )
        })
        .collect()
}

/// The key that signs for `cert` when no subkey is named: the ★ subkey while
/// it can sign, else the newest current signing subkey, else a
/// signing-capable primary key. The certify-only primary key of a key made
/// by `kw gpg new` never signs.
pub(crate) fn default_signer(cert: &Cert, star: Option<&str>) -> Option<Fingerprint> {
    let signers = current_signers(cert);
    if let Some(star) = star
        && let Some((fp, ..)) = signers.iter().find(|(fp, ..)| fp.to_hex() == star)
    {
        return Some(fp.clone());
    }
    signers
        .iter()
        .filter(|(_, primary, _)| !primary)
        .max_by_key(|(fp, _, created)| (*created, fp.to_hex()))
        .or_else(|| signers.iter().find(|(_, primary, _)| *primary))
        .map(|(fp, ..)| fp.clone())
}

impl Record {
    pub(crate) fn can_sign(&self) -> bool {
        !matches!(self.source, Source::Public)
    }

    pub(crate) fn public(&self) -> Result<Cert> {
        let cert = parse(self.public.as_bytes())?;
        ensure!(
            !cert.is_tsk() && cert.fingerprint().to_hex() == self.fingerprint,
            "invalid pinned OpenPGP certificate"
        );
        Ok(cert)
    }

    pub(crate) fn star(&self) -> Option<&str> {
        self.star.as_deref()
    }

    /// The stored revocation certificate (armored), a secret: whoever has
    /// it can revoke the key.
    pub(crate) fn revocation(&self) -> Option<&str> {
        self.revocation.as_deref()
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let public = self.public()?;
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
        if let Some(star) = &self.star {
            ensure!(
                public
                    .keys()
                    .subkeys()
                    .any(|k| k.key().fingerprint().to_hex() == *star),
                "invalid ★ subkey in an OpenPGP record"
            );
        }
        if let Some(revocation) = &self.revocation {
            revocation_signature(&public, revocation)?;
        }
        Ok(())
    }

    /// The secret key: the vault's copy, or the named fnox secret (resolved
    /// on this machine). `None` for a public certificate.
    fn secret(&self) -> Result<Option<Cert>> {
        let source = match &self.source {
            Source::Public => return Ok(None),
            Source::Vault { data } => parse(&Zeroizing::new(STANDARD.decode(data.as_str())?))?,
            Source::Fnox { secret } => parse(&vault::resolve_fnox_secret(secret, MAX_CERT)?)?,
        };
        ensure!(
            source.fingerprint().to_hex() == self.fingerprint,
            "the secret key is {}, not the pinned {}",
            source.fingerprint(),
            self.fingerprint
        );
        Ok(Some(source))
    }

    /// The secret key the vault itself holds (not fnox), as needed to change
    /// the key's subkeys or revoke it.
    fn vault_secret(&self, label: &str) -> Result<Cert> {
        ensure!(
            matches!(self.source, Source::Vault { .. }),
            Exit::input(format!(
                "OpenPGP key {label} is {}: its secret key is not in the vault",
                if self.can_sign() {
                    "stored in fnox"
                } else {
                    "a public certificate"
                }
            ))
        );
        let secret = self.secret()?.expect("a vault source");
        secret
            .merge_public(self.public()?)
            .context("merge the pinned certificate")
    }

    /// The same record: nothing changed it between a read and an edit.
    pub(crate) fn same(&self, other: &Self) -> bool {
        let source = match (&self.source, &other.source) {
            (Source::Public, Source::Public) => true,
            (Source::Vault { data: a }, Source::Vault { data: b }) => a.as_str() == b.as_str(),
            (Source::Fnox { secret: a }, Source::Fnox { secret: b }) => a == b,
            _ => false,
        };
        source
            && self.fingerprint == other.fingerprint
            && self.public == other.public
            && self.star == other.star
            && self.revocation == other.revocation
    }

    fn storage(&self) -> &'static str {
        match self.source {
            Source::Public => "public",
            Source::Fnox { .. } => "fnox",
            Source::Vault { .. } => "vault",
        }
    }
}

fn register(
    p: &Paths,
    label: &str,
    cert: Cert,
    source: Source,
    unlocked: Option<Cert>,
) -> Result<Info> {
    vault::check_label(label, "GPG")?;
    let record = Record {
        fingerprint: cert.fingerprint().to_hex(),
        public: public_armor(&cert)?,
        source,
        star: None,
        revocation: None,
    };
    let info = record.info(label, false, false)?;
    edit(p, |gpg| {
        ensure!(
            !gpg.contains_key(label),
            Exit::input(format!(
                "GPG label {label} already exists; remove it first, or add --refresh to \
                 merge an updated public certificate"
            ))
        );
        if let Some((other, _)) = gpg
            .iter()
            .find(|(_, r)| r.fingerprint == record.fingerprint)
        {
            bail!(Exit::input(format!(
                "OpenPGP key {} is already stored as {other}",
                record.fingerprint
            )));
        }
        gpg.insert(label.to_owned(), record);
        Ok(((), vec![load::Changed::new(label, unlocked)]))
    })?;
    Ok(info)
}

/// Changes the vault's OpenPGP records with `f`. Like every vault change,
/// the save brings this machine's certificate cache and an unlocked agent up
/// to date, still under the vault lock; the keys `f` reports as changed
/// reach the agent with the secret keys `f` has (a new key or subkey).
fn edit<T>(
    p: &Paths,
    f: impl FnOnce(&mut BTreeMap<String, Record>) -> Result<(T, Vec<load::Changed>)>,
) -> Result<T> {
    // Decrypt before taking the vault lock: a protected identity's prompt
    // must not hold up other commands (the edit reuses this decryption).
    vault::load(p)?;
    let (value, refreshed) = vault::change_keys(p, |v, provided| {
        let (value, changed) = f(&mut v.gpg)?;
        provided.extend(changed);
        Ok(value)
    })?;
    if let agent::Refreshed::Failed(reason) = &refreshed {
        eprintln!(
            "warning: the vault changed, but the agent was not updated ({reason}); run kw agent \
             unlock"
        );
    }
    Ok(value)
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

/// A passphrase source for a protected OpenPGP signing key: the attempt
/// number (from 1); `None` skips the protected keys.
pub type Passphrase<'a> = &'a mut dyn FnMut(usize) -> Result<Option<Zeroizing<String>>>;

/// What the agent gets for one key: the pinned certificate with the current
/// signing keys the secret source holds, unlocked.
pub(crate) struct Unlocked {
    /// Transferable secret key: the pinned public certificate and only the
    /// unlocked signing keys.
    pub(crate) cert: Zeroizing<Vec<u8>>,
    pub(crate) loaded: Vec<Fingerprint>,
    /// Why signing keys are missing, if some are.
    pub(crate) note: Option<String>,
}

type SecretKey = pgp::packet::Key<pgp::packet::key::SecretParts, pgp::packet::key::UnspecifiedRole>;

/// Secret key material usable here: not a GnuPG stub for an offline or
/// smartcard key.
pub(crate) fn usable_secret<R: pgp::packet::key::KeyRole>(
    key: &pgp::packet::Key<pgp::packet::key::SecretParts, R>,
) -> bool {
    match key.secret() {
        pgp::packet::key::SecretKeyMaterial::Unencrypted(_) => true,
        pgp::packet::key::SecretKeyMaterial::Encrypted(e) => e.s2k().is_supported(),
    }
}

// The only secret packets handed to the agent are current signing keys of
// the pinned certificate (a secret source may carry newer subkeys). Never
// the certify-only primary key. Protected keys get a few passphrase
// attempts, read by `passphrase`; `None` skips them.
pub(crate) fn unlock_signers(
    source: Cert,
    pinned: &Cert,
    passphrase: Passphrase,
) -> Result<Unlocked> {
    let source = source
        .merge_public(pinned.clone())
        .context("the secret key does not match its pinned certificate")?;
    let wanted = current_signers(pinned);
    let mut note = match live(pinned) {
        Err(e) => Some(format!("{e:#}")),
        Ok(()) if wanted.is_empty() => Some("no current signing key".to_owned()),
        Ok(()) => None,
    };
    let mut open = Vec::new();
    let mut protected = Vec::new();
    for ka in source.keys().secret() {
        if !wanted.iter().any(|(fp, ..)| *fp == ka.key().fingerprint()) || !usable_secret(ka.key())
        {
            continue;
        }
        let key = (ka.key().clone(), ka.primary());
        if key.0.secret().is_encrypted() {
            protected.push(key);
        } else {
            open.push(key);
        }
    }
    if note.is_none() && open.is_empty() && protected.is_empty() {
        note = Some(
            "its current signing keys have no secret here (kw gpg import LABEL FILE --refresh \
             adds new subkeys)"
                .into(),
        );
    }
    if !protected.is_empty() {
        let mut attempt = 1;
        loop {
            let Some(password) = passphrase(attempt)? else {
                note = Some("it has a passphrase; run kw agent unlock in a terminal".into());
                break;
            };
            let password: pgp::crypto::Password = password.as_str().into();
            let mut failed = Vec::new();
            let mut error = None;
            let before = open.len();
            for (key, primary) in &protected {
                match decrypt(key, *primary, &password) {
                    Ok(key) => open.push((key, *primary)),
                    Err(e) => {
                        failed.push(key.fingerprint());
                        error.get_or_insert(e);
                    }
                }
            }
            if open.len() > before {
                if !failed.is_empty() {
                    note = Some(format!(
                        "{} signing key(s) did not unlock with that passphrase",
                        failed.len()
                    ));
                }
                break;
            }
            let e = error.expect("a failed key");
            if attempt >= PASSPHRASE_ATTEMPTS {
                note = Some(format!("could not unlock its signing key ({e:#})"));
                break;
            }
            eprintln!("That passphrase did not unlock the OpenPGP signing key; try again.");
            attempt += 1;
        }
    }
    let loaded = open.iter().map(|(k, _)| k.fingerprint()).collect();
    let packets: Vec<Packet> = open
        .into_iter()
        .map(|(key, primary)| {
            if primary {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            }
        })
        .collect();
    let cert = pinned.clone().insert_packets(packets)?.0;
    Ok(Unlocked {
        cert: tsk_bytes(&cert)?,
        loaded,
        note,
    })
}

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

/// The input of a signature, kept so the agent's signature can be checked
/// before anything is written: a regular file is read again through the same
/// descriptor, and any other input is copied while it streams to the agent.
pub enum Signed {
    File(File),
    Stream(Box<dyn Read + Send + Sync>, SpooledTempFile),
}

impl Signed {
    /// `path`, or stdin for `-`.
    pub fn open(path: &Path) -> Result<Self> {
        if path == Path::new("-") {
            return Ok(Self::stdin());
        }
        let file = open(path)?;
        Ok(if file.metadata()?.is_file() {
            Self::File(file)
        } else {
            Self::Stream(Box::new(Waiting(file)), tempfile::spooled_tempfile(SPOOL))
        })
    }

    pub fn stdin() -> Self {
        Self::Stream(
            Box::new(Waiting(io::stdin())),
            tempfile::spooled_tempfile(SPOOL),
        )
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

/// The certificates cached at the last unlock or key change on this
/// machine, for verification without the vault.
pub(crate) fn known() -> Result<Vec<Known>> {
    cache::read()
}

/// The signing key for `spec` (a label, fingerprint, key ID, email or user
/// ID; `None` takes this machine's default), chosen from the certificates
/// cached at unlock. Needs neither the vault nor the agent.
pub fn choose(spec: Option<&str>) -> Result<Chosen> {
    let default = crate::settings::load()?.default_gpg_key;
    select::choose(cache::read()?, spec, default.as_deref())
}

/// Whether the agent can sign with `chosen` now: `Ok(None)` if it can,
/// `Ok(Some(reason))` if it is unlocked but does not hold that key. Fails
/// with exit code 3 when the agent is locked or not running.
pub fn agent_holds(p: &Paths, chosen: &Chosen) -> Result<Option<String>> {
    let status = agent::status(p)?;
    ensure!(
        status.running,
        Exit::locked("keyward agent is not running; run kw agent start, then kw agent unlock")
    );
    ensure!(
        !status.locked,
        Exit::locked("keyward agent is locked; run kw agent unlock")
    );
    let signer = chosen.signer.to_hex();
    if status
        .signers
        .iter()
        .any(|s| s.label == chosen.label && s.signing_key == signer)
    {
        return Ok(None);
    }
    let reason = status
        .not_loaded
        .iter()
        .find(|k| k.label == chosen.label)
        .map(|k| k.reason.clone())
        .unwrap_or_else(|| {
            if status.signers.iter().any(|s| s.label == chosen.label) {
                format!("the agent holds other signing keys of {}", chosen.label)
            } else {
                // Vault changes kw saves reach the agent at once; this one
                // did not (made outside kw, or the agent could not take it).
                "the vault changed since the agent got its keys".into()
            }
        });
    Ok(Some(format!(
        "OpenPGP key {} (signing key {signer}) is not loaded in the agent: {reason}",
        chosen.label
    )))
}

/// Loads `chosen`'s signing keys into the agent from the vault, asking
/// `passphrase` for a protected key: for a key that was skipped at unlock.
/// The agent gets the whole vault as it is now, like after a vault change,
/// under the vault lock, which it waits for 10 seconds at most (git may be
/// waiting on this); when the vault changed meanwhile, it is read again
/// (the key is not asked for again if it did not change).
pub fn load_into_agent(p: &Paths, chosen: &Chosen, passphrase: Passphrase) -> Result<()> {
    let mut unlocked: Option<(Record, Cert)> = None;
    // Why the last attempt did not end with the key in the agent.
    let mut last = None;
    for _ in 0..3 {
        let (vault, digest) = vault::load_with_digest(p)?;
        vault::forget();
        let record = vault
            .gpg
            .get(&chosen.label)
            .ok_or_else(|| unknown(&chosen.label))?;
        ensure!(
            record.fingerprint == chosen.cert.fingerprint().to_hex(),
            "the vault changed: {} is now a different key; run kw agent unlock",
            chosen.label
        );
        let cert = match &unlocked {
            Some((same, cert)) if same.same(record) => cert.clone(),
            _ => {
                let source = record
                    .secret()?
                    .with_context(|| format!("{} is a public certificate", chosen.label))?;
                let result = unlock_signers(source, &record.public()?, &mut *passphrase)?;
                if !result.loaded.contains(&chosen.signer) {
                    bail!(Exit::locked(format!(
                        "could not load OpenPGP key {}: {}",
                        chosen.label,
                        result
                            .note
                            .as_deref()
                            .unwrap_or("its signing key is not available")
                    )));
                }
                let cert = parse(&result.cert)?;
                unlocked = Some((record.clone(), cert.clone()));
                cert
            }
        };
        // Prompts are over. Under the vault lock, like every refresh: the
        // agent never gets this vault after a newer one.
        let _lock = p.lock_repo_within(std::time::Duration::from_secs(10))?;
        if vault::working_digest(p)? != digest {
            eprintln!("The vault changed meanwhile; reading it again.");
            last = None;
            continue;
        }
        let changed = vec![load::Changed::new(&chosen.label, Some(cert))];
        match vault::follow(p, &vault, digest, &[], changed) {
            agent::Refreshed::Updated(_) => {}
            agent::Refreshed::Locked
            | agent::Refreshed::NotRunning
            | agent::Refreshed::Unchanged => {
                bail!(Exit::locked("keyward agent is locked; run kw agent unlock"))
            }
            agent::Refreshed::Failed(reason) => bail!("{reason}"),
        }
        drop(_lock);
        // An unlock running at the same time (it takes no lock) may have
        // replaced the agent's keys just after, or locked it while it reads
        // the vault again: then load it again.
        match agent_holds(p, chosen) {
            Ok(None) => return Ok(()),
            Ok(Some(reason)) => last = Some(reason),
            Err(e) if crate::error::code(&e) == crate::error::Code::Locked => {
                last = Some(format!("{e:#}"));
            }
            Err(e) => return Err(e),
        }
    }
    match last {
        Some(reason) => bail!(Exit::locked(reason)),
        None => bail!(
            "the vault kept changing while loading OpenPGP key {}; try again",
            chosen.label
        ),
    }
}

/// A detached signature by the agent's key `chosen`, checked against the
/// certificate cached at unlock before it is returned.
pub fn agent_signature(p: &Paths, chosen: &Chosen, mut data: Signed) -> Result<Vec<u8>> {
    let signature = agent::gpg_sign(p, &chosen.label, &chosen.signer, &mut data)?;
    let signer = check(chosen.cert.clone(), &signature, data.again()?).context(
        "the agent's signature does not verify against the certificate cached at unlock",
    )?;
    ensure!(
        signer == chosen.signer,
        "the agent signed with {signer}, not the requested {}",
        chosen.signer
    );
    Ok(signature)
}

/// A Gregorian calendar date and time in UTC, without a time zone database.
pub(crate) fn utc(time: SystemTime) -> String {
    let (y, m, d, h, min, s) = civil(time);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC")
}

/// The same instant as RFC 3339, for JSON.
pub(crate) fn rfc3339(time: SystemTime) -> String {
    let (y, m, d, h, min, s) = civil(time);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

pub(crate) fn civil(time: SystemTime) -> (i64, i64, i64, i64, i64, i64) {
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
#[derive(Clone, Debug, Serialize)]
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
    /// The key that signs when no subkey is named: the ★ subkey, else the
    /// newest current signing subkey (null if none).
    pub signing_key: Option<String>,
    /// This machine's default signing key (`kw gpg use`).
    pub default: bool,
    /// The vault keeps a revocation certificate for `kw gpg revoke`.
    pub revocation_certificate: bool,
    /// The subkeys (`gpg show` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subkeys: Option<Vec<Subkey>>,
    #[serde(skip)]
    expires_at: Option<SystemTime>,
}

#[derive(Clone, Debug, Serialize)]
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
    /// Marked ★: signs for this key unless a program names another subkey.
    pub star: bool,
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
    fn info(&self, label: &str, subkeys: bool, default: bool) -> Result<Info> {
        let cert = self.public()?;
        let policy = StandardPolicy::new();
        let signing_capable = !current_signers(&cert).is_empty();
        let expires_at = cert
            .with_policy(&policy, None)
            .ok()
            .and_then(|c| c.primary_key().key_expiration_time());
        let subkeys = subkeys.then(|| {
            cert.keys()
                .subkeys()
                .map(|ka| {
                    let valid = ka.clone().with_policy(&policy, None).ok();
                    let fingerprint = ka.key().fingerprint().to_hex();
                    Subkey {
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
                        star: self.star.as_deref() == Some(fingerprint.as_str()),
                        fingerprint,
                    }
                })
                .collect()
        });
        Ok(Info {
            label: label.to_owned(),
            fingerprint: self.fingerprint.clone(),
            storage: self.storage(),
            user_ids: cert
                .userids()
                .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
                .collect(),
            signing_capable,
            problem: live(&cert).err().map(|e| e.to_string()),
            expires: expires_at.map(rfc3339),
            signing_key: self
                .can_sign()
                .then(|| default_signer(&cert, self.star()))
                .flatten()
                .map(|fp| fp.to_hex()),
            default,
            revocation_certificate: self.revocation.is_some(),
            subkeys,
            expires_at,
        })
    }
}

fn default_label() -> Option<String> {
    crate::settings::load().ok()?.default_gpg_key
}

/// Every OpenPGP key, ordered by label.
pub fn list(p: &Paths) -> Result<Vec<Info>> {
    let default = default_label();
    vault::load(p)?
        .gpg
        .iter()
        .map(|(label, rec)| rec.info(label, false, default.as_deref() == Some(label)))
        .collect()
}

/// Every OpenPGP key of a vault already open, with its subkeys (the
/// editor's list: `gpg show` of each).
pub(crate) fn all(vault: &vault::Vault) -> Result<Vec<Info>> {
    let default = default_label();
    vault
        .gpg
        .iter()
        .map(|(label, rec)| rec.info(label, true, default.as_deref() == Some(label)))
        .collect()
}

/// One OpenPGP key, with its subkeys.
pub fn show(p: &Paths, label: &str) -> Result<Info> {
    let default = default_label().as_deref() == Some(label);
    record(p, label)?.info(label, true, default)
}

/// The armored public certificate.
pub fn public(p: &Paths, label: &str) -> Result<String> {
    public_armor(&record(p, label)?.public()?)
}

/// Stores a secret key (kept encrypted in the vault) or a public certificate.
pub fn import(p: &Paths, label: &str, bytes: &[u8]) -> Result<Info> {
    vault::check_label(label, "GPG")?;
    let cert = parse(bytes).map_err(|e| Exit::input(format!("{e:#}")))?;
    let (source, unlocked) = if cert.is_tsk() {
        let source = Source::Vault {
            data: Secret(Zeroizing::new(STANDARD.encode(bytes))),
        };
        (source, Some(cert.clone()))
    } else {
        (Source::Public, None)
    };
    register(p, label, cert, source, unlocked)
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
    let unlocked = Some(cert.clone());
    register(
        p,
        label,
        cert,
        Source::Fnox {
            secret: secret.to_owned(),
        },
        unlocked,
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
    let default = default_label().as_deref() == Some(label);
    edit(p, |gpg| {
        let rec = gpg.get_mut(label).ok_or_else(|| unknown(label))?;
        let merged = rec
            .public()?
            .merge_public(updated)
            .map_err(|_| Exit::input("the update must have the pinned primary fingerprint"))?;
        rec.public = public_armor(&merged)?;
        Ok((
            rec.info(label, false, default)?,
            vec![load::Changed::new(label, None)],
        ))
    })
}

/// Removes a label after `confirm` accepts it; external items and old Git
/// history stay. This machine's default key setting is cleared with it.
pub fn remove(p: &Paths, label: &str, confirm: impl FnOnce(&Info) -> Result<()>) -> Result<Info> {
    let default = default_label().as_deref() == Some(label);
    // Confirm without holding the vault's lock.
    let read = record(p, label)?;
    let removed = read.info(label, false, default)?;
    confirm(&removed)?;
    edit(p, |gpg| {
        let current = gpg.get(label).ok_or_else(|| unknown(label))?;
        ensure!(
            current.same(&read),
            "OpenPGP key {label} changed meanwhile; nothing was removed, try again"
        );
        gpg.remove(label);
        Ok(((), vec![load::Changed::new(label, None)]))
    })?;
    if default {
        crate::settings::set_default_gpg_key(p, None)?;
    }
    Ok(removed)
}

/// Makes `label` this machine's default signing key (or clears it).
pub fn set_default(p: &Paths, label: Option<&str>) -> Result<Option<Info>> {
    let info = match label {
        Some(label) => {
            let rec = record(p, label)?;
            ensure!(
                rec.can_sign(),
                Exit::input(format!(
                    "OpenPGP key {label} is a public certificate; it cannot sign"
                ))
            );
            Some(rec.info(label, false, true)?)
        }
        None => None,
    };
    crate::settings::set_default_gpg_key(p, label.map(str::to_owned))?;
    Ok(info)
}

/// A detached signature written by `kw gpg sign`.
#[derive(Debug, Serialize)]
pub struct Signature {
    /// The new signature file; null when written to stdout.
    pub file: Option<PathBuf>,
    /// The signing key (subkey) fingerprint.
    pub signer: String,
    pub armor: bool,
    /// The label of the key in the vault.
    pub label: String,
    /// The primary key fingerprint.
    pub primary: String,
}

/// Where `kw gpg sign` writes: FILE.asc or FILE.sig by default (stdout for
/// stdin); an existing file is never replaced.
pub fn signature_path(file: &Path, armor: bool, output: Option<PathBuf>) -> Result<PathBuf> {
    let dst = output.unwrap_or_else(|| {
        if file == Path::new("-") {
            file.to_owned()
        } else {
            let mut s = file.as_os_str().to_owned();
            s.push(if armor { ".asc" } else { ".sig" });
            s.into()
        }
    });
    ensure!(
        dst == Path::new("-") || fs::symlink_metadata(&dst).is_err(),
        Exit::input(format!(
            "cannot create signature {}: file exists",
            dst.display()
        ))
    );
    Ok(dst)
}

/// Armors a binary detached signature.
pub fn armored(signature: &[u8]) -> Result<Vec<u8>> {
    let mut w = pgp::armor::Writer::new(Vec::new(), pgp::armor::Kind::Signature)?;
    w.write_all(signature)?;
    Ok(w.finalize()?)
}

/// Writes `bytes` to the new file `dst`, or stdout for `-`.
pub fn write_signature(dst: &Path, bytes: &[u8]) -> Result<()> {
    if dst == Path::new("-") {
        io::stdout().lock().write_all(bytes)?;
        return Ok(());
    }
    let dir = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Like any new file (0644 under the usual umask), but published
    // atomically and never over an existing file.
    let mut tmp = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o666))
        .tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.persist_noclobber(dst)
        .with_context(|| format!("cannot create signature {}", dst.display()))?;
    Ok(())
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
        let pinned = cert.clone().strip_secret_key_material();
        let attempt = |answers: &[&str]| {
            let mut answers = answers.iter();
            let mut asked = 0;
            let result = unlock_signers(cert.clone(), &pinned, &mut |n| {
                asked += 1;
                assert_eq!(n, asked);
                Ok(answers.next().map(|a| Zeroizing::new(a.to_string())))
            });
            (result, asked)
        };
        let (unlocked, asked) = attempt(&["wrong", "right"]);
        assert_eq!(asked, 2);
        let unlocked = unlocked?;
        assert_eq!(unlocked.loaded.len(), 1);
        assert_eq!(
            parse(&unlocked.cert)?.keys().unencrypted_secret().count(),
            1
        );
        let (refused, asked) = attempt(&["wrong", "wrong", "wrong", "right"]);
        assert_eq!(asked, PASSPHRASE_ATTEMPTS);
        let refused = refused?;
        assert!(refused.loaded.is_empty());
        assert!(refused.note.unwrap().contains("could not unlock"));
        // Skipping a protected key loads nothing and says why.
        let (skipped, asked) = attempt(&[]);
        assert_eq!(asked, 1);
        assert!(skipped?.note.unwrap().contains("passphrase"));
        Ok(())
    }

    #[test]
    fn only_current_signing_keys_of_the_pinned_certificate_are_loaded() -> Result<()> {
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
        let mut no_prompt = |_| bail!("fixture key is not protected");
        let loaded = unlock_signers(source.clone(), &pinned, &mut no_prompt)?;
        assert_eq!(loaded.loaded, std::slice::from_ref(&pinned_signer));
        let tsk = parse(&loaded.cert)?;
        assert_eq!(tsk.keys().secret().count(), 1, "never the primary key");
        assert_eq!(
            tsk.keys().subkeys().count(),
            1,
            "only the pinned certificate's keys"
        );
        // Without the pinned subkey there is nothing the vault would accept.
        let only_newer = source.retain_subkeys(|k| k.key().fingerprint() == newer);
        let err = unlock_signers(only_newer, &pinned, &mut no_prompt)?;
        assert!(err.loaded.is_empty());
        assert!(err.note.unwrap().contains("--refresh"));
        Ok(())
    }

    #[test]
    fn the_star_subkey_signs_else_the_newest_never_a_certify_only_primary() -> Result<()> {
        let hour_ago = SystemTime::now() - std::time::Duration::from_secs(3600);
        let (cert, _) = CertBuilder::new()
            .set_creation_time(hour_ago)
            .add_userid("Fixture <fixture@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let first = cert.keys().subkeys().next().unwrap().key().fingerprint();
        assert_eq!(default_signer(&cert, None), Some(first.clone()));
        let policy = StandardPolicy::new();
        let cert = KeyBuilder::new(pgp::types::KeyFlags::signing())
            .subkey(cert.with_policy(&policy, None)?)?
            .attach_cert()?;
        let second = cert
            .keys()
            .subkeys()
            .map(|k| k.key().fingerprint())
            .find(|fp| *fp != first)
            .unwrap();
        assert_eq!(default_signer(&cert, None), Some(second.clone()));
        assert_eq!(default_signer(&cert, Some(&first.to_hex())), Some(first));
        // A ★ that is not a current signing key falls back to the newest.
        assert_eq!(default_signer(&cert, Some("00")), Some(second));
        let (certify_only, _) = CertBuilder::new().add_userid("x").generate()?;
        assert_eq!(default_signer(&certify_only, None), None);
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
