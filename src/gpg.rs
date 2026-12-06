//! Detached OpenPGP signatures. Public verification has no vault, keyring,
//! network, or agent dependency. Only the management client resolves fnox.
use crate::{
    Paths, agent,
    vault::{self, Secret},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Subcommand;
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) fingerprint: String,
    public: String,
    source: Source,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Source {
    Public,
    Vault { data: Secret },
    Fnox { secret: String },
}

#[derive(Subcommand)]
pub enum GpgCommand {
    /// Store one binary or armored certificate (including any secret material)
    Import { label: String, file: PathBuf },
    /// Register an armored signing key from a named local fnox secret
    Add {
        label: String,
        #[arg(long)]
        fnox_secret: String,
    },
    /// Show labels, primary fingerprints, storage and signing capability
    List,
    /// Merge an updated public certificate with the same primary fingerprint
    Refresh { label: String, file: PathBuf },
    /// Remove the vault record; external items and old backups remain
    Delete { label: String },
    /// Write an armored public certificate to stdout
    ExportPublic { label: String },
    /// Sign a file (or stdin with -); output defaults to FILE.sig or FILE.asc
    Sign {
        #[arg(long)]
        key: String,
        #[arg(long)]
        armor: bool,
        #[arg(short, long)]
        output: Option<PathBuf>,
        file: PathBuf,
    },
    /// Verify exactly one detached signature against the expected certificate
    Verify {
        #[arg(long, required_unless_present = "cert", conflicts_with = "cert")]
        signer: Option<String>,
        #[arg(long, required_unless_present = "signer")]
        cert: Option<PathBuf>,
        signature: PathBuf,
        file: PathBuf,
    },
}

fn input(path: &Path) -> Result<Box<dyn Read + Send + Sync>> {
    if path == Path::new("-") {
        Ok(Box::new(io::stdin()))
    } else {
        Ok(Box::new(
            File::open(path).with_context(|| format!("open {}", path.display()))?,
        ))
    }
}

fn read_small(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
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

fn register(p: &Paths, label: String, cert: Cert, source: Source) -> Result<()> {
    ensure!(vault::valid_label(&label), "invalid GPG label");
    let record = Record {
        fingerprint: cert.fingerprint().to_hex(),
        public: public_armor(&cert)?,
        source,
    };
    vault::mutate(p, |v| {
        ensure!(!v.gpg.contains_key(&label), "GPG label already exists");
        v.gpg.insert(label, record);
        Ok(())
    })
}

fn record(p: &Paths, label: &str) -> Result<Record> {
    vault::load(p)?
        .gpg
        .remove(label)
        .context("unknown GPG label")
}

/// The label's record, and the revision of the vault ciphertext it came from.
fn pinned(p: &Paths, label: &str) -> Result<(Record, [u8; 32])> {
    let (mut vault, revision) = vault::load_revision(p)?;
    let record = vault.gpg.remove(label).context("unknown GPG label")?;
    Ok((record, revision))
}

fn load_signer(rec: &Record) -> Result<Zeroizing<Vec<u8>>> {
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
    signer(source.merge_public(public.clone())?, &public, || {
        Ok(Zeroizing::new(rpassword::prompt_password(
            "OpenPGP signing key passphrase: ",
        )?))
    })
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
             (sshp gpg refresh adds new subkeys)",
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

fn verify(cert: Cert, signature: &Path, file: &Path) -> Result<()> {
    ensure!(
        signature != Path::new("-") || file != Path::new("-"),
        "only one input can be stdin"
    );
    let primary = cert.fingerprint();
    let bytes = read_small(signature)?;
    single_block(&bytes)?;
    let signer = check(cert, &bytes, input(file)?)?;
    println!("Good signature: {signer} (primary {primary})");
    Ok(())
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
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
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

fn sign(p: &Paths, label: &str, mut data: Signed) -> Result<Vec<u8>> {
    let mut loaded = None;
    let (signature, revision) = agent::gpg_sign(p, label, vault::revision(p)?, &mut data, || {
        let (record, revision) = pinned(p, label)?;
        let key = load_signer(&record)?;
        loaded = Some(record);
        Ok((revision, key))
    })?;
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
    check(record.public()?, &signature, data.again()?).context(
        "the agent's signature does not verify against the certificate the vault pins for this label",
    )?;
    Ok(signature)
}

/// A Gregorian calendar date and time in UTC, without a time zone database.
fn utc(time: SystemTime) -> String {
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
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        day / 3600,
        day % 3600 / 60,
        day % 60
    )
}

pub fn verify_file(cert: &Path, signature: &Path, file: &Path) -> Result<()> {
    ensure!(
        [cert, signature, file]
            .iter()
            .filter(|p| **p == Path::new("-"))
            .count()
            <= 1,
        "only one input can be stdin"
    );
    verify(
        parse(&read_small(cert)?)?.strip_secret_key_material(),
        signature,
        file,
    )
}

pub fn run(p: &Paths, command: GpgCommand) -> Result<()> {
    match command {
        GpgCommand::Import { label, file } => {
            let bytes = read_small(&file)?;
            let cert = parse(&bytes)?;
            let source = if cert.is_tsk() {
                Source::Vault {
                    data: Secret(Zeroizing::new(STANDARD.encode(&*bytes))),
                }
            } else {
                Source::Public
            };
            register(p, label, cert, source)
        }
        GpgCommand::Add { label, fnox_secret } => {
            let cert = parse(&vault::resolve_fnox_secret(&fnox_secret, MAX_CERT)?)?;
            ensure!(cert.is_tsk(), "fnox secret contains no OpenPGP secret key");
            register(
                p,
                label,
                cert,
                Source::Fnox {
                    secret: fnox_secret,
                },
            )
        }
        GpgCommand::Refresh { label, file } => {
            let updated = parse(&read_small(&file)?)?;
            ensure!(!updated.is_tsk(), "refresh requires a public certificate");
            vault::mutate(p, |v| {
                let rec = v.gpg.get_mut(&label).context("unknown GPG label")?;
                rec.public = public_armor(
                    &rec.public()?
                        .merge_public(updated)
                        .context("refresh must match pinned fingerprint")?,
                )?;
                Ok(())
            })
        }
        GpgCommand::Delete { label } => vault::mutate(p, |v| {
            v.gpg.remove(&label).context("unknown GPG label")?;
            Ok(())
        }),
        GpgCommand::List => {
            for (label, rec) in vault::load(p)?.gpg {
                let cert = rec.public()?;
                let policy = StandardPolicy::new();
                let usage = if let Err(err) = live(&cert) {
                    err.to_string()
                } else if cert
                    .keys()
                    .with_policy(&policy, None)
                    .supported()
                    .alive()
                    .revoked(false)
                    .for_signing()
                    .next()
                    .is_some()
                {
                    "signing-capable certificate".into()
                } else {
                    "no current signing key".into()
                };
                let expiry = cert
                    .with_policy(&policy, None)
                    .ok()
                    .and_then(|c| c.primary_key().key_expiration_time())
                    .map_or_else(|| "no expiry".into(), |t| format!("expires {}", utc(t)));
                let storage = match rec.source {
                    Source::Public => "public only",
                    Source::Fnox { .. } => "fnox",
                    Source::Vault { .. } => "vault",
                };
                println!("{label}\t{}\t{storage}\t{usage}\t{expiry}", rec.fingerprint);
            }
            Ok(())
        }
        GpgCommand::ExportPublic { label } => Ok(io::stdout()
            .lock()
            .write_all(public_armor(&record(p, &label)?.public()?)?.as_bytes())?),
        // main dispatches --cert before opening the vault.
        GpgCommand::Verify {
            signer,
            signature,
            file,
            ..
        } => verify(
            record(p, &signer.context("expected --signer")?)?.public()?,
            &signature,
            &file,
        ),
        GpgCommand::Sign {
            key,
            armor,
            output,
            file,
        } => {
            ensure!(vault::valid_label(&key), "invalid GPG label");
            let dst = output.unwrap_or_else(|| {
                if file == Path::new("-") {
                    file.clone()
                } else {
                    let mut s = file.as_os_str().to_owned();
                    s.push(if armor { ".asc" } else { ".sig" });
                    s.into()
                }
            });
            let stdout = dst == Path::new("-");
            ensure!(
                stdout || fs::symlink_metadata(&dst).is_err(),
                "cannot create signature {}: file exists",
                dst.display()
            );
            let sig = sign(p, &key, Signed::open(&file)?)
                .with_context(|| format!("no signature written for {key}"))?;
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
            Ok(())
        }
    }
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
        assert!(err.to_string().contains("sshp gpg refresh"), "{err}");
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
