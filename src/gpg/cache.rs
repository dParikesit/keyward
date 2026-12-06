//! The public certificates of the vault's OpenPGP keys as of the last
//! unlock or key change on this machine, in
//! `$XDG_CONFIG_HOME/keyward/openpgp-certs.json`. `kw` acting as gpg reads
//! them to choose a signing key, to check the agent's signatures and to
//! verify signatures, without decrypting the vault. It holds labels and
//! public certificates only, never secret key material.
use super::{Record, parse, public_armor};
use crate::vault;
use anyhow::{Context, Result, ensure};
use sequoia_openpgp::Cert;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions, TryLockError},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

const FILE: &str = "openpgp-certs.json";
const MAX_FILE: usize = vault::MAX_VAULT;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    /// SHA-256 of the vault ciphertext the certificates came from.
    revision: String,
    keys: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    label: String,
    fingerprint: String,
    /// The vault holds this key's secret (directly or as a fnox secret).
    secret: bool,
    star: Option<String>,
    certificate: String,
}

/// One cached key.
#[derive(Clone)]
pub(crate) struct Known {
    pub(crate) label: String,
    /// The vault holds its secret: one of your own keys.
    pub(crate) secret: bool,
    pub(crate) star: Option<String>,
    pub(crate) cert: Cert,
}

/// keyward's private directory in `$XDG_CONFIG_HOME` (created 0700 if
/// needed), which must not be writable by others.
pub(crate) fn config_dir() -> Result<PathBuf> {
    let dir = crate::settings::config_home()?.join("keyward");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let meta = fs::metadata(&dir)?;
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "unsafe keyward settings directory: {}",
        dir.display()
    );
    Ok(dir)
}

pub(crate) fn path() -> Result<PathBuf> {
    Ok(crate::settings::config_home()?.join("keyward").join(FILE))
}

/// Serializes what brings the cache and the agent up to date with the vault
/// (an unlock, a key change, loading a key), so an older state never lands
/// last. Taken before the vault's own lock, never while prompting; a busy
/// lock is waited for with a notice.
pub(crate) fn lock() -> Result<File> {
    let path = config_dir()?.join(".openpgp-certs.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "unsafe lock file {}",
        path.display()
    );
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            eprintln!("Waiting for another kw command that is changing OpenPGP keys or unlocking…");
            file.lock().context("lock the OpenPGP certificate cache")?;
        }
        Err(TryLockError::Error(e)) => {
            return Err(e).context("lock the OpenPGP certificate cache");
        }
    }
    Ok(file)
}

/// Replaces the cache with the public certificates of `records`.
pub(crate) fn write(records: &BTreeMap<String, Record>, revision: &[u8; 32]) -> Result<()> {
    let keys = records
        .iter()
        .map(|(label, record)| {
            Ok(Entry {
                label: label.clone(),
                fingerprint: record.fingerprint.clone(),
                secret: record.can_sign(),
                star: record.star.clone(),
                certificate: public_armor(&record.public()?)?,
            })
        })
        .collect::<Result<_>>()?;
    let stored = Stored {
        revision: revision.iter().map(|b| format!("{b:02x}")).collect(),
        keys,
    };
    let dir = config_dir()?;
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer_pretty(&mut tmp, &stored)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(FILE))?;
    Ok(())
}

/// The cached certificates; empty before the first unlock.
pub(crate) fn read() -> Result<Vec<Known>> {
    let path = path()?;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "unsafe OpenPGP certificate cache {}: it must be your own file, writable only by you",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_FILE,
        "OpenPGP certificate cache is too large"
    );
    let invalid = || {
        format!(
            "invalid OpenPGP certificate cache {}; run kw agent unlock to rebuild it",
            path.display()
        )
    };
    let stored: Stored = serde_json::from_slice(&bytes).with_context(invalid)?;
    stored
        .keys
        .into_iter()
        .map(|entry| {
            let cert = parse(entry.certificate.as_bytes()).with_context(invalid)?;
            ensure!(
                vault::valid_label(&entry.label)
                    && !cert.is_tsk()
                    && cert.fingerprint().to_hex() == entry.fingerprint,
                invalid()
            );
            Ok(Known {
                label: entry.label,
                secret: entry.secret,
                star: entry.star,
                cert,
            })
        })
        .collect()
}
