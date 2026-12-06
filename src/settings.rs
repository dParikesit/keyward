//! Per-machine preferences: a clone must never select local credentials or lock policy.
use crate::error::Exit;
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
pub enum AgentLock {
    /// Lock 15 minutes after unlock or the last signature (default)
    #[default]
    #[serde(rename = "15m")]
    #[value(name = "15m")]
    Minutes15,
    /// Lock 1 hour after unlock or the last signature
    #[serde(rename = "1h")]
    #[value(name = "1h")]
    Hour1,
    /// Lock 4 hours after unlock or the last signature
    #[serde(rename = "4h")]
    #[value(name = "4h")]
    Hours4,
    /// Lock 24 hours after unlock or the last signature
    #[serde(rename = "24h")]
    #[value(name = "24h")]
    Hours24,
    /// Lock when the desktop session locks
    #[serde(rename = "machine-lock")]
    MachineLock,
    /// No timer: keys last until the agent stops
    #[serde(rename = "restart")]
    Restart,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Settings {
    pub age_key_file: Option<PathBuf>,
    pub agent_lock: AgentLock,
    /// The OpenPGP key that signs when a program names none (`kw gpg use`).
    pub default_gpg_key: Option<String>,
}

pub(crate) fn config_home() -> Result<PathBuf> {
    let dir = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(crate::home()?.join(".config"));
    ensure!(dir.is_absolute(), "XDG_CONFIG_HOME must be absolute");
    Ok(dir)
}

fn file() -> Result<PathBuf> {
    Ok(config_home()?.join("keyward/settings.toml"))
}

pub fn load() -> Result<Settings> {
    let path = file()?;
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let settings: Settings =
        toml::from_str(&text).with_context(|| format!("invalid settings in {}", path.display()))?;
    ensure!(
        settings
            .age_key_file
            .as_ref()
            .is_none_or(|p| p.is_absolute()),
        "age-key-file must be absolute in {}",
        path.display()
    );
    Ok(settings)
}

/// An age key file this process uses instead of the saved one.
static IDENTITY: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Uses `path` as the age identity for the rest of this process, without
/// saving it: `vault clone` and `vault pull --age-key-file` save it once it
/// has opened the vault.
pub fn use_identity(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    ensure!(
        absolute.is_file(),
        Exit::input(format!(
            "age identity is not a regular file: {}",
            absolute.display()
        ))
    );
    *IDENTITY.lock().unwrap() = Some(absolute.clone());
    Ok(absolute)
}

pub fn identity_path() -> Result<PathBuf> {
    if let Some(path) = IDENTITY.lock().unwrap().clone() {
        return Ok(path);
    }
    identity_or_default(&load()?)
}

/// The saved identity path, or the default one.
pub fn identity_or_default(settings: &Settings) -> Result<PathBuf> {
    match &settings.age_key_file {
        Some(path) => Ok(path.clone()),
        None => default_identity(),
    }
}

/// Where keyward looks for the age identity when no path is saved.
pub fn default_identity() -> Result<PathBuf> {
    Ok(config_home()?.join("fnox/age.txt"))
}

/// The settings file of this machine.
pub fn path() -> Result<PathBuf> {
    file()
}

impl AgentLock {
    pub fn name(self) -> &'static str {
        match self {
            Self::Minutes15 => "15m",
            Self::Hour1 => "1h",
            Self::Hours4 => "4h",
            Self::Hours24 => "24h",
            Self::MachineLock => "machine-lock",
            Self::Restart => "restart",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Minutes15 => "lock after 15 minutes without signing (default)",
            Self::Hour1 => "lock after 1 hour without signing",
            Self::Hours4 => "lock after 4 hours without signing",
            Self::Hours24 => "lock after 24 hours without signing",
            Self::MachineLock => "lock when the desktop locks",
            Self::Restart => "no timer; lock when the agent stops",
        }
    }
}

/// Saves the age identity path, made absolute; the file must exist.
pub fn set_identity(p: &crate::Paths, path: &Path) -> Result<()> {
    let absolute = std::path::absolute(path)?;
    ensure!(
        absolute.is_file(),
        Exit::input(format!(
            "age identity is not a regular file: {}",
            absolute.display()
        ))
    );
    update(p, |settings| settings.age_key_file = Some(absolute))
}

/// Saves the auto-lock policy (used from the next agent start).
pub fn set_agent_lock(p: &crate::Paths, policy: AgentLock) -> Result<()> {
    update(p, |settings| settings.agent_lock = policy)
}

/// Saves (or clears) this machine's default OpenPGP signing key label.
pub fn set_default_gpg_key(p: &crate::Paths, label: Option<String>) -> Result<()> {
    update(p, |settings| settings.default_gpg_key = label)
}

fn update(p: &crate::Paths, change: impl FnOnce(&mut Settings)) -> Result<()> {
    let path = file()?;
    let dir = path.parent().unwrap();
    ensure!(
        !path.starts_with(&p.repo) && !path.starts_with(&p.runtime),
        "store keyward settings outside the vault and runtime directories"
    );
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let meta = fs::metadata(dir)?;
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "unsafe settings directory: {}",
        dir.display()
    );
    let _lock = crate::lock_file(&dir.join(".settings.lock"))?;
    let mut settings = load()?;
    change(&mut settings);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(toml::to_string(&settings)?.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}
