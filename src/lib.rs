use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub mod age_key;
pub mod agent;
pub mod cli;
pub mod config;
pub mod error;
pub mod export;
pub mod gpg;
pub mod integration;
pub mod merge;
mod migrate;
pub mod settings;
mod source;
pub mod sync;
pub mod ui;
pub mod vault;

pub struct Identity {
    pub pem: Zeroizing<String>,
    pub public: String,
    pub fingerprint: String,
    pub hosts: Vec<String>,
}

#[derive(Clone)]
pub struct Paths {
    pub repo: PathBuf,
    pub runtime: PathBuf,
}

pub fn home() -> Result<PathBuf> {
    let p = PathBuf::from(env::var_os("HOME").context("HOME is not set")?);
    ensure!(p.is_absolute(), "HOME must be absolute");
    Ok(p)
}

pub fn private_dir(dir: &Path) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "{} must be a real directory owned by you with mode 0700",
        dir.display()
    );
    Ok(())
}

impl Paths {
    pub fn discover() -> Result<Self> {
        let repo = match env::var_os("KEYWARD_REPO") {
            Some(p) => PathBuf::from(p),
            None => data_home()?.join("keyward/vault"),
        };
        let runtime = match env::var_os("KEYWARD_RUNTIME_DIR") {
            Some(p) => PathBuf::from(p),
            None => default_runtime("keyward")?,
        };
        ensure!(
            repo.is_absolute() && runtime.is_absolute(),
            "vault and runtime paths must be absolute"
        );
        ensure!(
            !runtime.starts_with(&repo) && !repo.starts_with(&runtime),
            "runtime and repository must be separate"
        );
        Ok(Self { repo, runtime })
    }

    pub fn prepare_runtime(&self) -> Result<()> {
        private_dir(&self.runtime)
    }

    pub fn managed_config(&self) -> PathBuf {
        self.runtime.join("managed.conf")
    }

    /// A lock beside the repository works even before a clone exists. Closing it
    /// releases flock; never unlink a live lock (that would split the lock domain).
    pub fn lock_repo(&self) -> Result<File> {
        lock_file(&self.repo_lock()?)
    }

    /// Like `lock_repo`, but gives up after `timeout`: the agent must not wait
    /// indefinitely on a sync that holds the lock across network operations.
    pub(crate) fn lock_repo_within(&self, timeout: Duration) -> Result<File> {
        let file = open_lock(&self.repo_lock()?)?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if start.elapsed() < timeout => {
                    thread::sleep(Duration::from_millis(25))
                }
                Err(TryLockError::WouldBlock) => {
                    bail!("the vault is busy (an edit or sync is in progress); retry")
                }
                Err(TryLockError::Error(e)) => {
                    return Err(e).context("acquire exclusive lock");
                }
            }
        }
    }

    fn repo_lock(&self) -> Result<PathBuf> {
        let parent = self
            .repo
            .parent()
            .context("repository has no parent directory")?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let mut name = self
            .repo
            .file_name()
            .context("invalid vault path")?
            .to_owned();
        name.push(".keyward.lock");
        Ok(parent.join(name))
    }
}

/// `$XDG_DATA_HOME`, or ~/.local/share.
pub(crate) fn data_home() -> Result<PathBuf> {
    Ok(match env::var_os("XDG_DATA_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => home()?.join(".local/share"),
    })
}

/// `name` in a per-user runtime parent, else ~/.`name`/run. A predictable
/// Include beneath shared /tmp would allow another user to claim the path
/// after a reboot, before the first unlock.
pub(crate) fn default_runtime(name: &str) -> Result<PathBuf> {
    match runtime_parents().into_iter().next() {
        Some(base) => Ok(base.join(name)),
        None => Ok(home()?.join(format!(".{name}/run"))),
    }
}

/// The private per-user runtime parents in this environment, preferred
/// first: `$XDG_RUNTIME_DIR`, and on macOS `$TMPDIR`.
pub(crate) fn runtime_parents() -> Vec<PathBuf> {
    let mut bases = vec![env::var_os("XDG_RUNTIME_DIR")];
    if cfg!(target_os = "macos") {
        bases.push(env::var_os("TMPDIR"));
    }
    bases
        .into_iter()
        .flatten()
        .map(PathBuf::from)
        .filter(|base| private_parent(base))
        .collect()
}

/// An absolute directory that only this user can use.
pub(crate) fn private_parent(base: &Path) -> bool {
    base.is_absolute()
        && fs::metadata(base).is_ok_and(|m| {
            m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0
        })
}

pub(crate) fn lock_file(path: &Path) -> Result<File> {
    let file = open_lock(path)?;
    file.lock().context("acquire exclusive lock")?;
    Ok(file)
}

fn open_lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("open lock {}", path.display()))?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "unsafe lock file"
    );
    Ok(file)
}
