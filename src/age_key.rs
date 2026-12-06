//! This machine's age identity: a new one, passphrase-protected like
//! `age -p`, or the public recipient of an existing key file.
use crate::error::Exit;
use age::{
    secrecy::{ExposeSecret, SecretString},
    x25519,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAX_IDENTITY: u64 = 64 * 1024;

/// A generated identity, not yet written anywhere.
pub struct NewKey {
    identity: x25519::Identity,
}

impl NewKey {
    pub fn generate() -> Self {
        Self {
            identity: x25519::Identity::generate(),
        }
    }

    pub fn recipient(&self) -> x25519::Recipient {
        self.identity.to_public()
    }

    /// Writes the identity to the new file `path` (never replacing one),
    /// encrypted with `passphrase` (scrypt, like `age -p`), mode 0600.
    pub fn write(&self, path: &Path, passphrase: &str) -> Result<()> {
        ensure!(
            !passphrase.is_empty(),
            Exit::input("the new age key needs a passphrase")
        );
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("create {}", parent.display()))?;
        let text = Zeroizing::new(format!(
            "# public key: {}\n{}\n",
            self.recipient(),
            self.identity.to_string().expose_secret()
        ));
        let encryptor =
            age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
        let mut encrypted = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut encrypted)
            .context("encrypt the age key")?;
        writer.write_all(text.as_bytes())?;
        writer.finish().context("encrypt the age key")?;
        // Created private (0600), published only once complete, never over
        // an existing file.
        let mut staged = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("create a file in {}", parent.display()))?;
        staged.write_all(&encrypted)?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(path).map_err(|err| {
            if err.error.kind() == io::ErrorKind::AlreadyExists {
                anyhow::Error::new(Exit::input(format!(
                    "{} already exists; choose another --age-key-file",
                    path.display()
                )))
            } else {
                anyhow::Error::new(err.error).context(format!("write {}", path.display()))
            }
        })?;
        Ok(())
    }
}

/// Where a new key goes by default: the first free name of age.txt.age,
/// age-2.txt.age, … in keyward's configuration directory.
pub fn default_path() -> Result<PathBuf> {
    let dir = crate::settings::config_home()?.join("keyward");
    for n in 1..1000 {
        let name = if n == 1 {
            "age.txt.age".to_owned()
        } else {
            format!("age-{n}.txt.age")
        };
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            return Ok(path);
        }
    }
    bail!("no free name for a new age key in {}", dir.display())
}

/// Whether the file is an age-encrypted (passphrase-protected) identity.
pub fn is_protected(path: &Path) -> Result<bool> {
    let bytes = read(path)?;
    Ok(encrypted(&bytes))
}

fn encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(b"age-encryption.org/v1")
        || bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE")
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let file = match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            bail!(Exit::not_found(format!(
                "no age key file at {}",
                path.display()
            )))
        }
        file => file.with_context(|| format!("open {}", path.display()))?,
    };
    ensure!(
        file.metadata()?.is_file(),
        Exit::input(format!("{} is not a regular file", path.display()))
    );
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_IDENTITY as usize + 1));
    file.take(MAX_IDENTITY + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_IDENTITY,
        Exit::input(format!("{} is too large for an age key", path.display()))
    );
    Ok(bytes)
}

/// What `unlock` and `recipient` say about a passphrase that does not open
/// the key file.
pub const WRONG_PASSPHRASE: &str = "wrong passphrase for the age key";

/// The contents of the identity file `path`, decrypted with `passphrase`
/// when it is protected (asked only then).
fn plaintext(
    path: &Path,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = read(path)?;
    if !encrypted(&bytes) {
        return Ok(bytes);
    }
    let passphrase = passphrase()?;
    let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(&bytes[..]))
        .map_err(|_| Exit::input(format!("{} is not a valid age file", path.display())))?;
    ensure!(
        decryptor.is_scrypt(),
        Exit::input(format!(
            "{} is encrypted to another key, not with a passphrase",
            path.display()
        ))
    );
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| Exit::input(WRONG_PASSPHRASE))?;
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_IDENTITY as usize + 1));
    (&mut reader)
        .take(MAX_IDENTITY + 1)
        .read_to_end(&mut text)
        .context("decrypt the age key")?;
    Ok(text)
}

/// The native identities (`AGE-SECRET-KEY-…` lines) of the key file `path`,
/// decrypted with `passphrase` if it is protected: what fnox takes as
/// FNOX_AGE_KEY when the editor asked for the passphrase itself. Nothing is
/// written anywhere.
pub fn unlock(
    path: &Path,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    let text = plaintext(path, passphrase)?;
    let text = std::str::from_utf8(&text)
        .map_err(|_| Exit::input(format!("{} is not an age key file", path.display())))?;
    let mut identities = Zeroizing::new(String::new());
    for line in text.lines().map(str::trim) {
        if line.starts_with("AGE-SECRET-KEY-") && line.parse::<x25519::Identity>().is_ok() {
            identities.push_str(line);
            identities.push('\n');
        }
    }
    ensure!(
        !identities.is_empty(),
        Exit::input(format!(
            "no native age identity (AGE-SECRET-KEY-…) in {}",
            path.display()
        ))
    );
    Ok(identities)
}

/// The public recipient of the identity in `path`: a plaintext identity
/// file, or one encrypted with a passphrase (asked for with `passphrase`).
pub fn recipient(
    path: &Path,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<x25519::Recipient> {
    let identities = unlock(path, passphrase)?;
    identities
        .lines()
        .find_map(|line| line.parse::<x25519::Identity>().ok())
        .map(|identity| identity.to_public())
        .context("no native age identity")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_key_is_private_protected_and_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/age.txt.age");
        let key = NewKey::generate();
        key.write(&path, "fixture phrase").unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(is_protected(&path).unwrap());
        let read = recipient(&path, || Ok(Zeroizing::new("fixture phrase".into()))).unwrap();
        assert_eq!(read.to_string(), key.recipient().to_string());
        assert!(recipient(&path, || Ok(Zeroizing::new("wrong".into()))).is_err());
        let before = fs::read(&path).unwrap();
        assert!(NewKey::generate().write(&path, "other").is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(NewKey::generate().write(&dir.path().join("x"), "").is_err());

        let plain = dir.path().join("plain.txt");
        let identity = x25519::Identity::generate();
        fs::write(&plain, identity.to_string().expose_secret()).unwrap();
        let read = recipient(&plain, || panic!("no passphrase for a plaintext key")).unwrap();
        assert_eq!(read.to_string(), identity.to_public().to_string());

        // The identity itself, for fnox: only its AGE-SECRET-KEY lines.
        let unlocked = unlock(&path, || Ok(Zeroizing::new("fixture phrase".into()))).unwrap();
        assert!(unlocked.starts_with("AGE-SECRET-KEY-") && unlocked.lines().count() == 1);
        let parsed: x25519::Identity = unlocked.trim().parse().unwrap();
        assert_eq!(parsed.to_public().to_string(), key.recipient().to_string());
        let err = unlock(&path, || Ok(Zeroizing::new("wrong".into()))).unwrap_err();
        assert!(format!("{err:#}").contains(WRONG_PASSPHRASE));
        let text = format!("# comment\n{}\n", identity.to_string().expose_secret());
        fs::write(&plain, text).unwrap();
        let unlocked = unlock(&plain, || panic!("no passphrase for a plaintext key")).unwrap();
        assert_eq!(
            unlocked.as_str(),
            format!("{}\n", identity.to_string().expose_secret())
        );
    }
}
