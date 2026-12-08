//! This machine's age identity: a new one, passphrase-protected like
//! `age -p`, or the public recipient of an existing key file.
//!
//! New keys are post-quantum (ML-KEM-768 + X25519, `age1pq1…`). Classic
//! X25519 keys (`age1…`), which the age crate deprecates for new
//! encryption, stay supported for the vaults that already use them: this
//! module is the one place that names their types, each use allowed where
//! it is.

use crate::error::Exit;
use age::{
    pq,
    secrecy::{ExposeSecret, SecretString},
    x25519,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    fmt,
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    str::FromStr,
};
use zeroize::Zeroizing;

const MAX_IDENTITY: u64 = 64 * 1024;

/// The age header stanza of a post-quantum recipient (C2SP age spec).
pub const PQ_STANZA: &str = "mlkem768x25519";
/// The age header stanza of a classic recipient.
pub const CLASSIC_STANZA: &str = "X25519";

/// A native age recipient: post-quantum, what new keys use, or classic
/// X25519, which vaults made before keep until they are rekeyed.
#[allow(deprecated)] // the classic recipient type
#[derive(Clone, PartialEq, Eq)]
pub enum Recipient {
    PostQuantum(pq::Recipient),
    Classic(x25519::Recipient),
}

impl Recipient {
    /// Safe against a future quantum computer (age1pq1…).
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum(_))
    }

    /// The tag of the one stanza a file encrypted to it has in its header.
    pub fn stanza(&self) -> &'static str {
        match self {
            Self::PostQuantum(_) => PQ_STANZA,
            Self::Classic(_) => CLASSIC_STANZA,
        }
    }

    /// For messages: a post-quantum recipient is about 2000 characters,
    /// so this keeps its start and end (see `short`).
    pub fn short(&self) -> String {
        short(&self.to_string())
    }

    /// `plaintext` encrypted to this recipient (binary age format).
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::PostQuantum(recipient) => age::encrypt(recipient, plaintext)?,
            Self::Classic(recipient) => age::encrypt(recipient, plaintext)?,
        })
    }
}

impl FromStr for Recipient {
    type Err = anyhow::Error;

    /// Parses a native recipient. The HRPs differ (age1pq vs age), so a
    /// string is at most one of the two.
    #[allow(deprecated)] // classic recipients of existing vaults
    fn from_str(text: &str) -> Result<Self> {
        if let Ok(recipient) = text.parse::<pq::Recipient>() {
            return Ok(Self::PostQuantum(recipient));
        }
        text.parse::<x25519::Recipient>()
            .map(Self::Classic)
            .map_err(|_| anyhow!("not a native age recipient"))
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PostQuantum(recipient) => fmt::Display::fmt(recipient, f),
            Self::Classic(recipient) => fmt::Display::fmt(recipient, f),
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A recipient to show in a message: a post-quantum one is about 2000
/// characters, so it keeps the start and the end (as age does). A classic
/// one stays whole.
pub fn short(recipient: &str) -> String {
    const HEAD: usize = 16;
    const TAIL: usize = 8;
    if recipient.len() <= 80 || !recipient.is_ascii() {
        return recipient.to_owned();
    }
    format!(
        "{}…{}",
        &recipient[..HEAD],
        &recipient[recipient.len() - TAIL..]
    )
}

/// A generated (post-quantum) identity, not yet written anywhere.
pub struct NewKey {
    identity: pq::Identity,
}

impl NewKey {
    pub fn generate() -> Self {
        Self {
            identity: pq::Identity::generate(),
        }
    }

    pub fn recipient(&self) -> Recipient {
        Recipient::PostQuantum(self.identity.to_public())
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

/// The recipient of a native identity line: post-quantum
/// (`AGE-SECRET-KEY-PQ-1…`) or classic (`AGE-SECRET-KEY-1…`).
fn native(line: &str) -> Option<Recipient> {
    if !line.starts_with("AGE-SECRET-KEY-") {
        return None;
    }
    if let Ok(identity) = line.parse::<pq::Identity>() {
        return Some(Recipient::PostQuantum(identity.to_public()));
    }
    line.parse::<x25519::Identity>()
        .ok()
        .map(|identity| Recipient::Classic(identity.to_public()))
}

/// The native identities (`AGE-SECRET-KEY-…` lines, post-quantum or
/// classic) of the key file `path`, decrypted with `passphrase` if it is
/// protected: what fnox takes as FNOX_AGE_KEY when the editor asked for the
/// passphrase itself. Nothing is written anywhere.
pub fn unlock(
    path: &Path,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    let text = plaintext(path, passphrase)?;
    let text = std::str::from_utf8(&text)
        .map_err(|_| Exit::input(format!("{} is not an age key file", path.display())))?;
    // Sized up front: no reallocation leaves a copy of an identity behind.
    let mut identities = Zeroizing::new(String::with_capacity(text.len()));
    for line in text.lines().map(str::trim) {
        if native(line).is_some() {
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

/// The public recipient of the (first) identity in `path`: a plaintext
/// identity file, or one encrypted with a passphrase (asked for with
/// `passphrase`).
pub fn recipient(
    path: &Path,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Recipient> {
    let identities = unlock(path, passphrase)?;
    identities
        .lines()
        .find_map(native)
        .context("no native age identity")
}

#[cfg(test)]
#[allow(deprecated)] // classic keys: what existing vaults use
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
        // New keys are post-quantum.
        assert!(read.is_post_quantum() && read.to_string().starts_with("age1pq1"));
        assert!(recipient(&path, || Ok(Zeroizing::new("wrong".into()))).is_err());
        // The file is a standard passphrase-encrypted age file (scrypt), as
        // `age -p` writes: one scrypt stanza, no other recipient.
        let bytes = fs::read(&path).unwrap();
        let header = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).into_owned();
        assert!(
            header.starts_with("age-encryption.org/v1\n-> scrypt "),
            "{header}"
        );
        let scrypt = age::scrypt::Identity::new(SecretString::from("fixture phrase".to_owned()));
        let inner = String::from_utf8(age::decrypt(&scrypt, &bytes).unwrap()).unwrap();
        let mut lines = inner.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!("# public key: {}", key.recipient())
        );
        let secret = lines.next().unwrap();
        assert!(secret.starts_with("AGE-SECRET-KEY-PQ-1"), "{secret}");
        assert_eq!(lines.next(), None);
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
        assert!(unlocked.starts_with("AGE-SECRET-KEY-PQ-1") && unlocked.lines().count() == 1);
        let parsed: pq::Identity = unlocked.trim().parse().unwrap();
        assert_eq!(parsed.to_public().to_string(), key.recipient().to_string());
        // It opens what is encrypted to the recipient.
        let sealed = key.recipient().encrypt(b"vault").unwrap();
        assert_eq!(age::decrypt(&parsed, &sealed).unwrap(), b"vault");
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

    #[test]
    fn recipients_are_post_quantum_or_classic_and_canonical() {
        let pq_identity = pq::Identity::generate();
        let classic_identity = x25519::Identity::generate();
        let pq_text = pq_identity.to_public().to_string();
        let classic_text = classic_identity.to_public().to_string();
        let pq: Recipient = pq_text.parse().unwrap();
        let classic: Recipient = classic_text.parse().unwrap();
        assert!(pq.is_post_quantum() && !classic.is_post_quantum());
        assert_eq!((pq.stanza(), classic.stanza()), (PQ_STANZA, CLASSIC_STANZA));
        assert_eq!(
            (pq.to_string(), classic.to_string()),
            (pq_text.clone(), classic_text.clone())
        );
        // Around 2 KB against 62 characters.
        assert!(
            pq_text.len() > 1900 && classic_text.len() == 62,
            "{}",
            pq_text.len()
        );
        // Recipients are lowercase; anything else is not a native recipient.
        for bad in [
            pq_text.to_uppercase(),
            classic_text.to_uppercase(),
            "age1pq1".into(),
            "age1".into(),
            pq_identity.to_string().expose_secret().to_owned(),
            "ssh-ed25519 AAAA".into(),
        ] {
            assert!(bad.parse::<Recipient>().is_err(), "{bad}");
        }
        // Messages abbreviate a post-quantum recipient, never a classic one.
        assert_eq!(short(&classic_text), classic_text);
        let shown = short(&pq_text);
        assert!(
            shown.starts_with(&pq_text[..16]) && shown.ends_with(&pq_text[pq_text.len() - 8..])
        );
        assert_eq!(shown.chars().count(), 25);
        assert_eq!(pq.short(), shown);
        assert_eq!(format!("{pq:?}"), pq_text);
        // Both kinds of identity line, in one file, unlock; the first names
        // the recipient.
        let dir = tempfile::tempdir().unwrap();
        let both = dir.path().join("both.txt");
        fs::write(
            &both,
            format!(
                "# two keys\n{}\n{}\n",
                classic_identity.to_string().expose_secret(),
                pq_identity.to_string().expose_secret()
            ),
        )
        .unwrap();
        let unlocked = unlock(&both, || panic!("plaintext")).unwrap();
        assert_eq!(unlocked.lines().count(), 2);
        assert_eq!(recipient(&both, || panic!("plaintext")).unwrap(), classic);
        // Encrypting works for both kinds.
        let sealed = classic.encrypt(b"x").unwrap();
        assert_eq!(age::decrypt(&classic_identity, &sealed).unwrap(), b"x");
        let sealed = pq.encrypt(b"y").unwrap();
        assert_eq!(age::decrypt(&pq_identity, &sealed).unwrap(), b"y");
    }
}
