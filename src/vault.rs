//! The portable vault is a single fnox age secret. We parse the small supported
//! subset ourselves. External key lookups use a separate, local fnox config.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt,
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

use age::x25519;
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};
use ssh_key::{Algorithm, HashAlg, Kdf, LineEnding, PrivateKey, PublicKey};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{Identity, Paths, agent::Refreshed, error::Exit};

const FILE: &str = "vault.toml";
const SSH_VERSION: u32 = 2;
const GPG_VERSION: u32 = 3;
/// A key with a comment (`key new`) or a pending rotation (`key rotate`).
const KEY_META_VERSION: u32 = 4;
const MAX_COMMENT: usize = 256;
const MAX_RECORD: usize = 8 * 1024 * 1024;
pub(crate) const MAX_VAULT: usize = 12 * 1024 * 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_KEY: usize = 32 * 1024;
const MAX_REFERENCE: usize = 1024;

// Strict outer schema: no hooks, imports, profiles, extra secrets, identity
// overrides, backend switches or executable age plugins.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_provider: Option<String>,
    providers: AgeProviders,
    secrets: AgeSecrets,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgeProviders {
    age: AgeProvider,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgeProvider {
    #[serde(rename = "type")]
    kind: String,
    recipients: [String; 1],
}

#[derive(Serialize)]
struct AgeSecrets {
    #[serde(rename = "KEYWARD_VAULT")]
    record: AgeSecret,
}

impl<'de> Deserialize<'de> for AgeSecrets {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        // Vaults saved by sshp, keyward's former name, hold the same record
        // as SSHP_VAULT. The ciphertext does not depend on the name, so they
        // open as they are; every save writes KEYWARD_VAULT.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Named {
            #[serde(rename = "KEYWARD_VAULT")]
            current: Option<AgeSecret>,
            #[serde(rename = "SSHP_VAULT")]
            former: Option<AgeSecret>,
        }
        match Named::deserialize(deserializer)? {
            Named {
                current: Some(record),
                former: None,
            }
            | Named {
                current: None,
                former: Some(record),
            } => Ok(Self { record }),
            _ => Err(de::Error::custom("expected exactly one vault record")),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgeSecret {
    provider: String,
    value: String,
    #[serde(default)]
    env: Option<bool>,
}

#[derive(Clone)]
pub(crate) struct Secret(pub(crate) Zeroizing<String>);

impl Secret {
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    version: u32,
    recipient: String,
    pub config: String,
    // Inert v1 metadata: retain until its last key is explicitly relinked.
    // Never pass imported settings, paths or commands to the local fnox resolver.
    #[serde(
        default,
        rename = "providers",
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    legacy_providers: BTreeMap<String, BTreeMap<String, Secret>>,
    #[serde(deserialize_with = "unique_map")]
    keys: BTreeMap<String, Key>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub(crate) gpg: BTreeMap<String, crate::gpg::Record>,
}

fn unique_map<'de, D, T>(deserializer: D) -> std::result::Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Unique<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with unique labels")
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut input: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut output = BTreeMap::new();
            while let Some((key, value)) = input.next_entry()? {
                if output.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate label"));
                }
            }
            Ok(output)
        }
    }

    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    public: String,
    fingerprint: String,
    /// The host aliases the key is offered for. Every host change keeps them
    /// to aliases the configuration defines (older vaults may still dangle).
    hosts: Vec<String>,
    source: Source,
    /// The public key's comment, given to `key new --comment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
    /// While `key rotate` is in progress: the key this one replaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<Replaced>,
}

/// The key a rotation replaces: its label, and its fingerprint, so that a
/// different key that took the label meanwhile is never retired instead.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Replaced {
    label: String,
    fingerprint: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Source {
    Age { pem: Secret },
    Fnox { secret: String },
    // Read-only representation for migration; no legacy resolver.
    Provider { provider: String, reference: Secret },
}

struct Snapshot {
    recipient: x25519::Recipient,
    vault: Vault,
}

pub(crate) fn bounded_read(
    reader: impl Read,
    max: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    // Pre-size small reads (keys, certificates) so no smaller copy of the
    // secret is left behind in freed memory by a reallocation.
    let mut data = Zeroizing::new(Vec::with_capacity(max.min(1 << 20) + 1));
    reader
        .take(max as u64 + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("could not read {label}"))?;
    ensure!(data.len() <= max, "{label} is too large");
    Ok(data)
}

fn read_regular(
    path: &Path,
    max: usize,
    label: &str,
    follow_links: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let flags = libc::O_NONBLOCK | if follow_links { 0 } else { libc::O_NOFOLLOW };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .with_context(|| format!("could not open {label}"))?;
    ensure!(file.metadata()?.is_file(), "{label} must be a regular file");
    bounded_read(file, max, label)
}

fn parse_envelope(bytes: &[u8], from_fnox_set: bool) -> Result<(Envelope, x25519::Recipient)> {
    let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("invalid vault TOML encoding"))?;
    // None of the allowlisted values need '#'. Reject comments rather than
    // preserving arbitrary plaintext in an imported or Git-synced vault.
    ensure!(!text.contains('#'), "vault must not contain TOML comments");
    let envelope: Envelope =
        toml::from_str(text).map_err(|_| anyhow!("vault is not a supported fnox age config"))?;
    let record = &envelope.secrets.record;
    ensure!(
        envelope
            .default_provider
            .as_deref()
            .is_none_or(|p| p == "age")
            && envelope.providers.age.kind == "age"
            && record.provider == "age"
            && (record.env == Some(false) || (from_fnox_set && record.env.is_none())),
        "vault is not a supported fnox age config"
    );
    let recipient: x25519::Recipient = envelope.providers.age.recipients[0]
        .parse()
        .map_err(|_| anyhow!("vault must use one native age recipient"))?;
    ensure!(
        envelope.providers.age.recipients[0] == recipient.to_string(),
        "vault must use a canonical age recipient"
    );
    let ciphertext = STANDARD
        .decode(&record.value)
        .map_err(|_| anyhow!("vault record is not valid base64"))?;
    validate_age_header(&ciphertext)?;
    Ok((envelope, recipient))
}

fn validate_age_header(ciphertext: &[u8]) -> Result<()> {
    // Only inspect stanza tags. fnox authenticates the complete age header and
    // payload. A second native recipient or a different backend is forbidden.
    let mut lines = ciphertext[..ciphertext.len().min(4096)].split(|byte| *byte == b'\n');
    ensure!(
        lines.next() == Some(b"age-encryption.org/v1"),
        "invalid vault age header"
    );
    let mut native = false;
    for line in lines {
        if line.starts_with(b"--- ") {
            ensure!(native, "vault must use one native age recipient");
            return Ok(());
        }
        if let Some(stanza) = line.strip_prefix(b"-> ") {
            let tag = stanza
                .split(|byte| *byte == b' ')
                .next()
                .unwrap_or_default();
            if tag == b"X25519" && !native {
                native = true;
            } else if !tag.ends_with(b"-grease") {
                bail!("vault must use one native age recipient");
            }
        }
    }
    bail!("invalid vault age header")
}

/// The last vault this process decrypted, by digest of its ciphertext. A
/// command that reads the vault (say, to offer choices) and then edits or
/// signs from the same ciphertext decrypts it once, so a protected identity
/// asks for its passphrase once. Edits, signing, unlock and the editor drop
/// it with `forget` as soon as they have what they need.
static OPENED: Mutex<Option<([u8; 32], Vault)>> = Mutex::new(None);

fn open_snapshot(bytes: &[u8]) -> Result<Snapshot> {
    let revision = digest(bytes);
    if let Some((opened, vault)) = &*OPENED.lock().unwrap()
        && *opened == revision
    {
        let (_, recipient) = parse_envelope(bytes, false)?;
        return Ok(Snapshot {
            recipient,
            vault: vault.clone(),
        });
    }
    let snapshot = open_snapshot_with_identity(bytes, crate::settings::identity_path)?;
    *OPENED.lock().unwrap() = Some((revision, snapshot.vault.clone()));
    Ok(snapshot)
}

/// Drops the decrypted vault kept for a following edit (its secrets are
/// zeroized).
pub(crate) fn forget() {
    OPENED.lock().unwrap().take();
}

/// Fails with exit code 5 unless the working vault exists.
pub fn require(p: &Paths) -> Result<()> {
    working(p).map(drop)
}

fn open_snapshot_with_identity(
    bytes: &[u8],
    identity_path: impl FnOnce() -> Result<PathBuf>,
) -> Result<Snapshot> {
    let (envelope, recipient) = parse_envelope(bytes, false)?;
    let identity = identity_path()?;
    let meta = fs::metadata(&identity).map_err(|_| {
        Exit::input(format!(
            "no age identity at {}; select yours with `kw settings set age-key-file PATH`",
            identity.display()
        ))
    })?;
    ensure!(
        meta.is_file() && meta.len() <= 64 * 1024,
        "invalid age identity file"
    );
    let vault = Fnox::new()?.open_vault(&envelope, &recipient, &identity)?;
    ensure!(
        vault.recipient == recipient.to_string(),
        "declared age recipient does not match the encrypted vault record"
    );
    vault.validate()?;
    Ok(Snapshot { recipient, vault })
}

fn snapshot_file(path: &Path) -> Result<(Zeroizing<Vec<u8>>, Snapshot)> {
    let bytes = read_regular(path, MAX_VAULT, "vault file", false)?;
    let snapshot = open_snapshot(&bytes)?;
    Ok((bytes, snapshot))
}

fn seal(snapshot: &Snapshot) -> Result<String> {
    snapshot.vault.validate()?;
    ensure!(
        snapshot.vault.recipient == snapshot.recipient.to_string(),
        "invalid vault recipient"
    );
    let record = Zeroizing::new(
        serde_json::to_vec(&snapshot.vault)
            .map_err(|_| anyhow!("could not encode vault record"))?,
    );
    ensure!(record.len() <= MAX_RECORD, "vault record is too large");
    let isolated = Fnox::new()?;
    let config = isolated.directory.path().join(FILE);
    fs::write(
        &config,
        format!(
            "[providers.age]\ntype = \"age\"\nrecipients = [\"{}\"]\n",
            snapshot.recipient
        ),
    )
    .context("could not initialize isolated fnox config")?;
    let output = Fnox::run(
        isolated
            .command(&config, None)
            .args(["set", "KEYWARD_VAULT", "--provider", "age"]),
        Some(&record),
        4096,
    );
    output.context("fnox could not encrypt the vault")?;
    let bytes = read_regular(&config, MAX_VAULT, "fnox age envelope", false)?;
    let (mut envelope, recipient) = parse_envelope(&bytes, true)?;
    ensure!(
        recipient.to_string() == snapshot.vault.recipient,
        "fnox changed the age recipient"
    );
    envelope.default_provider = Some("age".into());
    envelope.secrets.record.env = Some(false);
    let text = toml::to_string(&envelope).map_err(|_| anyhow!("could not encode vault TOML"))?;
    ensure!(text.len() <= MAX_VAULT, "vault is too large");
    Ok(text)
}

struct Fnox {
    directory: tempfile::TempDir,
}

impl Fnox {
    fn new() -> Result<Self> {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .context("could not create an isolated fnox directory")?;
        Ok(Self { directory })
    }

    fn command(&self, config: &Path, identity: Option<&Path>) -> Command {
        let mut command =
            Command::new(env::var_os("KEYWARD_FNOX_BIN").unwrap_or_else(|| "fnox".into()));
        command
            .env_clear()
            .current_dir(self.directory.path())
            .env("FNOX_CONFIG_DIR", self.directory.path())
            .env("FNOX_STATE_DIR", self.directory.path())
            .env("FNOX_DATA_DIR", self.directory.path())
            .env("FNOX_PLUGINS_DIR", self.directory.path())
            .env("FNOX_AUDIT", "off")
            .env("FNOX_PROMPT_AUTH", "false")
            .env("RUST_LOG", "off")
            .args(["--no-daemon", "--no-color", "--config"])
            .arg(config)
            .stderr(Stdio::null());
        // PATH and HOME support shims such as mise. No fnox configuration,
        // identity contents, vault references or Debug settings are inherited.
        for name in ["PATH", "HOME", "USER", "XDG_DATA_HOME"] {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
        if let Some(identity) = identity {
            command.env("FNOX_AGE_KEY_FILE", identity);
        }
        // fnox may ask for a protected identity's passphrase on the terminal,
        // unless the user ruled prompts out (--no-input, KEYWARD_NO_INPUT, CI).
        if identity.is_some()
            && !crate::ui::no_input()
            && io::stdin().is_terminal()
            && io::stderr().is_terminal()
        {
            command.stderr(Stdio::inherit());
            if let Some(value) = env::var_os("FNOX_NON_INTERACTIVE") {
                command.env("FNOX_NON_INTERACTIVE", value);
            }
        } else {
            command.arg("--non-interactive").stdin(Stdio::null());
        }
        command
    }

    fn open_vault(
        &self,
        envelope: &Envelope,
        recipient: &x25519::Recipient,
        identity: &Path,
    ) -> Result<Vault> {
        // Anyone can encrypt a record to us while naming *their* recipient in
        // both the manifest and its payload. Before trusting that recipient for
        // future writes, prove fnox can decrypt a fresh message addressed to it.
        // Resolve both records together so fnox unlocks the identity only once.
        const CHECK: &str = "keyward recipient check";
        let probe = age::encrypt(recipient, CHECK.as_bytes())?;
        // Always names the record KEYWARD_VAULT, also for a vault read as SSHP_VAULT.
        let mut config = toml::to_string(envelope)?;
        config.push_str(&format!(
            "\n[secrets.KEYWARD_RECIPIENT_CHECK]\nprovider = \"age\"\nenv = false\nvalue = \"{}\"\n",
            STANDARD.encode(probe)
        ));
        // This private file contains ciphertext only. Leave stdin available to
        // fnox for a terminal prompt; its plaintext stdout is a separate pipe.
        let path = self.directory.path().join(FILE);
        fs::write(&path, config)?;
        let output = Self::run(
            self.command(&path, Some(identity)).args([
                "export",
                "--format",
                "json",
                "--if-missing",
                "error",
                "KEYWARD_VAULT",
                "KEYWARD_RECIPIENT_CHECK",
            ]),
            None,
            2 * MAX_RECORD + 4096, // JSON escaping of the serialized record
        ).context("could not decrypt the vault and verify its recipient; check the age identity (a protected identity needs a terminal)")?;
        #[derive(Deserialize)]
        struct Export {
            secrets: Records,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        struct Records {
            keyward_vault: Secret,
            keyward_recipient_check: String,
        }
        let Export { secrets } = serde_json::from_slice(&output)
            .map_err(|_| anyhow!("fnox did not return both requested vault records"))?;
        ensure!(
            secrets.keyward_recipient_check == CHECK,
            "age identity does not match the vault recipient"
        );
        let record = secrets.keyward_vault.as_str();
        ensure!(record.len() <= MAX_RECORD, "vault record is too large");
        serde_json::from_str(record).map_err(|_| anyhow!("invalid encrypted vault schema"))
    }

    fn run(command: &mut Command, input: Option<&[u8]>, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command
            .stdout(Stdio::piped())
            .spawn()
            .context("could not start fnox (check PATH or KEYWARD_FNOX_BIN)")?;
        let pipe = child.stdin.take().zip(input);
        let stdout = child.stdout.take().context("missing fnox stdout")?;
        std::thread::scope(|scope| {
            // Drain stdout while sending input to avoid a pipe deadlock.
            let writing =
                pipe.map(|(mut stdin, input)| scope.spawn(move || stdin.write_all(input)));
            let output = bounded_read(stdout, max, "fnox response");
            if output.is_err() {
                let _ = child.kill();
            }
            let status = child.wait().context("could not wait for fnox")?;
            if let Some(writing) = writing {
                writing
                    .join()
                    .map_err(|_| anyhow!("could not send fnox input"))?
                    .context("could not send fnox input")?;
            }
            let output = output?;
            ensure!(
                status.success(),
                "fnox could not resolve the requested secret"
            );
            Ok(output)
        })
    }
}

fn atomic_write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = File::open(parent).context("could not open vault destination directory")?;
    let mut staging = NamedTempFile::new_in(parent).context("could not stage encrypted vault")?;
    staging
        .write_all(data)
        .context("could not write encrypted vault")?;
    staging
        .as_file()
        .sync_all()
        .context("could not sync encrypted vault")?;
    let result = if replace {
        staging.persist(path)
    } else {
        staging.persist_noclobber(path)
    };
    result.map_err(|err| {
        if err.error.kind() == io::ErrorKind::AlreadyExists {
            anyhow!("vault destination already exists")
        } else {
            anyhow!("could not publish encrypted vault: {}", err.error)
        }
    })?;
    // Publication is the commit point; not all platforms support directory fsync.
    let _ = directory.sync_all();
    Ok(())
}

fn ensure_repo_directory(p: &Paths, create: bool) -> Result<()> {
    if create {
        fs::create_dir_all(&p.repo).context("could not create vault repository")?;
    }
    let meta = match fs::symlink_metadata(&p.repo) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => bail!(no_vault(p)),
        meta => meta.context("could not inspect vault repository")?,
    };
    ensure!(meta.is_dir(), "vault repository must be a real directory");
    Ok(())
}

fn no_vault(p: &Paths) -> Exit {
    Exit::not_found(format!(
        "no vault at {}; run `kw vault init` or `kw vault clone`",
        p.repo.display()
    ))
}

/// The working vault file, which must exist.
fn working(p: &Paths) -> Result<PathBuf> {
    ensure_repo_directory(p, false)?;
    let path = p.repo.join(FILE);
    if fs::symlink_metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        bail!(no_vault(p));
    }
    Ok(path)
}

/// Whether a working vault file exists (it may still be invalid).
pub fn exists(p: &Paths) -> bool {
    fs::symlink_metadata(p.repo.join(FILE)).is_ok()
}

/// Parses a native age recipient (age1…).
pub fn parse_recipient(recipient: &str) -> Result<x25519::Recipient> {
    Ok(recipient.parse().map_err(|_| {
        Exit::input("the vault needs a native public age recipient (age1…) for --recipient")
    })?)
}

pub fn init(p: &Paths, recipient: &str) -> Result<()> {
    let _lock = p.lock_repo()?;
    let recipient = parse_recipient(recipient)?;
    ensure_repo_directory(p, true)?;
    let path = p.repo.join(FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let (_, current) = snapshot_file(&path)?;
            ensure!(
                current.recipient.to_string() == recipient.to_string(),
                Exit::input("vault already exists for a different age recipient")
            );
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e).context("could not check for an existing vault"),
    }
    let snapshot = Snapshot {
        vault: Vault {
            version: SSH_VERSION,
            recipient: recipient.to_string(),
            config: String::new(),
            legacy_providers: BTreeMap::new(),
            keys: BTreeMap::new(),
            gpg: BTreeMap::new(),
        },
        recipient,
    };
    atomic_write(&path, seal(&snapshot)?.as_bytes(), false)
}

pub fn load(p: &Paths) -> Result<Vault> {
    Ok(snapshot_file(&working(p)?)?.1.vault)
}

/// Cheap cache key for lazy OpenPGP loads; no decryption or fnox lookup.
pub(crate) fn revision(p: &Paths) -> Result<[u8; 32]> {
    let bytes = read_regular(&working(p)?, MAX_VAULT, "encrypted vault", false)?;
    Ok(digest(&bytes))
}

fn digest(ciphertext: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(ciphertext).into()
}

/// Decrypt the vault, with the revision of exactly the ciphertext decrypted.
pub(crate) fn load_revision(p: &Paths) -> Result<(Vault, [u8; 32])> {
    let (bytes, snapshot) = snapshot_file(&working(p)?)?;
    Ok((snapshot.vault, digest(&bytes)))
}

pub fn validate_file(file: &Path) -> Result<()> {
    snapshot_file(file).map(|_| ())
}

pub fn edit_config(p: &Paths, f: impl FnOnce(&mut String) -> Result<()>) -> Result<()> {
    mutate(p, |vault| f(&mut vault.config))
}

pub(crate) fn mutate(p: &Paths, f: impl FnOnce(&mut Vault) -> Result<()>) -> Result<()> {
    save(p, f, |_| {})
}

/// Like `mutate`, for SSH host and key changes: returns what `f` returned
/// and what an unlocked agent did with the saved vault (see
/// `agent::refresh`), which it gets without the vault being decrypted
/// again.
pub(crate) fn change<T>(
    p: &Paths,
    f: impl FnOnce(&mut Vault) -> Result<T>,
) -> Result<(T, Refreshed)> {
    change_providing(p, &[], f)
}

/// Like `change`; the agent also gets the private halves of `keys`, which
/// this process holds (keys just resolved from fnox, which the agent may
/// not hold yet).
pub(crate) fn change_providing<T>(
    p: &Paths,
    keys: &[&PrivateKey],
    f: impl FnOnce(&mut Vault) -> Result<T>,
) -> Result<(T, Refreshed)> {
    let mut out = None;
    let mut refreshed = None;
    save(
        p,
        |vault| {
            out = Some(f(vault)?);
            Ok(())
        },
        |vault| {
            // Still under the vault lock: agents get changes in the order
            // they were saved, never an older snapshot after a newer one.
            let mut snapshot = vault.agent_snapshot();
            let provided = keys.iter().try_for_each(|key| snapshot.provide(key));
            refreshed = Some(match provided {
                Ok(()) => crate::agent::refresh(p, &snapshot),
                Err(e) => Refreshed::Failed(format!("{e:#}")),
            });
        },
    )?;
    Ok((
        out.expect("set by save"),
        refreshed.expect("set after saving"),
    ))
}

/// Applies `f` to the working vault, saves it, and runs `after` with the
/// saved vault before the vault lock is released.
fn save(
    p: &Paths,
    f: impl FnOnce(&mut Vault) -> Result<()>,
    after: impl FnOnce(&Vault),
) -> Result<()> {
    let _lock = p.lock_repo()?;
    let path = working(p)?;
    let (_, mut snapshot) = snapshot_file(&path)?;
    forget();
    f(&mut snapshot.vault)?;
    snapshot.vault.version = if snapshot.vault.uses_key_metadata() {
        KEY_META_VERSION
    } else if snapshot.vault.gpg.is_empty() {
        SSH_VERSION
    } else {
        GPG_VERSION
    };
    snapshot.vault.legacy_providers.retain(|label, _| {
        snapshot.vault.keys.values().any(
            |key| matches!(&key.source, Source::Provider { provider, .. } if provider == label),
        )
    });
    atomic_write(&path, seal(&snapshot)?.as_bytes(), true)?;
    after(&snapshot.vault);
    Ok(())
}

pub(crate) fn valid_label(label: &str) -> bool {
    label.len() <= 64
        && label
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_reference(text: &Secret) -> bool {
    let text = text.as_str();
    !text.is_empty() && text.len() <= MAX_REFERENCE && !text.chars().any(char::is_control)
}

fn acceptable_algorithm(algorithm: Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::Rsa { .. })
}

impl Vault {
    /// Whether a key has a comment or a pending rotation (schema v4).
    fn uses_key_metadata(&self) -> bool {
        self.keys
            .values()
            .any(|key| key.comment.is_some() || key.replaces.is_some())
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=KEY_META_VERSION).contains(&self.version)
                && (self.gpg.is_empty() || self.version >= GPG_VERSION)
                && (!self.uses_key_metadata() || self.version >= KEY_META_VERSION),
            "unsupported vault schema version"
        );
        ensure!(
            self.config.len() <= MAX_CONFIG
                && !self
                    .config
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
            "invalid vault SSH configuration"
        );
        let mut fingerprints = BTreeSet::new();
        for (label, record) in &self.gpg {
            ensure!(valid_label(label), "invalid GPG label");
            record.validate()?;
            ensure!(
                fingerprints.insert(&record.fingerprint),
                "duplicate OpenPGP fingerprint"
            );
        }
        fingerprints.clear();
        for (name, key) in &self.keys {
            ensure!(valid_label(name), "invalid key label");
            ensure!(
                key.replaces.as_ref().is_none_or(|r| r.label != *name),
                "an SSH key cannot replace itself"
            );
            key.validate(self)?;
            ensure!(
                fingerprints.insert(&key.fingerprint),
                "vault contains a duplicate SSH key fingerprint"
            );
        }
        Ok(())
    }

    fn new_key(&self, name: &str, key: &Key) -> Result<()> {
        check_label(name, "key")?;
        ensure!(
            !self.keys.contains_key(name),
            Exit::input(format!(
                "key label {name} already exists; choose another label (to move this key to \
                 other storage, use key import with --replace)"
            ))
        );
        if let Some((label, _)) = self
            .keys
            .iter()
            .find(|(_, other)| other.fingerprint == key.fingerprint)
        {
            bail!(Exit::input(format!(
                "SSH key {} is already registered as {label}",
                key.fingerprint
            )));
        }
        Ok(())
    }

    /// The label of a key named by label or SHA256 fingerprint.
    fn key_label(&self, name: &str) -> Result<String> {
        let found = if name.starts_with("SHA256:") {
            self.keys
                .iter()
                .find(|(_, key)| key.fingerprint == name)
                .map(|(label, _)| label)
        } else {
            self.keys.get_key_value(name).map(|(label, _)| label)
        };
        Ok(found
            .ok_or_else(|| Exit::not_found(format!("no SSH key with label or fingerprint {name}")))?
            .clone())
    }

    /// Every SSH key, ordered by label.
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.keys
            .iter()
            .map(|(label, key)| key.info(label))
            .collect()
    }

    /// A key by label or SHA256 fingerprint.
    pub fn key(&self, name: &str) -> Result<KeyInfo> {
        let label = self.key_label(name)?;
        Ok(self.keys[&label].info(&label))
    }

    /// The key with this fingerprint, if the vault has it.
    pub fn key_by_fingerprint(&self, fingerprint: &str) -> Option<KeyInfo> {
        self.keys
            .iter()
            .find(|(_, key)| key.fingerprint == fingerprint)
            .map(|(label, key)| key.info(label))
    }

    /// Whether a key has this label.
    pub fn has_label(&self, label: &str) -> bool {
        self.keys.contains_key(label)
    }

    /// The keys linked to a host alias (case-insensitively).
    pub fn linked(&self, alias: &str) -> Vec<KeyInfo> {
        self.keys
            .iter()
            .filter(|(_, key)| key.hosts.iter().any(|h| h.eq_ignore_ascii_case(alias)))
            .map(|(label, key)| key.info(label))
            .collect()
    }

    /// Whether the SSH configuration names `alias` on a Host line.
    pub fn defines(&self, alias: &str) -> bool {
        crate::config::aliases(&self.config)
            .iter()
            .any(|defined| defined.eq_ignore_ascii_case(alias))
    }

    /// Fails with exit code 5 unless the configuration defines every alias.
    pub(crate) fn check_defined(&self, hosts: &[String]) -> Result<()> {
        if let Some(host) = hosts.iter().find(|host| !self.defines(host)) {
            bail!(Exit::not_found(format!(
                "no Host line names {host}; add it first with `kw host add {host}`"
            )));
        }
        Ok(())
    }

    /// Adds a key under a new label, linked to `hosts` (which must be defined).
    pub(crate) fn insert_key(
        &mut self,
        label: &str,
        key: &PrivateKey,
        storage: Storage,
        comment: Option<String>,
        hosts: &[String],
    ) -> Result<KeyInfo> {
        check_label(label, "key")?;
        if let Some(comment) = &comment {
            check_comment(comment)?;
        }
        check_hosts_or_none(hosts)?;
        self.check_defined(hosts)?;
        let mut record = Key::from_material(key, storage.source(key)?)?;
        record.comment = comment;
        self.new_key(label, &record)?;
        for host in hosts {
            if !record.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                record.hosts.push(host.clone());
            }
        }
        let info = record.info(label);
        self.keys.insert(label.to_owned(), record);
        Ok(info)
    }

    /// Links (or unlinks) a key, by label or fingerprint, to literal host
    /// aliases. Linking needs an alias the configuration defines (exit 5);
    /// unlinking also clears links an older vault left dangling.
    pub(crate) fn link(&mut self, name: &str, hosts: &[String], link: bool) -> Result<KeyInfo> {
        check_hosts(hosts)?;
        let label = self.key_label(name)?;
        if link {
            self.check_defined(hosts)?;
        }
        let key = self.keys.get_mut(&label).expect("label exists");
        for host in hosts {
            match key.hosts.iter().position(|h| h.eq_ignore_ascii_case(host)) {
                Some(index) if !link => {
                    key.hosts.remove(index);
                }
                None if link => key.hosts.push(host.clone()),
                _ => {}
            }
        }
        Ok(key.info(&label))
    }

    /// Follows a host rename: links to `old` now name `new`.
    pub(crate) fn rename_links(&mut self, old: &str, new: &str) {
        for key in self.keys.values_mut() {
            for host in &mut key.hosts {
                if host.eq_ignore_ascii_case(old) {
                    *host = new.to_owned();
                }
            }
            let mut seen = BTreeSet::new();
            key.hosts.retain(|h| seen.insert(h.to_ascii_lowercase()));
        }
    }

    /// After the configuration was replaced: drops the links to aliases
    /// that `before` defined and the configuration no longer does (links an
    /// older vault left dangling stay). Returns "label → alias" for each.
    pub(crate) fn drop_removed_links(&mut self, before: &str) -> Vec<String> {
        let now: BTreeSet<String> = crate::config::aliases(&self.config)
            .iter()
            .map(|a| a.to_ascii_lowercase())
            .collect();
        let gone: BTreeSet<String> = crate::config::aliases(before)
            .iter()
            .map(|a| a.to_ascii_lowercase())
            .filter(|a| !now.contains(a))
            .collect();
        let mut dropped = Vec::new();
        for (label, key) in &mut self.keys {
            key.hosts.retain(|host| {
                let keep = !gone.contains(&host.to_ascii_lowercase());
                if !keep {
                    dropped.push(format!("{label} → {host}"));
                }
                keep
            });
        }
        dropped
    }

    /// Drops links to an alias the configuration no longer defines. Returns
    /// the labels of the keys that were linked to it.
    pub(crate) fn drop_links(&mut self, alias: &str) -> Vec<String> {
        if self.defines(alias) {
            return Vec::new();
        }
        let mut labels = Vec::new();
        for (label, key) in &mut self.keys {
            let before = key.hosts.len();
            key.hosts.retain(|h| !h.eq_ignore_ascii_case(alias));
            if key.hosts.len() != before {
                labels.push(label.clone());
            }
        }
        labels
    }

    /// Removes a key by label or fingerprint.
    pub(crate) fn delete_key(&mut self, name: &str) -> Result<KeyInfo> {
        let label = self.key_label(name)?;
        let removed = self.keys.remove(&label).expect("label exists");
        Ok(removed.info(&label))
    }

    /// The label of the key that replaces `label` in a rotation in progress.
    pub fn replacement_of(&self, label: &str) -> Option<String> {
        self.keys
            .iter()
            .find(|(_, key)| key.replaces.as_ref().is_some_and(|r| r.label == label))
            .map(|(new, _)| new.clone())
    }

    /// Starts a rotation: a new key under `new_label`, linked to the hosts of
    /// `old` (which stays linked too), remembered as its replacement.
    pub(crate) fn start_rotation(
        &mut self,
        old: &str,
        new_label: &str,
        key: &PrivateKey,
        comment: Option<String>,
    ) -> Result<(KeyInfo, KeyInfo)> {
        let old_label = self.key_label(old)?;
        if let Some(replaced) = &self.keys[&old_label].replaces {
            bail!(Exit::input(format!(
                "{old_label} is the new key of a rotation in progress; finish it with \
                 `kw key rotate {} --finish`",
                replaced.label
            )));
        }
        if let Some(pending) = self.replacement_of(&old_label) {
            bail!(Exit::input(format!(
                "a rotation of {old_label} is in progress (new key {pending}); finish it with \
                 `kw key rotate {old_label} --finish`, or cancel it with `kw key rm {pending} \
                 --unlink`"
            )));
        }
        let hosts: Vec<String> = self.keys[&old_label]
            .hosts
            .iter()
            .filter(|h| self.defines(h))
            .cloned()
            .collect();
        self.insert_key(new_label, key, Storage::Age, comment, &hosts)?;
        self.keys.get_mut(new_label).expect("inserted").replaces = Some(Replaced {
            label: old_label.clone(),
            fingerprint: self.keys[&old_label].fingerprint.clone(),
        });
        Ok((
            self.keys[&old_label].info(&old_label),
            self.keys[new_label].info(new_label),
        ))
    }

    /// Finishes the rotation of `old`: removes it and gives its label to its
    /// replacement, with the links the old key gained meanwhile. Returns the
    /// removed key (if it still existed) and the new one.
    pub(crate) fn finish_rotation(&mut self, old: &str) -> Result<(Option<KeyInfo>, KeyInfo)> {
        let old_label = match self.key_label(old) {
            Ok(label) => label,
            Err(_) if valid_label(old) => old.to_owned(),
            Err(e) => return Err(e),
        };
        let new_label = self.replacement_of(&old_label).ok_or_else(|| {
            Exit::not_found(format!(
                "no rotation of {old_label} is in progress; start one with \
                 `kw key rotate {old_label}`"
            ))
        })?;
        let replaced = self.keys[&new_label]
            .replaces
            .clone()
            .expect("a replacement");
        let removed = match self.keys.get(&old_label) {
            Some(old) if old.fingerprint != replaced.fingerprint => bail!(Exit::input(format!(
                "key {old_label} ({}) is not the key this rotation replaces ({}); remove it, or \
                 cancel the rotation with `kw key rm {new_label} --unlink`",
                old.fingerprint, replaced.fingerprint
            ))),
            Some(_) => self.keys.remove(&old_label),
            None => None,
        };
        let mut key = self.keys.remove(&new_label).expect("replacement exists");
        key.replaces = None;
        if let Some(old) = &removed {
            for host in &old.hosts {
                if self.defines(host) && !key.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    key.hosts.push(host.clone());
                }
            }
        }
        let info = key.info(&old_label);
        let removed = removed.map(|old| old.info(&old_label));
        self.keys.insert(old_label, key);
        Ok((removed, info))
    }

    /// What the agent needs after a change: the configuration, every key
    /// (private material only for keys stored in the vault; the agent keeps
    /// what it holds of the others) and the OpenPGP pins.
    fn agent_snapshot(&self) -> AgentSnapshot {
        let keys = self
            .keys
            .values()
            .map(|key| Identity {
                // Stored normalized; the agent checks it against the public key.
                pem: match &key.source {
                    Source::Age { pem } => Zeroizing::new(pem.as_str().to_owned()),
                    Source::Fnox { .. } | Source::Provider { .. } => Zeroizing::default(),
                },
                public: key.public_line(),
                fingerprint: key.fingerprint.clone(),
                hosts: key.hosts.clone(),
            })
            .collect();
        AgentSnapshot {
            config: self.config.clone(),
            keys,
            pins: signing_pins(&self.gpg),
        }
    }
}

/// The vault state an unlocked agent follows after a host or key change.
pub struct AgentSnapshot {
    pub config: String,
    /// An empty `pem` means: keep the key the agent already holds.
    pub keys: Vec<Identity>,
    pub pins: BTreeMap<String, String>,
}

impl AgentSnapshot {
    /// Hands the agent the private half of a key this process holds (one
    /// just resolved from fnox, say), so it need not hold it already.
    pub fn provide(&mut self, key: &PrivateKey) -> Result<()> {
        let fingerprint = fingerprint(key)?;
        for identity in &mut self.keys {
            if identity.fingerprint == fingerprint && identity.pem.is_empty() {
                identity.pem = normalized_pem(key.clone())?;
            }
        }
        Ok(())
    }
}

/// The primary fingerprint pinned for each OpenPGP signing label.
fn signing_pins(gpg: &BTreeMap<String, crate::gpg::Record>) -> BTreeMap<String, String> {
    gpg.iter()
        .filter(|(_, record)| record.can_sign())
        .map(|(label, record)| (label.clone(), record.fingerprint.clone()))
        .collect()
}

/// Fails with exit code 2 unless `comment` fits a public key line.
pub(crate) fn check_comment(comment: &str) -> Result<()> {
    ensure!(
        !comment.trim().is_empty()
            && comment.len() <= MAX_COMMENT
            && !comment.chars().any(char::is_control),
        Exit::input(format!(
            "invalid key comment {comment:?}: use up to {MAX_COMMENT} printable characters"
        ))
    );
    Ok(())
}

/// Like `check_hosts`, but no hosts is fine.
fn check_hosts_or_none(hosts: &[String]) -> Result<()> {
    if hosts.is_empty() {
        Ok(())
    } else {
        check_hosts(hosts)
    }
}

/// The kind of SSH key `key new` creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyKind {
    /// Ed25519 (recommended)
    Ed25519,
    /// RSA, for servers that do not accept Ed25519
    Rsa,
}

/// RSA size when none is given.
pub const DEFAULT_RSA_BITS: usize = 4096;

/// A new key pair, generated in memory. It is never written to disk.
pub fn generate(kind: KeyKind, bits: Option<usize>) -> Result<PrivateKey> {
    use ssh_key::{
        private::{KeypairData, RsaKeypair},
        rand_core::OsRng,
    };
    let key = match kind {
        KeyKind::Ed25519 => {
            ensure!(
                bits.is_none(),
                Exit::input("--bits applies only to RSA keys")
            );
            PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
                .map_err(|_| anyhow!("could not generate an Ed25519 key"))?
        }
        KeyKind::Rsa => {
            let bits = bits.unwrap_or(DEFAULT_RSA_BITS);
            ensure!(
                (2048..=8192).contains(&bits) && bits.is_multiple_of(8),
                Exit::input("RSA keys need --bits between 2048 and 8192, a multiple of 8")
            );
            let pair = RsaKeypair::random(&mut OsRng, bits)
                .map_err(|_| anyhow!("could not generate an RSA key"))?;
            PrivateKey::new(KeypairData::from(pair), "")
                .map_err(|_| anyhow!("could not generate an RSA key"))?
        }
    };
    validate_keypair(&key)?;
    public_metadata(key.public_key())?;
    Ok(key)
}

/// The OpenSSH public key line of a private key, with `comment`.
pub fn public_line(key: &PrivateKey, comment: Option<&str>) -> Result<String> {
    let (public, _) = public_metadata(key.public_key())?;
    Ok(match comment {
        Some(comment) => format!("{public} {comment}"),
        None => public,
    })
}

/// The SHA256 fingerprint of a private key's public half.
pub fn fingerprint(key: &PrivateKey) -> Result<String> {
    Ok(public_metadata(key.public_key())?.1)
}

/// What a private key file holds, without its passphrase: the fingerprint,
/// "ED25519" or "RSA 3072", and whether it is passphrase-protected.
pub fn peek_key(bytes: &[u8]) -> Result<(String, String, bool)> {
    let key = parse_private(bytes)?;
    let (_, fingerprint) = public_metadata(key.public_key())?;
    let kind = match key.public_key().key_data().rsa() {
        Some(_) => format!("RSA {}", key_bits(key.public_key())),
        None => "ED25519".into(),
    };
    Ok((fingerprint, kind, key.is_encrypted()))
}

/// A label from a name such as a key file or host alias: id_ed25519 for
/// ~/.ssh/id_ed25519. None if nothing usable is left.
pub(crate) fn suggest_label(source: &str) -> Option<String> {
    let label: String = source
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_start_matches(['-', '_', '.']);
    let label = &label[..label.len().min(64)];
    (!label.is_empty() && valid_label(label)).then(|| label.to_owned())
}

/// `base` (a valid label), or base-2, base-3… if a key or `taken` has it.
pub(crate) fn free_label(vault: &Vault, base: &str, taken: &[String]) -> String {
    let used = |label: &str| vault.has_label(label) || taken.iter().any(|t| t == label);
    if !used(base) {
        return base.to_owned();
    }
    (2..)
        .map(|n| {
            let suffix = format!("-{n}");
            format!("{}{suffix}", &base[..base.len().min(64 - suffix.len())])
        })
        .find(|label| !used(label))
        .expect("a free label")
}

/// Fails with exit code 2 unless `label` is a valid key or GPG label.
pub(crate) fn check_label(label: &str, kind: &str) -> Result<()> {
    ensure!(
        valid_label(label),
        Exit::input(format!(
            "invalid {kind} label {label:?}: use up to 64 letters, digits, '-', '_' or '.', \
             starting with a letter or digit"
        ))
    );
    Ok(())
}

/// What `key list`, `key show` and `--json` report about an SSH key. No
/// secret, provider reference or fnox secret name.
#[derive(Clone, Debug, Serialize)]
pub struct KeyInfo {
    pub label: String,
    /// OpenSSH algorithm name: ssh-ed25519 or ssh-rsa.
    pub algorithm: String,
    pub bits: usize,
    pub fingerprint: String,
    pub hosts: Vec<String>,
    /// age (encrypted in the vault), fnox (external secret) or legacy.
    pub storage: &'static str,
    /// The OpenSSH public key line, without a comment.
    pub public_key: String,
    /// The key's comment (keys made by `key new`), or null.
    pub comment: Option<String>,
    /// During `key rotate`: the label of the key this one replaces, or null.
    pub replaces: Option<String>,
}

impl KeyInfo {
    /// The public key line with its comment, as authorized_keys takes it.
    pub fn public_line(&self) -> String {
        match &self.comment {
            Some(comment) => format!("{} {comment}", self.public_key),
            None => self.public_key.clone(),
        }
    }

    /// "ED25519 SHA256:…", for one-line summaries.
    pub fn summary(&self) -> String {
        format!("{} {}", self.type_text(), self.fingerprint)
    }

    pub fn storage_text(&self) -> &'static str {
        match self.storage {
            "age" => "encrypted in Git (age)",
            "fnox" => "external (fnox)",
            _ => "legacy (needs key import --replace)",
        }
    }

    pub fn type_text(&self) -> String {
        match self.algorithm.as_str() {
            "ssh-ed25519" => "ED25519".into(),
            "ssh-rsa" => format!("RSA {}", self.bits),
            other => other.to_owned(),
        }
    }
}

pub(crate) fn validate_secret_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_REFERENCE && !name.chars().any(char::is_control),
        "invalid fnox secret name"
    );
    Ok(())
}

pub(crate) fn resolve_fnox_secret(secret: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    validate_secret_name(secret)?;
    // Only the name travels in the vault. Config (including imports/plugins),
    // profile selection and provider credentials are local to this client.
    let config = match env::var_os("KEYWARD_FNOX_CONFIG") {
        Some(path) => PathBuf::from(path),
        None => env::var_os("XDG_CONFIG_HOME")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .unwrap_or(crate::home()?.join(".config"))
            .join("keyward/fnox.toml"),
    };
    ensure!(
        config.is_absolute() && config.is_file(),
        "external keys need a local fnox config: set KEYWARD_FNOX_CONFIG to an absolute file or create ~/.config/keyward/fnox.toml"
    );
    let mut cmd = Command::new(env::var_os("KEYWARD_FNOX_BIN").unwrap_or_else(|| "fnox".into()));
    if let Some(identity) = crate::settings::load()?.age_key_file {
        cmd.env("FNOX_AGE_KEY_FILE", identity);
    }
    if crate::ui::no_input() || !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        cmd.arg("--non-interactive")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
    }
    cmd.current_dir(config.parent().context("invalid fnox config path")?)
        .args(["--no-daemon", "--no-color", "--config"])
        .arg(&config)
        .args(["get", "--if-missing", "error", "--", secret]);
    let mut data = Fnox::run(&mut cmd, None, max + 1)
        .context("fnox key lookup failed; check the local config, profile and provider login")?;
    if data.last() == Some(&b'\n') {
        data.pop(); // fnox get appends a newline.
    }
    ensure!(data.len() <= max, "fnox secret too large");
    Ok(data)
}

fn resolve_fnox_key(secret: &str) -> Result<PrivateKey> {
    let key = parse_private(&resolve_fnox_secret(secret, MAX_KEY)?)?;
    ensure!(
        !key.is_encrypted(),
        "fnox secret must contain a private key without an SSH passphrase"
    );
    Ok(key)
}

impl Key {
    fn info(&self, label: &str) -> KeyInfo {
        // Validated on load: the public key parses and is Ed25519 or RSA.
        let public = PublicKey::from_openssh(&self.public).ok();
        KeyInfo {
            label: label.to_owned(),
            algorithm: public
                .as_ref()
                .map_or_else(String::new, |k| k.algorithm().as_str().to_owned()),
            bits: public.as_ref().map_or(0, key_bits),
            fingerprint: self.fingerprint.clone(),
            hosts: self.hosts.clone(),
            storage: match self.source {
                Source::Age { .. } => "age",
                Source::Fnox { .. } => "fnox",
                Source::Provider { .. } => "legacy",
            },
            public_key: self.public.clone(),
            comment: self.comment.clone(),
            replaces: self.replaces.as_ref().map(|r| r.label.clone()),
        }
    }

    /// The public key line with its comment, for the agent's identity list.
    fn public_line(&self) -> String {
        match &self.comment {
            Some(comment) => format!("{} {comment}", self.public),
            None => self.public.clone(),
        }
    }

    fn from_material(key: &PrivateKey, source: Source) -> Result<Self> {
        let (public, fingerprint) = public_metadata(key.public_key())?;
        Ok(Self {
            public,
            fingerprint,
            hosts: Vec::new(),
            source,
            comment: None,
            replaces: None,
        })
    }

    fn validate(&self, vault: &Vault) -> Result<()> {
        let public = PublicKey::from_openssh(&self.public)
            .map_err(|_| anyhow!("invalid public key in vault"))?;
        let (canonical, fingerprint) = public_metadata(&public)?;
        ensure!(
            self.public == canonical && self.fingerprint == fingerprint,
            "invalid SSH public key metadata"
        );
        let mut seen = BTreeSet::new();
        for host in &self.hosts {
            ensure!(
                valid_host(host) && seen.insert(host.to_ascii_lowercase()),
                "invalid or duplicate SSH host association"
            );
        }
        ensure!(
            self.comment
                .as_deref()
                .is_none_or(|c| check_comment(c).is_ok())
                && self.replaces.as_ref().is_none_or(|r| {
                    valid_label(&r.label)
                        && r.fingerprint.starts_with("SHA256:")
                        && r.fingerprint != self.fingerprint
                }),
            "invalid SSH key comment or rotation"
        );
        match &self.source {
            Source::Age { pem } => {
                let key = parse_private(pem.as_str().as_bytes())?;
                ensure!(
                    !key.is_encrypted(),
                    "vault SSH key is unexpectedly passphrase-protected"
                );
                self.check_material(&key)?;
            }
            Source::Fnox { secret } => validate_secret_name(secret)?,
            Source::Provider {
                provider,
                reference,
            } => ensure!(
                valid_label(provider)
                    && vault.legacy_providers.contains_key(provider)
                    && valid_reference(reference),
                "invalid legacy key reference"
            ),
        }
        Ok(())
    }

    fn check_material(&self, key: &PrivateKey) -> Result<()> {
        let (public, fingerprint) = public_metadata(key.public_key())?;
        ensure!(
            self.public == public && self.fingerprint == fingerprint,
            "SSH private key does not match its pinned public key"
        );
        Ok(())
    }

    fn material(&self) -> Result<Identity> {
        let key = match &self.source {
            Source::Age { pem } => parse_private(pem.as_str().as_bytes())?,
            Source::Fnox { secret } => resolve_fnox_key(secret)?,
            Source::Provider { .. } => {
                bail!(
                    "legacy provider key; move it with \
                     `kw key import LABEL --fnox-secret NAME --replace`"
                )
            }
        };
        ensure!(
            !key.is_encrypted(),
            "provider SSH key is passphrase-protected"
        );
        self.check_material(&key)?;
        Ok(Identity {
            pem: normalized_pem(key)?,
            public: self.public_line(),
            fingerprint: self.fingerprint.clone(),
            hosts: self.hosts.clone(),
        })
    }
}

fn public_metadata(key: &PublicKey) -> Result<(String, String)> {
    ensure!(
        acceptable_algorithm(key.algorithm()),
        "only Ed25519 and RSA SSH keys are supported"
    );
    if key.key_data().rsa().is_some() {
        ensure!(
            (2048..=8192).contains(&key_bits(key)),
            "RSA SSH keys must have a 2048–8192 bit modulus"
        );
    }
    let mut key = key.clone();
    key.set_comment("");
    let public = key
        .to_openssh()
        .map_err(|_| anyhow!("could not encode SSH public key"))?;
    Ok((public, key.fingerprint(HashAlg::Sha256).to_string()))
}

/// RSA modulus size; 256 for Ed25519.
fn key_bits(key: &PublicKey) -> usize {
    match key.key_data().rsa() {
        Some(rsa) => {
            let modulus = rsa.n.as_positive_bytes().unwrap_or_default();
            modulus.first().map_or(0, |first| {
                modulus.len() * 8 - first.leading_zeros() as usize
            })
        }
        None => 256,
    }
}

fn parse_private(bytes: &[u8]) -> Result<PrivateKey> {
    ensure!(bytes.len() <= MAX_KEY, "SSH key is too large");
    let key = PrivateKey::from_openssh(bytes)
        .map_err(|_| anyhow!("expected an OpenSSH private key (Ed25519 or RSA)"))?;
    public_metadata(key.public_key())?;
    validate_keypair(&key)?;
    Ok(key)
}

fn validate_keypair(key: &PrivateKey) -> Result<()> {
    let Some(key) = key.key_data().rsa() else {
        return Ok(());
    };
    let component = |value: &ssh_key::Mpint| -> Result<rsa::BigUint> {
        let bytes = value
            .as_positive_bytes()
            .context("invalid RSA SSH key component")?;
        ensure!(bytes.len() <= 1024, "invalid RSA SSH key component");
        Ok(rsa::BigUint::from_bytes_be(bytes))
    };
    // ssh-key 0.6.7 only checks the RSA public record and its rsa conversion
    // duplicates p in place of q, so reconstruct and validate independently.
    let material = rsa::RsaPrivateKey::from_components(
        component(&key.public.n)?,
        component(&key.public.e)?,
        component(&key.private.d)?,
        vec![component(&key.private.p)?, component(&key.private.q)?],
    )
    .map_err(|_| anyhow!("invalid RSA SSH private key"))?;
    let expected = Zeroizing::new(component(&key.private.iqmp)?);
    ensure!(
        material.crt_coefficient().map(Zeroizing::new).as_deref() == Some(&*expected),
        "invalid RSA SSH private key CRT coefficient"
    );
    Ok(())
}

fn normalized_pem(mut key: PrivateKey) -> Result<Zeroizing<String>> {
    key.set_comment("");
    key.to_openssh(LineEnding::LF)
        .map_err(|_| anyhow!("could not encode SSH private key"))
}

/// SSH configuration and keys, plus the primary fingerprint pinned for each
/// OpenPGP signing label. GPG secrets stay unresolved until first use.
pub fn unlock_material(p: &Paths) -> Result<(String, Vec<Identity>, BTreeMap<String, String>)> {
    let Vault {
        config, keys, gpg, ..
    } = load(p)?;
    forget();
    let keys = keys
        .into_iter()
        .map(|(name, key)| {
            key.material()
                .with_context(|| format!("could not unlock key {name}"))
        })
        .collect::<Result<_>>()?;
    Ok((config, keys, signing_pins(&gpg)))
}

/// Writes an encrypted, validated copy of the working vault; `-` is stdout.
pub fn export(p: &Paths, file: &Path) -> Result<()> {
    let (bytes, _) = snapshot_file(&working(p)?)?;
    if file == Path::new("-") {
        io::stdout().lock().write_all(&bytes)?;
        Ok(())
    } else {
        atomic_write(file, &bytes, false).map_err(|e| {
            if e.to_string() == "vault destination already exists" {
                Exit::input(format!(
                    "{} already exists; choose a new file",
                    file.display()
                ))
                .into()
            } else {
                e
            }
        })
    }
}

/// Validates an encrypted vault file (`-` is stdin) with this machine's
/// identity, then installs it as the working vault. `confirm` runs before an
/// existing working vault is replaced.
pub fn import(p: &Paths, file: &Path, confirm: impl FnOnce() -> Result<()>) -> Result<()> {
    let bytes = if file == Path::new("-") {
        let bytes = bounded_read(io::stdin().lock(), MAX_VAULT, "encrypted vault")?;
        open_snapshot(&bytes)?;
        bytes
    } else {
        if fs::symlink_metadata(file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            bail!(Exit::not_found(format!(
                "{} does not exist",
                file.display()
            )));
        }
        snapshot_file(file)?.0
    };
    if exists(p) {
        confirm()?;
    }
    let _lock = p.lock_repo()?;
    ensure_repo_directory(p, true)?;
    atomic_write(&p.repo.join(FILE), &bytes, true)
}

/// The SSH keys in the vault.
pub fn keys(p: &Paths) -> Result<Vec<KeyInfo>> {
    Ok(load(p)?.keys())
}

/// Reads a private key file, or stdin for `-`.
pub fn read_key_file(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if file == Path::new("-") {
        return bounded_read(io::stdin().lock(), MAX_KEY, "SSH key from stdin");
    }
    if fs::symlink_metadata(file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        bail!(Exit::not_found(format!(
            "{} does not exist",
            file.display()
        )));
    }
    read_regular(file, MAX_KEY, "SSH key file", true)
}

/// Decodes an OpenSSH private key. A protected key uses `given`, else asks
/// `passphrase`; `given` for an unprotected key is an error.
pub fn decode_private(
    bytes: &[u8],
    given: Option<Zeroizing<String>>,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<PrivateKey> {
    let key = parse_private(bytes).map_err(|e| Exit::input(format!("{e:#}")))?;
    if !key.is_encrypted() {
        ensure!(
            given.is_none(),
            Exit::input("SSH key does not require a passphrase")
        );
        return Ok(key);
    }
    ensure!(
        matches!(
            key.kdf(),
            Kdf::Bcrypt {
                rounds: 1..=1024,
                ..
            }
        ),
        "SSH key uses an unsupported passphrase work factor"
    );
    let passphrase = match given {
        Some(given) => given,
        None => passphrase()?,
    };
    let key = key.decrypt(passphrase.as_bytes()).map_err(|_| {
        Exit::input("could not decrypt SSH key (wrong passphrase or unsupported format)")
    })?;
    validate_keypair(&key)?;
    Ok(key)
}

/// Resolves a private key from a named secret in the local fnox config.
pub fn fnox_key(secret: &str) -> Result<PrivateKey> {
    validate_secret_name(secret).map_err(|e| Exit::input(e.to_string()))?;
    resolve_fnox_key(secret)
}

/// Where a key's private half lives.
pub enum Storage {
    /// Encrypted inside the vault.
    Age,
    /// In the named secret of each machine's local fnox config.
    Fnox(String),
}

impl Storage {
    fn source(self, key: &PrivateKey) -> Result<Source> {
        Ok(match self {
            Self::Age => Source::Age {
                pem: Secret(normalized_pem(key.clone())?),
            },
            Self::Fnox(secret) => Source::Fnox { secret },
        })
    }
}

/// Adds a new key under `label`. An unlocked agent gets it from here, also
/// when it is kept in fnox.
pub fn add_key(
    p: &Paths,
    label: &str,
    key: &PrivateKey,
    storage: Storage,
) -> Result<(KeyInfo, Refreshed)> {
    check_label(label, "key")?;
    change_providing(p, &[key], |vault| {
        vault.insert_key(label, key, storage, None, &[])
    })
}

/// Moves an existing key to different storage. The key must match the one
/// pinned for the label; label and host links stay. `confirm` sees the key
/// before anything changes.
pub fn replace_key(
    p: &Paths,
    name: &str,
    key: &PrivateKey,
    storage: Storage,
    confirm: impl FnOnce(&KeyInfo) -> Result<()>,
) -> Result<(KeyInfo, Refreshed)> {
    let source = storage.source(key)?;
    change_providing(p, &[key], |vault| {
        let label = vault.key_label(name)?;
        let record = vault.keys.get_mut(&label).expect("label exists");
        record.check_material(key)?;
        confirm(&record.info(&label))?;
        record.source = source;
        Ok(record.info(&label))
    })
}

/// Removes a key (by label or fingerprint) after `confirm` accepts it.
pub fn remove_key(
    p: &Paths,
    name: &str,
    confirm: impl FnOnce(&KeyInfo) -> Result<()>,
) -> Result<(KeyInfo, Refreshed)> {
    change(p, |vault| {
        let label = vault.key_label(name)?;
        confirm(&vault.keys[&label].info(&label))?;
        vault.delete_key(&label)
    })
}

/// Fails with exit code 2 unless every host is a literal SSH alias.
pub fn check_hosts(hosts: &[String]) -> Result<()> {
    if let Some(host) = hosts.iter().find(|host| !valid_host(host)) {
        bail!(Exit::input(format!(
            "{host:?} is not a literal SSH host alias (letters, digits, '-', '_' and '.'; \
             no patterns or options)"
        )));
    }
    ensure!(
        !hosts.is_empty(),
        Exit::input("name at least one host alias")
    );
    Ok(())
}

/// Links (or unlinks) a key, by label or fingerprint, to literal host
/// aliases; linking needs aliases the configuration defines (exit 5).
pub fn link_hosts(
    p: &Paths,
    name: &str,
    hosts: &[String],
    link: bool,
) -> Result<(KeyInfo, Refreshed)> {
    check_hosts(hosts)?;
    change(p, |vault| vault.link(name, hosts, link))
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    fn example(recipient: x25519::Recipient) -> Snapshot {
        Snapshot {
            vault: Vault {
                version: SSH_VERSION,
                recipient: recipient.to_string(),
                config: "Host demo\n  HostName example.test\n".into(),
                legacy_providers: BTreeMap::new(),
                keys: BTreeMap::new(),
                gpg: BTreeMap::new(),
            },
            recipient,
        }
    }

    fn fake_envelope(payload: &[u8], recipients: &[x25519::Recipient]) -> Envelope {
        let enc = age::Encryptor::with_recipients(
            recipients
                .iter()
                .map(|recipient| recipient as &dyn age::Recipient),
        )
        .unwrap();
        let mut bytes = Vec::new();
        let mut writer = enc.wrap_output(&mut bytes).unwrap();
        writer.write_all(payload).unwrap();
        writer.finish().unwrap();
        Envelope {
            default_provider: Some("age".into()),
            providers: AgeProviders {
                age: AgeProvider {
                    kind: "age".into(),
                    recipients: [recipients[0].to_string()],
                },
            },
            secrets: AgeSecrets {
                record: AgeSecret {
                    provider: "age".into(),
                    value: STANDARD.encode(bytes),
                    env: Some(false),
                },
            },
        }
    }

    #[test]
    fn strict_outer_allowlist_and_single_recipient() {
        let first = x25519::Identity::generate().to_public();
        let second = x25519::Identity::generate().to_public();
        let envelope = fake_envelope(b"test", std::slice::from_ref(&first));
        let text = toml::to_string(&envelope).unwrap();
        assert!(parse_envelope(text.as_bytes(), false).is_ok());
        assert!(
            open_snapshot_with_identity(
                format!("imports = [\"/untrusted\"]\n{text}").as_bytes(),
                || panic!("an unsafe config must be rejected before calling fnox")
            )
            .is_err()
        );
        assert!(
            parse_envelope(
                text.replace("env = false", "as_file = true").as_bytes(),
                false
            )
            .is_err()
        );
        assert!(parse_envelope(text.replace("env = false", "").as_bytes(), false).is_err());
        assert!(
            parse_envelope(format!("{text}\n# fixture plaintext\n").as_bytes(), false).is_err()
        );
        let text = toml::to_string(&fake_envelope(b"test", &[first, second])).unwrap();
        assert!(parse_envelope(text.as_bytes(), false).is_err());
    }

    #[test]
    fn reads_exactly_one_record_under_the_current_or_former_name() {
        let recipient = x25519::Identity::generate().to_public();
        let current = toml::to_string(&fake_envelope(b"test", &[recipient])).unwrap();
        let header = "[secrets.KEYWARD_VAULT]";
        assert_eq!(current.matches(header).count(), 1, "{current}");
        // sshp, keyward's former name, saved the same record as SSHP_VAULT.
        let former = current.replace(header, "[secrets.SSHP_VAULT]");
        let (envelope, _) = parse_envelope(former.as_bytes(), false).unwrap();
        let resealed = toml::to_string(&envelope).unwrap();
        assert!(resealed.contains(header) && !resealed.contains("SSHP_VAULT"));
        // Both names, another name, or none: not a vault.
        let section = &current[current.find(header).unwrap()..];
        let both = format!(
            "{current}\n{}",
            section.replace("KEYWARD_VAULT", "SSHP_VAULT")
        );
        for invalid in [
            both,
            current.replace("KEYWARD_VAULT", "OTHER_VAULT"),
            current.replace("KEYWARD_VAULT", "keyward_vault"),
            current[..current.find(header).unwrap()].to_owned(),
        ] {
            assert!(
                parse_envelope(invalid.as_bytes(), false).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn strict_encrypted_schema_and_literal_host_associations() {
        let snap = example(x25519::Identity::generate().to_public());
        let text = serde_json::to_string(&snap.vault).unwrap();
        assert!(
            serde_json::from_str::<Vault>(
                &text.replace("\"keys\":", "\"fnox_config\":\"/untrusted\",\"keys\":")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Source>(
                r#"{"type":"fnox","secret":"KEY","config":"/untrusted"}"#
            )
            .is_err()
        );
        assert!(valid_host("test-alias_1.example"));
        for invalid in [
            "-option",
            "a*",
            "!test",
            "test other",
            "a,b",
            "one\nHost evil",
        ] {
            assert!(!valid_host(invalid));
        }
    }

    #[test]
    fn fnox_roundtrip_and_recipient_binding() {
        if !Command::new(env::var_os("KEYWARD_FNOX_BIN").unwrap_or_else(|| "fnox".into()))
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            eprintln!("skipping roundtrip: fnox is not installed");
            return;
        }
        let identity = x25519::Identity::generate();
        let path = NamedTempFile::new().unwrap();
        fs::write(path.path(), identity.to_string().expose_secret()).unwrap();
        let snapshot = example(identity.to_public());
        let text = seal(&snapshot).unwrap();
        assert!(!text.contains(&snapshot.vault.config));
        let restored =
            open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into())).unwrap();
        assert_eq!(restored.vault.config, snapshot.vault.config);
        // A vault sealed by sshp opens as it is, without re-encryption.
        assert!(text.contains("[secrets.KEYWARD_VAULT]") && !text.contains("SSHP_VAULT"));
        let former = text.replace("[secrets.KEYWARD_VAULT]", "[secrets.SSHP_VAULT]");
        let restored =
            open_snapshot_with_identity(former.as_bytes(), || Ok(path.path().into())).unwrap();
        assert_eq!(restored.vault.config, snapshot.vault.config);

        let false_claim = example(x25519::Identity::generate().to_public());
        let data = serde_json::to_vec(&false_claim.vault).unwrap();
        let text = toml::to_string(&fake_envelope(&data, &[identity.to_public()])).unwrap();
        let result = open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into()));
        assert_eq!(
            result.err().unwrap().to_string(),
            "declared age recipient does not match the encrypted vault record"
        );

        // Both claims agree, but neither is the local recipient. Simply
        // decrypting the record successfully must not authorize future writes.
        let mut envelope = fake_envelope(&data, &[identity.to_public()]);
        envelope.providers.age.recipients = [false_claim.recipient.to_string()];
        let forged = toml::to_string(&envelope).unwrap();
        assert!(open_snapshot_with_identity(forged.as_bytes(), || Ok(path.path().into())).is_err());
    }

    #[test]
    fn a_rotation_retires_only_the_key_it_replaces() {
        use ssh_key::rand_core::OsRng;
        let random = || PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let mut snapshot = example(x25519::Identity::generate().to_public());
        let v = &mut snapshot.vault;
        v.config.push_str("Host other\n");
        let (old, new, unrelated) = (random(), random(), random());
        v.insert_key("web", &old, Storage::Age, None, &["demo".into()])
            .unwrap();
        assert!(
            v.insert_key("x", &random(), Storage::Age, None, &["nowhere".into()])
                .is_err(),
            "links need a Host line"
        );
        let (_, started) = v.start_rotation("web", "web.new", &new, None).unwrap();
        assert_eq!(started.replaces.as_deref(), Some("web"));
        assert_eq!(started.hosts, ["demo"]);
        assert!(v.start_rotation("web", "web.2", &random(), None).is_err());
        assert!(
            v.start_rotation("web.new", "web.3", &random(), None)
                .is_err()
        );
        // A link the old key gains meanwhile follows the rotation.
        v.link("web", &["other".into()], true).unwrap();
        let (removed, key) = v.finish_rotation("web").unwrap();
        assert_eq!(removed.unwrap().fingerprint, fingerprint(&old).unwrap());
        assert_eq!(key.label, "web");
        assert_eq!(key.fingerprint, fingerprint(&new).unwrap());
        assert_eq!(key.hosts, ["demo", "other"]);
        assert!(v.replacement_of("web").is_none() && !v.has_label("web.new"));
        // Another key under the old label is never retired in its place.
        v.start_rotation("web", "web.new", &random(), None).unwrap();
        v.delete_key("web").unwrap();
        v.insert_key("web", &unrelated, Storage::Age, None, &[])
            .unwrap();
        assert!(v.finish_rotation("web").is_err());
        assert!(v.has_label("web") && v.has_label("web.new"));
        // A record naming itself is no vault.
        v.version = KEY_META_VERSION;
        v.validate().unwrap();
        v.keys.get_mut("web").unwrap().replaces = Some(Replaced {
            label: "web".into(),
            fingerprint: fingerprint(&old).unwrap(),
        });
        assert!(v.validate().is_err());
    }

    #[test]
    fn atomic_publish_never_clobbers_export_targets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.toml");
        atomic_write(&path, b"old", false).unwrap();
        assert!(atomic_write(&path, b"new", false).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        atomic_write(&path, b"new", true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
