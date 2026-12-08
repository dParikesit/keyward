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

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};
use ssh_key::{Algorithm, HashAlg, Kdf, LineEnding, PrivateKey, PublicKey};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{
    Identity, Paths,
    age_key::{self, Recipient},
    agent::Refreshed,
    error::Exit,
    ui::Waiting,
};

const FILE: &str = "vault.toml";
// The schema version of the encrypted record:
//  1  keys that reference legacy provider settings (read-only, inert)
//  2  SSH configuration and keys, stored with age or as fnox secret names
//  3  OpenPGP keys (with SSH ones)
//  4  the save counter and sync keys, SSH key comments and rotations in
//     progress, the ★ subkey and the revocation certificate of OpenPGP keys
// This version reads 1 to 4 as they are, without re-encrypting anything,
// and every save writes 4: keyward 0.2.0 refuses such a vault (its schema
// rejects the new fields) instead of dropping them. A vault from a newer
// keyward asks for an upgrade.
const VERSION: u32 = 4;
const GPG_VERSION: u32 = 3;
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
    /// Monotonic counter, incremented on every save. Vaults saved before it
    /// existed read as 0. Sync uses it to refuse rollbacks.
    #[serde(default)]
    revision: u64,
    /// 32 random bytes (base64), the same in every version of this vault.
    /// Anyone can encrypt to the public recipient; only a holder of the age
    /// key can read this, so sync accepts a remote version only with the key
    /// it has seen before. Absent in vaults saved before it existed; the
    /// next save adds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sync_key: Option<Secret>,
    /// The sync key before the last rekey, which chose a new one: machines
    /// that knew it follow the rekey. Only holders of the new age key can
    /// read it here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_sync_key: Option<Secret>,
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
    recipient: Recipient,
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

fn parse_envelope(bytes: &[u8], from_fnox_set: bool) -> Result<(Envelope, Recipient)> {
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
    let recipient: Recipient = envelope.providers.age.recipients[0]
        .parse()
        .map_err(|_| anyhow!("vault must use one native age recipient"))?;
    ensure!(
        envelope.providers.age.recipients[0] == recipient.to_string(),
        "vault must use a canonical age recipient"
    );
    let ciphertext = STANDARD
        .decode(&record.value)
        .map_err(|_| anyhow!("vault record is not valid base64"))?;
    ensure!(
        header_stanza(&ciphertext)? == recipient.stanza(),
        "the vault's age header does not match its declared recipient"
    );
    Ok((envelope, recipient))
}

/// The tag of the one recipient stanza in a vault's age header: X25519
/// (classic) or mlkem768x25519 (post-quantum). Besides the grease stanzas
/// age adds, nothing else is allowed: no second recipient, no mix of the
/// two, no other backend (scrypt, SSH, plugins).
fn header_stanza(ciphertext: &[u8]) -> Result<&'static str> {
    // Only inspect stanza tags. fnox authenticates the complete age header
    // and payload. A post-quantum header (its stanza carries a 1120-byte
    // ML-KEM ciphertext) is under 2 KB, well inside the window.
    let mut lines = ciphertext[..ciphertext.len().min(4096)].split(|byte| *byte == b'\n');
    ensure!(
        lines.next() == Some(b"age-encryption.org/v1"),
        "invalid vault age header"
    );
    let mut native = None;
    for line in lines {
        if line.starts_with(b"--- ") {
            return native.context("vault must use one native age recipient");
        }
        if let Some(stanza) = line.strip_prefix(b"-> ") {
            let tag = stanza
                .split(|byte| *byte == b' ')
                .next()
                .unwrap_or_default();
            let kind = if tag == age_key::CLASSIC_STANZA.as_bytes() {
                age_key::CLASSIC_STANZA
            } else if tag == age_key::PQ_STANZA.as_bytes() {
                age_key::PQ_STANZA
            } else if tag.ends_with(b"-grease") {
                continue;
            } else {
                bail!("vault must use one native age recipient");
            };
            ensure!(
                native.replace(kind).is_none(),
                "vault must use one native age recipient"
            );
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
    let mut opened = open_with_identity(&[bytes], identity_path)?;
    Ok(opened.pop().expect("one vault per ciphertext"))
}

/// Decrypts several encrypted vaults with one fnox run, so a protected
/// identity asks for its passphrase once. Each must be a valid vault.
fn open_with_identity(
    files: &[&[u8]],
    identity_path: impl FnOnce() -> Result<PathBuf>,
) -> Result<Vec<Snapshot>> {
    let envelopes = files
        .iter()
        .map(|bytes| parse_envelope(bytes, false))
        .collect::<Result<Vec<_>>>()?;
    // Before asking for a passphrase: this fnox must read every one.
    for (_, recipient) in &envelopes {
        require_fnox(recipient)?;
    }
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
    // Inside the editor, fnox cannot prompt on the terminal: the editor asks
    // for a protected identity's passphrase and fnox gets the identity.
    let unlocked = match crate::ui::prompter() {
        Some(prompter) if crate::age_key::is_protected(&identity)? => {
            Some(prompter.age_identity(&identity)?)
        }
        _ => None,
    };
    let vaults = Fnox::new()?.open_vaults(
        &envelopes,
        &identity,
        unlocked.as_ref().map(|key| key.as_str()),
    )?;
    envelopes
        .into_iter()
        .zip(vaults)
        .map(|((_, recipient), vault)| {
            ensure!(
                vault.recipient == recipient.to_string(),
                "declared age recipient does not match the encrypted vault record"
            );
            vault.validate()?;
            Ok(Snapshot { recipient, vault })
        })
        .collect()
}

/// Decrypts and validates encrypted vaults (the contents of vault.toml
/// files) with this machine's identity, in one fnox run.
pub(crate) fn open_all(files: &[&[u8]]) -> Result<Vec<Vault>> {
    if let [bytes] = files {
        return Ok(vec![open_snapshot(bytes)?.vault]);
    }
    Ok(open_with_identity(files, crate::settings::identity_path)?
        .into_iter()
        .map(|snapshot| snapshot.vault)
        .collect())
}

/// Keeps `vault`, the plaintext of `bytes`, for a following read of the
/// same ciphertext in this process (see `OPENED`).
pub(crate) fn remember(bytes: &[u8], vault: &Vault) {
    *OPENED.lock().unwrap() = Some((digest(bytes), vault.clone()));
}

fn snapshot_file(path: &Path) -> Result<(Zeroizing<Vec<u8>>, Snapshot)> {
    let bytes = read_regular(path, MAX_VAULT, "vault file", false)?;
    let snapshot = open_snapshot(&bytes)?;
    Ok((bytes, snapshot))
}

/// The encrypted record is padded to a multiple of this size, so the size of
/// the ciphertext reveals only the step, not how many hosts or keys it holds.
pub(crate) const PAD_STEP: usize = 64 * 1024;

/// The vault's JSON record, padded with spaces before its closing brace to
/// the next multiple of `PAD_STEP`. JSON ignores the whitespace; fnox trims
/// only leading and trailing whitespace from a secret, so it stays inside.
fn padded_record(vault: &Vault) -> Result<Zeroizing<Vec<u8>>> {
    let json = Zeroizing::new(
        serde_json::to_vec(vault).map_err(|_| anyhow!("could not encode vault record"))?,
    );
    ensure!(json.len() <= MAX_RECORD, "vault record is too large");
    ensure!(json.last() == Some(&b'}'), "could not encode vault record");
    let size = json.len().div_ceil(PAD_STEP) * PAD_STEP;
    let mut record = Zeroizing::new(Vec::with_capacity(size));
    record.extend_from_slice(&json[..json.len() - 1]);
    record.resize(size - 1, b' ');
    record.push(b'}');
    Ok(record)
}

fn seal(snapshot: &Snapshot) -> Result<String> {
    snapshot.vault.validate()?;
    ensure!(
        snapshot.vault.recipient == snapshot.recipient.to_string(),
        "invalid vault recipient"
    );
    require_fnox(&snapshot.recipient)?;
    let record = padded_record(&snapshot.vault)?;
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
            .command(&config, None, None)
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

    /// The fnox program kw runs: KEYWARD_FNOX_BIN, else fnox on PATH.
    fn program() -> std::ffi::OsString {
        env::var_os("KEYWARD_FNOX_BIN").unwrap_or_else(|| "fnox".into())
    }

    /// fnox in the isolated directory, with nothing of this environment but
    /// what shims need.
    fn base(&self) -> Command {
        let mut command = Command::new(Self::program());
        command
            .env_clear()
            .current_dir(self.directory.path())
            .env("FNOX_CONFIG_DIR", self.directory.path())
            .env("FNOX_STATE_DIR", self.directory.path())
            .env("FNOX_DATA_DIR", self.directory.path())
            .env("FNOX_PLUGINS_DIR", self.directory.path())
            .env("FNOX_AUDIT", "off")
            .env("FNOX_PROMPT_AUTH", "false")
            .env("RUST_LOG", "off");
        // PATH and HOME support shims such as mise. No fnox configuration,
        // identity contents, vault references or Debug settings are inherited.
        for name in ["PATH", "HOME", "USER", "XDG_DATA_HOME"] {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
        command
    }

    /// fnox on `config`, decrypting with the key file `identity`, or with
    /// `unlocked` (the identity itself, which the editor decrypted after
    /// asking for its passphrase).
    fn command(&self, config: &Path, identity: Option<&Path>, unlocked: Option<&str>) -> Command {
        let mut command = self.base();
        command
            .args(["--no-daemon", "--no-color", "--config"])
            .arg(config)
            .stderr(Stdio::null());
        if let Some(unlocked) = unlocked {
            // Only for this run; fnox needs no prompt.
            command.env("FNOX_AGE_KEY", unlocked);
        } else if let Some(identity) = identity {
            command.env("FNOX_AGE_KEY_FILE", identity);
        }
        // fnox may ask for a protected identity's passphrase on the terminal,
        // unless the user ruled prompts out (--no-input, KEYWARD_NO_INPUT, CI).
        if identity.is_some()
            && unlocked.is_none()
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

    /// Decrypts the records of `envelopes`, in order, in one fnox run.
    fn open_vaults(
        &self,
        envelopes: &[(Envelope, Recipient)],
        identity: &Path,
        unlocked: Option<&str>,
    ) -> Result<Vec<Vault>> {
        // Anyone can encrypt a record to us while naming *their* recipient in
        // both the manifest and its payload. Before trusting that recipient for
        // future writes, prove fnox can decrypt a fresh message addressed to it.
        // Resolve every record together so fnox unlocks the identity only once.
        const CHECK: &str = "keyward recipient check";
        let (first, _) = envelopes.first().context("no vault to open")?;
        let mut secrets = BTreeMap::new();
        let mut names = Vec::new();
        let mut checks = BTreeMap::<String, String>::new();
        for (index, (envelope, recipient)) in envelopes.iter().enumerate() {
            // Always named KEYWARD_VAULT…, also for a vault read as SSHP_VAULT.
            let name = if envelopes.len() == 1 {
                "KEYWARD_VAULT".to_owned()
            } else {
                format!("KEYWARD_VAULT_{index}")
            };
            secrets.insert(
                name.clone(),
                AgeSecret {
                    provider: "age".into(),
                    value: envelope.secrets.record.value.clone(),
                    env: Some(false),
                },
            );
            names.push(name);
            let recipient = recipient.to_string();
            if !checks.contains_key(&recipient) {
                let check = format!("KEYWARD_RECIPIENT_CHECK_{}", checks.len());
                checks.insert(recipient, check);
            }
        }
        for (recipient, name) in &checks {
            let recipient: Recipient = recipient
                .parse()
                .map_err(|_| anyhow!("vault must use one native age recipient"))?;
            let probe = recipient.encrypt(CHECK.as_bytes())?;
            secrets.insert(
                name.clone(),
                AgeSecret {
                    provider: "age".into(),
                    value: STANDARD.encode(probe),
                    env: Some(false),
                },
            );
        }
        #[derive(Serialize)]
        struct Batch<'a> {
            default_provider: &'static str,
            providers: &'a AgeProviders,
            secrets: BTreeMap<String, AgeSecret>,
        }
        let config = toml::to_string(&Batch {
            default_provider: "age",
            providers: &first.providers,
            secrets,
        })?;
        // This private file contains ciphertext only. Leave stdin available to
        // fnox for a terminal prompt; its plaintext stdout is a separate pipe.
        let path = self.directory.path().join(FILE);
        fs::write(&path, config)?;
        let mut command = self.command(&path, Some(identity), unlocked);
        command.args(["export", "--format", "json", "--if-missing", "error"]);
        command.args(&names).args(checks.values());
        let output = Self::run(
            &mut command,
            None,
            // JSON escaping of each serialized record
            envelopes.len() * (2 * MAX_RECORD + 1024) + 4096,
        ).context("could not decrypt the vault and verify its recipient; check the age identity (a protected identity needs a terminal)")?;
        #[derive(Deserialize)]
        struct Export {
            secrets: BTreeMap<String, Secret>,
        }
        let Export { secrets } = serde_json::from_slice(&output)
            .map_err(|_| anyhow!("fnox did not return the requested vault records"))?;
        for name in checks.values() {
            ensure!(
                secrets
                    .get(name)
                    .is_some_and(|check| check.as_str() == CHECK),
                "age identity does not match the vault recipient"
            );
        }
        names
            .iter()
            .map(|name| {
                let record = secrets
                    .get(name)
                    .context("fnox did not return the requested vault records")?
                    .as_str();
                ensure!(record.len() <= MAX_RECORD, "vault record is too large");
                serde_json::from_str(record).map_err(|_| schema_error(record))
            })
            .collect()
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

/// A vault a newer keyward saved: it may hold fields this version would
/// drop, so it is neither read nor saved.
fn newer(version: u32) -> anyhow::Error {
    anyhow!(
        "the vault was saved by a newer keyward (vault schema v{version}; this kw reads up to \
         v{VERSION}): upgrade kw on this machine"
    )
}

/// Why a decrypted record is not a vault this version reads: a newer schema,
/// or not a vault at all. Reads only the version, no other value.
fn schema_error(record: &str) -> anyhow::Error {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    match serde_json::from_str::<Version>(record) {
        Ok(Version { version }) if version > VERSION => newer(version),
        _ => anyhow!("invalid encrypted vault schema"),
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

/// The age recipient an encrypted vault declares (public; not decrypted).
pub(crate) fn declared_recipient(bytes: &[u8]) -> Result<String> {
    Ok(parse_envelope(bytes, false)?.1.to_string())
}

/// The age recipient the working vault declares, without decrypting it.
pub fn working_recipient(p: &Paths) -> Result<String> {
    declared_recipient(&read_regular(
        &working(p)?,
        MAX_VAULT,
        "working vault",
        false,
    )?)
}

/// Parses a native age recipient: post-quantum (age1pq1…) or classic
/// (age1…).
pub fn parse_recipient(recipient: &str) -> Result<Recipient> {
    Ok(recipient.parse().map_err(|_| {
        Exit::input(
            "the vault needs a native public age recipient (age1pq1… or age1…) for --recipient",
        )
    })?)
}

/// The first fnox release that reads and writes post-quantum (age1pq1…)
/// vaults natively; older ones take such a recipient for an age plugin's.
pub(crate) const PQ_FNOX: [u64; 3] = [1, 52, 0];

/// Fails, naming the fix, unless the fnox kw runs handles vaults encrypted
/// to `recipient`: a post-quantum one needs fnox 1.52.0 or newer. A classic
/// one needs nothing more.
pub(crate) fn require_fnox(recipient: &Recipient) -> Result<()> {
    if !recipient.is_post_quantum() {
        return Ok(());
    }
    match fnox_version()? {
        Some(found) if found < PQ_FNOX => {
            let [major, minor, patch] = PQ_FNOX;
            let [a, b, c] = found;
            bail!(Exit::failed(format!(
                "fnox {major}.{minor}.{patch} or newer is required for post-quantum vaults \
                 (age1pq1… keys); found fnox {a}.{b}.{c}. Upgrade fnox on this machine, then \
                 try again"
            )))
        }
        // Newer, or a version this kw cannot read: fnox itself decides.
        _ => Ok(()),
    }
}

/// `require_fnox` for the recipient an encrypted vault declares; nothing
/// when it declares none (opening it reports that).
pub(crate) fn require_fnox_for(bytes: &[u8]) -> Result<()> {
    match parse_envelope(bytes, false) {
        Ok((_, recipient)) => require_fnox(&recipient),
        Err(_) => Ok(()),
    }
}

/// The version of the fnox kw runs. A version new enough (or one kw cannot
/// read) is remembered for the process; an older one is asked again, so
/// the editor sees an upgrade made while it runs.
fn fnox_version() -> Result<Option<[u64; 3]>> {
    static SEEN: Mutex<Option<(std::ffi::OsString, Option<[u64; 3]>)>> = Mutex::new(None);
    let program = Fnox::program();
    if let Some((seen, version)) = &*SEEN.lock().unwrap()
        && *seen == program
    {
        return Ok(*version);
    }
    let isolated = Fnox::new()?;
    let output = isolated
        .base()
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .context("could not start fnox (check PATH or KEYWARD_FNOX_BIN)")?;
    let version = output
        .status
        .success()
        .then(|| parse_fnox_version(&String::from_utf8_lossy(&output.stdout)))
        .flatten();
    if version.is_none_or(|version| version >= PQ_FNOX) {
        *SEEN.lock().unwrap() = Some((program, version));
    }
    Ok(version)
}

/// "fnox 1.52.0" (or "fnox v1.52.0-rc.1 …") as [1, 52, 0]. A pre-release
/// counts as its release: should one predate post-quantum support, fnox
/// fails on the recipient, and `seal` checks what it wrote.
fn parse_fnox_version(text: &str) -> Option<[u64; 3]> {
    let word = text
        .split_whitespace()
        .map(|word| word.strip_prefix('v').unwrap_or(word))
        .find(|word| word.starts_with(|c: char| c.is_ascii_digit()))?;
    let core = word.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|part| part.parse::<u64>().ok());
    Some([
        parts.next()??,
        parts.next()??,
        parts.next().unwrap_or(Some(0))?,
    ])
}

/// Creates an empty vault (v1) for `recipient`; true if it did. An existing
/// vault must use the same recipient.
pub fn init(p: &Paths, recipient: &str) -> Result<bool> {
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
            return Ok(false);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e).context("could not check for an existing vault"),
    }
    let snapshot = Snapshot {
        vault: Vault {
            version: VERSION,
            revision: 1,
            sync_key: Some(new_sync_key()),
            previous_sync_key: None,
            recipient: recipient.to_string(),
            config: String::new(),
            legacy_providers: BTreeMap::new(),
            keys: BTreeMap::new(),
            gpg: BTreeMap::new(),
        },
        recipient,
    };
    let sealed = seal(&snapshot)?;
    atomic_write(&path, sealed.as_bytes(), false)?;
    // This process knows the plaintext: a following edit in the same
    // command (vault init offers host import) needs no passphrase.
    remember(sealed.as_bytes(), &snapshot.vault);
    Ok(true)
}

const SYNC_KEY_BYTES: usize = 32;
/// The largest revision: an exact integer in every JSON reader.
const MAX_REVISION: u64 = (1 << 53) - 1;

/// The revision after `revision`; fails rather than wrap.
pub(crate) fn next_revision(revision: u64) -> Result<u64> {
    revision
        .checked_add(1)
        .filter(|next| *next <= MAX_REVISION)
        .context("vault revision counter overflow")
}

fn new_sync_key() -> Secret {
    use ssh_key::rand_core::{OsRng, RngCore};
    let mut bytes = Zeroizing::new([0u8; SYNC_KEY_BYTES]);
    OsRng.fill_bytes(&mut *bytes);
    Secret(Zeroizing::new(STANDARD.encode(*bytes)))
}

/// The hex SHA-256 of a sync key's bytes.
fn check(key: &Secret) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = Zeroizing::new(STANDARD.decode(key.as_str()).ok()?);
    Some(
        Sha256::digest(&*bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Encrypts `vault` to its own recipient, padded (see `PAD_STEP`).
pub(crate) fn seal_vault(vault: &Vault) -> Result<String> {
    let snapshot = Snapshot {
        recipient: parse_recipient(&vault.recipient)?,
        vault: vault.clone(),
    };
    seal(&snapshot)
}

/// Replaces the working vault file. The caller holds the repository lock.
pub(crate) fn write_working(p: &Paths, bytes: &[u8]) -> Result<()> {
    ensure_repo_directory(p, false)?;
    atomic_write(&p.repo.join(FILE), bytes, true)
}

pub fn load(p: &Paths) -> Result<Vault> {
    Ok(snapshot_file(&working(p)?)?.1.vault)
}

/// The SHA-256 digest of the working vault's ciphertext: tells whether the
/// vault changed (since an unlock, say) without decrypting it. Not to be
/// confused with the revision, the save counter inside the vault.
pub(crate) fn working_digest(p: &Paths) -> Result<[u8; 32]> {
    let bytes = read_regular(&working(p)?, MAX_VAULT, "encrypted vault", false)?;
    Ok(digest(&bytes))
}

pub(crate) fn digest(ciphertext: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(ciphertext).into()
}

/// Decrypts the vault, with the digest of exactly the ciphertext decrypted.
pub(crate) fn load_with_digest(p: &Paths) -> Result<(Vault, [u8; 32])> {
    let (bytes, snapshot) = snapshot_file(&working(p)?)?;
    Ok((snapshot.vault, digest(&bytes)))
}

pub fn validate_file(file: &Path) -> Result<()> {
    snapshot_file(file).map(|_| ())
}

pub fn edit_config(p: &Paths, f: impl FnOnce(&mut String) -> Result<()>) -> Result<()> {
    mutate(p, |vault| f(&mut vault.config))
}

/// Applies `f` to the working vault and saves it as the next revision. Like
/// every save, it brings an unlocked agent and this machine's OpenPGP
/// certificate cache up to date (see `follow`).
pub(crate) fn mutate(p: &Paths, f: impl FnOnce(&mut Vault) -> Result<()>) -> Result<()> {
    save(p, &[], |vault, _| f(vault)).map(drop)
}

/// Like `mutate`, for commands that report what the agent did: returns what
/// `f` returned and what an unlocked agent did with the saved vault, which it
/// gets without the vault being decrypted again.
pub(crate) fn change<T>(
    p: &Paths,
    f: impl FnOnce(&mut Vault) -> Result<T>,
) -> Result<(T, Refreshed)> {
    save(p, &[], |vault, _| f(vault))
}

/// Like `change`; the agent also gets the private halves of `keys`, which
/// this process holds (keys just resolved from fnox, which the agent may
/// not hold yet).
pub(crate) fn change_providing<T>(
    p: &Paths,
    keys: &[&PrivateKey],
    f: impl FnOnce(&mut Vault) -> Result<T>,
) -> Result<(T, Refreshed)> {
    save(p, keys, |vault, _| f(vault))
}

/// Like `change`, for OpenPGP key changes: `f` also lists the keys it added
/// or changed, with their unlocked secret keys when it has them, which the
/// agent then gets without a passphrase.
pub(crate) fn change_keys<T>(
    p: &Paths,
    f: impl FnOnce(&mut Vault, &mut Vec<crate::gpg::Changed>) -> Result<T>,
) -> Result<(T, Refreshed)> {
    save(p, &[], f)
}

/// Applies `f` to the working vault and saves it as the next revision; then,
/// still under the vault lock, brings an unlocked agent and the certificate
/// cache up to the saved vault (`follow`).
fn save<T>(
    p: &Paths,
    keys: &[&PrivateKey],
    f: impl FnOnce(&mut Vault, &mut Vec<crate::gpg::Changed>) -> Result<T>,
) -> Result<(T, Refreshed)> {
    save_from(p, None, keys, f)
}

/// `save`, of the working vault only if its ciphertext still has the digest
/// `expect` (when given): nothing changed it since.
fn save_from<T>(
    p: &Paths,
    expect: Option<[u8; 32]>,
    keys: &[&PrivateKey],
    f: impl FnOnce(&mut Vault, &mut Vec<crate::gpg::Changed>) -> Result<T>,
) -> Result<(T, Refreshed)> {
    let _lock = p.lock_repo()?;
    let path = working(p)?;
    let (before, mut snapshot) = snapshot_file(&path)?;
    forget();
    if let Some(expect) = expect {
        ensure!(
            digest(&before) == expect,
            Exit::conflict("the vault changed since; there is nothing to undo")
        );
    }
    let mut changed = Vec::new();
    let out = f(&mut snapshot.vault, &mut changed)?;
    snapshot.vault.schema();
    snapshot.vault.revision = snapshot.vault.next_revision()?;
    let sealed = seal(&snapshot)?;
    atomic_write(&path, sealed.as_bytes(), true)?;
    let after = digest(sealed.as_bytes());
    SAVES.with(|saves| {
        if let Some(saves) = saves.borrow_mut().as_mut() {
            saves.push(Saved {
                before: before.to_vec(),
                after,
            });
        }
    });
    let refreshed = follow(p, &snapshot.vault, after, keys, changed);
    Ok((out, refreshed))
}

/// One save, as the editor records it to undo it: the encrypted vault
/// before (ciphertext only; nothing secret), and the digest of the one it
/// wrote.
pub(crate) struct Saved {
    pub(crate) before: Vec<u8>,
    pub(crate) after: [u8; 32],
}

thread_local! {
    static SAVES: std::cell::RefCell<Option<Vec<Saved>>> = const { std::cell::RefCell::new(None) };
}

/// Starts recording the saves of this thread (the editor's undo); `take_saves`
/// returns them and stops.
pub(crate) fn record_saves() {
    SAVES.with(|saves| *saves.borrow_mut() = Some(Vec::new()));
}

pub(crate) fn take_saves() -> Vec<Saved> {
    SAVES.with(|saves| saves.borrow_mut().take().unwrap_or_default())
}

/// Puts back the entries of an earlier version (the editor's undo): its SSH
/// configuration, SSH keys and OpenPGP keys, from `before`, the ciphertext
/// of that version, as the next revision (sync keys and the age recipient
/// stay). Refuses (exit code 4) unless the working vault is still the one
/// with digest `after`. An unlocked agent follows, like after every save.
pub(crate) fn restore(p: &Paths, before: &[u8], after: [u8; 32]) -> Result<Refreshed> {
    let old = open_all(&[before])?.remove(0);
    let ((), refreshed) = save_from(p, Some(after), &[], |vault, changed| {
        ensure!(
            vault.recipient == old.recipient,
            Exit::conflict("the vault was re-encrypted since; there is nothing to undo")
        );
        let labels: BTreeSet<String> = vault.gpg.keys().chain(old.gpg.keys()).cloned().collect();
        for label in labels {
            let same = match (vault.gpg.get(&label), old.gpg.get(&label)) {
                (Some(now), Some(then)) => now.same(then),
                _ => false,
            };
            if !same {
                changed.push(crate::gpg::Changed::new(&label, None));
            }
        }
        vault.config.clone_from(&old.config);
        vault.keys.clone_from(&old.keys);
        vault.gpg.clone_from(&old.gpg);
        vault.legacy_providers.clone_from(&old.legacy_providers);
        Ok(())
    })?;
    Ok(refreshed)
}

/// Brings an unlocked agent and this machine's OpenPGP certificate cache up
/// to `vault`, just written as the working vault (its ciphertext has
/// `digest`), from the plaintext this process holds: nothing is decrypted
/// or asked again. The caller holds the vault lock, so the agent and the
/// cache follow vault changes in the order they were saved, never an older
/// one after a newer one. `keys` and `gpg`: private keys this process holds
/// that the agent may lack (see `AgentSnapshot`). A locked or stopped agent
/// stays as it is.
pub(crate) fn follow(
    p: &Paths,
    vault: &Vault,
    digest: [u8; 32],
    keys: &[&PrivateKey],
    gpg: Vec<crate::gpg::Changed>,
) -> Refreshed {
    if crate::gpg::cache_needed(&vault.gpg) {
        crate::gpg::write_cache(&vault.gpg, &digest);
    }
    // No private key travels to an agent that is locked or not running.
    if let Some(state) = crate::agent::probe(p) {
        return state;
    }
    match vault.agent_snapshot(digest, keys, gpg) {
        Ok(snapshot) => crate::agent::refresh(p, &snapshot),
        Err(e) => Refreshed::Failed(format!("{e:#}")),
    }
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
    fn validate(&self) -> Result<()> {
        if self.version > VERSION {
            return Err(newer(self.version));
        }
        ensure!(
            self.version >= 1 && (self.gpg.is_empty() || self.version >= GPG_VERSION),
            "unsupported vault schema version"
        );
        ensure!(
            self.revision <= MAX_REVISION,
            "invalid vault revision counter"
        );
        for key in self.sync_key.iter().chain(&self.previous_sync_key) {
            ensure!(
                STANDARD
                    .decode(key.as_str())
                    .map(Zeroizing::new)
                    .is_ok_and(|bytes| bytes.len() == SYNC_KEY_BYTES),
                "invalid vault sync key"
            );
        }
        ensure!(
            self.sync_key.is_some() || self.previous_sync_key.is_none(),
            "invalid vault sync key"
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
        let mut rotated = BTreeSet::new();
        for (name, key) in &self.keys {
            ensure!(valid_label(name), "invalid key label");
            ensure!(
                key.replaces.as_ref().is_none_or(|r| r.label != *name),
                "an SSH key cannot replace itself"
            );
            ensure!(
                key.replaces
                    .as_ref()
                    .is_none_or(|r| rotated.insert(&r.label)),
                "two SSH keys replace the same key"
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

    /// Marks a vault this process is about to write outside `save` (a push
    /// that re-encrypts it, a rekey) as this version's schema.
    pub(crate) fn current_schema(&mut self) {
        self.version = VERSION;
    }

    /// This version's schema, a sync key, and no unreferenced legacy data.
    fn schema(&mut self) {
        self.version = VERSION;
        if self.sync_key.is_none() {
            self.sync_key = Some(new_sync_key());
        }
        let keys = &self.keys;
        self.legacy_providers.retain(|label, _| {
            keys.values().any(
                |key| matches!(&key.source, Source::Provider { provider, .. } if provider == label),
            )
        });
    }

    fn next_revision(&self) -> Result<u64> {
        next_revision(self.revision)
    }

    /// The sync key and the one before the last rekey, for `vault export
    /// --plaintext` (secrets: they prove a version belongs to this vault).
    pub(crate) fn sync_keys(&self) -> (Option<&str>, Option<&str>) {
        (
            self.sync_key.as_ref().map(Secret::as_str),
            self.previous_sync_key.as_ref().map(Secret::as_str),
        )
    }

    /// A digest of the sync key, to recognize this vault's versions without
    /// keeping the key itself; none for a vault saved before sync keys.
    pub(crate) fn sync_check(&self) -> Option<String> {
        check(self.sync_key.as_ref()?)
    }

    /// The digest of the sync key before the last rekey.
    pub(crate) fn previous_check(&self) -> Option<String> {
        check(self.previous_sync_key.as_ref()?)
    }

    /// Gives a vault saved before sync keys one. True if it changed.
    pub(crate) fn ensure_sync_key(&mut self) -> bool {
        let missing = self.sync_key.is_none();
        if missing {
            self.sync_key = Some(new_sync_key());
        }
        missing
    }

    /// A new sync key for a rekey: whoever holds only the old age key can
    /// read the old one from old copies. The key other machines know, that
    /// of `synced` (the version this machine last synced; else this one's),
    /// stays as the previous one, so they can follow, also after several
    /// rekeys before a push.
    pub(crate) fn rotate_sync_key(&mut self, synced: Option<&Vault>) {
        let known = synced.and_then(|base| base.sync_key.clone());
        let own = self.sync_key.take();
        self.previous_sync_key = known.or(own);
        self.sync_key = Some(new_sync_key());
    }

    /// Takes the sync key of `base` (the remote's version as last synced),
    /// so a version this machine publishes belongs to the remote's vault,
    /// unless this machine rekeyed from it. True if it changed.
    pub(crate) fn adopt_sync_key(&mut self, base: &Vault) -> bool {
        let Some(key) = &base.sync_key else {
            return self.ensure_sync_key();
        };
        let same = |own: &Option<Secret>| own.as_ref().map(Secret::as_str) == Some(key.as_str());
        if same(&self.sync_key) || same(&self.previous_sync_key) {
            return false;
        }
        self.sync_key = Some(key.clone());
        self.previous_sync_key = base.previous_sync_key.clone();
        true
    }

    /// The save counter: every save increments it (0 for vaults saved
    /// before keyward counted).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn set_revision(&mut self, revision: u64) {
        self.revision = revision;
    }

    /// The public age recipient the vault is encrypted to.
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// Re-targets the vault to another age recipient (for rekey).
    pub(crate) fn set_recipient(&mut self, recipient: &Recipient) {
        self.recipient = recipient.to_string();
    }

    /// The entries that differ from `old` (none: an empty vault) to `self`.
    pub(crate) fn changes_since(&self, old: Option<&Vault>) -> Vec<crate::merge::Change> {
        let empty = BTreeMap::new();
        let mut changes = Vec::new();
        if let Some(old) = old
            && old.recipient != self.recipient
        {
            changes.push(crate::merge::Change {
                change: "~",
                kind: "recipient",
                name: self.recipient.clone(),
                fields: Vec::new(),
            });
        }
        changes.extend(crate::merge::config_changes(
            old.map_or("", |o| &o.config),
            &self.config,
        ));
        changes.extend(crate::merge::record_changes(
            "key",
            old.map_or(&empty, |o| &o.keys),
            &self.keys,
        ));
        let empty = BTreeMap::new();
        changes.extend(crate::merge::record_changes(
            "gpg",
            old.map_or(&empty, |o| &o.gpg),
            &self.gpg,
        ));
        let empty = BTreeMap::new();
        changes.extend(crate::merge::record_changes(
            "provider",
            old.map_or(&empty, |o| &o.legacy_providers),
            &self.legacy_providers,
        ));
        changes
    }

    /// Three-way merge at entry level: host blocks by header, SSH keys and
    /// GPG records by label. `base` is the last version both sides shared
    /// (none: they share nothing). Conflicting entries go to `resolve`; the
    /// ones it leaves open are returned as an error listing every one. The
    /// result gets a revision above both sides.
    pub(crate) fn merge(
        base: Option<&Vault>,
        mine: &Vault,
        theirs: &Vault,
        resolve: crate::merge::Resolver,
    ) -> Result<Vault> {
        ensure!(
            mine.recipient == theirs.recipient,
            Exit::conflict(
                "the remote vault is encrypted to a different age key than yours (it was \
                 rekeyed); push or export your changes, then clone it again with the new key"
            )
        );
        let mut open = Vec::new();
        let empty = BTreeMap::new();
        let config = crate::merge::merge_config(
            base.map_or("", |b| &b.config),
            &mine.config,
            &theirs.config,
            resolve,
            &mut open,
        )?;
        let keys = crate::merge::merge_records(
            "key",
            base.map_or(&empty, |b| &b.keys),
            &mine.keys,
            &theirs.keys,
            resolve,
            &mut open,
        )?;
        let empty = BTreeMap::new();
        let gpg = crate::merge::merge_records(
            "gpg",
            base.map_or(&empty, |b| &b.gpg),
            &mine.gpg,
            &theirs.gpg,
            resolve,
            &mut open,
        )?;
        let empty = BTreeMap::new();
        let legacy_providers = crate::merge::merge_records(
            "provider",
            base.map_or(&empty, |b| &b.legacy_providers),
            &mine.legacy_providers,
            &theirs.legacy_providers,
            resolve,
            &mut open,
        )?;
        crate::merge::unresolved(&open)?;
        let mut merged = Vault {
            version: VERSION,
            revision: mine.revision.max(theirs.revision),
            // The remote's vault: its keys, which other machines expect.
            sync_key: theirs.sync_key.clone().or_else(|| mine.sync_key.clone()),
            previous_sync_key: if theirs.sync_key.is_some() {
                theirs.previous_sync_key.clone()
            } else {
                mine.previous_sync_key.clone()
            },
            recipient: theirs.recipient.clone(),
            config,
            legacy_providers,
            keys,
            gpg,
        };
        merged.schema();
        merged.revision = merged.next_revision()?;
        if let Some(clash) = merged.clash(mine, theirs) {
            bail!(Exit::conflict(format!(
                "the versions cannot be merged: {clash}; then pull again"
            )));
        }
        merged.validate().map_err(|e| {
            Exit::conflict(format!(
                "the merged vault would be invalid ({e:#}); pull with --prefer mine or \
                 --prefer theirs, or fix the entry on one side"
            ))
        })?;
        Ok(merged)
    }

    /// What makes a merge of entries that merged cleanly invalid, with
    /// what to do about it: the same key under two labels (one from each
    /// side), or two rotations of the same key.
    fn clash(&self, mine: &Vault, theirs: &Vault) -> Option<String> {
        // Two labels, as "a (yours) and b (theirs)", and the command that
        // removes this machine's one (a label only this side has).
        let pair = |a: &str, b: &str, has: &dyn Fn(&Vault, &str) -> bool, command: &str| {
            let side = |label: &str| match (has(mine, label), has(theirs, label)) {
                (true, false) => format!("{label} (yours)"),
                (false, true) => format!("{label} (theirs)"),
                _ => label.to_owned(),
            };
            let yours = [a, b]
                .into_iter()
                .find(|label| has(mine, label) && !has(theirs, label))
                .unwrap_or("LABEL");
            (
                format!("{} and {}", side(a), side(b)),
                format!("`{command}`").replace("LABEL", yours),
            )
        };
        let key = |v: &Vault, label: &str| v.keys.contains_key(label);
        let gpg = |v: &Vault, label: &str| v.gpg.contains_key(label);
        let mut seen = BTreeMap::new();
        for (label, record) in &self.keys {
            if let Some(other) = seen.insert(&record.fingerprint, label) {
                let (labels, remove) = pair(other, label, &key, "kw key rm LABEL");
                return Some(format!(
                    "SSH key {} is in both versions under different labels, {labels}; remove \
                     yours with {remove}",
                    record.fingerprint
                ));
            }
        }
        let mut seen = BTreeMap::new();
        for (label, record) in &self.gpg {
            if let Some(other) = seen.insert(&record.fingerprint, label) {
                let (labels, remove) = pair(other, label, &gpg, "kw gpg rm LABEL");
                return Some(format!(
                    "OpenPGP key {} is in both versions under different labels, {labels}; \
                     remove yours with {remove}",
                    record.fingerprint
                ));
            }
        }
        let mut seen = BTreeMap::new();
        for (label, record) in &self.keys {
            let Some(replaced) = &record.replaces else {
                continue;
            };
            if let Some(other) = seen.insert(&replaced.label, label) {
                let (labels, remove) = pair(other, label, &key, "kw key rm LABEL --unlink");
                return Some(format!(
                    "both versions started a rotation of {}, as {labels}; cancel yours with \
                     {remove}",
                    replaced.label
                ));
            }
        }
        None
    }

    /// The private half of a key, for `vault export --plaintext`.
    pub(crate) fn private_view(&self, label: &str) -> Option<PrivateView<'_>> {
        Some(match &self.keys.get(label)?.source {
            Source::Age { pem } => PrivateView::Age(pem.as_str()),
            Source::Fnox { secret } => PrivateView::Fnox(secret),
            Source::Provider {
                provider,
                reference,
            } => PrivateView::Legacy {
                provider,
                reference: reference.as_str(),
            },
        })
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
        Known::defines(self, alias)
    }

    /// Fails with exit code 5 unless the configuration defines every alias.
    pub(crate) fn check_defined(&self, hosts: &[String]) -> Result<()> {
        Known::check_defined(self, hosts)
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
    /// (private material for keys stored in the vault and for `provided`
    /// keys; the agent keeps what it holds of the others) and every OpenPGP
    /// key that can sign (see `gpg::refresh_snapshot`).
    fn agent_snapshot(
        &self,
        digest: [u8; 32],
        provided: &[&PrivateKey],
        gpg: Vec<crate::gpg::Changed>,
    ) -> Result<AgentSnapshot> {
        let mut keys: Vec<Identity> = self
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
        for key in provided {
            let fingerprint = fingerprint(key)?;
            for identity in &mut keys {
                if identity.fingerprint == fingerprint && identity.pem.is_empty() {
                    identity.pem = normalized_pem((*key).clone())?;
                }
            }
        }
        Ok(AgentSnapshot {
            config: self.config.clone(),
            keys,
            gpg: crate::gpg::refresh_snapshot(&self.gpg, digest, gpg)?,
        })
    }
}

/// What the checks before a change look at: the vault's SSH configuration
/// and its SSH key labels. The vault itself, or the editor's public view of
/// it (which holds no secret), so both check alike.
pub(crate) trait Known {
    fn config_text(&self) -> &str;
    fn has_key(&self, label: &str) -> bool;
    /// The label of the SSH key with this fingerprint, if there is one.
    fn key_labelled(&self, fingerprint: &str) -> Option<String>;

    /// Whether the SSH configuration names `alias` on a Host line.
    fn defines(&self, alias: &str) -> bool {
        crate::config::aliases(self.config_text())
            .iter()
            .any(|defined| defined.eq_ignore_ascii_case(alias))
    }

    /// Fails with exit code 5 unless the configuration defines every alias.
    fn check_defined(&self, hosts: &[String]) -> Result<()> {
        if let Some(host) = hosts.iter().find(|host| !self.defines(host)) {
            bail!(Exit::not_found(format!(
                "no Host line names {host}; add it first with `kw host add {host}`"
            )));
        }
        Ok(())
    }
}

impl Known for Vault {
    fn config_text(&self) -> &str {
        &self.config
    }

    fn has_key(&self, label: &str) -> bool {
        self.keys.contains_key(label)
    }

    fn key_labelled(&self, fingerprint: &str) -> Option<String> {
        self.key_by_fingerprint(fingerprint).map(|key| key.label)
    }
}

/// Where a key's private half is, as `vault export --plaintext` shows it.
pub(crate) enum PrivateView<'a> {
    /// Encrypted in the vault: the OpenSSH private key.
    Age(&'a str),
    /// The name of a secret in each machine's fnox config.
    Fnox(&'a str),
    /// A v1 provider reference.
    Legacy {
        provider: &'a str,
        reference: &'a str,
    },
}

/// The vault state an unlocked agent follows after a change: like an unlock
/// snapshot, except that an empty `pem` means "keep the key the agent
/// holds", and OpenPGP entries keep the signing keys the agent holds that
/// can still sign under their certificate.
pub struct AgentSnapshot {
    pub config: String,
    pub keys: Vec<Identity>,
    pub(crate) gpg: crate::gpg::Snapshot,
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
pub(crate) fn free_label(vault: &impl Known, base: &str, taken: &[String]) -> String {
    let used = |label: &str| vault.has_key(label) || taken.iter().any(|t| t == label);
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

/// SSH configuration and keys, the OpenPGP records (resolved by the caller:
/// a missing GPG secret never blocks SSH), and the digest of the vault
/// ciphertext they come from.
#[allow(clippy::type_complexity)]
pub(crate) fn unlock_material(
    p: &Paths,
) -> Result<(
    String,
    Vec<Identity>,
    BTreeMap<String, crate::gpg::Record>,
    [u8; 32],
)> {
    let (
        Vault {
            config, keys, gpg, ..
        },
        digest,
    ) = load_with_digest(p)?;
    forget();
    let keys = keys
        .into_iter()
        .map(|(name, key)| {
            key.material()
                .with_context(|| format!("could not unlock key {name}"))
        })
        .collect::<Result<_>>()?;
    Ok((config, keys, gpg, digest))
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

/// What `vault import` installs, and what it changes.
pub struct Imported {
    /// The revision of the backup.
    pub revision: u64,
    /// The revision of the vault it replaces; none without a working vault
    /// (or one that cannot be opened).
    pub replaced: Option<u64>,
    /// The entries that change, from the current vault to the backup.
    pub changes: Vec<crate::merge::Change>,
    /// Why the current vault could not be compared, if it exists but cannot
    /// be opened.
    pub unreadable: Option<String>,
    /// What an unlocked agent did with the installed vault.
    pub agent: Refreshed,
}

/// Validates an encrypted vault file (`-` is stdin) with this machine's
/// identity, then installs its exact bytes as the working vault. `confirm`
/// sees the difference from the current vault before one is replaced.
pub fn import(
    p: &Paths,
    file: &Path,
    confirm: impl FnOnce(&Imported) -> Result<()>,
) -> Result<Imported> {
    let bytes = if file == Path::new("-") {
        bounded_read(Waiting(io::stdin().lock()), MAX_VAULT, "encrypted vault")?
    } else {
        if fs::symlink_metadata(file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            bail!(Exit::not_found(format!(
                "{} does not exist",
                file.display()
            )));
        }
        read_regular(file, MAX_VAULT, "vault file", false)?
    };
    parse_envelope(&bytes, false)?;
    let _lock = p.lock_repo()?;
    ensure_repo_directory(p, true)?;
    let path = p.repo.join(FILE);
    let current = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        _ => Some(read_regular(&path, MAX_VAULT, "working vault", false)?),
    };
    let (old, new, unreadable) = match &current {
        None => (None, open_all(&[&bytes])?.remove(0), None),
        Some(current) => match open_all(&[current, &bytes]) {
            Ok(mut opened) => {
                let new = opened.pop().expect("two vaults");
                (opened.pop(), new, None)
            }
            Err(err) => {
                // Restoring a backup over a damaged vault must stay possible.
                let new = open_all(&[&bytes])?.remove(0);
                (None, new, Some(format!("{err:#}")))
            }
        },
    };
    forget();
    let mut imported = Imported {
        revision: new.revision,
        replaced: old.as_ref().map(|old| old.revision),
        changes: new.changes_since(old.as_ref()),
        unreadable,
        agent: Refreshed::Unchanged,
    };
    if current.is_some() {
        confirm(&imported)?;
    }
    atomic_write(&path, &bytes, true)?;
    // Still under the vault lock, like every save.
    imported.agent = follow(p, &new, digest(&bytes), &[], Vec::new());
    Ok(imported)
}

/// The SSH keys in the vault.
pub fn keys(p: &Paths) -> Result<Vec<KeyInfo>> {
    Ok(load(p)?.keys())
}

/// Reads a private key file, or stdin for `-`.
pub fn read_key_file(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if file == Path::new("-") {
        return bounded_read(Waiting(io::stdin().lock()), MAX_KEY, "SSH key from stdin");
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
// Classic X25519 keys, which age deprecates for new encryption, are what
// existing vaults use: they stay covered.
#[allow(deprecated)]
mod tests {
    use super::*;
    use age::{pq, secrecy::ExposeSecret, x25519};

    fn classic() -> (x25519::Identity, Recipient) {
        let identity = x25519::Identity::generate();
        let recipient = Recipient::Classic(identity.to_public());
        (identity, recipient)
    }

    fn post_quantum() -> (pq::Identity, Recipient) {
        let identity = pq::Identity::generate();
        let recipient = Recipient::PostQuantum(identity.to_public());
        (identity, recipient)
    }

    fn example(recipient: Recipient) -> Snapshot {
        Snapshot {
            vault: Vault {
                version: VERSION,
                revision: 7,
                sync_key: Some(new_sync_key()),
                previous_sync_key: None,
                recipient: recipient.to_string(),
                config: "Host demo\n  HostName example.test\n".into(),
                legacy_providers: BTreeMap::new(),
                keys: BTreeMap::new(),
                gpg: BTreeMap::new(),
            },
            recipient,
        }
    }

    fn fake_envelope(payload: &[u8], recipients: &[Recipient]) -> Envelope {
        let declared = recipients[0].to_string();
        let recipients: Vec<Box<dyn age::Recipient>> = recipients
            .iter()
            .map(|recipient| match recipient {
                Recipient::PostQuantum(r) => Box::new(r.clone()) as Box<dyn age::Recipient>,
                Recipient::Classic(r) => Box::new(r.clone()),
            })
            .collect();
        let enc = age::Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref())).unwrap();
        let mut bytes = Vec::new();
        let mut writer = enc.wrap_output(&mut bytes).unwrap();
        writer.write_all(payload).unwrap();
        writer.finish().unwrap();
        Envelope {
            default_provider: Some("age".into()),
            providers: AgeProviders {
                age: AgeProvider {
                    kind: "age".into(),
                    recipients: [declared],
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
        let (_, first) = classic();
        let (_, second) = classic();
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
        // Two post-quantum recipients: refused alike.
        let (_, first) = post_quantum();
        let (_, second) = post_quantum();
        let text = toml::to_string(&fake_envelope(b"test", std::slice::from_ref(&first))).unwrap();
        assert!(parse_envelope(text.as_bytes(), false).is_ok());
        let text = toml::to_string(&fake_envelope(b"test", &[first, second])).unwrap();
        let err = parse_envelope(text.as_bytes(), false).err().unwrap();
        assert_eq!(err.to_string(), "vault must use one native age recipient");
    }

    /// A header with these stanza lines (each with a short body line).
    fn header(tags: &[&str]) -> Vec<u8> {
        let mut text = String::from("age-encryption.org/v1\n");
        for tag in tags {
            text.push_str(&format!("-> {tag} YXJn\nYm9keQ\n"));
        }
        text.push_str("--- bWFj\npayload");
        text.into_bytes()
    }

    #[test]
    fn the_age_header_holds_one_x25519_or_one_mlkem768x25519_stanza() {
        use age_key::{CLASSIC_STANZA, PQ_STANZA};
        assert_eq!(header_stanza(&header(&["X25519"])).unwrap(), CLASSIC_STANZA);
        assert_eq!(
            header_stanza(&header(&["mlkem768x25519"])).unwrap(),
            PQ_STANZA
        );
        // Grease stanzas, which age adds to every header, are ignored.
        assert_eq!(
            header_stanza(&header(&["}*-grease", "mlkem768x25519", "x-grease"])).unwrap(),
            PQ_STANZA
        );
        for tags in [
            &["X25519", "mlkem768x25519"][..],
            &["mlkem768x25519", "X25519"],
            &["X25519", "X25519"],
            &["mlkem768x25519", "mlkem768x25519"],
            &["scrypt"],
            &["ssh-ed25519"],
            &["piv-p256"],
            &["mlkem768p256tag"],
            &["p256tag"],
            &["x25519"],
            &["MLKEM768X25519"],
            &["X25519", "scrypt"],
            &["x-grease"],
            &[],
        ] {
            let err = header_stanza(&header(tags)).unwrap_err();
            assert_eq!(
                err.to_string(),
                "vault must use one native age recipient",
                "{tags:?}"
            );
        }
        assert!(header_stanza(b"age-encryption.org/v2\n-> X25519 a\n--- m\n").is_err());
        // No end of the header within the window: refused.
        let mut long = header(&["X25519"]);
        long.truncate(30);
        assert!(header_stanza(&long).is_err());
        // A valid post-quantum stanza whose header ends past 4 KiB (pushed
        // there by a long grease body): refused too.
        let mut padded = String::from("age-encryption.org/v1\n-> big-grease\n");
        for _ in 0..70 {
            padded.push_str(&"A".repeat(64));
            padded.push('\n');
        }
        padded.push_str("-> mlkem768x25519 YXJn\nYm9keQ\n--- bWFj\n");
        assert!(padded.len() > 4096);
        assert_eq!(
            header_stanza(padded.as_bytes()).unwrap_err().to_string(),
            "invalid vault age header"
        );

        // Real headers, as age writes them: the post-quantum one (about 1.6
        // KB) and the classic one, each with its grease stanza.
        let (_, pq) = post_quantum();
        let (_, x25519) = classic();
        for recipient in [&pq, &x25519] {
            let ciphertext = recipient.encrypt(b"record").unwrap();
            let end = ciphertext.windows(4).position(|w| w == b"--- ").unwrap();
            assert!(end < 2048, "header of {} bytes", end);
            assert_eq!(header_stanza(&ciphertext).unwrap(), recipient.stanza());
        }
        // A vault must be encrypted to the recipient it declares: a record
        // encrypted to a classic key under a post-quantum recipient (or the
        // other way) is refused before fnox runs.
        for (declared, actual) in [(&pq, &x25519), (&x25519, &pq)] {
            let mut envelope = fake_envelope(b"test", std::slice::from_ref(actual));
            envelope.providers.age.recipients = [declared.to_string()];
            let text = toml::to_string(&envelope).unwrap();
            let err = parse_envelope(text.as_bytes(), false).err().unwrap();
            assert_eq!(
                err.to_string(),
                "the vault's age header does not match its declared recipient"
            );
        }
    }

    #[test]
    fn fnox_versions_parse() {
        assert_eq!(parse_fnox_version("fnox 1.52.0\n"), Some([1, 52, 0]));
        assert_eq!(parse_fnox_version("fnox 1.50.0"), Some([1, 50, 0]));
        assert_eq!(
            parse_fnox_version("fnox v1.53.0-rc.1 (abc)"),
            Some([1, 53, 0])
        );
        assert_eq!(parse_fnox_version("fnox 2.0"), Some([2, 0, 0]));
        assert_eq!(parse_fnox_version("fnox"), None);
        assert_eq!(parse_fnox_version("fnox 1.x.0"), None);
        for (version, new_enough) in [
            ([1, 50, 0], false),
            ([1, 51, 9], false),
            ([1, 52, 0], true),
            ([1, 100, 0], true),
            ([2, 0, 0], true),
        ] {
            assert_eq!(version >= PQ_FNOX, new_enough, "{version:?}");
        }
        // A classic vault never asks for fnox's version.
        let (_, x25519) = classic();
        assert!(require_fnox(&x25519).is_ok());
    }

    #[test]
    fn reads_exactly_one_record_under_the_current_or_former_name() {
        let (_, recipient) = classic();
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
        let snap = example(classic().1);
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
        let (classic_identity, classic_recipient) = classic();
        let (pq_identity, pq_recipient) = post_quantum();
        let mut pairs = vec![(classic_identity.to_string(), classic_recipient, classic().1)];
        // Post-quantum vaults need fnox 1.52.0; an older one is refused with
        // the fix, before fnox runs.
        match fnox_version().unwrap() {
            Some(version) if version < PQ_FNOX => {
                let err = seal(&example(pq_recipient)).unwrap_err();
                assert!(
                    err.to_string().contains("fnox 1.52.0 or newer is required"),
                    "{err}"
                );
            }
            _ => pairs.push((pq_identity.to_string(), pq_recipient, post_quantum().1)),
        }
        for (secret, recipient, stranger) in pairs {
            let path = NamedTempFile::new().unwrap();
            fs::write(path.path(), secret.expose_secret()).unwrap();
            let snapshot = example(recipient.clone());
            let text = seal(&snapshot).unwrap();
            assert!(!text.contains(&snapshot.vault.config));
            let (_, declared) = parse_envelope(text.as_bytes(), false).unwrap();
            assert_eq!(declared, recipient);
            let restored =
                open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into())).unwrap();
            assert_eq!(restored.vault.config, snapshot.vault.config);
            assert_eq!(restored.recipient, recipient);
            // A vault sealed by sshp opens as it is, without re-encryption.
            assert!(text.contains("[secrets.KEYWARD_VAULT]") && !text.contains("SSHP_VAULT"));
            let former = text.replace("[secrets.KEYWARD_VAULT]", "[secrets.SSHP_VAULT]");
            let restored =
                open_snapshot_with_identity(former.as_bytes(), || Ok(path.path().into())).unwrap();
            assert_eq!(restored.vault.config, snapshot.vault.config);

            let false_claim = example(stranger);
            let data = serde_json::to_vec(&false_claim.vault).unwrap();
            let text =
                toml::to_string(&fake_envelope(&data, std::slice::from_ref(&recipient))).unwrap();
            let result = open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into()));
            assert_eq!(
                result.err().unwrap().to_string(),
                "declared age recipient does not match the encrypted vault record"
            );

            // Both claims agree, but neither is the local recipient. Simply
            // decrypting the record successfully must not authorize future
            // writes.
            let mut envelope = fake_envelope(&data, std::slice::from_ref(&recipient));
            envelope.providers.age.recipients = [false_claim.recipient.to_string()];
            let forged = toml::to_string(&envelope).unwrap();
            assert!(
                open_snapshot_with_identity(forged.as_bytes(), || Ok(path.path().into())).is_err()
            );
        }
    }

    /// A record as keyward 0.2.0 (or sshp) wrote it, at `version`: no
    /// field from a later schema.
    fn old_record(version: u32, recipient: &Recipient) -> serde_json::Value {
        use sequoia_openpgp::serialize::Serialize as _;
        use ssh_key::rand_core::OsRng;
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let (public, fingerprint) = public_metadata(key.public_key()).unwrap();
        let pem = normalized_pem(key).unwrap();
        let mut record = serde_json::json!({
            "version": version,
            "recipient": recipient.to_string(),
            "config": "Host box\n    HostName box.example\n",
            "keys": {"box": {
                "public": public,
                "fingerprint": fingerprint,
                "hosts": ["box"],
                "source": {"type": "age", "pem": pem.as_str()},
            }},
        });
        if version == 1 {
            record["providers"] = serde_json::json!({"op": {"type": "1password"}});
            record["keys"]["box"]["source"] =
                serde_json::json!({"type": "provider", "provider": "op", "reference": "op://v/i"});
        }
        if version >= 3 {
            let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
                .add_userid("Old <old@example.invalid>")
                .add_signing_subkey()
                .generate()
                .unwrap();
            let mut armored = Vec::new();
            cert.armored().serialize(&mut armored).unwrap();
            record["gpg"] = serde_json::json!({"release": {
                "fingerprint": cert.fingerprint().to_hex(),
                "public": String::from_utf8(armored).unwrap(),
                "source": {"type": "public"},
            }});
        }
        record
    }

    #[test]
    fn released_schemas_open_as_they_are_a_save_writes_v4_and_newer_ones_ask_to_upgrade() {
        let (_, recipient) = classic();
        for version in 1..=3 {
            let text = old_record(version, &recipient).to_string();
            let mut vault: Vault = serde_json::from_str(&text).unwrap();
            vault.validate().unwrap();
            assert_eq!((vault.version, vault.revision), (version, 0));
            assert!(vault.sync_key.is_none());
            // A save writes this version's schema and fields.
            vault.schema();
            vault.revision = vault.next_revision().unwrap();
            vault.validate().unwrap();
            let saved: serde_json::Value = serde_json::to_value(&vault).unwrap();
            assert_eq!(saved["version"], VERSION);
            assert_eq!(saved["revision"], 1);
            assert!(saved["sync_key"].is_string());
            assert_eq!(saved["keys"]["box"]["hosts"], serde_json::json!(["box"]));
            assert_eq!(saved["gpg"].is_object(), version >= 3);
        }
        // OpenPGP records need schema 3 or later, as before.
        let mut v2 = old_record(3, &recipient);
        v2["version"] = 2.into();
        let v2: Vault = serde_json::from_str(&v2.to_string()).unwrap();
        assert!(v2.validate().is_err());
        // A newer keyward's vault: an upgrade, whether or not its fields are
        // known here; anything else is not a vault.
        let mut newer = old_record(3, &recipient);
        newer["version"] = 5.into();
        let parsed: Vault = serde_json::from_str(&newer.to_string()).unwrap();
        let err = parsed.validate().unwrap_err().to_string();
        assert!(err.contains("newer keyward (vault schema v5") && err.contains("upgrade kw"));
        newer["future_field"] = true.into();
        assert!(serde_json::from_str::<Vault>(&newer.to_string()).is_err());
        let err = schema_error(&newer.to_string()).to_string();
        assert!(err.contains("upgrade kw"), "{err}");
        let mut unknown = old_record(2, &recipient);
        unknown["future_field"] = true.into();
        assert_eq!(
            schema_error(&unknown.to_string()).to_string(),
            "invalid encrypted vault schema"
        );
    }

    #[test]
    fn released_vaults_decrypt_without_re_encryption() {
        if !Command::new(env::var_os("KEYWARD_FNOX_BIN").unwrap_or_else(|| "fnox".into()))
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            eprintln!("skipping: fnox is not installed");
            return;
        }
        let (identity, recipient) = classic();
        let path = NamedTempFile::new().unwrap();
        fs::write(path.path(), identity.to_string().expose_secret()).unwrap();
        for version in 1..=3 {
            let record = old_record(version, &recipient).to_string();
            let text = toml::to_string(&fake_envelope(
                record.as_bytes(),
                std::slice::from_ref(&recipient),
            ))
            .unwrap();
            // Under keyward's record name, and under sshp's.
            for text in [
                text.clone(),
                text.replace("[secrets.KEYWARD_VAULT]", "[secrets.SSHP_VAULT]"),
            ] {
                let opened =
                    open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into()))
                        .unwrap();
                assert_eq!(opened.vault.version, version);
                assert_eq!(opened.vault.keys["box"].hosts, ["box"]);
            }
        }
        let mut newer = old_record(3, &recipient);
        newer["version"] = 5.into();
        newer["future_field"] = true.into();
        let text = toml::to_string(&fake_envelope(
            newer.to_string().as_bytes(),
            std::slice::from_ref(&recipient),
        ))
        .unwrap();
        let err = open_snapshot_with_identity(text.as_bytes(), || Ok(path.path().into()))
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("upgrade kw"), "{err:#}");
    }

    #[test]
    fn renames_and_removals_keep_links_valid() {
        use ssh_key::rand_core::OsRng;
        let random = || PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let mut snapshot = example(classic().1);
        let v = &mut snapshot.vault;
        v.config = "Host web\nHost db\nHost gone\n".into();
        let before = v.config.clone();
        v.insert_key(
            "a",
            &random(),
            Storage::Age,
            None,
            &["web".into(), "gone".into()],
        )
        .unwrap();
        v.insert_key("b", &random(), Storage::Age, None, &["db".into()])
            .unwrap();
        // web became www (a rename moves its links), db and gone went.
        v.config = "Host www\n".into();
        v.rename_links("web", "www");
        v.drop_removed_links(&before);
        assert_eq!(v.keys["a"].hosts, ["www"]);
        assert!(v.keys["b"].hosts.is_empty());
    }

    #[test]
    fn merges_that_would_be_invalid_name_the_labels() {
        use ssh_key::rand_core::OsRng;
        let random = || PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let base = example(classic().1).vault;
        let mut leave = |_: &crate::merge::Conflict| Ok(None);
        // The same key imported under two labels, one on each machine.
        let key = random();
        let (mut mine, mut theirs) = (base.clone(), base.clone());
        mine.insert_key("laptop", &key, Storage::Age, None, &[])
            .unwrap();
        theirs
            .insert_key("work", &key, Storage::Age, None, &[])
            .unwrap();
        let err = Vault::merge(Some(&base), &mine, &theirs, &mut leave)
            .err()
            .unwrap();
        assert_eq!(crate::error::code(&err), crate::error::Code::Conflict);
        let err = err.to_string();
        assert!(
            err.contains("laptop (yours) and work (theirs)")
                && err.contains("remove yours with `kw key rm laptop`"),
            "{err}"
        );
        // Two rotations of one key.
        let mut base = base;
        base.insert_key("web", &random(), Storage::Age, None, &["demo".into()])
            .unwrap();
        let (mut mine, mut theirs) = (base.clone(), base.clone());
        mine.start_rotation("web", "web.new", &random(), None)
            .unwrap();
        theirs
            .start_rotation("web", "web.next", &random(), None)
            .unwrap();
        let err = Vault::merge(Some(&base), &mine, &theirs, &mut leave)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("rotation of web, as web.new (yours) and web.next (theirs)")
                && err.contains("cancel yours with `kw key rm web.new --unlink`"),
            "{err}"
        );
        // A vault with both is not valid either.
        let mut both = mine.clone();
        both.keys
            .insert("web.next".into(), theirs.keys["web.next"].clone());
        both.version = VERSION;
        assert!(both.validate().is_err());
    }

    #[test]
    fn a_rotation_retires_only_the_key_it_replaces() {
        use ssh_key::rand_core::OsRng;
        let random = || PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let mut snapshot = example(classic().1);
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
        v.version = VERSION;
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
