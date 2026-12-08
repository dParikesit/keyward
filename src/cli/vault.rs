//! `kw vault`: create, clone, synchronize, back up and restore the vault.
use super::{Yes, visible};
use crate::{
    Paths,
    age_key::{self, NewKey, Recipient, short},
    agent,
    error::Exit,
    export, integration,
    merge::{self, Change, Conflict, Resolution},
    settings, sync,
    ui::{Choice, PassphraseArgs, Ui},
    vault,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const INIT_ABOUT: &str = "\
Create an encrypted vault, the age key that opens it, and its Git repository.

In a terminal it asks for the age key (create a new one, protected with a passphrase, or use an \
existing key file), offers to create a public GitHub repository with gh, and then offers to \
import ~/.ssh/config and to add the Include for the agent's runtime config.

A new age key is post-quantum (ML-KEM-768 + X25519, age1pq1…), so a vault on a public \
repository resists \"harvest now, decrypt later\". It needs fnox 1.52.0 or newer on every \
machine. An existing classic key (age1…) still works.

Without a terminal, choose the key with --new-age-key (its passphrase comes from \
--passphrase-stdin or --passphrase-fd), --age-key-file PATH or --recipient, and the remote with \
--remote URL or --github NAME (needs --yes). The key file's path is saved in settings.

Keep a copy of the age key file and its passphrase outside the vault: without them nobody can \
open it, not even from GitHub.";

const CLONE_ABOUT: &str = "\
Clone a vault from its Git remote and validate its latest version.

The vault is encrypted, so a public repository can be cloned over HTTPS without a login. Only \
the latest version is fetched and decrypted with this machine's age key; this machine then \
remembers its revision and sync key. Where this machine knew the vault before (the same path), \
an older revision or another sync key is refused (exit code 4). In a terminal it then offers the \
Include for ~/.ssh/config and to start and unlock the agent.";

const STATUS_ABOUT: &str = "\
Show the vault's revision, the changes not pushed yet, the remote's revision and the agent.

It contacts the remote to read its latest revision (decrypting it when this machine has not \
seen it); --offline shows only what this machine knows.";

const PUSH_ABOUT: &str = "\
Publish the vault as the remote's only commit.

The remote keeps only the latest version: each push replaces the branch with one commit by \
\"keyward\", forced only with a lease on the tip it fetched and checked. If the remote holds a \
version this machine has not merged, push refuses (exit code 4): run `kw vault pull` first. A \
remote version older than one this machine has seen (a rollback) is replaced after a warning; \
one without this vault's sync key (not saved with its age key: a forgery, or another vault) \
only with --replace-unverified, or a y in a terminal. In a terminal it shows what changes and \
asks; otherwise pass --yes. The first push to a remote with older history replaces that \
history; old versions may stay reachable by commit hash and in existing clones.";

const PULL_ABOUT: &str = "\
Bring in the remote's latest version.

Without local changes the vault becomes the remote's version. With unpushed changes they are \
merged entry by entry (Host blocks by header, SSH and GPG keys by label) with the version this \
machine last synced as the base; then run `kw vault push`. Conflicting entries are asked about \
in a terminal (keep yours, theirs, or edit), or settled with --prefer; otherwise pull fails with \
exit code 4 and changes nothing. A remote revision older than one this machine has seen is \
refused (exit code 4): that would roll the vault back. So is a remote version without this \
vault's sync key, which only holders of its age key can read: anyone can encrypt a vault to the \
public recipient.

After a rekey on another machine, pull with --age-key-file and the new key file; with unpushed \
changes, run `kw vault rekey --age-key-file PATH` first.";

const EXPORT_ABOUT: &str = "\
Write an encrypted copy of the vault, or with --plaintext a readable decrypted one.

The encrypted copy (FILE, or - for stdout) needs no Git and restores with `kw vault import`. \
--plaintext prints the vault decrypted as TOML: revision, SSH configuration, keys with type, \
fingerprint, hosts and public key, and GPG keys with fingerprints and subkeys. Private keys \
show as \"(hidden; add --reveal-secrets)\" unless you add --reveal-secrets. It asks first in a \
terminal, otherwise needs --yes. A plaintext file is created with mode 0600, never inside the \
vault's repository, and cannot be imported.";

const IMPORT_ABOUT: &str = "\
Replace the working vault with an encrypted copy, after showing what changes.

The file is validated with this machine's age key and installed as it is; it asks first in a \
terminal, otherwise needs --yes. The next push publishes it as a new revision.";

const REKEY_ABOUT: &str = "\
Re-encrypt the vault to another age key, as a new revision.

Create a new key with --new-age-key (its passphrase comes from a terminal prompt, \
--passphrase-stdin or --passphrase-fd), or use an existing key file with --age-key-file. A new \
key is post-quantum (age1pq1…): this is how a vault moves from a classic key (age1…) to one, \
and it needs fnox 1.52.0 or newer. The current key must still open the vault. The new key's \
path is saved in settings, and the vault gets a new sync key (machines that knew the old one \
follow). An unlocked agent takes the re-encrypted vault and stays unlocked. After `kw vault \
push`, every machine needs the new key file (and, for a post-quantum key, fnox 1.52.0): `kw \
vault pull --age-key-file PATH`. The old key still opens older copies, including old versions \
GitHub may keep reachable by commit hash: those stay encrypted to it.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Prefer {
    /// Keep this machine's version of every conflicting entry
    Mine,
    /// Keep the remote's version of every conflicting entry
    Theirs,
}

#[derive(Subcommand)]
pub enum VaultCommand {
    /// Create an encrypted vault, its age key and its Git repository
    #[command(long_about = INIT_ABOUT)]
    Init {
        /// Create a new age key protected with a passphrase
        #[arg(long, conflicts_with = "recipient")]
        new_age_key: bool,
        /// Age key file: with --new-age-key where to create it, else an existing one to use
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
        /// Public age recipient (age1…) to encrypt to, for a key set up separately
        #[arg(long, value_name = "AGE_RECIPIENT")]
        recipient: Option<String>,
        /// Git URL to push to (origin); omit for a local-only vault
        #[arg(long, value_name = "URL", conflicts_with = "github")]
        remote: Option<String>,
        /// Create a public GitHub repository NAME with gh and use it as origin
        #[arg(long, value_name = "NAME")]
        github: Option<String>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        /// Create the public GitHub repository without asking (required when not in a terminal)
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Clone a vault from its Git remote and validate its latest version
    #[command(long_about = CLONE_ABOUT)]
    Clone {
        /// Git URL of the vault repository
        url: Option<String>,
        /// This machine's age key file (saved in settings once the clone worked)
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
    },
    /// Show the revision, unpushed changes, the remote's revision and the agent
    #[command(long_about = STATUS_ABOUT)]
    Status {
        /// Do not contact the remote
        #[arg(long)]
        offline: bool,
    },
    /// Replace the remote's vault with this one, as its only commit
    #[command(long_about = PUSH_ABOUT)]
    Push {
        /// Push without asking (required when not in a terminal)
        #[arg(long, short = 'y')]
        yes: bool,
        /// Also replace a remote version without this vault's sync key (a forgery, or another vault)
        #[arg(long)]
        replace_unverified: bool,
    },
    /// Bring in the remote's latest version, merging unpushed changes
    #[command(long_about = PULL_ABOUT)]
    Pull {
        /// This machine's age key file, if it moved or changed (saved once the pull worked)
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
        /// Settle every conflicting entry with this side, without asking
        #[arg(long, value_enum, value_name = "SIDE")]
        prefer: Option<Prefer>,
    },
    /// Write an encrypted copy of the vault, or a readable decrypted one
    #[command(long_about = EXPORT_ABOUT)]
    Export {
        /// New file to create, or - for stdout (--plaintext: stdout by default)
        file: Option<PathBuf>,
        /// Write the vault decrypted, as readable TOML (private keys hidden)
        #[arg(long)]
        plaintext: bool,
        /// With --plaintext, include private keys
        #[arg(long, requires = "plaintext")]
        reveal_secrets: bool,
        /// Write the decrypted vault without asking (required when not in a terminal)
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Replace the working vault with an encrypted copy, showing what changes
    #[command(long_about = IMPORT_ABOUT)]
    Import {
        /// Encrypted vault file, or - for stdin
        file: Option<PathBuf>,
        #[command(flatten)]
        yes: Yes,
    },
    /// Re-encrypt the vault to another age key
    #[command(long_about = REKEY_ABOUT)]
    Rekey {
        /// Create a new age key protected with a passphrase
        #[arg(long)]
        new_age_key: bool,
        /// Age key file: with --new-age-key where to create it, else an existing one to use
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        /// Re-encrypt without asking (required when not in a terminal)
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

pub fn run(p: &Paths, ui: &Ui, command: VaultCommand) -> Result<()> {
    match command {
        VaultCommand::Init {
            new_age_key,
            age_key_file,
            recipient,
            remote,
            github,
            passphrase,
            yes,
        } => init(
            p,
            ui,
            Init {
                new_age_key,
                age_key_file,
                recipient,
                remote,
                github,
                passphrase,
                yes,
            },
        ),
        VaultCommand::Clone { url, age_key_file } => clone(p, ui, url, age_key_file),
        VaultCommand::Status { offline } => {
            let status = sync::status(p, offline)?;
            vault::forget();
            ui.emit(&status, |out| show_status(out, &status))
        }
        VaultCommand::Push {
            yes,
            replace_unverified,
        } => push(p, ui, yes, replace_unverified),
        VaultCommand::Pull {
            age_key_file,
            prefer,
        } => {
            // Used for this pull; saved once it worked.
            let identity = age_key_file
                .map(|path| settings::use_identity(&path))
                .transpose()?;
            pull(p, ui, prefer, identity.as_deref())
        }
        VaultCommand::Export {
            file,
            plaintext,
            reveal_secrets,
            yes,
        } => {
            if plaintext {
                export_plaintext(p, ui, file, reveal_secrets, yes)
            } else {
                export_encrypted(p, ui, file)
            }
        }
        VaultCommand::Import { file, yes } => import(p, ui, file, yes.yes),
        VaultCommand::Rekey {
            new_age_key,
            age_key_file,
            passphrase,
            yes,
        } => rekey(p, ui, new_age_key, age_key_file, &passphrase, yes),
    }
}

// ---------------------------------------------------------------------------
// Shared pieces

/// Ask before an outward or replacing step whose answer defaults to yes;
/// without a terminal `yes` must be set.
fn proceed(ui: &Ui, yes: bool, question: &str, action: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !ui.interactive() {
        bail!(Exit::input(format!(
            "refusing to {action} without confirmation; pass --yes"
        )));
    }
    if ui.offer(question)? {
        Ok(())
    } else {
        bail!(Exit::failed("cancelled; nothing was changed"))
    }
}

/// `text` with a capital first letter, to start a sentence.
pub(crate) fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Changes as indented lines, at most `max` of them.
pub(crate) fn change_lines(changes: &[Change], max: usize) -> String {
    let mut text = String::new();
    for change in changes.iter().take(max) {
        text.push_str(&format!("  {change}\n"));
    }
    if changes.len() > max {
        text.push_str(&format!("  … and {} more\n", changes.len() - max));
    }
    text
}

/// The passphrase of a new age key: from --passphrase-stdin/--passphrase-fd,
/// else typed twice on a hidden prompt.
fn new_passphrase(ui: &Ui, given: &PassphraseArgs) -> Result<Zeroizing<String>> {
    if let Some(passphrase) = given.read()? {
        ensure!(
            !passphrase.is_empty(),
            Exit::input("the new age key needs a passphrase")
        );
        return Ok(passphrase);
    }
    loop {
        let first = ui.hidden("New age key passphrase: ", PassphraseArgs::FLAGS)?;
        if first.is_empty() {
            eprintln!("The age key needs a passphrase.");
            continue;
        }
        let second = ui.hidden("Repeat the passphrase: ", PassphraseArgs::FLAGS)?;
        if first == second {
            return Ok(first);
        }
        eprintln!("The passphrases differ; try again.");
    }
}

/// The passphrase of an existing protected key file, to read its recipient.
fn key_passphrase(
    ui: &Ui,
    given: &PassphraseArgs,
    path: &Path,
) -> impl FnOnce() -> Result<Zeroizing<String>> {
    move || match given.read()? {
        Some(passphrase) => Ok(passphrase),
        None => ui.hidden(
            &format!("Passphrase for age identity {}: ", path.display()),
            PassphraseArgs::FLAGS,
        ),
    }
}

/// An age key chosen for init or rekey.
enum KeyChoice {
    /// Created at the path once the command commits to it.
    New(NewKey, PathBuf, Zeroizing<String>),
    Existing(PathBuf, Recipient),
}

impl KeyChoice {
    fn recipient(&self) -> Recipient {
        match self {
            Self::New(key, _, _) => key.recipient(),
            Self::Existing(_, recipient) => recipient.clone(),
        }
    }

    fn path(&self) -> &Path {
        match self {
            Self::New(_, path, _) | Self::Existing(path, _) => path,
        }
    }

    /// Writes a new key file; nothing for an existing one.
    fn create(&self) -> Result<()> {
        if let Self::New(key, path, passphrase) = self {
            key.write(path, passphrase)?;
        }
        Ok(())
    }
}

/// The age key from --new-age-key or --age-key-file, else (in a terminal)
/// the person's choice. `None` when neither was given without a terminal.
fn choose_key(
    ui: &Ui,
    new_age_key: bool,
    age_key_file: Option<PathBuf>,
    passphrase: &PassphraseArgs,
    title: &str,
) -> Result<Option<KeyChoice>> {
    let new = match (new_age_key, &age_key_file) {
        (true, _) => true,
        (false, Some(_)) => false,
        (false, None) if ui.interactive() => {
            let choice = ui.prompt_select(
                title,
                false,
                &[
                    Choice::new("new", "Create a new one (asks for a passphrase)"),
                    Choice::new("existing", "Use an existing key file…"),
                ],
            )?;
            choice == "new"
        }
        (false, None) => return Ok(None),
    };
    if new {
        let path = match age_key_file {
            Some(path) => std::path::absolute(path)?,
            None => age_key::default_path()?,
        };
        ensure!(
            fs::symlink_metadata(&path).is_err(),
            Exit::input(format!(
                "{} already exists; pass another --age-key-file for the new key",
                path.display()
            ))
        );
        // A new key is post-quantum: before asking for its passphrase, the
        // fnox here must be able to use it.
        let key = NewKey::generate();
        vault::require_fnox(&key.recipient())?;
        let passphrase = new_passphrase(ui, passphrase)?;
        return Ok(Some(KeyChoice::New(key, path, passphrase)));
    }
    let path = match age_key_file {
        Some(path) => path,
        None => {
            let current = settings::identity_path()?;
            ui.path(
                None,
                "--age-key-file <PATH>",
                "Age key file",
                current.is_file().then_some(current.as_path()),
            )?
        }
    };
    let path = std::path::absolute(path)?;
    if !age_key::is_protected(&path)? && passphrase.given() {
        bail!(Exit::input(format!(
            "{} is not protected with a passphrase; leave out {}",
            path.display(),
            PassphraseArgs::FLAGS
        )));
    }
    let recipient = age_key::recipient(&path, key_passphrase(ui, passphrase, &path))?;
    vault::require_fnox(&recipient)?;
    Ok(Some(KeyChoice::Existing(path, recipient)))
}

/// Fails unless the key file opens `recipient`'s vaults; a protected key
/// file is checked only when its passphrase was given.
fn key_matches(ui: &Ui, given: &PassphraseArgs, path: &Path, recipient: &str) -> Result<()> {
    if age_key::is_protected(path)? && !given.given() {
        return Ok(());
    }
    let actual = age_key::recipient(path, key_passphrase(ui, given, path))?;
    ensure!(
        actual.to_string() == recipient,
        Exit::input(format!(
            "{} is the age key of {}, not of {}",
            path.display(),
            actual.short(),
            short(recipient)
        ))
    );
    Ok(())
}

fn keep_a_copy(path: Option<&Path>) {
    match path {
        Some(path) if !age_key::is_protected(path).unwrap_or(true) => eprintln!(
            "⚠ Keep a copy of your age key file {} somewhere safe, outside the vault: without \
             it nobody can open the vault, not even from GitHub.",
            path.display()
        ),
        Some(path) => eprintln!(
            "⚠ Keep a copy of your age key file {} and its passphrase somewhere safe, outside \
             the vault: without them nobody can open the vault, not even from GitHub.",
            path.display()
        ),
        None => eprintln!(
            "⚠ Keep a copy of your age key and its passphrase somewhere safe, outside the \
             vault: without them nobody can open the vault, not even from GitHub."
        ),
    }
}

/// Offers the Include of the agent's runtime config, unless it is there.
fn offer_include(p: &Paths, ui: &Ui) -> Result<()> {
    if !ui.interactive() {
        return Ok(());
    }
    let file = p.managed_config();
    let line = integration::include_line(&file)?;
    let config = crate::home()?.join(".ssh/config");
    let present = fs::read(&config).is_ok_and(|text| {
        text.split(|b| *b == b'\n')
            .any(|l| l.strip_suffix(b"\r").unwrap_or(l) == line.trim_end().as_bytes())
    });
    if !present
        && ui.offer(&format!(
            "Add `{}` to ~/.ssh/config, so ssh uses the vault's hosts and keys?",
            line.trim_end()
        ))?
    {
        p.prepare_runtime()?;
        integration::install_include(&file)?;
        eprintln!("Added the Include to {}", config.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// init

struct Init {
    new_age_key: bool,
    age_key_file: Option<PathBuf>,
    recipient: Option<String>,
    remote: Option<String>,
    github: Option<String>,
    passphrase: PassphraseArgs,
    yes: bool,
}

#[derive(Serialize)]
struct Initialized {
    repository: PathBuf,
    recipient: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    age_key_file: Option<PathBuf>,
    /// A new age key was created.
    created_age_key: bool,
    revision: u64,
}

const GITHUB_DEFAULT: &str = "keyward-vault";

/// gh, if it is installed, with the GitHub login it is signed in as.
fn gh_login() -> Option<Option<String>> {
    let out = Command::new("gh")
        .args(["api", "user", "--jq", ".login"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let login = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Some(
        (out.status.success() && !login.is_empty() && !login.contains(char::is_whitespace))
            .then_some(login),
    )
}

/// Creates a public GitHub repository with gh; returns its URL.
fn create_github(name: &str) -> Result<String> {
    ensure!(
        !name.is_empty()
            && !name.starts_with(['-', '.', '/'])
            && name.split('/').count() <= 2
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')),
        Exit::input(format!("invalid GitHub repository name {name:?}"))
    );
    let out = Command::new("gh")
        .args([
            "repo",
            "create",
            name,
            "--public",
            "--description",
            "Encrypted keyward vault (age)",
        ])
        .stdin(Stdio::null())
        .output()
        .context("could not run gh; install the GitHub CLI and run `gh auth login`")?;
    ensure!(
        out.status.success(),
        "gh could not create the repository {name}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let url = stdout
        .lines()
        .map(str::trim)
        .rfind(|line| line.contains("://"))
        .context("gh did not print the new repository's URL")?;
    Ok(url.to_owned())
}

fn init(p: &Paths, ui: &Ui, args: Init) -> Result<()> {
    let exists = vault::exists(p);
    if let Some(recipient) = &args.recipient {
        vault::require_fnox(&vault::parse_recipient(recipient)?)?;
    }
    if let Some(url) = &args.remote {
        sync::check_url(url)?;
    }
    if args.github.is_some() && !args.yes && !ui.interactive() {
        bail!(Exit::input(
            "refusing to create a public GitHub repository without confirmation; pass --yes"
        ));
    }
    // An existing vault keeps its age key: check what was given against it
    // (its recipient is public) before creating or saving anything.
    let existing = exists.then(|| vault::working_recipient(p)).transpose()?;
    if let Some(current) = &existing {
        ensure!(
            !args.new_age_key,
            Exit::input(format!(
                "a vault already exists at {}; to move it to a new age key, run `kw vault \
                 rekey --new-age-key`",
                p.repo.display()
            ))
        );
        if let Some(recipient) = &args.recipient {
            ensure!(
                recipient == current,
                Exit::input(format!(
                    "the vault at {} is encrypted to {}, not {}",
                    p.repo.display(),
                    short(current),
                    short(recipient)
                ))
            );
        }
    }
    // 1. The age key.
    let key = if args.recipient.is_some() && !args.new_age_key {
        None
    } else if existing.is_some() && args.age_key_file.is_none() {
        eprintln!("A vault already exists at {}", p.repo.display());
        None
    } else {
        let key = choose_key(
            ui,
            args.new_age_key,
            args.age_key_file.clone(),
            &args.passphrase,
            "Age key",
        )?;
        if key.is_none() {
            ui.require(
                None::<()>,
                "--new-age-key, --age-key-file <PATH> or --recipient <AGE_RECIPIENT>",
            )?;
        }
        key
    };
    let recipient = match (&args.recipient, &key, &existing) {
        (Some(recipient), _, _) => recipient.clone(),
        (None, Some(key), _) => key.recipient().to_string(),
        (None, None, Some(current)) => current.clone(),
        (None, None, None) => bail!(Exit::input("choose an age key for the vault")),
    };
    if let (Some(current), Some(key)) = (&existing, &key) {
        ensure!(
            key.recipient().to_string() == *current,
            Exit::input(format!(
                "{} is not the age key of the vault at {} (encrypted to {}); to move the vault \
                 to it, run `kw vault rekey --age-key-file {}`",
                key.path().display(),
                p.repo.display(),
                short(current),
                key.path().display()
            ))
        );
    }
    // The key file to save: the chosen one, or one given with --recipient.
    let identity = match (&key, &args.age_key_file) {
        (Some(key), _) => Some(key.path().to_owned()),
        (None, Some(path)) => {
            key_matches(ui, &args.passphrase, path, &recipient)?;
            Some(std::path::absolute(path)?)
        }
        (None, None) => None,
    };
    // 2. The vault. A new key file is written first (a vault must never be
    // encrypted to a key that was not saved); the setting only once the
    // vault opened or was created with it.
    if let Some(key) = &key {
        key.create()?;
        if matches!(key, KeyChoice::New(..)) {
            eprintln!(
                "Created the post-quantum age key {} ({})",
                key.path().display(),
                short(&recipient)
            );
        }
    }
    // A new key file that no vault or setting uses yet, if this fails.
    let orphan = |err: anyhow::Error| match &key {
        Some(KeyChoice::New(_, path, _)) => err.context(format!(
            "the new age key {} was created but is not in use; pass it with --age-key-file \
             to use it, or delete it",
            path.display()
        )),
        _ => err,
    };
    let created = identity
        .as_deref()
        .map(settings::use_identity)
        .transpose()
        .and_then(|_| vault::init(p, &recipient))
        .map_err(orphan)?;
    if created {
        sync::forget_state(p)?;
    }
    if let Some(path) = &identity {
        settings::set_identity(p, path)?;
    }
    // 3. Its remote.
    let remote = match (&args.remote, &args.github) {
        (Some(url), _) => Some(url.clone()),
        (None, Some(name)) => {
            if !args.yes {
                proceed(
                    ui,
                    false,
                    &format!("Create the public GitHub repository {name} with gh?"),
                    "create a public GitHub repository",
                )?;
            }
            Some(create_github(name)?)
        }
        (None, None) if ui.interactive() && sync::origin(p)?.is_none() => choose_remote(ui)?,
        (None, None) => None,
    };
    sync::init(p, remote.as_deref())?;
    // Read from the ciphertext this command just wrote or opened: no prompt.
    let current = vault::load(p)?;
    let mut revision = current.revision();
    keep_a_copy(key.as_ref().map(KeyChoice::path));
    // 4. Hosts and the Include.
    if ui.interactive() {
        // The guided `kw host import` of ~/.ssh/config: it lists the
        // entries and keys and asks; declining it is fine. With --json its
        // report would be a second object on stdout, so only for people.
        let ssh_config = crate::home()?.join(".ssh/config");
        if ssh_config.is_file()
            && current.config.is_empty()
            && !ui.json()
            && crate::cli::host::import::offer_user_config(p, ui)?
        {
            revision += 1;
        }
        offer_include(p, ui)?;
    }
    drop(current);
    vault::forget();
    let remote = remote.as_deref().map(sync::redact);
    let created = Initialized {
        repository: p.repo.clone(),
        recipient,
        remote: remote.clone(),
        age_key_file: identity,
        created_age_key: matches!(key, Some(KeyChoice::New(..))),
        revision,
    };
    ui.emit(&created, |out| {
        writeln!(out, "✓ Vault ready at {} (v{revision})", p.repo.display())?;
        if let Some(remote) = &remote {
            writeln!(
                out,
                "Run `kw vault push` to publish it to {} ({}).",
                sync::remote_name(remote),
                visible(remote)
            )?;
        }
        Ok(())
    })
}

fn choose_remote(ui: &Ui) -> Result<Option<String>> {
    let mut choices = Vec::new();
    match gh_login() {
        Some(Some(login)) => choices.push(Choice::new(
            "github",
            format!("Create public repo {login}/{GITHUB_DEFAULT} with gh"),
        )),
        Some(None) => choices.push(Choice::new(
            "github",
            format!(
                "Create public repo <you>/{GITHUB_DEFAULT} with gh (sign in first: gh auth login)"
            ),
        )),
        None => {}
    }
    choices.push(Choice::new("url", "Use an existing URL…"));
    choices.push(Choice::new("later", "Not now"));
    loop {
        let chosen = match ui
            .prompt_select("Sync to GitHub", false, &choices)?
            .as_str()
        {
            "github" => {
                let name = ui.prompt_text("Repository name", Some(GITHUB_DEFAULT))?;
                create_github(&name).inspect(|url| {
                    eprintln!(
                        "Created {url}. If Git asks for a password when you push, run \
                         `gh auth setup-git` once."
                    )
                })
            }
            "url" => {
                let url = ui.prompt_text("Git URL", None)?;
                sync::check_url(&url).map(|()| url)
            }
            _ => return Ok(None),
        };
        match chosen {
            Ok(url) => return Ok(Some(url)),
            // The vault exists already: choose again rather than stop here.
            Err(err) => eprintln!("error: {err:#}"),
        }
    }
}

// ---------------------------------------------------------------------------
// clone

#[derive(Serialize)]
struct Cloned<'a> {
    repository: &'a Path,
    remote: &'a str,
    age_key_file: PathBuf,
    revision: u64,
    commit: &'a str,
}

fn clone(p: &Paths, ui: &Ui, url: Option<String>, age_key_file: Option<PathBuf>) -> Result<()> {
    let url = ui.text(url, "<URL>", "Git URL of the vault", None)?;
    sync::check_url(&url)?;
    let identity = match age_key_file {
        Some(path) => Some(path),
        None if ui.interactive() => {
            let current = settings::identity_path()?;
            Some(ui.path(
                None,
                "--age-key-file <PATH>",
                "This machine's age key file",
                current.is_file().then_some(current.as_path()),
            )?)
        }
        None if settings::load()?.age_key_file.is_some()
            || settings::default_identity()?.is_file() =>
        {
            None
        }
        None => bail!(Exit::input(
            "no age identity is configured on this machine; pass --age-key-file <PATH>"
        )),
    };
    // Used for this clone; saved once it opened the vault.
    let identity = identity
        .map(|path| settings::use_identity(&path))
        .transpose()?;
    let cloned = sync::clone_repo(p, &url)?;
    if let Some(path) = &identity {
        settings::set_identity(p, path)?;
    }
    let shown = sync::redact(&url);
    let report = Cloned {
        repository: &p.repo,
        remote: &shown,
        age_key_file: settings::identity_path()?,
        revision: cloned.revision,
        commit: &cloned.commit,
    };
    ui.emit(&report, |out| {
        writeln!(
            out,
            "✓ Cloned v{} into {}",
            cloned.revision,
            p.repo.display()
        )
    })?;
    if ui.interactive() {
        offer_include(p, ui)?;
        if ui.offer("Start and unlock the agent now?")? {
            agent::start(p, agent::CLI_PREFIX, None)?;
            let reply = agent::unlock(p)?;
            eprintln!("{reply}");
        }
    }
    vault::forget();
    Ok(())
}

// ---------------------------------------------------------------------------
// status

pub(crate) fn show_status(out: &mut dyn Write, status: &sync::Status) -> io::Result<()> {
    writeln!(
        out,
        "Vault:   v{} in {}",
        status.revision,
        status.repository.display()
    )?;
    match status.synced_revision {
        Some(synced) => writeln!(out, "Synced:  v{synced} (last pushed or pulled here)")?,
        None => writeln!(out, "Synced:  never pushed or pulled from this machine")?,
    }
    if status.unpushed.is_empty() && status.synced_revision.is_some_and(|s| s != status.revision) {
        writeln!(
            out,
            "Changes: v{} is not pushed yet (it changes no entry)",
            status.revision
        )?;
    } else if status.unpushed.is_empty() {
        writeln!(out, "Changes: none to push")?;
    } else {
        writeln!(out, "Changes not pushed yet:")?;
        write!(out, "{}", change_lines(&status.unpushed, 50))?;
    }
    match &status.remote {
        None => writeln!(out, "Remote:  none (local only)")?,
        Some(remote) => {
            let name = sync::remote_name(&remote.url);
            let at = format!("{name} ({})", visible(&remote.url));
            let version = remote
                .revision
                .map_or_else(String::new, |r| format!("v{r} "));
            match remote.state {
                "synced" => writeln!(
                    out,
                    "Remote:  {version}on {at}, the version this machine last synced"
                )?,
                "newer" => writeln!(out, "Remote:  {version}on {at}, newer: run `kw vault pull`")?,
                "older" => writeln!(
                    out,
                    "Remote:  {version}on {at}, OLDER than v{} seen here: a rollback; pull \
                     refuses it, push restores the newest version",
                    status.seen_revision.unwrap_or_default()
                )?,
                "unverified" => writeln!(
                    out,
                    "Remote:  {version}on {at}, WITHOUT this vault's sync key: not saved with \
                     its age key (a forgery, or another vault); pull refuses it, push replaces it"
                )?,
                "empty" => writeln!(out, "Remote:  {at} has no vault yet: run `kw vault push`")?,
                _ => match &remote.error {
                    Some(error) => writeln!(out, "Remote:  {at} could not be reached: {error}")?,
                    None => writeln!(
                        out,
                        "Remote:  {at}, not contacted (--offline){}",
                        remote
                            .revision
                            .map_or_else(String::new, |r| format!("; last synced v{r}"))
                    )?,
                },
            }
        }
    }
    let agent = &status.agent;
    let state = match (agent.running, agent.identities) {
        (false, _) => "not running".to_owned(),
        (true, None) => "running, locked".to_owned(),
        (true, Some(n)) => format!("running, unlocked ({n} SSH keys)"),
    };
    writeln!(out, "Agent:   {state}")
}

// ---------------------------------------------------------------------------
// push and pull

/// The warnings `vault push` shows about a plan before it asks: the remote
/// loses older history, was rolled back, or holds another vault.
pub(crate) fn push_warnings(plan: &sync::PushPlan) -> Vec<String> {
    let name = sync::remote_name(&plan.url);
    let mut warnings = Vec::new();
    if plan.history {
        warnings.push(format!(
            "⚠ {} keeps only the latest version from now on: this push replaces the older \
             history of {} with a single commit. Older versions may stay reachable by their \
             commit hash on {name} and in existing clones.",
            capital(name),
            visible(&plan.url)
        ));
    }
    if let (Some(seen), Some(old)) = (plan.rollback, plan.replaces) {
        warnings.push(format!(
            "⚠ {} holds v{old}, older than v{seen}, which this machine has seen: it was rolled \
             back. This push restores a newer version; changes made on top of the rolled-back \
             one are not merged (they show below as removed or changed).",
            capital(name)
        ));
    }
    if plan.foreign {
        warnings.push(format!(
            "⚠ {} holds a vault without this vault's sync key: it was not saved with this \
             vault's age key (a forgery, or another vault). This push replaces it.",
            capital(name)
        ));
    }
    warnings
}

/// What `vault push` asks about: "Replace GitHub v13 with v14:" and the
/// changes.
pub(crate) fn push_summary(plan: &sync::PushPlan) -> String {
    let name = sync::remote_name(&plan.url);
    let summary = match plan.replaces {
        Some(old) => format!("Replace {name} v{old} with v{}:", plan.revision),
        None => format!(
            "Publish v{} to {name} (it holds no vault yet):",
            plan.revision
        ),
    };
    let mut text = format!("{summary}\n");
    text.push_str(&change_lines(&plan.changes, 30));
    if plan.changes.is_empty() {
        text.push_str("  (no changes to the entries)\n");
    }
    text
}

/// What `vault push` reports when it is done (`asked`: the changes were
/// shown before, so they are not repeated).
pub(crate) fn pushed_lines(pushed: &sync::Pushed, name: &str, asked: bool) -> String {
    if !pushed.pushed {
        return format!(
            "{} already holds v{}; nothing to push\n",
            capital(name),
            pushed.revision
        );
    }
    let mut text = match pushed.replaced {
        Some(old) => format!(
            "✓ Pushed v{} to {name}, replacing v{old}\n",
            pushed.revision
        ),
        None => format!("✓ Pushed v{} to {name}\n", pushed.revision),
    };
    if !asked {
        text.push_str(&change_lines(&pushed.changes, 30));
    }
    text
}

fn push(p: &Paths, ui: &Ui, yes: bool, replace_unverified: bool) -> Result<()> {
    // Asking shows the changes; the result then need not repeat them.
    let mut asked = false;
    let pushed = sync::push(p, |plan| {
        let name = sync::remote_name(&plan.url);
        for warning in push_warnings(plan) {
            eprintln!("{warning}");
        }
        // Replacing a version that is not this vault's takes more than --yes.
        let foreign = plan.foreign && !replace_unverified;
        if foreign && !ui.interactive() {
            bail!(Exit::input(
                "refusing to replace a remote vault without this vault's sync key; pass \
                 --replace-unverified"
            ));
        }
        asked = (!yes || foreign) && ui.interactive();
        if asked {
            eprint!("{}", push_summary(plan));
        }
        if foreign {
            ui.confirm(false, &foreign_action(name))
        } else {
            proceed(ui, yes, "Push?", &format!("replace the vault on {name}"))
        }
    })?;
    vault::forget();
    // A push changes no entry; only a failure to follow it is worth saying.
    super::pubkey::agent_warning(&pushed.agent);
    let url = sync::origin(p)?.unwrap_or_default();
    let name = sync::remote_name(&url);
    ui.emit(&pushed, |out| {
        write!(out, "{}", pushed_lines(&pushed, name, asked))
    })
}

/// What `vault push` asks before replacing a remote vault without this
/// vault's sync key.
pub(crate) fn foreign_action(name: &str) -> String {
    format!("replace the vault on {name}, which lacks this vault's sync key")
}

/// Opens both versions of a configuration entry in the editor.
fn edit_conflict(conflict: &Conflict) -> Result<String> {
    let dir = tempfile::Builder::new()
        .prefix("kw-merge")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = dir.path().join("entry.conf");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(merge::edit_template(conflict).as_bytes())?;
    let editor = env::var("VISUAL")
        .ok()
        .filter(|e| !e.trim().is_empty())
        .or_else(|| env::var("EDITOR").ok().filter(|e| !e.trim().is_empty()))
        .unwrap_or_else(|| "vi".into());
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("{editor} \"$1\""))
        .arg("sh")
        .arg(&path)
        .status()
        .with_context(|| format!("could not start the editor {editor}"))?;
    ensure!(status.success(), "the editor {editor} failed ({status})");
    let text = fs::read_to_string(&path).context("read the edited entry")?;
    merge::check_edit(conflict, &text)?;
    Ok(text)
}

fn ask(ui: &Ui, conflict: &Conflict) -> Result<Resolution> {
    eprintln!("{conflict}");
    let mut choices = vec![
        Choice::new("yours", "keep this machine's version"),
        Choice::new("theirs", "keep the remote's version"),
    ];
    if conflict.editable {
        choices.push(Choice::new("edit", "edit both versions in your editor"));
    }
    loop {
        match ui.prompt_select("Keep", false, &choices)?.as_str() {
            "yours" => return Ok(Resolution::Mine),
            "theirs" => return Ok(Resolution::Theirs),
            _ => match edit_conflict(conflict) {
                Ok(text) => return Ok(Resolution::Edited(text)),
                Err(err) => eprintln!("error: {err:#}"),
            },
        }
    }
}

fn pull(p: &Paths, ui: &Ui, prefer: Option<Prefer>, identity: Option<&Path>) -> Result<()> {
    let mut resolve = |conflict: &Conflict| -> Result<Option<Resolution>> {
        Ok(match prefer {
            Some(Prefer::Mine) => Some(Resolution::Mine),
            Some(Prefer::Theirs) => Some(Resolution::Theirs),
            None if ui.interactive() => Some(ask(ui, conflict)?),
            None => None,
        })
    };
    let pulled = sync::pull(p, &mut resolve)?;
    vault::forget();
    if let Some(path) = identity {
        settings::set_identity(p, path)?;
    }
    let url = sync::origin(p)?.unwrap_or_default();
    let name = sync::remote_name(&url);
    ui.emit(&pulled, |out| {
        write!(out, "{}", pulled_lines(&pulled, name))?;
        if matches!(pulled.result, "merged" | "updated") {
            super::pubkey::report_agent(ui, out, &pulled.agent, None)?;
        }
        Ok(())
    })
}

/// What `vault pull` reports when it is done (without the agent's line).
pub(crate) fn pulled_lines(pulled: &sync::Pulled, name: &str) -> String {
    match pulled.result {
        "merged" => format!(
            "✓ Merged as v{}. Run `kw vault push` to publish it.\n{}",
            pulled.revision,
            change_lines(&pulled.changes, 30)
        ),
        "updated" => format!(
            "✓ Updated to v{} from {name}\n{}",
            pulled.revision,
            change_lines(&pulled.changes, 30)
        ),
        _ if pulled.unpushed => format!(
            "Already up to date with {name} (v{}); your changes (v{}) are not pushed yet: run \
             `kw vault push`\n",
            pulled.remote_revision, pulled.revision
        ),
        _ => format!(
            "Already up to date with {name} (v{})\n",
            pulled.remote_revision
        ),
    }
}

// ---------------------------------------------------------------------------
// export and import

fn export_encrypted(p: &Paths, ui: &Ui, file: Option<PathBuf>) -> Result<()> {
    let file = ui.path(file, "<FILE>", "File to create", None)?;
    if file == Path::new("-") {
        ui.no_json("vault export - writes the vault to stdout")?;
        return vault::export(p, &file);
    }
    vault::export(p, &file)?;
    #[derive(Serialize)]
    struct Exported<'a> {
        file: &'a Path,
    }
    ui.emit(&Exported { file: &file }, |out| {
        writeln!(out, "Exported the encrypted vault to {}", file.display())
    })
}

/// A plaintext export goes to a new file outside the vault's repository.
pub(crate) fn plaintext_target(p: &Paths, file: &Path) -> Result<PathBuf> {
    let target = std::path::absolute(file)?;
    let parent = target
        .parent()
        .context("invalid export path")?
        .canonicalize()
        .with_context(|| format!("no directory for {}", target.display()))?;
    let repo = p.repo.canonicalize().unwrap_or_else(|_| p.repo.clone());
    ensure!(
        !parent.starts_with(&repo),
        Exit::input(format!(
            "refusing to write a decrypted vault inside the vault's repository {}; choose a \
             file elsewhere",
            p.repo.display()
        ))
    );
    ensure!(
        fs::symlink_metadata(&target).is_err(),
        Exit::input(format!(
            "{} already exists; choose a new file",
            target.display()
        ))
    );
    Ok(target)
}

fn export_plaintext(
    p: &Paths,
    ui: &Ui,
    file: Option<PathBuf>,
    reveal: bool,
    yes: bool,
) -> Result<()> {
    let file = file.unwrap_or_else(|| PathBuf::from("-"));
    let target = if file == Path::new("-") {
        ui.no_json("vault export --plaintext - prints the vault to stdout")?;
        None
    } else {
        Some(plaintext_target(p, &file)?)
    };
    vault::require(p)?;
    if !yes && ui.interactive() {
        let verb = match &target {
            None => "Prints your vault decrypted".to_owned(),
            Some(target) => format!("Writes your vault decrypted to {}", target.display()),
        };
        if reveal {
            eprintln!("⚠ {verb}, including private keys.");
        } else {
            eprintln!("⚠ {verb}. Private keys stay hidden unless you add --reveal-secrets.");
        }
    }
    let action = match &target {
        None => "print the decrypted vault".to_owned(),
        Some(target) => format!("write the decrypted vault to {}", target.display()),
    };
    ui.confirm(yes, &action)?;
    let text = export::plaintext(p, reveal)?;
    let Some(target) = target else {
        io::stdout().lock().write_all(text.as_bytes())?;
        return Ok(());
    };
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
        .with_context(|| format!("create {}", target.display()))?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    #[derive(Serialize)]
    struct Exported<'a> {
        file: &'a Path,
        plaintext: bool,
        secrets_revealed: bool,
    }
    let exported = Exported {
        file: &target,
        plaintext: true,
        secrets_revealed: reveal,
    };
    ui.emit(&exported, |out| {
        writeln!(
            out,
            "Wrote the decrypted vault to {} (mode 0600){}",
            target.display(),
            if reveal { ", with private keys" } else { "" }
        )
    })
}

/// What `vault import` asks before it replaces the vault.
pub(crate) const IMPORT_ACTION: &str = "replace the current vault with this backup";

/// How a backup differs from the current vault, as `vault import` shows it.
pub(crate) fn import_summary(info: &vault::Imported) -> String {
    let mut text = match (&info.unreadable, info.replaced) {
        (Some(why), _) => {
            format!("The current vault could not be opened ({why}); it cannot be compared.\n")
        }
        (None, Some(current)) if info.changes.is_empty() => format!(
            "The backup (v{}) has the same entries as the current vault (v{current}).\n",
            info.revision
        ),
        (None, Some(current)) => format!(
            "The backup (v{}) differs from the current vault (v{current}):\n",
            info.revision
        ),
        (None, None) => String::new(),
    };
    if info.unreadable.is_none() {
        text.push_str(&change_lines(&info.changes, 50));
    }
    text
}

fn import(p: &Paths, ui: &Ui, file: Option<PathBuf>, yes: bool) -> Result<()> {
    let file = ui.path(file, "<FILE>", "Encrypted vault file", None)?;
    let imported = vault::import(p, &file, |info| {
        if ui.interactive() && !yes {
            eprint!("{}", import_summary(info));
        }
        ui.confirm(yes, IMPORT_ACTION)
    })?;
    #[derive(Serialize)]
    struct Imported<'a> {
        repository: &'a Path,
        file: &'a Path,
        revision: u64,
        replaced: Option<u64>,
        changes: &'a [Change],
        agent: &'a agent::Refreshed,
    }
    let report = Imported {
        repository: &p.repo,
        file: &file,
        revision: imported.revision,
        replaced: imported.replaced,
        changes: &imported.changes,
        agent: &imported.agent,
    };
    ui.emit(&report, |out| {
        writeln!(
            out,
            "Installed {} (v{}) as the working vault",
            file.display(),
            imported.revision
        )?;
        super::pubkey::report_agent(ui, out, &imported.agent, None)
    })
}

// ---------------------------------------------------------------------------
// rekey

fn rekey(
    p: &Paths,
    ui: &Ui,
    new_age_key: bool,
    age_key_file: Option<PathBuf>,
    passphrase: &PassphraseArgs,
    yes: bool,
) -> Result<()> {
    vault::require(p)?;
    if !new_age_key && age_key_file.is_none() {
        ui.require(None::<()>, "--new-age-key or --age-key-file <PATH>")?;
    }
    if !yes && !ui.interactive() {
        bail!(Exit::input(
            "refusing to re-encrypt the vault without confirmation; pass --yes"
        ));
    }
    // The key file that opens the vault now, to name once it is replaced.
    let previous_key = settings::identity_path()?;
    let key = choose_key(ui, new_age_key, age_key_file, passphrase, "New age key")?
        .context("no age key chosen")?;
    let recipient = key.recipient();
    let kind = if recipient.is_post_quantum() {
        "post-quantum age key"
    } else {
        "classic age key"
    };
    let rekeyed = sync::rekey(p, &recipient, |vault| {
        if !yes && ui.interactive() {
            eprintln!("After you push, every machine needs the new key file to open the vault.");
        }
        ui.confirm(
            yes,
            &format!(
                "re-encrypt the vault (v{}) for the {kind} {}",
                vault.revision(),
                recipient.short()
            ),
        )?;
        key.create()
    })
    .map_err(|err| match &key {
        // Created, but the vault was not re-encrypted to it: say so. (Once
        // the vault is written, the key is in use whatever failed after.)
        KeyChoice::New(_, path, _)
            if path.exists() && vault::working_recipient(p).ok() != Some(recipient.to_string()) =>
        {
            err.context(format!(
                "the new age key {} was created but is not in use; pass it with \
                 --age-key-file to use it, or delete it",
                path.display()
            ))
        }
        _ => err,
    })?;
    vault::forget();
    settings::set_identity(p, key.path()).with_context(|| {
        format!(
            "the vault is now encrypted to {}; save its key with `kw settings set \
             age-key-file {}`",
            recipient.short(),
            key.path().display()
        )
    })?;
    keep_a_copy(Some(key.path()));
    let previous_key = (previous_key != key.path()).then_some(previous_key);
    #[derive(Serialize)]
    struct Report<'a> {
        recipient: &'a str,
        previous: &'a str,
        post_quantum: bool,
        revision: u64,
        age_key_file: &'a Path,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_age_key_file: Option<&'a Path>,
        created_age_key: bool,
        /// Versions encrypted to the old classic key reached a remote.
        classic_published: bool,
        agent: &'a agent::Refreshed,
    }
    // A rekey changes no entry; only a failure to follow it is worth saying.
    super::pubkey::agent_warning(&rekeyed.agent);
    let report = Report {
        recipient: &rekeyed.recipient,
        previous: &rekeyed.previous,
        post_quantum: recipient.is_post_quantum(),
        revision: rekeyed.revision,
        age_key_file: key.path(),
        previous_age_key_file: previous_key.as_deref(),
        created_age_key: matches!(key, KeyChoice::New(..)),
        classic_published: rekeyed.classic_published,
        agent: &rekeyed.agent,
    };
    let after = After {
        post_quantum: recipient.is_post_quantum(),
        protected: age_key::is_protected(key.path()).unwrap_or(true),
        key: key.path(),
        previous: previous_key.as_deref(),
        fnox_default: previous_key
            .as_deref()
            .is_some_and(|old| settings::default_identity().is_ok_and(|d| d == old)),
    };
    ui.emit(&report, |out| {
        write!(out, "{}", rekeyed_lines(&rekeyed, kind, &after))
    })
}

/// What a rekey moved to, for `rekeyed_lines`.
struct After<'a> {
    post_quantum: bool,
    /// The new key file is protected with a passphrase.
    protected: bool,
    key: &'a Path,
    /// The key file that opened the vault before, if another one.
    previous: Option<&'a Path>,
    /// That file is fnox's own default identity, which may open more.
    fnox_default: bool,
}

/// What `vault rekey` tells people once the vault is re-encrypted: what
/// the agent did, what every other machine needs, the old key file, and
/// what versions already published keep.
fn rekeyed_lines(rekeyed: &sync::Rekeyed, kind: &str, after: &After<'_>) -> String {
    let mut text = format!(
        "✓ Re-encrypted the vault as v{} for the {kind} {} (key file {}). Run `kw vault push` \
         to publish it.\n",
        rekeyed.revision,
        short(&rekeyed.recipient),
        after.key.display()
    );
    // The agent never reads the key file: an unlocked one got the
    // re-encrypted vault from this command and stays unlocked.
    let next_unlock = if after.protected {
        "asks for the new key's passphrase"
    } else {
        "uses the new key file"
    };
    match &rekeyed.agent {
        agent::Refreshed::Updated(_) => text.push_str(&format!(
            "✓ The agent stays unlocked: it holds the re-encrypted vault. The next `kw agent \
             unlock` {next_unlock}.\n"
        )),
        agent::Refreshed::Locked => text.push_str(&format!(
            "The agent is locked: `kw agent unlock` now {next_unlock}.\n"
        )),
        // Not running: `kw agent unlock` uses the new key like any command;
        // failed: agent_warning said what to do.
        _ => {}
    }
    let fnox = if after.post_quantum {
        let [major, minor, patch] = vault::PQ_FNOX;
        format!("fnox {major}.{minor}.{patch} or newer and ")
    } else {
        String::new()
    };
    text.push_str(&format!(
        "Every other machine needs {fnox}a copy of {}: there, run `kw vault pull --age-key-file \
         PATH` after this push.\n",
        after.key.display()
    ));
    let revision = rekeyed.revision;
    match after.previous {
        Some(previous) if after.fnox_default => text.push_str(&format!(
            "The old key {} is fnox's default identity: keep it if fnox uses it for other \
             secrets. For this vault it opens only copies from before v{revision} (backups, old \
             commits).\n",
            previous.display()
        )),
        Some(previous) => text.push_str(&format!(
            "Once every machine has pulled v{revision}, the old key file {} opens only copies \
             from before it (backups, old commits GitHub may keep reachable by hash): delete it \
             then, unless you keep those or something else uses it.\n",
            previous.display()
        )),
        None => text.push_str(&format!(
            "The old key opens only copies from before v{revision} (backups, old commits GitHub \
             may keep reachable by hash).\n"
        )),
    }
    if rekeyed.classic_published {
        text.push_str(
            "⚠ Versions already pushed stay encrypted to the old classic key. If someone may \
             have copied them, rotate the SSH and OpenPGP keys they hold (kw key rotate, kw gpg \
             subkey).\n",
        );
    }
    text
}
