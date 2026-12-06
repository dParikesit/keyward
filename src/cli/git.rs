//! `kw git`: git signs commits and tags with a vault key by calling `kw`
//! (as gpg.program for OpenPGP, as gpg.ssh.program for SSH), and pushes to
//! and pulls from GitHub with an SSH key from the vault.
//!
//! `kw git setup` records what it sets in the same git config file, under
//! `[keyward]` (`set` and the earlier values in `was`), so `kw git reset`
//! removes exactly that and restores what was there before.
use super::{
    Yes, compat,
    gpg::{agent_ready, offer_unlock},
    visible,
};
use crate::config;
use crate::{
    Paths, agent,
    error::Exit,
    gpg,
    ui::{Choice, Ui},
    vault::{self, KeyInfo},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const GITHUB: &str = "github.com";

/// The Host entry `--auth` adds when the vault has none for github.com:
/// links name an alias the configuration defines.
fn github_host() -> Vec<crate::config::hosts::Op> {
    use crate::config::hosts::Op;
    vec![
        Op::Set("HostName".into(), GITHUB.into()),
        Op::Set("User".into(), "git".into()),
    ]
}
const SIGNERS: &str = "allowed_signers";
const SIGNERS_HEADER: &str =
    "# Signers git accepts for SSH signatures; kw git setup adds yours (namespaces=\"git\").\n";

#[derive(Subcommand)]
pub enum GitCommand {
    /// Make git sign commits (and tags) with a vault key through kw, and pick the key for GitHub
    #[command(long_about = SETUP_ABOUT)]
    Setup(SetupArgs),
    /// Show how git signs, globally and in this repository, and whether it works
    #[command(long_about = STATUS_ABOUT)]
    Status,
    /// Remove the git settings kw git setup made, restoring the values they replaced
    #[command(long_about = RESET_ABOUT)]
    Reset {
        /// Reset the settings for all repositories (git config --global)
        #[arg(long, conflicts_with = "repo")]
        global: bool,
        /// Reset the settings of the current repository only
        #[arg(long)]
        repo: bool,
        #[command(flatten)]
        yes: Yes,
    },
}

const SETUP_ABOUT: &str = "\
Make git sign commits (and tags) with a vault key through kw, and pick the SSH key git pushes \
to and pulls from GitHub with.

With an OpenPGP key, git runs kw as gpg.program and user.signingkey is the key's primary \
fingerprint, so moving ★ to another subkey needs no git change. With an SSH key, git runs kw as \
gpg.ssh.program, user.signingkey is the public key, and gpg.ssh.allowedSignersFile is \
~/.config/keyward/allowed_signers with your git user.email. Secret keys stay in the vault and the \
agent: signing needs an unlocked agent and never prompts.

In a terminal kw asks where to apply the settings, which key signs, whether tags are signed too, \
and which SSH key GitHub gets; then it shows every change, offers to add public keys to GitHub \
with gh, and asks before applying. Afterwards it makes a test signature and, for a GitHub key, \
checks ssh -T git@github.com. Without a terminal, pass --global or --repo, --sign and --yes.

--sign takes gpg:LABEL (an OpenPGP key), ssh:KEY (an SSH key label or SHA256 fingerprint) or \
none (commit.gpgsign and tag.gpgsign false). --auth links an SSH key to the host github.com in \
the vault (other keys are unlinked from it, and a Host github.com entry is added if the vault has \
none); an unlocked agent gets the change at once.";

const STATUS_ABOUT: &str = "\
Show how git signs, for all repositories and in the current one: the method and key, whether git \
runs kw, whether the agent holds the key, whether git user.email matches it (GitHub shows \
Verified only then) and, when gh is installed and logged in, whether GitHub has the public key. \
Also shows the SSH key linked to github.com for pushing and pulling.";

const RESET_ABOUT: &str = "\
Remove the git settings kw git setup made, restoring the values they replaced. A setting changed \
since setup is left as it is. The allowed-signers line setup added goes too. Vault links (such as \
the key for github.com) stay; use kw host unlink for those.";

/// The flags of `kw git setup`.
#[derive(Args, Default)]
pub struct SetupArgs {
    /// Apply to all repositories (git config --global)
    #[arg(long, conflicts_with = "repo")]
    pub global: bool,
    /// Apply to the current repository only (its .git/config)
    #[arg(long)]
    pub repo: bool,
    /// Sign commits with gpg:LABEL, ssh:KEY or none
    #[arg(long, value_name = "METHOD")]
    pub sign: Option<String>,
    /// Sign tags too (asked in a terminal)
    #[arg(long)]
    pub sign_tags: bool,
    /// Push to and pull from GitHub with this SSH key (label or SHA256 fingerprint)
    #[arg(long, value_name = "KEY")]
    pub auth: Option<String>,
    /// Add the public keys to your GitHub account with gh (asked in a terminal)
    #[arg(long)]
    pub upload: bool,
    #[command(flatten)]
    pub yes: Yes,
}

pub fn run(p: &Paths, ui: &Ui, command: GitCommand) -> Result<()> {
    match command {
        GitCommand::Setup(args) => setup(p, ui, args),
        GitCommand::Status => status(p, ui),
        GitCommand::Reset { global, repo, yes } => reset(ui, global, repo, yes),
    }
}

/// Where git settings go.
#[derive(Clone, Debug)]
pub(crate) enum Scope {
    Global,
    Repo(PathBuf),
}

fn git() -> Command {
    let mut command = Command::new("git");
    command.stdin(Stdio::null());
    command
}

fn output_text(bytes: Vec<u8>) -> String {
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if text.ends_with('\n') {
        text.pop();
    }
    text
}

impl Scope {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Repo(_) => "repository",
        }
    }

    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Global => "all repositories (git config --global)".into(),
            Self::Repo(dir) => format!("this repository only ({})", dir.display()),
        }
    }

    fn config(&self) -> Command {
        let mut command = git();
        match self {
            Self::Global => command.args(["config", "--global"]),
            Self::Repo(dir) => command.arg("-C").arg(dir).args(["config", "--local"]),
        };
        command
    }

    fn run(&self, args: &[&str], ok: &[i32]) -> Result<Option<String>> {
        let out = self
            .config()
            .args(args)
            .output()
            .context("could not run git")?;
        match out.status.code() {
            Some(0) => Ok(Some(output_text(out.stdout))),
            Some(code) if ok.contains(&code) => Ok(None),
            _ => bail!(
                "git config {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    /// The value git uses: the last one of a multi-valued key.
    fn get(&self, key: &str) -> Result<Option<String>> {
        match self.run(&["--get", key], &[1, 2]) {
            // 2: several values (or another error, which --get-all reports).
            Ok(None) if self.run(&["--get-all", key], &[1])?.is_some() => {
                Ok(self.get_all(key)?.pop())
            }
            other => other,
        }
    }

    fn get_all(&self, key: &str) -> Result<Vec<String>> {
        Ok(self
            .run(&["--get-all", key], &[1])?
            .map(|all| all.lines().map(str::to_owned).collect())
            .unwrap_or_default())
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.run(&["--replace-all", key, value], &[]).map(drop)
    }

    fn add(&self, key: &str, value: &str) -> Result<()> {
        self.run(&["--add", key, value], &[]).map(drop)
    }

    fn unset(&self, key: &str) -> Result<()> {
        // 5: the key was not set.
        self.run(&["--unset-all", key], &[5]).map(drop)
    }
}

/// The top directory of the git repository around the current directory.
fn repo_root() -> Option<PathBuf> {
    let out = git()
        .args(["rev-parse", "--show-toplevel"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| PathBuf::from(output_text(out.stdout)))
}

/// A setting as git sees it in `dir` (all config files merged).
fn effective(dir: Option<&Path>, key: &str) -> Option<String> {
    let mut command = git();
    if let Some(dir) = dir {
        command.arg("-C").arg(dir);
    }
    let out = command
        .args(["config", "--get", key])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| output_text(out.stdout))
}

fn is_true(value: Option<&str>) -> bool {
    value.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
}

/// `kw` as git should run it: the first `kw` on PATH if it is keyward (it
/// follows upgrades, such as a mise shim), else this executable.
fn kw_program() -> Result<(PathBuf, Option<String>)> {
    let exe = env::current_exe()?;
    let real = fs::canonicalize(&exe).ok();
    let path = env::var_os("PATH").unwrap_or_default();
    let found = env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("kw"))
        .find(|c| {
            fs::metadata(c).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        });
    let note = match found {
        Some(candidate) if fs::canonicalize(&candidate).ok() == real || is_keyward(&candidate) => {
            return Ok((candidate, None));
        }
        Some(candidate) => format!(
            "{} is not keyward's kw; git will run {}",
            candidate.display(),
            exe.display()
        ),
        None => format!(
            "kw is not on PATH; git will run {} (run kw git setup again after moving it)",
            exe.display()
        ),
    };
    Ok((exe, Some(note)))
}

/// `candidate --version` names keyward's kw.
fn is_keyward(candidate: &Path) -> bool {
    Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success() && String::from_utf8_lossy(&out.stdout).starts_with("kw ")
        })
}

/// What `[keyward]` in a git config file says setup set.
#[derive(Default)]
pub(crate) struct Managed {
    set: BTreeMap<String, String>,
    was: BTreeMap<String, String>,
    signers: Vec<String>,
}

fn pairs(values: Vec<String>) -> BTreeMap<String, String> {
    values
        .into_iter()
        .filter_map(|v| v.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
        .collect()
}

fn managed(scope: &Scope) -> Result<Managed> {
    Ok(Managed {
        set: pairs(scope.get_all("keyward.set")?),
        was: pairs(scope.get_all("keyward.was")?),
        signers: scope.get_all("keyward.signer")?,
    })
}

/// What resetting one managed key did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Undo {
    Removed,
    Restored,
    /// Changed since setup: left alone.
    Kept,
}

fn undo(scope: &Scope, key: &str, set: &str, was: Option<&String>) -> Result<Undo> {
    if scope.get(key)?.as_deref() != Some(set) {
        return Ok(Undo::Kept);
    }
    Ok(match was {
        Some(old) => {
            scope.set(key, old)?;
            Undo::Restored
        }
        None => {
            scope.unset(key)?;
            Undo::Removed
        }
    })
}

fn signers_file() -> Result<PathBuf> {
    Ok(gpg::config_dir()?.join(SIGNERS))
}

/// Adds and removes whole lines of the allowed-signers file.
fn edit_signers(add: Option<&str>, remove: &[String]) -> Result<PathBuf> {
    let path = signers_file()?;
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SIGNERS_HEADER.to_owned(),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|line| !remove.iter().any(|r| r == line))
        .collect();
    if let Some(add) = add
        && !lines.contains(&add)
    {
        lines.push(add);
    }
    let mut new = lines.join("\n");
    new.push('\n');
    if new != text {
        let dir = path.parent().context("invalid allowed-signers path")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(new.as_bytes())?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp.persist(&path)?;
    }
    Ok(path)
}

/// Removes allowed-signers lines `scope` added that no other scope we can see
/// still uses.
fn drop_signers(scope: &Scope, lines: &[String]) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut others = Vec::new();
    match scope {
        Scope::Global => {
            if let Some(dir) = repo_root() {
                others.extend(managed(&Scope::Repo(dir))?.signers);
            }
        }
        Scope::Repo(_) => others.extend(managed(&Scope::Global)?.signers),
    }
    let unused: Vec<_> = lines
        .iter()
        .filter(|l| !others.contains(l))
        .cloned()
        .collect();
    edit_signers(None, &unused).map(drop)
}

/// How commits are signed.
#[derive(Clone)]
pub(crate) enum Sign {
    None,
    Gpg(Box<gpg::Info>),
    Ssh(KeyInfo),
}

/// The SSH key for github.com.
pub(crate) enum Auth {
    Keep,
    Key(KeyInfo),
    /// A new key, stored in the vault when the plan is applied.
    New(String, Box<ssh_key::PrivateKey>),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UploadKind {
    Gpg,
    SshSigning,
    SshAuthentication,
}

pub(crate) struct Upload {
    kind: UploadKind,
    label: String,
    /// Armored certificate or OpenSSH public key line.
    key: String,
}

impl Upload {
    pub(crate) fn describe(&self) -> String {
        match self.kind {
            UploadKind::Gpg => format!("GPG key {}", self.label),
            UploadKind::SshSigning => format!("SSH signing key {}", self.label),
            UploadKind::SshAuthentication => format!("SSH authentication key {}", self.label),
        }
    }
}

/// The keys on the GitHub account, through gh (read only).
#[derive(Default)]
pub(crate) struct GithubKeys {
    gpg: Vec<String>,
    signing: Vec<String>,
    authentication: Vec<String>,
}

pub(crate) fn gh_available() -> bool {
    Command::new("gh")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn gh_api(path: &str) -> Result<Vec<serde_json::Value>> {
    let out = Command::new("gh")
        .args(["api", "--paginate", path])
        .stdin(Stdio::null())
        .output()
        .context("could not run gh")?;
    ensure!(
        out.status.success(),
        "gh api {path} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    // --paginate prints one JSON array per page.
    let mut items = Vec::new();
    for page in serde_json::Deserializer::from_slice(&out.stdout).into_iter::<serde_json::Value>() {
        match page.context("gh returned invalid JSON")? {
            serde_json::Value::Array(list) => items.extend(list),
            other => items.push(other),
        }
    }
    Ok(items)
}

/// "type base64", without a comment.
fn ssh_key_text(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn github_keys() -> Result<GithubKeys> {
    let strings = |items: Vec<serde_json::Value>, field: &str| -> Vec<String> {
        items
            .iter()
            .filter_map(|i| i.get(field)?.as_str().map(str::to_owned))
            .collect()
    };
    let mut gpg = Vec::new();
    for key in gh_api("user/gpg_keys")? {
        if let Some(id) = key.get("key_id").and_then(|v| v.as_str()) {
            gpg.push(id.to_ascii_uppercase());
        }
        for sub in key
            .get("subkeys")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            if let Some(id) = sub.get("key_id").and_then(|v| v.as_str()) {
                gpg.push(id.to_ascii_uppercase());
            }
        }
    }
    Ok(GithubKeys {
        gpg,
        signing: strings(gh_api("user/ssh_signing_keys")?, "key")
            .iter()
            .map(|k| ssh_key_text(k))
            .collect(),
        authentication: strings(gh_api("user/keys")?, "key")
            .iter()
            .map(|k| ssh_key_text(k))
            .collect(),
    })
}

impl GithubKeys {
    pub(crate) fn has(&self, upload: &Upload) -> bool {
        match upload.kind {
            UploadKind::Gpg => gpg::parse(upload.key.as_bytes()).is_ok_and(|cert| {
                self.gpg
                    .contains(&sequoia_openpgp::KeyID::from(cert.fingerprint()).to_hex())
            }),
            UploadKind::SshSigning => self.signing.contains(&ssh_key_text(&upload.key)),
            UploadKind::SshAuthentication => {
                self.authentication.contains(&ssh_key_text(&upload.key))
            }
        }
    }
}

/// Adds a public key to the GitHub account with gh.
fn upload(item: &Upload) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(item.key.as_bytes())?;
    file.flush()?;
    let title = format!("keyward {}", item.label);
    let mut command = Command::new("gh");
    match item.kind {
        UploadKind::Gpg => command.args(["gpg-key", "add"]).arg(file.path()),
        UploadKind::SshSigning => command
            .args(["ssh-key", "add"])
            .arg(file.path())
            .args(["--type", "signing"]),
        UploadKind::SshAuthentication => command
            .args(["ssh-key", "add"])
            .arg(file.path())
            .args(["--type", "authentication"]),
    };
    let out = command
        .args(["--title", &title])
        .stdin(Stdio::null())
        .output()
        .context("could not run gh")?;
    ensure!(
        out.status.success(),
        "gh could not add the {}: {}",
        item.describe(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Adds an OpenPGP public certificate to GitHub (`kw gpg new`'s next step).
pub(crate) fn upload_gpg(label: &str, armored: &str) -> Result<String> {
    ensure!(
        gh_available(),
        "the GitHub CLI (gh) is not installed; add the output of kw gpg pub {label} at \
         https://github.com/settings/keys"
    );
    let item = Upload {
        kind: UploadKind::Gpg,
        label: label.to_owned(),
        key: armored.to_owned(),
    };
    if github_keys().is_ok_and(|keys| keys.has(&item)) {
        return Ok(format!("GitHub already has GPG key {label}."));
    }
    upload(&item)?;
    Ok(format!("Added GPG key {label} to GitHub."))
}

/// The result of a check after setup.
#[derive(Serialize)]
pub(crate) struct Check {
    pub(crate) ok: bool,
    /// It could not run: the agent is locked or not running, or does not
    /// hold the key (exit code 3).
    pub(crate) skipped: bool,
    pub(crate) message: String,
}

impl Check {
    fn ok(message: String) -> Self {
        Self {
            ok: true,
            skipped: false,
            message,
        }
    }

    fn failed(message: String) -> Self {
        Self {
            ok: false,
            skipped: false,
            message,
        }
    }

    fn skipped(message: String) -> Self {
        Self {
            ok: false,
            skipped: true,
            message: format!("skipped: {message}"),
        }
    }
}

/// What `kw git setup` did, for `--json`.
#[derive(Serialize)]
pub(crate) struct Setup {
    scope: &'static str,
    /// "all repositories (git config --global)", for people.
    #[serde(skip)]
    scope_text: String,
    repository: Option<PathBuf>,
    set: BTreeMap<String, String>,
    /// Settings an earlier setup made that this one no longer needs.
    reset: Vec<String>,
    sign: &'static str,
    key: Option<String>,
    fingerprint: Option<String>,
    github_key: Option<String>,
    allowed_signers: Option<PathBuf>,
    email_matches: Option<bool>,
    uploaded: Vec<UploadKind>,
    pub(crate) test_signature: Option<Check>,
    pub(crate) github_check: Option<Check>,
}

pub(crate) fn sign_choices(gpg_keys: &[gpg::Info], ssh_keys: &[KeyInfo]) -> Vec<Choice> {
    let mut choices: Vec<_> = gpg_keys
        .iter()
        .filter(|k| k.storage != "public" && k.signing_capable)
        .map(|k| {
            Choice::new(
                format!("gpg:{}", k.label),
                format!("GPG key {} ({})", k.label, k.fingerprint),
            )
        })
        .collect();
    choices.extend(ssh_keys.iter().map(|k| {
        Choice::new(
            format!("ssh:{}", k.label),
            format!("SSH key {} ({})", k.label, k.fingerprint),
        )
    }));
    choices.push(Choice::new("none", "Don't sign"));
    choices
}

pub(crate) fn find_sign(spec: &str, gpg_keys: &[gpg::Info], ssh_keys: &[KeyInfo]) -> Result<Sign> {
    if spec == "none" {
        return Ok(Sign::None);
    }
    if let Some(label) = spec.strip_prefix("gpg:") {
        let key = gpg_keys
            .iter()
            .find(|k| k.label == label || k.fingerprint == label.to_ascii_uppercase())
            .ok_or_else(|| Exit::not_found(format!("no GPG key labelled {label}")))?;
        ensure!(
            key.storage != "public",
            Exit::input(format!(
                "GPG key {label} is a public certificate; it cannot sign"
            ))
        );
        ensure!(
            key.signing_key.is_some(),
            Exit::input(format!(
                "GPG key {label} has no current signing key ({}); add one with kw gpg subkey \
                 new {label}",
                key.usage_text()
            ))
        );
        return Ok(Sign::Gpg(Box::new(key.clone())));
    }
    if let Some(name) = spec.strip_prefix("ssh:") {
        return Ok(Sign::Ssh(ssh_key(ssh_keys, name)?));
    }
    bail!(Exit::input(format!(
        "invalid --sign {spec:?}: use gpg:LABEL, ssh:KEY or none"
    )))
}

/// An SSH key of the vault by label or SHA256 fingerprint.
fn ssh_key(keys: &[KeyInfo], name: &str) -> Result<KeyInfo> {
    keys.iter()
        .find(|k| k.label == name || (name.starts_with("SHA256:") && k.fingerprint == name))
        .cloned()
        .ok_or_else(|| {
            Exit::not_found(format!("no SSH key with label or fingerprint {name}")).into()
        })
}

fn emails(user_ids: &[String]) -> Vec<String> {
    user_ids
        .iter()
        .filter_map(|uid| {
            let start = uid.rfind('<')?;
            uid[start + 1..]
                .strip_suffix('>')
                .map(str::to_ascii_lowercase)
        })
        .collect()
}

/// The SSH keys linked to github.com.
pub(crate) fn github_linked(ssh_keys: &[KeyInfo]) -> Vec<KeyInfo> {
    ssh_keys
        .iter()
        .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(GITHUB)))
        .cloned()
        .collect()
}

/// The labels a new key for GitHub is offered under, first free one first.
pub(crate) fn github_label(ssh_keys: &[KeyInfo]) -> Option<&'static str> {
    ["github", "github-ssh", "github-auth"]
        .into_iter()
        .find(|l| !ssh_keys.iter().any(|k| k.label == *l))
}

/// A new Ed25519 key for GitHub under `label`, made in memory.
pub(crate) fn new_github_key(ssh_keys: &[KeyInfo], label: &str) -> Result<Auth> {
    vault::check_label(label, "key")?;
    ensure!(
        !ssh_keys.iter().any(|k| k.label == label),
        Exit::input(format!("key label {label} already exists"))
    );
    let key =
        ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .context("could not generate an SSH key")?;
    Ok(Auth::New(label.to_owned(), Box::new(key)))
}

/// The SSH key for GitHub by label or fingerprint.
pub(crate) fn github_key(ssh_keys: &[KeyInfo], name: &str) -> Result<Auth> {
    Ok(Auth::Key(ssh_key(ssh_keys, name)?))
}

/// Where setup applies: --global, --repo, else (inside a repository, in a
/// terminal) the person's choice, else all repositories.
pub(crate) fn scopes() -> Vec<(Choice, Scope)> {
    let mut scopes = vec![(Choice::new("global", "All repositories"), Scope::Global)];
    if let Some(root) = repo_root() {
        scopes.push((
            Choice::new("repo", format!("This repository only ({})", root.display())),
            Scope::Repo(root),
        ));
    }
    scopes
}

pub(crate) fn setup(p: &Paths, ui: &Ui, args: SetupArgs) -> Result<()> {
    // Without a terminal every choice is a flag.
    if !(args.global || args.repo) {
        ui.require(None::<()>, "--global or --repo")?;
    }
    ui.require(args.sign.as_ref(), "--sign <METHOD>")?;
    let root = repo_root();
    let scope = if args.global {
        Scope::Global
    } else if args.repo {
        Scope::Repo(
            root.clone()
                .ok_or_else(|| Exit::input("--repo needs to run inside a git repository"))?,
        )
    } else if root.is_some() {
        let (choices, mut scopes): (Vec<_>, Vec<_>) = scopes().into_iter().unzip();
        let chosen = ui.prompt_select("Apply to", false, &choices)?;
        let index = choices.iter().position(|c| c.value == chosen).unwrap_or(0);
        scopes.swap_remove(index)
    } else {
        eprintln!("Not in a git repository: the settings apply to all repositories.");
        Scope::Global
    };
    let vault = vault::load(p)?;
    let gpg_keys = gpg::list(p)?;
    let ssh_keys = vault.keys();
    drop(vault);
    let sign = match &args.sign {
        Some(spec) => find_sign(spec, &gpg_keys, &ssh_keys)?,
        None => {
            let spec = ui.prompt_select(
                "Sign commits with",
                false,
                &sign_choices(&gpg_keys, &ssh_keys),
            )?;
            find_sign(&spec, &gpg_keys, &ssh_keys)?
        }
    };
    let tags = match sign {
        Sign::None => false,
        _ if args.sign_tags => true,
        _ => ui.offer("Sign tags too?")?,
    };
    let linked = github_linked(&ssh_keys);
    let auth = match &args.auth {
        Some(name) => github_key(&ssh_keys, name)?,
        None if ui.interactive() => {
            let mut choices: Vec<_> = ssh_keys
                .iter()
                .map(|k| {
                    let now = if linked.iter().any(|l| l.label == k.label) {
                        ", linked now"
                    } else {
                        ""
                    };
                    Choice::new(
                        format!("key:{}", k.label),
                        format!("SSH key {} (host {GITHUB}{now})", k.label),
                    )
                })
                .collect();
            choices.push(Choice::new("new", "Create a new key"));
            choices.push(Choice::new("keep", "Leave as is"));
            match ui
                .prompt_select("Push/pull GitHub with", false, &choices)?
                .as_str()
            {
                "keep" => Auth::Keep,
                "new" => {
                    let label =
                        ui.prompt_text("Label for the new SSH key", github_label(&ssh_keys))?;
                    new_github_key(&ssh_keys, &label)?
                }
                choice => github_key(&ssh_keys, choice.trim_start_matches("key:"))?,
            }
        }
        None => Auth::Keep,
    };
    let plan = plan_setup(p, scope, sign, tags, auth, &ssh_keys)?;
    // The decrypted vault stayed cached for the reads above (one prompt for a
    // protected identity); vault changes below decrypt again.
    vault::forget();

    // Show the plan.
    if !ui.json() || ui.interactive() {
        let mut err = std::io::stderr().lock();
        for line in plan.describe() {
            writeln!(err, "{line}")?;
        }
    }
    // Warnings and notes reach stderr also with --json.
    for warning in plan.warnings() {
        eprintln!("{warning}");
    }

    // Uploads to GitHub.
    let gh = gh_available();
    if args.upload {
        ensure!(
            gh,
            Exit::input("--upload needs the GitHub CLI (gh) on PATH")
        );
    }
    let on_github = if gh && (args.upload || ui.interactive()) && !plan.uploads.is_empty() {
        match github_keys() {
            Ok(keys) => Some(keys),
            Err(e) => {
                eprintln!("Note: could not read your GitHub keys with gh ({e:#}).");
                None
            }
        }
    } else {
        None
    };
    let mut wanted = Vec::new();
    for (index, item) in plan.uploads.iter().enumerate() {
        if on_github.as_ref().is_some_and(|keys| keys.has(item)) {
            eprintln!("GitHub already has the {}.", item.describe());
            continue;
        }
        if args.upload
            || (gh && ui.offer(&format!("Add the {} to GitHub with gh?", item.describe()))?)
        {
            wanted.push(index);
        }
    }

    // Confirm.
    if !args.yes.yes {
        if !ui.interactive() {
            bail!(Exit::input(
                "refusing to change git settings without confirmation; pass --yes"
            ));
        }
        if !ui.offer("Apply?")? {
            bail!(Exit::failed("cancelled; nothing was changed"));
        }
    }
    let result = apply_setup(
        p,
        plan,
        &wanted,
        &mut |note| eprintln!("{note}"),
        &mut |e| offer_unlock(p, ui, e),
    )?;
    ui.emit(&result, |out| {
        for line in result.lines() {
            writeln!(out, "{line}")?;
        }
        Ok(())
    })?;
    if let Some(check) = result.test_signature.filter(|c| !c.ok && !c.skipped) {
        bail!(Exit::failed(format!(
            "git settings applied, but the test signature failed: {}",
            check.message
        )));
    }
    Ok(())
}

/// What `kw git setup` will do, worked out from the choices without
/// changing anything: the git settings, the allowed-signers line, the vault
/// change for the GitHub key, and the public keys GitHub may need.
pub(crate) struct SetupPlan {
    pub(crate) scope: Scope,
    sign: Sign,
    auth: Auth,
    program: String,
    sets: Vec<(String, String)>,
    /// Settings an earlier setup made that this one no longer needs.
    reset: Vec<String>,
    before: Managed,
    signer_line: Option<String>,
    email: Option<String>,
    email_matches: Option<bool>,
    notes: Vec<String>,
    pub(crate) uploads: Vec<Upload>,
    unlink: Vec<String>,
    link_changes: bool,
    defines_github: bool,
}

/// Works out what setup does for these choices (`ssh_keys`: the vault's).
pub(crate) fn plan_setup(
    p: &Paths,
    scope: Scope,
    sign: Sign,
    tags: bool,
    auth: Auth,
    ssh_keys: &[KeyInfo],
) -> Result<SetupPlan> {
    let tags = tags && !matches!(sign, Sign::None);
    let linked = github_linked(ssh_keys);
    let defines_github = config::aliases(&vault::load(p)?.config)
        .iter()
        .any(|a| a.eq_ignore_ascii_case(GITHUB));
    let (program, program_note) = kw_program()?;
    let program = program.to_string_lossy().into_owned();
    let mut sets: Vec<(String, String)> = Vec::new();
    let mut notes: Vec<String> = program_note.into_iter().collect();
    let email = match &scope {
        Scope::Global => scope.get("user.email")?,
        Scope::Repo(dir) => effective(Some(dir), "user.email"),
    };
    let mut email_matches = None;
    let mut signer_line = None;
    let mut uploads = Vec::new();
    let mut put = |key: &str, value: &str| sets.push((key.to_owned(), value.to_owned()));
    match &sign {
        Sign::None => {
            put("commit.gpgsign", "false");
            put("tag.gpgsign", "false");
        }
        Sign::Gpg(key) => {
            put("gpg.format", "openpgp");
            put("gpg.program", &program);
            let dir = match &scope {
                Scope::Repo(dir) => Some(dir.as_path()),
                Scope::Global => None,
            };
            if effective(dir, "gpg.openpgp.program").is_some() {
                put("gpg.openpgp.program", &program);
            }
            put("user.signingkey", &key.fingerprint);
            put("commit.gpgsign", "true");
            if tags {
                put("tag.gpgsign", "true");
            }
            email_matches = email
                .as_ref()
                .map(|e| emails(&key.user_ids).contains(&e.to_ascii_lowercase()));
            uploads.push(Upload {
                kind: UploadKind::Gpg,
                label: key.label.clone(),
                key: gpg::public(p, &key.label)?,
            });
        }
        Sign::Ssh(key) => {
            put("gpg.format", "ssh");
            put("gpg.ssh.program", &program);
            put("user.signingkey", &format!("key::{}", key.public_key));
            put(
                "gpg.ssh.allowedSignersFile",
                &signers_file()?.to_string_lossy(),
            );
            put("commit.gpgsign", "true");
            if tags {
                put("tag.gpgsign", "true");
            }
            match &email {
                // Allowed-signers principals are patterns, and options follow
                // them: only a plain address goes into the file.
                Some(email)
                    if email.contains('@')
                        && !email.chars().any(|c| {
                            c.is_whitespace()
                                || c.is_control()
                                || matches!(c, ',' | '"' | '*' | '?' | '!' | '#')
                        }) =>
                {
                    signer_line = Some(format!(
                        "{email} namespaces=\"git\" {}",
                        ssh_key_text(&key.public_key)
                    ));
                    email_matches = Some(true);
                }
                Some(email) => notes.push(format!(
                    "git user.email {:?} is not a plain address; git cannot check your SSH \
                     signatures until it is one",
                    visible(email)
                )),
                None => notes.push(
                    "git user.email is not set: set it, then run kw git setup again, so git can \
                     check your SSH signatures"
                        .into(),
                ),
            }
            uploads.push(Upload {
                kind: UploadKind::SshSigning,
                label: key.label.clone(),
                key: key.public_key.clone(),
            });
        }
    }
    let unlink: Vec<String> = match &auth {
        Auth::Keep => Vec::new(),
        Auth::Key(key) => linked
            .iter()
            .filter(|k| k.label != key.label)
            .map(|k| k.label.clone())
            .collect(),
        Auth::New(..) => linked.iter().map(|k| k.label.clone()).collect(),
    };
    let link_changes = match &auth {
        Auth::Keep => false,
        Auth::Key(key) => !unlink.is_empty() || !linked.iter().any(|l| l.label == key.label),
        Auth::New(..) => true,
    };
    match &auth {
        Auth::Keep => {}
        Auth::Key(key) => uploads.push(Upload {
            kind: UploadKind::SshAuthentication,
            label: key.label.clone(),
            key: key.public_key.clone(),
        }),
        Auth::New(label, key) => uploads.push(Upload {
            kind: UploadKind::SshAuthentication,
            label: label.clone(),
            key: key.public_key().to_openssh()?,
        }),
    }
    let before = managed(&scope)?;
    let reset: Vec<String> = before
        .set
        .keys()
        .filter(|k| !sets.iter().any(|(s, _)| s == *k))
        .cloned()
        .collect();
    Ok(SetupPlan {
        scope,
        sign,
        auth,
        program,
        sets,
        reset,
        before,
        signer_line,
        email,
        email_matches,
        notes,
        uploads,
        unlink,
        link_changes,
        defines_github,
    })
}

impl SetupPlan {
    /// "kw git setup will change, for …:" and each change, as setup shows
    /// it before asking.
    pub(crate) fn describe(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "kw git setup will change, for {}:",
            self.scope.describe()
        )];
        for (key, value) in &self.sets {
            lines.push(format!("  {key} = {}", visible(value)));
        }
        for key in &self.reset {
            lines.push(format!("  {key}: back to its value before kw git setup"));
        }
        if let Some(line) = &self.signer_line {
            lines.push(format!("  allowed signers: {}", visible(line)));
        }
        match &self.auth {
            Auth::Keep => {}
            Auth::Key(key) => lines.push(format!("  vault: SSH key {} for {GITHUB}", key.label)),
            Auth::New(label, _) => lines.push(format!(
                "  vault: a new Ed25519 SSH key {label} for {GITHUB}"
            )),
        }
        if self.link_changes && !self.defines_github {
            lines.push(format!(
                "  vault: a Host {GITHUB} entry (HostName {GITHUB}, User git)"
            ));
        }
        for label in &self.unlink {
            lines.push(format!("  vault: unlink SSH key {label} from {GITHUB}"));
        }
        if let (Sign::Gpg(key), Some(email), Some(true)) =
            (&self.sign, &self.email, self.email_matches)
        {
            lines.push(format!(
                "Email: git user.email {} is a user ID of {}; GitHub can show Verified.",
                visible(email),
                key.label
            ));
        }
        lines
    }

    /// The warnings and notes setup prints (also with --json).
    pub(crate) fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        match (&self.sign, &self.email, self.email_matches) {
            (Sign::Gpg(key), Some(email), Some(false)) => warnings.push(format!(
                "Warning: git user.email {} is not a user ID of {} ({}); GitHub will not show \
                 Verified.",
                visible(email),
                key.label,
                visible(&key.user_ids.join(", "))
            )),
            (Sign::Gpg(_), None, _) => warnings.push(
                "Warning: git user.email is not set; GitHub shows Verified only for a commit \
                 email that is a user ID of the key."
                    .into(),
            ),
            _ => {}
        }
        for note in &self.notes {
            warnings.push(format!("Note: {note}"));
        }
        warnings
    }
}

/// Applies a plan: the vault (the GitHub key), git config, the allowed
/// signers, the uploads `wanted` (indexes into `plan.uploads`); then checks
/// that signing works. `note` gets what setup says on the way; a test
/// signature with the agent locked asks `offer_unlock` first.
pub(crate) fn apply_setup(
    p: &Paths,
    plan: SetupPlan,
    wanted: &[usize],
    note: &mut dyn FnMut(String),
    offer_unlock: &mut dyn FnMut(&anyhow::Error) -> Result<bool>,
) -> Result<Setup> {
    let SetupPlan {
        scope,
        sign,
        auth,
        program,
        sets,
        reset,
        before,
        signer_line,
        email,
        email_matches,
        uploads,
        unlink,
        link_changes,
        ..
    } = plan;
    // Apply: the vault, git config, allowed signers, uploads. The new key,
    // the Host entry and the links are one vault change, which an unlocked
    // agent gets at once.
    let (github_key, refreshed) = match auth {
        Auth::Keep => (None, None),
        Auth::Key(key) if !link_changes => (Some(key), None),
        auth => {
            let (key, refreshed) = vault::change(p, |v| {
                let key = match &auth {
                    Auth::New(label, key) => {
                        v.insert_key(label, key, vault::Storage::Age, None, &[])?
                    }
                    Auth::Key(key) => key.clone(),
                    Auth::Keep => unreachable!("no vault change"),
                };
                let github = [GITHUB.to_owned()];
                if !v.defines(GITHUB) {
                    crate::config::hosts::add_host(&mut v.config, GITHUB, &github_host())?;
                }
                for label in &unlink {
                    v.link(label, &github, false)?;
                }
                v.link(&key.label, &github, true)
            })?;
            (Some(key), Some(refreshed))
        }
    };
    // Git config, in an order a run that stops part way can be reset from:
    // undo what an earlier setup no longer needs, record what this one
    // changes and what was there before, then change it.
    let mut managed_now = BTreeMap::new();
    let mut was = BTreeMap::new();
    for (key, value) in &sets {
        if before.set.contains_key(key) {
            if let Some(old) = before.was.get(key) {
                was.insert(key.clone(), old.clone());
            }
        } else {
            match scope.get(key)? {
                // Already so: not a change of setup's, and reset leaves it.
                Some(old) if old == *value => continue,
                Some(old) => {
                    was.insert(key.clone(), old);
                }
                None => {}
            }
        }
        managed_now.insert(key.clone(), value.clone());
    }
    for key in &reset {
        undo(&scope, key, &before.set[key], before.was.get(key))?;
    }
    scope.unset("keyward.set")?;
    scope.unset("keyward.was")?;
    scope.unset("keyward.signer")?;
    for (key, value) in &managed_now {
        scope.add("keyward.set", &format!("{key}={value}"))?;
    }
    for (key, value) in &was {
        scope.add("keyward.was", &format!("{key}={value}"))?;
    }
    if let Some(line) = &signer_line {
        scope.add("keyward.signer", line)?;
    }
    for (key, value) in &managed_now {
        scope.set(key, value)?;
    }
    let stale: Vec<String> = before
        .signers
        .iter()
        .filter(|line| signer_line.as_ref() != Some(*line))
        .cloned()
        .collect();
    let allowed_signers = match &signer_line {
        Some(line) => Some(edit_signers(Some(line), &[])?),
        None => None,
    };
    drop_signers(&scope, &stale)?;
    let mut uploaded = Vec::new();
    for item in wanted.iter().filter_map(|i| uploads.get(*i)) {
        match upload(item) {
            Ok(()) => {
                note(format!("Added the {} to GitHub.", item.describe()));
                uploaded.push(item.kind);
            }
            Err(e) => note(format!("Warning: {e:#}")),
        }
    }

    // Check that it works.
    let test_signature = match &sign {
        Sign::None => None,
        sign => {
            let verify_as = signer_line.as_ref().and(email.as_deref());
            Some(test_signature(p, offer_unlock, &program, sign, verify_as))
        }
    };
    if let (Some(key), Some(refreshed)) = (&github_key, &refreshed) {
        if let agent::Refreshed::Failed(reason) = refreshed {
            note(format!(
                "warning: the agent did not take the change ({reason}); run `kw agent unlock` \
                 to load it"
            ));
        }
        match refreshed {
            agent::Refreshed::Updated(_) => {
                note(format!("The agent has SSH key {} for {GITHUB}.", key.label))
            }
            agent::Refreshed::Failed(_) => {}
            _ => note(format!(
                "Note: the agent uses SSH key {} for {GITHUB} after the next kw agent unlock.",
                key.label
            )),
        }
    }
    let github_check = github_key.as_ref().map(|_| ssh_github());
    Ok(Setup {
        scope: scope.name(),
        scope_text: scope.describe(),
        repository: match &scope {
            Scope::Repo(dir) => Some(dir.clone()),
            Scope::Global => None,
        },
        set: sets.into_iter().collect(),
        reset,
        sign: match &sign {
            Sign::None => "none",
            Sign::Gpg(_) => "gpg",
            Sign::Ssh(_) => "ssh",
        },
        key: match &sign {
            Sign::None => None,
            Sign::Gpg(key) => Some(key.label.clone()),
            Sign::Ssh(key) => Some(key.label.clone()),
        },
        fingerprint: match &sign {
            Sign::None => None,
            Sign::Gpg(key) => Some(key.fingerprint.clone()),
            Sign::Ssh(key) => Some(key.fingerprint.clone()),
        },
        github_key: github_key.map(|k| k.label),
        allowed_signers,
        email_matches,
        uploaded,
        test_signature,
        github_check,
    })
}

impl Setup {
    /// What setup reports when it is done.
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!("Git settings applied for {}.", self.scope_text)];
        if let Some(check) = &self.test_signature {
            let word = match (check.ok, check.skipped) {
                (true, _) => "good: ",
                (false, true) => "",
                (false, false) => "FAILED: ",
            };
            lines.push(format!("Test signature: {word}{}", check.message));
        }
        if let Some(check) = &self.github_check {
            let word = if check.ok { "ok" } else { "FAILED" };
            lines.push(format!("ssh -T git@{GITHUB}: {word}: {}", check.message));
        }
        lines
    }
}

/// Signs and verifies a test message the way git does. Skipped (not failed)
/// when the agent cannot sign yet: locked, stopped, or without the key.
fn test_signature(
    p: &Paths,
    offer_unlock: &mut dyn FnMut(&anyhow::Error) -> Result<bool>,
    program: &str,
    sign: &Sign,
    email: Option<&str>,
) -> Check {
    if let Err(e) = agent_ready(p) {
        if crate::error::code(&e) != crate::error::Code::Locked {
            return Check::failed(format!("{e:#}"));
        }
        match offer_unlock(&e) {
            Ok(true) => {}
            Ok(false) => return Check::skipped(format!("{e:#}")),
            Err(e) => return Check::failed(format!("{e:#}")),
        }
    }
    match sign {
        Sign::Gpg(key) => test_gpg(program, &key.fingerprint),
        Sign::Ssh(key) => test_ssh(program, &key.public_key, email),
        Sign::None => Check::ok(String::new()),
    }
}

const TEST_PAYLOAD: &[u8] = b"keyward test signature\n";

fn run_with_input(command: &mut Command, input: &[u8]) -> Result<std::process::Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not run the signing program")?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output()?;
    let _ = writer.join();
    Ok(out)
}

/// A failed signing step: skipped when kw exited 3 (the agent cannot sign).
fn signing_failed(out: &std::process::Output) -> Check {
    let message = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|l| !l.starts_with("[GNUPG:] "))
        .map(|l| l.trim_start_matches("kw: "))
        .collect::<Vec<_>>()
        .join(" ");
    if out.status.code() == Some(crate::error::Code::Locked as i32) {
        Check::skipped(message)
    } else {
        Check::failed(message)
    }
}

fn test_gpg(program: &str, key: &str) -> Check {
    let result = (|| -> Result<Check> {
        let signed = run_with_input(
            Command::new(program).args(["--status-fd=2", "-bsau", key]),
            TEST_PAYLOAD,
        )?;
        let status = String::from_utf8_lossy(&signed.stderr);
        if !(signed.status.success() && status.contains("[GNUPG:] SIG_CREATED ")) {
            return Ok(signing_failed(&signed));
        }
        let mut sig = tempfile::NamedTempFile::new()?;
        sig.write_all(&signed.stdout)?;
        let checked = run_with_input(
            Command::new(program)
                .args(["--keyid-format=long", "--status-fd=1", "--verify"])
                .arg(sig.path())
                .arg("-"),
            TEST_PAYLOAD,
        )?;
        let status = String::from_utf8_lossy(&checked.stdout);
        if !(checked.status.success() && status.contains("\n[GNUPG:] GOODSIG ")) {
            return Ok(Check::failed(format!(
                "verification failed: {}",
                String::from_utf8_lossy(&checked.stderr).trim()
            )));
        }
        let signer = status
            .lines()
            .find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
            .and_then(|l| l.split(' ').next())
            .unwrap_or_default();
        Ok(Check::ok(format!(
            "signed and verified with subkey {signer}"
        )))
    })();
    result.unwrap_or_else(|e| Check::failed(format!("{e:#}")))
}

fn test_ssh(program: &str, public_key: &str, email: Option<&str>) -> Check {
    let result = (|| -> Result<Check> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("key.pub");
        fs::write(&key, format!("{public_key}\n"))?;
        let data = dir.path().join("payload");
        fs::write(&data, TEST_PAYLOAD)?;
        let signed = Command::new(program)
            .args(["-Y", "sign", "-n", "git", "-f"])
            .arg(&key)
            .arg("-U")
            .arg(&data)
            .stdin(Stdio::null())
            .output()?;
        if !signed.status.success() {
            return Ok(signing_failed(&signed));
        }
        let sig = dir.path().join("payload.sig");
        let Some(email) = email else {
            return Ok(Check::ok(
                "signed (not verified: no allowed signer for git user.email)".into(),
            ));
        };
        let checked = run_with_input(
            Command::new(program)
                .args(["-Y", "verify", "-n", "git", "-f"])
                .arg(signers_file()?)
                .args(["-I", email, "-s"])
                .arg(&sig),
            TEST_PAYLOAD,
        )?;
        if !checked.status.success() {
            return Ok(Check::failed(format!(
                "verification failed: {}",
                String::from_utf8_lossy(&checked.stderr).trim()
            )));
        }
        Ok(Check::ok(format!("signed and verified for {email}")))
    })();
    result.unwrap_or_else(|e| Check::failed(format!("{e:#}")))
}

/// `ssh -T git@github.com`: GitHub greets an authenticated key and exits 1.
fn ssh_github() -> Check {
    let out = Command::new("ssh")
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            &format!("git@{GITHUB}"),
        ])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if text.contains("successfully authenticated") {
                Check::ok(text)
            } else {
                Check::failed(text)
            }
        }
        Err(e) => Check::failed(format!("could not run ssh: {e}")),
    }
}

/// How git signs in one place.
#[derive(Serialize)]
struct Signing {
    /// gpg, ssh or x509; none when git signs neither commits nor tags.
    method: &'static str,
    commits: bool,
    tags: bool,
    /// user.signingkey as configured.
    signing_key: Option<String>,
    /// The vault key it names.
    key: Option<String>,
    /// Its primary fingerprint (OpenPGP) or SHA256 fingerprint (SSH).
    fingerprint: Option<String>,
    /// The program git runs to sign.
    program: Option<String>,
    /// The program is kw.
    keyward: bool,
    /// kw git setup made these settings here.
    managed: bool,
    /// The agent holds the signing key; null when it is locked or stopped.
    loaded: Option<bool>,
    email: Option<String>,
    /// git user.email is a user ID of the OpenPGP key, or an allowed signer
    /// of the SSH key.
    email_matches: Option<bool>,
    /// GitHub has the public key; null without gh.
    on_github: Option<bool>,
}

#[derive(Serialize)]
struct Repository {
    path: PathBuf,
    /// As git signs in this repository (repository and global settings).
    signing: Signing,
}

#[derive(Serialize)]
struct GithubKey {
    key: String,
    fingerprint: String,
    loaded: Option<bool>,
    on_github: Option<bool>,
}

#[derive(Serialize)]
struct AgentState {
    running: bool,
    locked: bool,
}

#[derive(Serialize)]
pub(crate) struct Status {
    agent: AgentState,
    global: Signing,
    repository: Option<Repository>,
    /// The SSH key linked to github.com in the vault.
    github: Option<GithubKey>,
}

struct Facts<'a> {
    agent: &'a agent::Status,
    identities: Option<Vec<Vec<u8>>>,
    ssh_keys: &'a [KeyInfo],
    github: Option<GithubKeys>,
}

fn signing(get: &dyn Fn(&str) -> Option<String>, managed: bool, cx: &Facts) -> Signing {
    let format = get("gpg.format").unwrap_or_else(|| "openpgp".into());
    let commits = is_true(get("commit.gpgsign").as_deref());
    let tags = is_true(get("tag.gpgsign").as_deref());
    let method = match format.as_str() {
        _ if !commits && !tags => "none",
        "ssh" => "ssh",
        "x509" => "x509",
        _ => "gpg",
    };
    let program = match format.as_str() {
        "ssh" => get("gpg.ssh.program"),
        "x509" => get("gpg.x509.program"),
        _ => get("gpg.openpgp.program").or_else(|| get("gpg.program")),
    };
    let keyward = program
        .as_deref()
        .is_some_and(|p| Path::new(p).file_name().is_some_and(|n| n == "kw"));
    let signing_key = get("user.signingkey");
    let email = get("user.email");
    let mut status = Signing {
        method,
        commits,
        tags,
        signing_key: signing_key.clone(),
        key: None,
        fingerprint: None,
        program,
        keyward,
        managed,
        loaded: None,
        email: email.clone(),
        email_matches: None,
        on_github: None,
    };
    let unlocked = cx.agent.running && !cx.agent.locked;
    match (format.as_str(), signing_key) {
        ("ssh", Some(spec)) => {
            let public = match spec.strip_prefix("key::") {
                Some(literal) => ssh_key::PublicKey::from_openssh(literal).ok(),
                None => {
                    let path = crate::ui::expand_home(&spec).ok();
                    path.and_then(|p| compat::ssh_public_key(&p))
                }
            };
            if let Some(public) = public {
                let key_text = public
                    .to_openssh()
                    .map(|t| ssh_key_text(&t))
                    .unwrap_or_default();
                let fingerprint = public.fingerprint(ssh_key::HashAlg::Sha256).to_string();
                status.key = cx
                    .ssh_keys
                    .iter()
                    .find(|k| k.fingerprint == fingerprint)
                    .map(|k| k.label.clone());
                status.fingerprint = Some(fingerprint);
                if unlocked {
                    status.loaded = Some(public.to_bytes().is_ok_and(|blob| {
                        cx.identities
                            .as_ref()
                            .is_some_and(|ids| ids.contains(&blob))
                    }));
                }
                let signers = get("gpg.ssh.allowedSignersFile")
                    .and_then(|f| crate::ui::expand_home(&f).ok())
                    .and_then(|f| fs::read_to_string(f).ok());
                status.email_matches = email.as_ref().map(|email| {
                    signers.as_deref().is_some_and(|file| {
                        file.lines().any(|line| {
                            let principals = line.split_whitespace().next().unwrap_or_default();
                            principals.split(',').any(|p| p.eq_ignore_ascii_case(email))
                                && line.contains(&key_text)
                        })
                    })
                });
                status.on_github = cx.github.as_ref().map(|g| g.signing.contains(&key_text));
            }
        }
        ("openpgp", Some(spec)) => {
            if let Ok(chosen) = gpg::choose(Some(&spec)) {
                status.key = Some(chosen.label.clone());
                status.fingerprint = Some(chosen.cert.fingerprint().to_hex());
                if unlocked {
                    let signer = chosen.signer.to_hex();
                    status.loaded = Some(
                        cx.agent
                            .signers
                            .iter()
                            .any(|s| s.label == chosen.label && s.signing_key == signer),
                    );
                }
                status.email_matches = email.as_ref().map(|email| {
                    let user_ids: Vec<_> = chosen
                        .cert
                        .userids()
                        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
                        .collect();
                    emails(&user_ids).contains(&email.to_ascii_lowercase())
                });
                status.on_github = cx.github.as_ref().map(|g| {
                    chosen.cert.keys().any(|k| {
                        g.gpg
                            .contains(&sequoia_openpgp::KeyID::from(k.key().fingerprint()).to_hex())
                    })
                });
            }
        }
        _ => {}
    }
    status
}

fn status(p: &Paths, ui: &Ui) -> Result<()> {
    let shown = report(p)?;
    ui.emit(&shown, |out| {
        for line in shown.lines() {
            writeln!(out, "{line}")?;
        }
        Ok(())
    })
}

/// What `kw git status` reports: how git signs, globally and in the
/// repository around the current directory, and the SSH key for GitHub.
pub(crate) fn report(p: &Paths) -> Result<Status> {
    let agent_status = agent::status(p)?;
    let identities = if agent_status.running && !agent_status.locked {
        compat::agent_identities(&agent::socket(p))?
    } else {
        None
    };
    // Without a vault there is still git's side to show.
    let ssh_keys = match vault::load(p) {
        Ok(vault) => vault.keys(),
        Err(e) if crate::error::code(&e) == crate::error::Code::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    vault::forget();
    let github = if gh_available() {
        github_keys().ok()
    } else {
        None
    };
    let cx = Facts {
        agent: &agent_status,
        identities,
        ssh_keys: &ssh_keys,
        github,
    };
    let global_scope = Scope::Global;
    let global = signing(
        &|key| global_scope.get(key).ok().flatten(),
        !managed(&global_scope)?.set.is_empty(),
        &cx,
    );
    let repository = match repo_root() {
        Some(dir) => {
            let local = Scope::Repo(dir.clone());
            let managed = !managed(&local)?.set.is_empty();
            let signing = signing(&|key| effective(Some(&dir), key), managed, &cx);
            Some(Repository { path: dir, signing })
        }
        None => None,
    };
    let github = ssh_keys
        .iter()
        .find(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(GITHUB)))
        .map(|k| {
            let blob = ssh_key::PublicKey::from_openssh(&k.public_key)
                .ok()
                .and_then(|key| key.to_bytes().ok());
            GithubKey {
                key: k.label.clone(),
                fingerprint: k.fingerprint.clone(),
                loaded: cx
                    .identities
                    .as_ref()
                    .map(|ids| blob.as_ref().is_some_and(|b| ids.contains(b))),
                on_github: cx
                    .github
                    .as_ref()
                    .map(|g| g.authentication.contains(&ssh_key_text(&k.public_key))),
            }
        });
    Ok(Status {
        agent: AgentState {
            running: agent_status.running,
            locked: agent_status.locked,
        },
        global,
        repository,
        github,
    })
}

impl Status {
    /// `kw git status` for people.
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let agent = match (self.agent.running, self.agent.locked) {
            (false, _) => "not running",
            (true, true) => "locked",
            (true, false) => "unlocked",
        };
        let _ = writeln!(out, "Agent:       {agent}");
        let _ = describe(&mut out, "Global:     ", &self.global);
        if let Some(repo) = &self.repository {
            let _ = writeln!(out, "Repository:  {}", repo.path.display());
            let _ = describe(&mut out, "  signs:    ", &repo.signing);
        }
        let _ = match &self.github {
            Some(key) => writeln!(
                out,
                "GitHub:      SSH key {} ({}) for {GITHUB}; agent: {}; on GitHub: {}",
                key.key,
                key.fingerprint,
                yes_no(key.loaded),
                yes_no(key.on_github)
            ),
            None => writeln!(out, "GitHub:      no vault SSH key is linked to {GITHUB}"),
        };
        String::from_utf8_lossy(&out)
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Whether `kw git setup` made the settings of either scope.
    pub(crate) fn managed(&self) -> bool {
        self.global.managed || self.repository.as_ref().is_some_and(|r| r.signing.managed)
    }
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

fn describe(out: &mut dyn Write, title: &str, s: &Signing) -> std::io::Result<()> {
    if s.method == "none" {
        return writeln!(out, "{title} does not sign");
    }
    let what = match (s.commits, s.tags) {
        (true, true) => "commits and tags",
        (true, false) => "commits",
        _ => "tags",
    };
    let key = match (&s.key, &s.fingerprint) {
        (Some(label), Some(fp)) => format!("{label} ({fp})"),
        (None, Some(fp)) => format!("{fp} (not in the vault)"),
        _ => s
            .signing_key
            .as_deref()
            .map_or_else(|| "(no user.signingkey)".into(), visible),
    };
    let via = match (&s.program, s.keyward) {
        (Some(p), true) => format!("through kw ({})", visible(p)),
        (Some(p), false) => format!("through {}", visible(p)),
        (None, _) => "through the default program".into(),
    };
    writeln!(
        out,
        "{title} {} key {key} signs {what}, {via}{}",
        s.method.to_uppercase(),
        if s.managed { " (kw git setup)" } else { "" }
    )?;
    let email = match (&s.email, s.email_matches) {
        (Some(e), Some(true)) => format!("{} matches", visible(e)),
        (Some(e), _) => format!("{} does NOT match", visible(e)),
        (None, _) => "not set".into(),
    };
    writeln!(
        out,
        "             agent: {}; email: {email}; on GitHub: {}",
        match s.loaded {
            Some(true) => "loaded",
            Some(false) => "NOT loaded",
            None => "locked or not running",
        },
        yes_no(s.on_github)
    )
}

fn reset(ui: &Ui, global: bool, repo: bool, yes: Yes) -> Result<()> {
    if !(global || repo) {
        ui.require(None::<()>, "--global or --repo")?;
    }
    let root = repo_root();
    let scope = if global {
        Scope::Global
    } else if repo {
        Scope::Repo(root.ok_or_else(|| Exit::input("--repo needs to run inside a git repository"))?)
    } else {
        match &root {
            Some(_) => {
                let (choices, mut scopes): (Vec<_>, Vec<_>) = scopes().into_iter().unzip();
                let chosen = ui.prompt_select("Reset", false, &choices)?;
                let index = choices.iter().position(|c| c.value == chosen).unwrap_or(0);
                scopes.swap_remove(index)
            }
            None => Scope::Global,
        }
    };
    let result = reset_in(&scope, |action| ui.confirm(yes.yes, action))?;
    ui.emit(&result, |out| {
        for line in result.lines() {
            writeln!(out, "{line}")?;
        }
        Ok(())
    })
}

/// What `kw git reset` did.
#[derive(Serialize)]
pub(crate) struct Reset {
    scope: &'static str,
    removed: Vec<String>,
    restored: Vec<String>,
    kept: Vec<String>,
}

impl Reset {
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for key in &self.removed {
            lines.push(format!("Removed {key}"));
        }
        for key in &self.restored {
            lines.push(format!("Restored {key} to its value before kw git setup"));
        }
        for key in &self.kept {
            lines.push(format!("Kept {key}: it changed after kw git setup"));
        }
        lines
    }
}

/// Removes the settings `kw git setup` made in `scope`, after `confirm`
/// accepts what it says ("remove the settings kw git setup made for …").
pub(crate) fn reset_in(scope: &Scope, confirm: impl FnOnce(&str) -> Result<()>) -> Result<Reset> {
    let before = managed(scope)?;
    ensure!(
        !before.set.is_empty() || !before.signers.is_empty(),
        Exit::not_found(format!(
            "kw git setup made no settings for {}",
            scope.describe()
        ))
    );
    confirm(&format!(
        "remove the settings kw git setup made for {} ({})",
        scope.describe(),
        before.set.keys().cloned().collect::<Vec<_>>().join(", ")
    ))?;
    let mut removed = Vec::new();
    let mut restored = Vec::new();
    let mut kept = Vec::new();
    for (key, value) in &before.set {
        match undo(scope, key, value, before.was.get(key))? {
            Undo::Removed => removed.push(key.clone()),
            Undo::Restored => restored.push(key.clone()),
            Undo::Kept => kept.push(key.clone()),
        }
    }
    scope.unset("keyward.set")?;
    scope.unset("keyward.was")?;
    scope.unset("keyward.signer")?;
    // An empty [keyward] section may stay behind; remove it if it is.
    let _ = scope.run(&["--remove-section", "keyward"], &[128, 1, 3]);
    drop_signers(scope, &before.signers)?;
    Ok(Reset {
        scope: scope.name(),
        removed,
        restored,
        kept,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_come_from_user_ids() {
        assert_eq!(
            emails(&["Ada <Ada@Example.invalid>".into(), "no email".into()]),
            ["ada@example.invalid"]
        );
    }

    #[test]
    fn ssh_keys_compare_without_comments() {
        assert_eq!(
            ssh_key_text("ssh-ed25519 AAAA comment here"),
            "ssh-ed25519 AAAA"
        );
    }

    #[test]
    fn managed_pairs_split_at_the_first_equals_sign() {
        let map = pairs(vec![
            "user.signingkey=key::ssh-ed25519 AAA=".into(),
            "junk".into(),
        ]);
        assert_eq!(map["user.signingkey"], "key::ssh-ed25519 AAA=");
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn git_booleans() {
        for yes in ["true", "TRUE", "yes", "on", "1"] {
            assert!(is_true(Some(yes)));
        }
        for no in ["false", "0", "off", ""] {
            assert!(!is_true(Some(no)));
        }
        assert!(!is_true(None));
    }
}
