//! Synchronization of the encrypted vault with `origin`, which keeps only
//! the latest version: each push replaces the remote branch with a single
//! commit by a neutral author, forced only with a lease on the remote tip
//! this machine last saw.
//!
//! Every version carries a revision counter inside its encryption. This
//! machine remembers the highest revision it has seen and the version it
//! last synced, in a state file beside the repository that is never pushed.
//! A pull refuses an older revision (a rollback), a push refuses a remote
//! version this machine has not merged, and a pull merges unpushed local
//! changes into a newer remote version entry by entry, with the last synced
//! version as the base.
//!
//! Incoming objects are inspected before any checkout or branch update. Only
//! the latest version is read and validated; older history is ignored and
//! never published again. Git's index is constructed without checkout or
//! clean/smudge filters, so the bytes validated by the vault parser are the
//! bytes installed or committed.

use crate::{
    Paths,
    error::Exit,
    merge::{Change, Resolver},
    vault::{self, Vault},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::{NamedTempFile, tempdir_in};

const VAULT: &str = "vault.toml";
/// The neutral identity of every published commit.
const AUTHOR: &str = "keyward";
const EMAIL: &str = "keyward@users.noreply.invalid";
const MESSAGE: &str = "Update encrypted vault";

fn git(dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    // Never let an enclosing Git invocation redirect us to its repository or
    // change the ancestry we inspect. Keep normal SSH/credential configuration.
    for var in [
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_QUARANTINE_PATH",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    ] {
        cmd.env_remove(var);
    }
    // A script must fail rather than wait for credentials it cannot type.
    if crate::ui::no_input() || !io::stdin().is_terminal() {
        cmd.env("GIT_TERMINAL_PROMPT", "0");
    }
    // No plain http: anyone on the path could serve a fresh clone an old
    // or forged version.
    cmd.env("GIT_GRAFT_FILE", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "file:git:https:ssh")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.splitIndex=false",
            "-c",
            "core.sparseCheckout=false",
            "-c",
            "core.sparseCheckoutCone=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "fetch.followRemoteHEAD=never",
            "-c",
            "remote.origin.followRemoteHEAD=never",
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "remote.origin.mirror=false",
            "-c",
            "push.gpgSign=false",
        ]);
    cmd
}

fn run(cmd: &mut Command, input: Option<&[u8]>) -> Result<Output> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(input) = input {
        let mut child = cmd
            .stdin(Stdio::piped())
            .spawn()
            .context("start Git subprocess")?;
        let written = child
            .stdin
            .take()
            .context("Git stdin unavailable")?
            .write_all(input);
        let output = child.wait_with_output()?;
        if output.status.success() {
            written?;
        }
        Ok(output)
    } else {
        cmd.stdin(Stdio::null())
            .output()
            .context("run Git subprocess")
    }
}

fn checked(output: Output, operation: &str) -> Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "git {operation} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn line(bytes: Vec<u8>) -> Result<String> {
    let text = String::from_utf8(bytes).context("expected UTF-8 Git output")?;
    Ok(text.strip_suffix('\n').unwrap_or(&text).to_owned())
}

fn oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

struct Repo {
    dir: PathBuf,
}

struct Head {
    branch: String,
    commit: Option<String>,
}

/// A validated commit: its tree holds exactly one regular vault.toml.
struct Tip {
    commit: String,
    blob: String,
    /// Commits before it; a latest-only remote has none.
    parents: usize,
}

impl Repo {
    fn open(dir: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
                && fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_dir()),
            Exit::not_found(format!(
                "{} is not a keyward Git checkout; run `kw vault init` or `kw vault clone` first",
                dir.display()
            ))
        );
        let repo = Self {
            dir: dir.canonicalize()?,
        };
        let git_dir = repo.text(&["rev-parse", "--git-dir"])?;
        ensure!(
            git_dir == ".git"
                && repo.text(&["rev-parse", "--is-inside-work-tree"])? == "true"
                && repo.text(&["rev-parse", "--show-prefix"])?.is_empty(),
            "{} is not the root of its own Git checkout",
            dir.display()
        );
        Ok(repo)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = git(Some(&self.dir));
        cmd.args(args);
        cmd
    }

    fn output(&self, args: &[&str]) -> Result<Output> {
        run(&mut self.cmd(args), None)
    }

    fn checked(&self, args: &[&str]) -> Result<Vec<u8>> {
        checked(self.output(args)?, args[0])
    }

    fn text(&self, args: &[&str]) -> Result<String> {
        line(self.checked(args)?)
    }

    fn input(&self, args: &[&str], data: &[u8]) -> Result<String> {
        line(checked(run(&mut self.cmd(args), Some(data))?, args[0])?)
    }

    fn head(&self) -> Result<Head> {
        let branch = self
            .text(&["symbolic-ref", "--quiet", "HEAD"])
            .context("keyward sync requires a checked-out branch (not detached HEAD)")?;
        ensure!(
            branch.starts_with("refs/heads/") && !branch.ends_with('/'),
            "HEAD does not point at a local branch"
        );
        let out = self.output(&["rev-parse", "--verify", "--quiet", &branch])?;
        let commit = if out.status.code() == Some(1) {
            None
        } else {
            Some(line(checked(out, "rev-parse")?)?)
        };
        Ok(Head { branch, commit })
    }

    fn require_idle(&self) -> Result<()> {
        for name in [
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "rebase-apply",
            "rebase-merge",
            "sequencer",
            "BISECT_START",
        ] {
            ensure!(
                fs::symlink_metadata(self.dir.join(".git").join(name))
                    .is_err_and(|err| err.kind() == io::ErrorKind::NotFound),
                "a Git operation is in progress ({name}); finish or abort it first"
            );
        }
        Ok(())
    }

    fn check_index(&self, blob: Option<&str>) -> Result<()> {
        let expected = blob.map_or_else(String::new, |id| format!("100644 {id} 0\t{VAULT}\0"));
        ensure!(
            self.checked(&["ls-files", "--stage", "-z"])? == expected.as_bytes()
                && self.checked(&["ls-files", "-v", "-z"])?
                    == if blob.is_some() {
                        b"H vault.toml\0".as_slice()
                    } else {
                        b""
                    },
            "the Git index has staged changes, special flags, or foreign files; resolve them before syncing"
        );
        Ok(())
    }

    /// The single URL of `origin`.
    fn require_origin(&self, for_push: bool) -> Result<String> {
        let fetch = self
            .text(&["remote", "get-url", "--all", "origin"])
            .context("configure the 'origin' remote before syncing")?;
        ensure!(
            !fetch.is_empty() && !fetch.contains('\n'),
            "origin must have exactly one fetch URL"
        );
        if for_push {
            let push = self.text(&["remote", "get-url", "--push", "--all", "origin"])?;
            ensure!(
                fetch == push,
                "origin must use the same single URL for fetching and pushing to verify the push target"
            );
        }
        Ok(fetch)
    }

    /// The URL of `origin`, if one is configured.
    fn origin(&self) -> Result<Option<String>> {
        let out = self.output(&["config", "--local", "--get", "remote.origin.url"])?;
        if out.status.code() == Some(1) {
            return Ok(None);
        }
        Ok(Some(line(checked(out, "config")?)?))
    }

    /// Fetches only the tip of the remote branch: older history is neither
    /// needed nor validated.
    fn fetch(&self, branch: &str) -> Result<String> {
        // A rejected fetch may leave unreachable objects and FETCH_HEAD in
        // .git, but must not change any branch, index, or working vault.
        self.checked(&[
            "fetch",
            "--depth=1",
            "--no-tags",
            "--no-prune",
            "--no-prune-tags",
            "--no-recurse-submodules",
            "--refmap=",
            "--",
            "origin",
            branch,
        ])?;
        self.text(&["rev-parse", "--verify", "FETCH_HEAD"])
    }

    fn remote_has_branch(&self, branch: &str) -> Result<bool> {
        let refs = self.text(&["ls-remote", "--refs", "--", "origin"])?;
        let found = refs.lines().any(|line| {
            line.split_once('\t')
                .is_some_and(|(_, name)| name == branch)
        });
        ensure!(
            found || refs.is_empty(),
            Exit::conflict(format!(
                "origin has history but not the current branch {branch}; clone its vault instead \
                 of creating another history"
            ))
        );
        Ok(found)
    }

    fn track(&self, branch: &str, commit: &str) -> Result<()> {
        let short = branch
            .strip_prefix("refs/heads/")
            .context("invalid local branch")?;
        let tracking = format!("refs/remotes/origin/{short}");
        self.checked(&["update-ref", "--no-deref", &tracking, commit])?;
        self.checked(&[
            "config",
            "--local",
            &format!("branch.{short}.remote"),
            "origin",
        ])?;
        self.checked(&[
            "config",
            "--local",
            &format!("branch.{short}.merge"),
            branch,
        ])?;
        Ok(())
    }

    fn blob(&self, id: &str) -> Result<Vec<u8>> {
        let size: usize = self.text(&["cat-file", "-s", id])?.parse()?;
        ensure!(size <= vault::MAX_VAULT, "Git vault snapshot is too large");
        self.checked(&["cat-file", "blob", id])
    }

    /// Validates a commit whose tree must hold only a regular vault.toml.
    fn tip(&self, commit: &str) -> Result<Tip> {
        ensure!(
            oid(commit) && self.text(&["cat-file", "-t", commit])? == "commit",
            "invalid Git branch tip"
        );
        // The raw object names its parents even in a shallow repository.
        let raw = self.checked(&["cat-file", "commit", commit])?;
        let mut tree = None;
        let mut parents = 0;
        for header in raw.split(|b| *b == b'\n').take_while(|l| !l.is_empty()) {
            if let Some(id) = header.strip_prefix(b"tree ") {
                tree = std::str::from_utf8(id).ok().filter(|id| oid(id));
            } else if header.starts_with(b"parent ") {
                parents += 1;
            }
        }
        let tree = tree.context("malformed Git commit")?;
        let contents = self.checked(&["ls-tree", "-z", tree])?;
        let blob = contents
            .strip_prefix(b"100644 blob ")
            .and_then(|rest| rest.strip_suffix(b"\tvault.toml\0"))
            .and_then(|id| std::str::from_utf8(id).ok())
            .filter(|id| oid(id))
            .with_context(|| {
                format!("unsafe Git tree in {commit}: expected only a regular {VAULT}")
            })?;
        Ok(Tip {
            commit: commit.to_owned(),
            blob: blob.to_owned(),
            parents,
        })
    }

    /// Whether `ancestor` is `commit` or in its history.
    fn is_ancestor(&self, ancestor: &str, commit: &str) -> Result<bool> {
        let out = self.output(&["merge-base", "--is-ancestor", ancestor, commit])?;
        Ok(out.status.success())
    }

    /// A parentless commit of `bytes` as the only vault.toml, by the
    /// neutral author, dated now in UTC. Returns the commit and blob IDs.
    fn root_commit(&self, bytes: &[u8]) -> Result<(String, String)> {
        let blob = self.input(&["hash-object", "-w", "--no-filters", "--stdin"], bytes)?;
        let tree = self.input(
            &["mktree"],
            format!("100644 blob {blob}\t{VAULT}\n").as_bytes(),
        )?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before 1970")?
            .as_secs();
        let date = format!("{now} +0000");
        let mut cmd = git(Some(&self.dir));
        cmd.args([
            "-c",
            &format!("user.name={AUTHOR}"),
            "-c",
            &format!("user.email={EMAIL}"),
            "-c",
            "commit.gpgSign=false",
            "commit-tree",
            &tree,
            "--no-gpg-sign",
            "-m",
            MESSAGE,
        ]);
        for (name, value) in [
            ("GIT_AUTHOR_NAME", AUTHOR),
            ("GIT_AUTHOR_EMAIL", EMAIL),
            ("GIT_AUTHOR_DATE", &date),
            ("GIT_COMMITTER_NAME", AUTHOR),
            ("GIT_COMMITTER_EMAIL", EMAIL),
            ("GIT_COMMITTER_DATE", &date),
        ] {
            cmd.env(name, value);
        }
        let commit = line(checked(run(&mut cmd, None)?, "commit-tree")?)?;
        ensure!(oid(&commit), "invalid new Git commit ID");
        Ok((commit, blob))
    }
}

fn read_vault(dir: &Path) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(VAULT))
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).context("open working vault (must not be a symlink)"),
    };
    ensure!(
        file.metadata()?.is_file(),
        "working vault is not a regular file"
    );
    let mut bytes = Vec::new();
    file.take(vault::MAX_VAULT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= vault::MAX_VAULT,
        "working vault is too large"
    );
    Ok(Some(bytes))
}

fn temp_vault(dir: &Path, bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn persist(file: NamedTempFile, target: &Path) -> Result<()> {
    file.persist(target)
        .map(|_| ())
        .map_err(|err| err.error)
        .with_context(|| format!("install {}", target.display()))
}

struct IndexLock {
    path: PathBuf,
    file: File,
    committed: bool,
}

impl IndexLock {
    fn acquire(repo: &Repo) -> Result<Self> {
        let path = repo.dir.join(".git/index.lock");
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| {
                format!(
                    "lock Git index; is another Git operation running? If none is (an \
                     interrupted sync can leave the lock), delete {}",
                    path.display()
                )
            })?;
        Ok(Self {
            path,
            file,
            committed: false,
        })
    }

    fn prepare(&mut self, repo: &Repo, commit: &str) -> Result<()> {
        // The separate, initially nonexistent index prevents read-tree from
        // touching the real index or working tree before we advance the branch.
        let dir = tempdir_in(repo.dir.join(".git"))?;
        let path = dir.path().join("index");
        let mut cmd = repo.cmd(&["read-tree", commit]);
        cmd.env("GIT_INDEX_FILE", &path);
        checked(run(&mut cmd, None)?, "read-tree")?;
        io::copy(&mut File::open(path)?, &mut self.file)?;
        self.file.sync_all()?;
        Ok(())
    }

    fn commit(&mut self, repo: &Repo) -> Result<()> {
        fs::rename(&self.path, repo.dir.join(".git/index")).context("install Git index")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for IndexLock {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Move the current branch and keep its index in sync. Only pull supplies a
/// working-tree replacement; push never writes to the user's working vault.
fn advance(
    repo: &Repo,
    head: &Head,
    commit: &str,
    index: &mut IndexLock,
    replacement: Option<(&[u8], Option<&[u8]>)>,
) -> Result<()> {
    index.prepare(repo, commit)?;
    let target = repo.dir.join(VAULT);
    let (candidate, backup) = if let Some((new, old)) = replacement {
        (
            Some(temp_vault(&repo.dir, new)?),
            old.map(|bytes| temp_vault(&repo.dir, bytes)).transpose()?,
        )
    } else {
        (None, None)
    };
    ensure!(
        repo.head()?.branch == head.branch,
        "current branch changed during sync"
    );
    let zero = "0".repeat(commit.len());
    let previous = head.commit.as_deref().unwrap_or(&zero);
    repo.checked(&["update-ref", "--no-deref", &head.branch, commit, previous])?;

    let mut replaced = false;
    let result = (|| {
        if let Some(candidate) = candidate {
            persist(candidate, &target)?;
            replaced = true;
        }
        index.commit(repo)
    })();
    if let Err(err) = result {
        let restore_vault = if replaced {
            match backup {
                Some(backup) => persist(backup, &target),
                None => fs::remove_file(&target).context("restore absent working vault"),
            }
        } else {
            Ok(())
        };
        let restore_ref =
            repo.checked(&["update-ref", "--no-deref", &head.branch, previous, commit]);
        restore_vault
            .with_context(|| format!("{err:#}; also failed to restore the working vault"))?;
        restore_ref.with_context(|| format!("{err:#}; also failed to restore the Git branch"))?;
        return Err(err);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// This machine's sync state

/// What this machine knows about the remote, kept beside the repository
/// (never in Git): the highest revision it has seen, the digest of the
/// vault's sync key, and the version it last synced, as the base of a merge
/// and the lease of the next push.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    /// The vault's age recipient; a vault encrypted to another one is
    /// another vault.
    recipient: String,
    /// The highest revision this machine has seen on the remote or pushed.
    seen: u64,
    /// The digest of the vault's sync key (see `Vault::sync_check`): a
    /// remote version must carry that key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    synced: Option<Synced>,
}

/// Whether a remote version belongs to this machine's vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    /// It carries the sync key this machine knows, or (after a rekey) the
    /// new one with the known one as its previous key.
    Verified,
    /// This machine knows no sync key yet: the first one is trusted.
    FirstUse,
    /// It lacks the sync key this machine knows: someone without the age
    /// key encrypted it to the public recipient, or it is another vault.
    Unverified,
}

fn trust(state: Option<&State>, vault: &Vault) -> Trust {
    match state.and_then(|s| s.key.as_deref()) {
        None => Trust::FirstUse,
        Some(check)
            if vault.sync_check().as_deref() == Some(check)
                || vault.previous_check().as_deref() == Some(check) =>
        {
            Trust::Verified
        }
        Some(_) => Trust::Unverified,
    }
}

/// A machine that knows no sync key yet (all it trusted had none) takes
/// the first version with one as the vault, whatever its revision: a real
/// vault never loses its key, so the revisions it saw came from elsewhere.
fn adopts(trusted: Trust, theirs: &Vault, base: Option<&Vault>) -> bool {
    trusted == Trust::FirstUse
        && theirs.sync_check().is_some()
        && base.is_none_or(|base| base.sync_check().is_none())
}

fn unverified(p: &Paths) -> Exit {
    Exit::conflict(format!(
        "the remote holds a vault without this vault's sync key: it was not saved with this \
         vault's age key (anyone can encrypt to the public recipient), or it is another vault. \
         Refusing it. Run `kw vault push` to replace it with yours, or delete {} to accept it",
        state_path(p).map_or_else(|_| "the sync state".into(), |s| s.display().to_string())
    ))
}

fn rekeyed(recipient: &str) -> String {
    format!(
        "the remote's vault is encrypted to another age key ({}): it was rekeyed. Get that key \
         file, then run `kw vault pull --age-key-file PATH`",
        crate::age_key::short(recipient)
    )
}

/// This machine rekeyed since its last sync, and the remote changed since
/// under the old key: one key cannot open both to merge them.
fn rekeyed_here(recipient: &str) -> String {
    format!(
        "this machine re-encrypted the vault to a new age key since its last sync, but the \
         remote changed since under the old one ({}). Rekey back with `kw vault rekey \
         --age-key-file OLD-KEY`, pull, then rekey again (rekey on one machine at a time)",
        crate::age_key::short(recipient)
    )
}

/// The version this machine last pushed or pulled.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Synced {
    revision: u64,
    /// The remote commit that held it.
    commit: String,
    /// Its vault.toml blob on the remote.
    blob: String,
    /// The age recipient it is encrypted to on the remote.
    #[serde(default)]
    recipient: Option<String>,
    /// Its ciphertext (re-encrypted after a rekey on this machine).
    vault: String,
}

impl Synced {
    /// `changes`, plus the move to another age key when the remote's
    /// version uses another one than `mine` (after a rekey here: this
    /// machine's copy of it was re-encrypted, so the entries cannot tell).
    fn with_rekey(&self, mut changes: Vec<Change>, mine: &Vault) -> Vec<Change> {
        if self
            .recipient
            .as_deref()
            .is_some_and(|remote| remote != mine.recipient())
            && !changes.iter().any(|c| c.kind == "recipient")
        {
            changes.insert(
                0,
                Change {
                    change: "~",
                    kind: "recipient",
                    name: mine.recipient().to_owned(),
                    fields: Vec::new(),
                },
            );
        }
        changes
    }
}

/// The state file of the vault at `p.repo`.
pub fn state_path(p: &Paths) -> Result<PathBuf> {
    let parent = p
        .repo
        .parent()
        .context("repository has no parent directory")?;
    let mut name = p.repo.file_name().context("invalid vault path")?.to_owned();
    name.push(".keyward-sync.toml");
    Ok(parent.join(name))
}

fn load_state(p: &Paths) -> Result<Option<State>> {
    let path = state_path(p)?;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("open {}", path.display())),
    };
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let mut text = String::new();
    file.take(2 * vault::MAX_VAULT as u64)
        .read_to_string(&mut text)
        .with_context(|| format!("read {}", path.display()))?;
    let state: State = toml::from_str(&text).with_context(|| {
        format!(
            "invalid sync state in {}; delete it to sync from scratch",
            path.display()
        )
    })?;
    ensure!(
        vault::parse_recipient(&state.recipient).is_ok()
            && state.key.as_ref().is_none_or(|key| {
                key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
            })
            && state
                .synced
                .as_ref()
                .is_none_or(|s| oid(&s.commit) && oid(&s.blob) && s.revision <= state.seen),
        "invalid sync state in {}; delete it to sync from scratch",
        path.display()
    );
    Ok(Some(state))
}

fn save_state(p: &Paths, state: &State) -> Result<()> {
    let path = state_path(p)?;
    let dir = path.parent().context("invalid state path")?;
    let mut file = NamedTempFile::new_in(dir).context("stage the sync state")?;
    file.write_all(toml::to_string(state)?.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(&path)
        .map_err(|err| err.error)
        .with_context(|| format!("save {}", path.display()))?;
    Ok(())
}

/// Forgets what this machine knew about the remote of a vault that no
/// longer exists (a new vault starts from scratch).
pub fn forget_state(p: &Paths) -> Result<()> {
    let _lock = p.lock_repo()?;
    match fs::remove_file(state_path(p)?) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

/// The state after syncing `vault` (the decrypted `bytes`, which `tip`
/// holds on the remote), keeping what `previous` knew.
fn synced_state(previous: Option<&State>, vault: &Vault, tip: &Tip, bytes: &[u8]) -> Result<State> {
    Ok(State {
        recipient: vault.recipient().to_owned(),
        seen: previous.map_or(0, |s| s.seen).max(vault.revision()),
        key: vault
            .sync_check()
            .or_else(|| previous.and_then(|s| s.key.clone())),
        synced: Some(Synced {
            revision: vault.revision(),
            commit: tip.commit.clone(),
            blob: tip.blob.clone(),
            recipient: Some(vault::declared_recipient(bytes)?),
            vault: String::from_utf8(bytes.to_vec()).context("vault is not UTF-8")?,
        }),
    })
}

/// The host of a Git URL (https://host/…, ssh://user@host:22/…, user@host:path).
fn host(url: &str) -> Option<&str> {
    let authority = match url.split_once("://") {
        Some((_, rest)) => rest.split('/').next()?,
        None => url.split_once(':')?.0,
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    host.split(':').next()
}

/// "GitHub" for a github.com URL, else "the remote".
pub fn remote_name(url: &str) -> &'static str {
    match host(url).map(str::to_ascii_lowercase) {
        Some(host) if host == "github.com" || host.ends_with(".github.com") => "GitHub",
        _ => "the remote",
    }
}

/// A URL to show: without the credentials an http(s) URL may carry.
pub fn redact(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://")
        && matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
    {
        let end = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            return format!("{scheme}://{}", &rest[at + 1..]);
        }
    }
    url.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_name_github_by_host_and_hide_credentials() {
        for url in [
            "https://github.com/me/vault",
            "https://TOKEN@github.com/me/vault.git",
            "git@github.com:me/vault.git",
            "ssh://git@ssh.github.com:443/me/vault.git",
            "HTTPS://GitHub.com/me/vault",
        ] {
            assert_eq!(remote_name(url), "GitHub", "{url}");
        }
        for url in [
            "https://github.com.evil.example/me/vault",
            "https://evil.example/github.com/vault",
            "/srv/git/vault.git",
            "file:///srv/git/github.com",
        ] {
            assert_eq!(remote_name(url), "the remote", "{url}");
        }
        assert_eq!(
            redact("https://me:token@github.com/me/vault"),
            "https://github.com/me/vault"
        );
        assert_eq!(
            redact("https://github.com/me/v@ult"),
            "https://github.com/me/v@ult"
        );
        assert_eq!(redact("git@github.com:me/vault"), "git@github.com:me/vault");
    }
}

// ---------------------------------------------------------------------------
// Init and clone

/// Initialize Git around an existing vault; the first push creates its first commit.
pub fn init(p: &Paths, remote: Option<&str>) -> Result<()> {
    let _lock = p.lock_repo()?;
    ensure!(
        fs::symlink_metadata(&p.repo).is_ok_and(|m| m.is_dir())
            && fs::symlink_metadata(p.repo.join(VAULT)).is_ok_and(|m| m.is_file()),
        "no regular {VAULT} to initialize"
    );
    if let Some(url) = remote {
        check_url(url)?;
    }
    match fs::symlink_metadata(p.repo.join(".git")) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut cmd = git(Some(&p.repo));
            cmd.args(["init", "--quiet", "--template="]);
            checked(run(&mut cmd, None)?, "init")?;
        }
        Ok(_) => {}
        Err(err) => return Err(err).context("inspect Git metadata"),
    }
    let repo = Repo::open(&p.repo)?;
    if let Some(url) = remote {
        match repo.origin()? {
            None => {
                repo.checked(&["remote", "add", "--", "origin", url])?;
            }
            Some(existing) => ensure!(
                existing == url,
                Exit::input("origin already has a different URL; refusing to replace it")
            ),
        }
    }
    Ok(())
}

/// The URL of `origin` of the vault's repository, if there is one.
pub fn origin(p: &Paths) -> Result<Option<String>> {
    if !fs::symlink_metadata(p.repo.join(".git")).is_ok_and(|m| m.is_dir()) {
        return Ok(None);
    }
    Repo::open(&p.repo)?.origin()
}

pub(crate) fn check_url(url: &str) -> Result<()> {
    ensure!(
        !url.trim().is_empty() && !url.contains(['\n', '\r']) && !url.starts_with('-'),
        Exit::input("invalid Git remote URL")
    );
    Ok(())
}

fn require_empty_destination(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("inspect clone destination"),
        Ok(meta) => {
            ensure!(
                meta.is_dir() && fs::read_dir(dir)?.next().transpose()?.is_none(),
                "clone destination {} is not an empty directory",
                dir.display()
            );
            Ok(())
        }
    }
}

fn clone_into(url: &str, checkout: &Path, branch: Option<&str>) -> Result<Repo> {
    let mut cmd = git(None);
    cmd.args([
        "clone",
        "--quiet",
        "--no-local",
        "--no-checkout",
        "--depth=1",
        "--no-tags",
        "--single-branch",
        "--template=",
        "--origin",
        "origin",
    ]);
    if let Some(branch) = branch {
        cmd.arg(format!("--branch={branch}"));
    }
    cmd.args(["--", url]).arg(checkout);
    checked(run(&mut cmd, None)?, "clone")?;
    fs::set_permissions(checkout, Permissions::from_mode(0o700))?;
    Repo::open(checkout)
}

/// What `vault clone` installed.
#[derive(Debug, Serialize)]
pub struct Cloned {
    pub revision: u64,
    pub commit: String,
}

/// Validate the latest version privately and publish the checkout only
/// after it is ready. Records it as this machine's synced version.
pub fn clone_repo(p: &Paths, url: &str) -> Result<Cloned> {
    let _lock = p.lock_repo()?;
    check_url(url)?;
    require_empty_destination(&p.repo)?;
    let temp = tempdir_in(
        p.repo
            .parent()
            .context("repository has no parent directory")?,
    )?;
    let mut repo = clone_into(url, &temp.path().join("repo"), None)?;
    let mut head = repo.head()?;
    // An empty bare remote may retain its default HEAD name after a push to
    // the only branch, if the client used a different init.defaultBranch.
    if head.commit.is_none() {
        let refs = repo.text(&["ls-remote", "--refs", "--", "origin", "refs/heads/*"])?;
        let mut names = refs.lines().filter_map(|line| {
            line.split_once('\t')
                .and_then(|(_, name)| name.strip_prefix("refs/heads/"))
        });
        let branch = names.next().context("remote has no vault branch")?;
        ensure!(
            names.next().is_none(),
            "remote has no unambiguous default vault branch"
        );
        repo = clone_into(url, &temp.path().join("fallback"), Some(branch))?;
        head = repo.head()?;
    }
    let commit = head
        .commit
        .as_deref()
        .context("remote has no checked-out vault branch")?;
    let tip = repo.tip(commit)?;
    let bytes = repo.blob(&tip.blob)?;
    vault::require_fnox_for(&bytes)?;
    let opened = vault::open_all(&[&bytes])
        .context("invalid vault snapshot in the remote's latest version")?
        .remove(0);
    // What this machine knew about the vault at this path: its sync key
    // must match (also after a rekey); without one, only a vault with the
    // same age key is the same vault.
    let state = load_state(p)?;
    let state = match trust(state.as_ref(), &opened) {
        Trust::Unverified => bail!(unverified(p)),
        Trust::Verified => state,
        Trust::FirstUse if adopts(Trust::FirstUse, &opened, None) => None,
        Trust::FirstUse => state.filter(|s| s.recipient == opened.recipient()),
    };
    if let Some(state) = &state
        && opened.revision() < state.seen
    {
        bail!(Exit::conflict(format!(
            "this machine has already seen v{} of this vault, but the remote holds the older \
             v{}; refusing to roll back. If you restored an older version on purpose, delete {} \
             and clone again",
            state.seen,
            opened.revision(),
            state_path(p)?.display()
        )));
    }
    persist(temp_vault(&repo.dir, &bytes)?, &repo.dir.join(VAULT))?;
    repo.checked(&["read-tree", &tip.commit])?;
    require_empty_destination(&p.repo)?;
    fs::rename(&repo.dir, &p.repo).context("install the validated vault repository")?;
    save_state(p, &synced_state(state.as_ref(), &opened, &tip, &bytes)?)?;
    // An unlock in the same command reads this ciphertext again.
    vault::remember(&bytes, &opened);
    // Like every vault this machine installs: the OpenPGP certificate cache
    // (kw verifies signatures with it), and an agent still unlocked with
    // keys of a vault this path held before, follow it.
    if let crate::agent::Refreshed::Failed(reason) =
        vault::follow(p, &opened, vault::digest(&bytes), &[], Vec::new())
    {
        eprintln!(
            "warning: the agent did not take the cloned vault ({reason}); run `kw agent unlock`"
        );
    }
    Ok(Cloned {
        revision: opened.revision(),
        commit: tip.commit,
    })
}

// ---------------------------------------------------------------------------
// Push

/// What `vault push` is about to publish.
pub struct PushPlan {
    pub url: String,
    /// The revision on the remote it replaces; none for an empty remote.
    pub replaces: Option<u64>,
    /// The revision it publishes.
    pub revision: u64,
    /// From the remote's version (or nothing) to the published one.
    pub changes: Vec<Change>,
    /// The remote has older commits, from before keyward kept only the
    /// latest version: this push removes them from the branch.
    pub history: bool,
    /// The remote was rolled back below this revision, which this machine
    /// has seen; the push restores a newer version.
    pub rollback: Option<u64>,
    /// The remote holds a version without this vault's sync key (a forgery,
    /// or another vault); the push replaces it.
    pub foreign: bool,
}

/// What `vault push` did.
#[derive(Debug, Serialize)]
pub struct Pushed {
    /// The commit the remote branch holds now.
    pub commit: String,
    pub revision: u64,
    /// The revision it replaced; null when the remote was empty.
    pub replaced: Option<u64>,
    /// False when the remote already held this version.
    pub pushed: bool,
    pub changes: Vec<Change>,
    /// What an unlocked agent did with the resealed working vault.
    pub agent: crate::agent::Refreshed,
}

/// Publishes the working vault as the remote's only commit, after
/// `confirm` accepts the plan. Refuses (exit code 4) when the remote holds
/// a version this machine has not merged, unless its revision is older than
/// one this machine has seen (the push undoes that rollback) or it lacks
/// this vault's sync key (the push replaces it).
pub fn push(p: &Paths, confirm: impl FnOnce(&PushPlan) -> Result<()>) -> Result<Pushed> {
    let _lock = p.lock_repo()?;
    let repo = Repo::open(&p.repo)?;
    let head = repo.head()?;
    repo.require_idle()?;
    let expanded = repo.require_origin(true)?;
    // As configured, before any insteadOf rewriting: for the person.
    let url = repo.origin()?.unwrap_or(expanded);
    let local = head.commit.as_deref().map(|c| repo.tip(c)).transpose()?;
    let mut index = IndexLock::acquire(&repo)?;
    repo.check_index(local.as_ref().map(|tip| tip.blob.as_str()))?;
    let working = read_vault(&repo.dir)?.context("missing working vault")?;
    vault::require_fnox_for(&working)?;
    let state = load_state(p)?;
    let synced = state.as_ref().and_then(|s| s.synced.as_ref());
    let remote = if repo.remote_has_branch(&head.branch)? {
        let fetched = repo.fetch(&head.branch)?;
        Some(repo.tip(&fetched)?)
    } else {
        None
    };
    // The remote must hold the version this machine last synced (or, before
    // keyward kept sync state, a commit in this branch's history), or else
    // a revision older than one this machine has seen: a rollback to undo.
    let unmerged = match &remote {
        None => false,
        Some(tip) => !match synced {
            Some(s) => s.commit == tip.commit || s.blob == tip.blob,
            None => match &head.commit {
                Some(local) => repo.is_ancestor(&tip.commit, local)?,
                None => false,
            },
        },
    };
    const NOT_MERGED: &str = "the remote holds a version of the vault this machine has not merged; run `kw vault pull` first";
    let history = remote.as_ref().is_some_and(|tip| tip.parents > 0);
    let remote_bytes = remote
        .as_ref()
        .map(|tip| repo.blob(&tip.blob))
        .transpose()?;
    let seen = state.as_ref().map_or(0, |s| s.seen);

    // Nothing to publish: the remote already holds exactly this version.
    if let Some(tip) = &remote
        && !history
        && remote_bytes.as_deref() == Some(working.as_slice())
    {
        let revision = match synced.filter(|s| s.blob == tip.blob) {
            Some(s) => {
                if s.commit != tip.commit {
                    let mut state = state.clone().expect("synced state");
                    state.synced.as_mut().expect("synced").commit = tip.commit.clone();
                    save_state(p, &state)?;
                }
                s.revision
            }
            None => {
                let opened = vault::open_all(&[&working])?.remove(0);
                save_state(p, &synced_state(state.as_ref(), &opened, tip, &working)?)?;
                opened.revision()
            }
        };
        repo.track(&head.branch, &tip.commit)?;
        return Ok(Pushed {
            commit: tip.commit.clone(),
            revision,
            replaced: Some(revision),
            pushed: false,
            changes: Vec::new(),
            agent: crate::agent::Refreshed::Unchanged,
        });
    }

    // An unmerged remote version may be replaced only when it is older than
    // a revision this machine has seen (a rollback), or lacks this vault's
    // sync key (it is not this vault's): this machine must know either.
    let knows = state
        .as_ref()
        .is_some_and(|s| s.seen > 0 || s.key.is_some());
    ensure!(!unmerged || knows, Exit::conflict(NOT_MERGED));
    if unmerged {
        let theirs = remote_bytes.as_deref().expect("a remote version");
        let theirs = vault::declared_recipient(theirs).map_err(|err| {
            Exit::conflict(format!(
                "{NOT_MERGED} (its version could not be opened: {err:#})"
            ))
        })?;
        if theirs != vault::declared_recipient(&working)? {
            let here = synced.and_then(|s| s.recipient.as_deref()) == Some(theirs.as_str());
            bail!(Exit::conflict(if here {
                rekeyed_here(&theirs)
            } else {
                format!("{NOT_MERGED}; {}", rekeyed(&theirs))
            }));
        }
    }

    // The version the remote holds as this machine can decrypt it (the last
    // synced one, or before sync state the remote's tip), and an unmerged
    // remote version.
    let base_bytes = match (&remote, synced) {
        (None, _) => None,
        (Some(_), Some(s)) => Some(s.vault.as_bytes().to_vec()),
        (Some(_), None) => remote_bytes.clone(),
    };
    let mut files: Vec<&[u8]> = vec![&working];
    files.extend(base_bytes.as_deref());
    if unmerged {
        files.extend(remote_bytes.as_deref());
    }
    let mut opened = match vault::open_all(&files) {
        Ok(opened) => opened,
        Err(err) if unmerged => {
            // An unreadable remote version, or an invalid working vault?
            vault::open_all(&files[..files.len() - 1])
                .context("invalid working vault; refusing to push")?;
            bail!(Exit::conflict(format!(
                "{NOT_MERGED} (its version could not be opened: {err:#})"
            )));
        }
        Err(err) => return Err(err.context("invalid working vault; refusing to push")),
    };
    let theirs = unmerged.then(|| opened.pop().expect("the remote vault"));
    let base = (opened.len() > 1).then(|| opened.pop().expect("two vaults"));
    let mut mine = opened.pop().expect("the working vault");
    let foreign = match &theirs {
        Some(theirs) => match trust(state.as_ref(), theirs) {
            Trust::Unverified => true,
            // The first version with a sync key is the vault: pull it.
            trusted if adopts(trusted, theirs, base.as_ref()) => {
                bail!(Exit::conflict(NOT_MERGED))
            }
            _ => {
                ensure!(theirs.revision() < seen, Exit::conflict(NOT_MERGED));
                false
            }
        },
        None => false,
    };
    let replaced = theirs.as_ref().or(base.as_ref());
    // The published version is the remote's vault: it carries the sync key
    // of the version this machine last synced (or a new one, the first time).
    let new_key = match &base {
        Some(base) => mine.adopt_sync_key(base),
        None => mine.ensure_sync_key(),
    };
    // Every published revision is above every revision seen before, also
    // after importing an older backup (but not above a foreign one's).
    let floor = seen.max(base.as_ref().map_or(0, Vault::revision)).max(
        theirs
            .as_ref()
            .filter(|_| !foreign)
            .map_or(0, Vault::revision),
    );
    let reseal = new_key
        || (remote_bytes.as_deref() != Some(working.as_slice()) && mine.revision() <= floor);
    if reseal {
        mine.set_revision(vault::next_revision(mine.revision().max(floor))?);
        mine.current_schema();
    }
    let mut changes = mine.changes_since(replaced);
    if let (None, Some(s)) = (&theirs, synced) {
        changes = s.with_rekey(changes, &mine);
    }
    let plan = PushPlan {
        url: redact(&url),
        replaces: replaced.map(Vault::revision),
        revision: mine.revision(),
        changes,
        history,
        rollback: theirs.as_ref().filter(|_| !foreign).map(|_| seen),
        foreign,
    };
    confirm(&plan)?;
    let (bytes, agent) = if reseal {
        let sealed = vault::seal_vault(&mine)?.into_bytes();
        vault::write_working(p, &sealed)?;
        // A new revision of the same entries: the agent marks nothing stale.
        let agent = vault::follow(p, &mine, vault::digest(&sealed), &[], Vec::new());
        (sealed, agent)
    } else {
        (working, crate::agent::Refreshed::Unchanged)
    };
    let (commit, blob) = repo.root_commit(&bytes)?;
    let expect = remote.as_ref().map_or("", |tip| tip.commit.as_str());
    let pushed = repo.output(&[
        "push",
        "--no-follow-tags",
        "--recurse-submodules=no",
        &format!("--force-with-lease={}:{expect}", head.branch),
        "--",
        "origin",
        &format!("{commit}:{}", head.branch),
    ])?;
    let stderr = String::from_utf8_lossy(&pushed.stderr).trim().to_owned();
    if !pushed.status.success() && stderr.contains("[rejected]") {
        return Err(anyhow::Error::new(Exit::conflict(
            "the remote changed during the push; run `kw vault pull`, then push again",
        ))
        .context(format!("git push failed: {stderr}")));
    }
    if !pushed.status.success() && stderr.contains("protected branch") {
        bail!(
            "git push failed: {stderr}\nkeyward replaces the branch on every push; allow force \
             pushes to it on the remote"
        );
    }
    checked(pushed, "push")?;
    let tip = Tip {
        commit,
        blob,
        parents: 0,
    };
    let pushed_note = || format!("pushed v{}, but could not record it locally", plan.revision);
    save_state(p, &synced_state(state.as_ref(), &mine, &tip, &bytes)?).with_context(pushed_note)?;
    advance(&repo, &head, &tip.commit, &mut index, None).with_context(pushed_note)?;
    repo.track(&head.branch, &tip.commit)
        .with_context(pushed_note)?;
    Ok(Pushed {
        commit: tip.commit,
        revision: plan.revision,
        replaced: plan.replaces,
        pushed: true,
        changes: plan.changes,
        agent,
    })
}

// ---------------------------------------------------------------------------
// Pull

/// What `vault pull` did.
#[derive(Debug, Serialize)]
pub struct Pulled {
    /// up-to-date, updated or merged.
    pub result: &'static str,
    /// The remote commit this machine is synced with now.
    pub commit: String,
    /// The working vault's revision now.
    pub revision: u64,
    /// The remote's revision.
    pub remote_revision: u64,
    /// up-to-date: none; updated: what the remote changed; merged: what the
    /// merged vault adds to the remote's version (what a push publishes).
    pub changes: Vec<Change>,
    /// The working vault has changes the remote lacks.
    pub unpushed: bool,
    /// What an unlocked agent did with the new working vault.
    pub agent: crate::agent::Refreshed,
}

/// Brings in the remote's latest version: adopts it when there are no
/// local changes, else merges them with `resolve` settling conflicts.
/// Refuses a revision older than this machine has seen (exit code 4).
pub fn pull(p: &Paths, resolve: Resolver) -> Result<Pulled> {
    let _lock = p.lock_repo()?;
    let repo = Repo::open(&p.repo)?;
    let head = repo.head()?;
    repo.require_idle()?;
    repo.require_origin(false)?;
    let local = head.commit.as_deref().map(|c| repo.tip(c)).transpose()?;
    let mut index = IndexLock::acquire(&repo)?;
    repo.check_index(local.as_ref().map(|tip| tip.blob.as_str()))?;
    let state = load_state(p)?;
    let synced = state.as_ref().and_then(|s| s.synced.as_ref());
    let seen = state.as_ref().map_or(0, |s| s.seen);
    ensure!(
        repo.remote_has_branch(&head.branch)?,
        Exit::not_found("the remote has no vault yet; run `kw vault push` first")
    );
    let fetched = repo.fetch(&head.branch)?;
    let remote = repo.tip(&fetched)?;
    let working = read_vault(&repo.dir)?;

    // The remote still holds the version this machine last synced.
    if let Some(s) = synced
        && (s.commit == remote.commit || s.blob == remote.blob)
    {
        let revision = working_revision(working.as_deref(), s)?;
        let remote_revision = s.revision;
        let unpushed = working.as_deref() != Some(s.vault.as_bytes());
        if s.commit != remote.commit {
            let mut state = state.expect("synced state");
            state.synced.as_mut().expect("synced").commit = remote.commit.clone();
            save_state(p, &state)?;
        }
        repo.track(&head.branch, &remote.commit)?;
        return Ok(Pulled {
            result: "up-to-date",
            commit: remote.commit,
            revision,
            remote_revision,
            changes: Vec::new(),
            unpushed,
            agent: crate::agent::Refreshed::Unchanged,
        });
    }
    let theirs_bytes = repo.blob(&remote.blob)?;
    // Before keyward kept sync state: a remote tip in this branch's history
    // is not newer.
    if synced.is_none()
        && let Some(local) = &head.commit
        && repo.is_ancestor(&remote.commit, local)?
    {
        vault::require_fnox_for(&theirs_bytes)?;
        let theirs = vault::open_all(&[&theirs_bytes])
            .context("invalid vault snapshot in the remote's latest version")?
            .remove(0);
        save_state(
            p,
            &synced_state(state.as_ref(), &theirs, &remote, &theirs_bytes)?,
        )?;
        repo.track(&head.branch, &remote.commit)?;
        let unpushed = working.as_deref() != Some(theirs_bytes.as_slice());
        let revision = if unpushed {
            working
                .as_deref()
                .map(|w| Ok::<_, anyhow::Error>(vault::open_all(&[w])?.remove(0).revision()))
                .transpose()?
                .unwrap_or(theirs.revision())
        } else {
            theirs.revision()
        };
        return Ok(Pulled {
            result: "up-to-date",
            commit: remote.commit,
            revision,
            remote_revision: theirs.revision(),
            changes: Vec::new(),
            unpushed,
            agent: crate::agent::Refreshed::Unchanged,
        });
    }

    // The remote changed. The base is the last synced version (before sync
    // state existed: this branch's tip, the last version it pushed or pulled).
    let theirs_recipient = vault::declared_recipient(&theirs_bytes)
        .context("invalid vault snapshot in the remote's latest version")?;
    // A post-quantum remote needs a fnox that reads it, whichever key opens it.
    vault::require_fnox_for(&theirs_bytes)?;
    let base_bytes = match synced {
        Some(s) => Some(s.vault.as_bytes().to_vec()),
        None => local.as_ref().map(|tip| repo.blob(&tip.blob)).transpose()?,
    };
    let unpushed = match (&working, &base_bytes) {
        (None, _) => false,
        (Some(working), _) if *working == theirs_bytes => false,
        (Some(working), Some(base)) => working != base,
        (Some(_), None) => true,
    };
    // Rekeyed elsewhere: one age key opens either the remote's version or
    // this machine's copies.
    let rekeyed_remote = working
        .as_deref()
        .map(vault::declared_recipient)
        .transpose()?
        .is_some_and(|recipient| recipient != theirs_recipient);
    if unpushed && rekeyed_remote {
        let here = synced.and_then(|s| s.recipient.as_deref()) == Some(theirs_recipient.as_str());
        bail!(Exit::conflict(if here {
            rekeyed_here(&theirs_recipient)
        } else {
            format!(
                "the remote's vault is encrypted to another age key ({}): it was rekeyed, while \
                 this machine has unpushed changes under the current key. Get the new key file, \
                 run `kw vault rekey --age-key-file PATH` (the current key still opens your \
                 changes), then pull again",
                crate::age_key::short(&theirs_recipient)
            )
        }));
    }
    // The last synced version helps only if the same key opens it.
    let base_bytes = base_bytes.filter(|bytes| {
        vault::declared_recipient(bytes).is_ok_and(|recipient| recipient == theirs_recipient)
    });
    let mut files: Vec<&[u8]> = vec![&theirs_bytes];
    files.extend(base_bytes.as_deref());
    if unpushed {
        files.extend(working.as_deref());
    }
    let mut opened = vault::open_all(&files).map_err(|err| {
        if rekeyed_remote {
            Exit::conflict(format!("{} ({err:#})", rekeyed(&theirs_recipient))).into()
        } else {
            err.context("invalid vault snapshot in the remote's latest version, or in yours")
        }
    })?;
    let mine = unpushed.then(|| opened.pop().expect("the working vault"));
    let base = (opened.len() > 1).then(|| opened.pop().expect("the base vault"));
    let theirs = opened.pop().expect("the remote vault");
    let trusted = trust(state.as_ref(), &theirs);
    if trusted == Trust::Unverified {
        bail!(unverified(p));
    }
    // What this machine knew carries over, unless this is the first version
    // with a sync key it sees: then the vault starts from that one.
    let fresh = adopts(trusted, &theirs, base.as_ref());
    let state = if fresh { None } else { state };
    let seen = if fresh { 0 } else { seen };
    ensure!(
        theirs.revision() >= seen,
        Exit::conflict(format!(
            "the remote holds v{}, older than v{seen}, which this machine has already seen; \
             refusing to roll back. Run `kw vault push` to restore the newest version, or \
             delete {} if you restored an older version on purpose",
            theirs.revision(),
            state_path(p)?.display()
        ))
    );
    let Some(mine) = mine else {
        // No local changes: adopt the remote's version.
        advance(
            &repo,
            &head,
            &remote.commit,
            &mut index,
            Some((&theirs_bytes, working.as_deref())),
        )?;
        repo.track(&head.branch, &remote.commit)?;
        save_state(
            p,
            &synced_state(state.as_ref(), &theirs, &remote, &theirs_bytes)?,
        )?;
        vault::remember(&theirs_bytes, &theirs);
        // Still under the vault lock: an unlocked agent and the OpenPGP
        // certificate cache get the pulled vault at once.
        let agent = vault::follow(p, &theirs, vault::digest(&theirs_bytes), &[], Vec::new());
        let changes = match &base {
            None if rekeyed_remote => vec![Change {
                change: "~",
                kind: "recipient",
                name: theirs.recipient().to_owned(),
                fields: Vec::new(),
            }],
            base => theirs.changes_since(base.as_ref()),
        };
        return Ok(Pulled {
            result: "updated",
            commit: remote.commit,
            revision: theirs.revision(),
            remote_revision: theirs.revision(),
            changes,
            unpushed: false,
            agent,
        });
    };
    let merged = Vault::merge(base.as_ref(), &mine, &theirs, resolve)?;
    let sealed = vault::seal_vault(&merged)?;
    advance(
        &repo,
        &head,
        &remote.commit,
        &mut index,
        Some((sealed.as_bytes(), working.as_deref())),
    )?;
    repo.track(&head.branch, &remote.commit)?;
    save_state(
        p,
        &synced_state(state.as_ref(), &theirs, &remote, &theirs_bytes)?,
    )?;
    vault::remember(sealed.as_bytes(), &merged);
    let agent = vault::follow(
        p,
        &merged,
        vault::digest(sealed.as_bytes()),
        &[],
        Vec::new(),
    );
    Ok(Pulled {
        result: "merged",
        commit: remote.commit,
        revision: merged.revision(),
        remote_revision: theirs.revision(),
        changes: merged.changes_since(Some(&theirs)),
        unpushed: true,
        agent,
    })
}

/// The working vault's revision: the synced one when it is unchanged.
fn working_revision(working: Option<&[u8]>, synced: &Synced) -> Result<u64> {
    match working {
        Some(bytes) if bytes != synced.vault.as_bytes() => {
            Ok(vault::open_all(&[bytes])?.remove(0).revision())
        }
        _ => Ok(synced.revision),
    }
}

// ---------------------------------------------------------------------------
// Status

/// What `vault status --json` reports.
#[derive(Debug, Serialize)]
pub struct Status {
    pub repository: PathBuf,
    /// The checked-out branch; null for a detached HEAD.
    pub branch: Option<String>,
    /// The branch tip; null before the first commit.
    pub commit: Option<String>,
    /// The tracked upstream, e.g. origin/main; null before the first push.
    pub upstream: Option<String>,
    /// Git's view: commits ahead of and behind the last fetched upstream.
    pub ahead: Option<u64>,
    pub behind: Option<u64>,
    /// No changed, staged or untracked files.
    pub clean: bool,
    pub changes: Vec<GitChange>,
    /// The working vault's revision.
    pub revision: u64,
    /// The revision this machine last pushed or pulled; null before.
    pub synced_revision: Option<u64>,
    /// The highest revision this machine has seen on the remote.
    pub seen_revision: Option<u64>,
    /// What the working vault changes compared with the last synced
    /// version (everything, before the first sync).
    pub unpushed: Vec<Change>,
    /// Null without a configured remote.
    pub remote: Option<RemoteStatus>,
    pub agent: crate::agent::Status,
}

#[derive(Debug, Serialize)]
pub struct GitChange {
    pub path: String,
    /// Git's two-letter short status, e.g. " M" or "??".
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct RemoteStatus {
    pub url: String,
    /// synced: it holds the version this machine last synced; newer: a
    /// version to pull; older: a revision below one this machine has seen
    /// (a rollback); unverified: a version without this vault's sync key;
    /// empty: no vault yet; unknown: not contacted (--offline), unreachable
    /// or unreadable (see error).
    pub state: &'static str,
    /// Its revision; with --offline, the last synced one.
    pub revision: Option<u64>,
    pub commit: Option<String>,
    /// Why it could not be checked.
    pub error: Option<String>,
}

fn git_status(repo: &Repo, status: &mut Status) -> Result<()> {
    let out = repo.checked(&[
        "status",
        "--porcelain=v2",
        "--branch",
        "--ignore-submodules=all",
        "-z",
    ])?;
    let mut records = out
        .split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .map(String::from_utf8_lossy);
    while let Some(record) = records.next() {
        let (kind, rest) = record.split_once(' ').unwrap_or((&record, ""));
        // Changed entries: <XY> and further fields, then the path.
        let changed = |fields: usize| {
            let parts: Vec<_> = rest.splitn(fields, ' ').collect();
            GitChange {
                status: parts[0].replace('.', " "),
                path: parts.last().copied().unwrap_or_default().to_owned(),
            }
        };
        match kind {
            "#" => match rest.split_once(' ').unwrap_or((rest, "")) {
                ("branch.oid", oid) if oid != "(initial)" => status.commit = Some(oid.into()),
                ("branch.head", head) if head != "(detached)" => status.branch = Some(head.into()),
                ("branch.upstream", upstream) => status.upstream = Some(upstream.into()),
                ("branch.ab", counts) => {
                    let (ahead, behind) = counts.split_once(' ').unwrap_or_default();
                    status.ahead = ahead.trim_start_matches('+').parse().ok();
                    status.behind = behind.trim_start_matches('-').parse().ok();
                }
                _ => {}
            },
            "1" => status.changes.push(changed(8)),
            "2" => {
                status.changes.push(changed(9));
                records.next(); // the path it was renamed or copied from
            }
            "u" => status.changes.push(changed(10)),
            "?" | "!" => status.changes.push(GitChange {
                status: format!("{kind}{kind}"),
                path: rest.to_owned(),
            }),
            _ => {}
        }
    }
    status.clean = status.changes.is_empty();
    Ok(())
}

/// The vault's revision, its unpushed changes, the remote's revision
/// (contacting it unless `offline`) and the agent.
pub fn status(p: &Paths, offline: bool) -> Result<Status> {
    let _lock = p.lock_repo()?;
    let repo = Repo::open(&p.repo)?;
    let working = read_vault(&repo.dir)?.ok_or_else(|| {
        Exit::not_found(format!(
            "no vault at {}; run `kw vault init` or `kw vault clone`",
            p.repo.display()
        ))
    })?;
    let mut state = load_state(p)?;
    let synced = state.as_ref().and_then(|s| s.synced.as_ref());
    let head = repo.head().ok();
    // A local tip that push would refuse is reported by push, not here.
    let local = head
        .as_ref()
        .and_then(|h| h.commit.as_deref())
        .and_then(|commit| repo.tip(commit).ok());
    // The last synced version, if the key that opens the working vault
    // opens it too.
    let recipient = vault::declared_recipient(&working)?;
    let base_bytes = match synced {
        Some(s) => Some(s.vault.as_bytes().to_vec()),
        None => local.as_ref().map(|tip| repo.blob(&tip.blob)).transpose()?,
    }
    .filter(|bytes| vault::declared_recipient(bytes).is_ok_and(|r| r == recipient));

    // The remote, as far as it can be known without decrypting.
    let url = repo.origin()?;
    let mut remote = url.as_ref().map(|url| RemoteStatus {
        url: redact(url),
        state: "unknown",
        revision: synced.map(|s| s.revision),
        commit: synced.map(|s| s.commit.clone()),
        error: None,
    });
    let mut remote_bytes = None;
    if let (Some(report), false, Some(head)) = (&mut remote, offline, &head) {
        let fetched = repo.remote_has_branch(&head.branch).and_then(|found| {
            found
                .then(|| repo.fetch(&head.branch).and_then(|c| repo.tip(&c)))
                .transpose()
        });
        match fetched {
            Err(err) => report.error = Some(format!("{err:#}")),
            Ok(None) => {
                report.state = "empty";
                report.revision = None;
                report.commit = None;
            }
            Ok(Some(tip)) => {
                report.commit = Some(tip.commit.clone());
                let known = match synced {
                    Some(s) => s.commit == tip.commit || s.blob == tip.blob,
                    None => match &head.commit {
                        Some(local) => repo.is_ancestor(&tip.commit, local)?,
                        None => false,
                    },
                };
                if known && synced.is_some() {
                    report.state = "synced";
                } else {
                    let bytes = repo.blob(&tip.blob)?;
                    match vault::declared_recipient(&bytes) {
                        Ok(theirs) if theirs == recipient => remote_bytes = Some((bytes, known)),
                        Ok(theirs) => {
                            // Rekeyed here (the remote still uses the key of
                            // the last sync), or elsewhere.
                            let here = synced.and_then(|s| s.recipient.as_deref())
                                == Some(theirs.as_str());
                            report.revision = None;
                            report.error = Some(if here {
                                rekeyed_here(&theirs)
                            } else {
                                rekeyed(&theirs)
                            });
                        }
                        Err(err) => {
                            report.revision = None;
                            report.error =
                                Some(format!("its latest version could not be opened: {err:#}"));
                        }
                    }
                }
            }
        }
    }

    let mut files: Vec<&[u8]> = vec![&working];
    files.extend(base_bytes.as_deref());
    files.extend(remote_bytes.as_ref().map(|(bytes, _)| bytes.as_slice()));
    let mut opened = match vault::open_all(&files) {
        Ok(opened) => opened,
        // A remote version that cannot be opened is part of the report.
        Err(err) if remote_bytes.is_some() => {
            let opened = vault::open_all(&files[..files.len() - 1])?;
            if let Some(report) = &mut remote {
                report.error = Some(format!("its latest version could not be opened: {err:#}"));
                report.revision = None;
            }
            remote_bytes = None;
            opened
        }
        Err(err) => return Err(err),
    };
    let theirs = remote_bytes
        .is_some()
        .then(|| opened.pop().expect("remote"));
    let base = (opened.len() > 1).then(|| opened.pop().expect("base"));
    let mine = opened.pop().expect("working vault");
    let seen = state.as_ref().map(|s| s.seen);
    if let (Some(report), Some(theirs), Some((_, known))) = (&mut remote, &theirs, &remote_bytes) {
        let trusted = trust(state.as_ref(), theirs);
        report.revision = Some(theirs.revision());
        report.state = if trusted == Trust::Unverified {
            "unverified"
        } else if *known {
            "synced"
        } else if seen.is_some_and(|seen| theirs.revision() < seen)
            && !adopts(trusted, theirs, base.as_ref())
        {
            "older"
        } else {
            "newer"
        };
        // Remember the newest revision of this vault seen (only one with
        // its sync key), so a later rollback is refused.
        if let Some(state) = &mut state
            && trusted == Trust::Verified
            && theirs.revision() > state.seen
        {
            state.seen = theirs.revision();
            save_state(p, state)?;
        }
    }
    let mut status = Status {
        repository: p.repo.clone(),
        branch: None,
        commit: None,
        upstream: None,
        ahead: None,
        behind: None,
        clean: true,
        changes: Vec::new(),
        revision: mine.revision(),
        synced_revision: state
            .as_ref()
            .and_then(|s| s.synced.as_ref())
            .map(|s| s.revision),
        seen_revision: state.as_ref().map(|s| s.seen),
        unpushed: match state.as_ref().and_then(|s| s.synced.as_ref()) {
            _ if base_bytes.as_deref() == Some(working.as_slice()) => Vec::new(),
            Some(s) => s.with_rekey(mine.changes_since(base.as_ref()), &mine),
            None => mine.changes_since(base.as_ref()),
        },
        remote,
        agent: crate::agent::status(p)?,
    };
    git_status(&repo, &mut status)?;
    vault::remember(&working, &mine);
    Ok(status)
}

// ---------------------------------------------------------------------------
// Rekey

/// What `vault rekey` did.
#[derive(Debug, Serialize)]
pub struct Rekeyed {
    pub recipient: String,
    pub revision: u64,
    /// The recipient it was encrypted to before.
    pub previous: String,
    /// A version encrypted to a classic key reached a remote before this
    /// rekey to a post-quantum one: those copies stay classic.
    pub classic_published: bool,
    /// What an unlocked agent did with the re-encrypted vault.
    pub agent: crate::agent::Refreshed,
}

/// Re-encrypts the working vault (as a new revision) and this machine's
/// copy of the last synced version to `recipient`, after `confirm` sees
/// the vault. Uses the current identity to decrypt both.
pub fn rekey(
    p: &Paths,
    recipient: &crate::age_key::Recipient,
    confirm: impl FnOnce(&Vault) -> Result<()>,
) -> Result<Rekeyed> {
    let _lock = p.lock_repo()?;
    vault::require(p)?;
    let working = read_vault(&p.repo)?.context("missing working vault")?;
    let current = vault::declared_recipient(&working)?;
    // Both the vault it opens and the one it writes need this fnox.
    vault::require_fnox_for(&working)?;
    vault::require_fnox(recipient)?;
    let mut state = load_state(p)?;
    // This machine's copy of the last synced version, if the current key
    // opens it (it then moves to the new key with the working vault).
    let base_bytes = state
        .as_ref()
        .and_then(|s| s.synced.as_ref())
        .map(|s| s.vault.as_bytes().to_vec())
        .filter(|bytes| vault::declared_recipient(bytes).is_ok_and(|r| r == current));
    let mut files: Vec<&[u8]> = vec![&working];
    files.extend(base_bytes.as_deref());
    let mut opened = vault::open_all(&files)?;
    let base = (opened.len() > 1).then(|| opened.pop().expect("base"));
    let mut mine = opened.pop().expect("working vault");
    let previous = mine.recipient().to_owned();
    ensure!(
        previous != recipient.to_string(),
        Exit::input("the vault is already encrypted to this age key")
    );
    confirm(&mine)?;
    mine.set_recipient(recipient);
    // A new sync key: a holder of only the old age key can read the old one
    // from old copies. Machines that knew the synced one follow through the
    // previous key.
    mine.rotate_sync_key(base.as_ref());
    let floor = state.as_ref().map_or(0, |s| s.seen).max(mine.revision());
    mine.set_revision(vault::next_revision(floor)?);
    mine.current_schema();
    let sealed = vault::seal_vault(&mine)?;
    // This machine's copy of the last synced version must stay readable
    // with the new key: it is the base of the next merge.
    if let Some(state) = &mut state {
        state.recipient = recipient.to_string();
        if let (Some(synced), Some(mut base)) = (&mut state.synced, base) {
            base.set_recipient(recipient);
            synced.vault = vault::seal_vault(&base)?;
        }
    }
    vault::write_working(p, sealed.as_bytes())?;
    if let Some(state) = &state {
        save_state(p, state).with_context(|| {
            format!(
                "the vault was re-encrypted, but its sync state was not updated; delete {} \
                 before the next sync",
                state_path(p).map_or_else(|_| "it".into(), |path| path.display().to_string())
            )
        })?;
    }
    vault::remember(sealed.as_bytes(), &mine);
    let agent = vault::follow(p, &mine, vault::digest(sealed.as_bytes()), &[], Vec::new());
    let classic_published = recipient.is_post_quantum()
        && vault::parse_recipient(&previous).is_ok_and(|r| !r.is_post_quantum())
        && state.as_ref().is_some_and(|s| s.synced.is_some());
    Ok(Rekeyed {
        recipient: recipient.to_string(),
        revision: mine.revision(),
        previous,
        classic_published,
        agent,
    })
}
