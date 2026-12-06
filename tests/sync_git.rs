#![cfg(unix)]
//! Git-level safety of vault sync: what may be committed, published,
//! fetched or installed. The remote keeps only the latest version, so only
//! its tip is validated, and every push publishes a single new commit.

use age::secrecy::ExposeSecret;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    origin: PathBuf,
    a: PathBuf,
    b: PathBuf,
    recipient: String,
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "command failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn failure(out: Output, expected: &str) -> Option<i32> {
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "command unexpectedly succeeded");
    assert!(error.contains(expected), "expected {expected:?} in {error}");
    out.status.code()
}

/// Exit code 4: the vault and its remote diverged, or the remote is newer.
const CONFLICT: Option<i32> = Some(4);

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::write(home.join("gitconfig"), "[init]\n\tdefaultBranch = main\n").unwrap();
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        fs::write(
            home.join("identity"),
            identity.to_string().expose_secret().as_bytes(),
        )
        .unwrap();
        let f = Self {
            origin: tmp.path().join("origin.git"),
            a: tmp.path().join("first"),
            b: tmp.path().join("second"),
            home,
            _dir: tmp,
            recipient,
        };
        f.git(
            f._dir.path(),
            &["init", "--bare", "--initial-branch=main", text(&f.origin)],
        );
        success(f.cli(
            &f.a,
            &[
                "settings",
                "set",
                "age-key-file",
                text(&f.home.join("identity")),
            ],
        ));
        f
    }

    fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.join("gitconfig"))
            .env("GIT_AUTHOR_NAME", "keyward test")
            .env("GIT_AUTHOR_EMAIL", "keyward@example.invalid")
            .env("GIT_COMMITTER_NAME", "keyward test")
            .env("GIT_COMMITTER_EMAIL", "keyward@example.invalid")
            .env("LC_ALL", "C")
            .stdin(Stdio::null());
        // Tool shims may need HOME to find the installed fnox executable.
        for key in ["HOME", "USER", "KEYWARD_FNOX_BIN"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        if let Some(value) = std::env::var_os("KEYWARD_TEST_FNOX") {
            cmd.env("KEYWARD_FNOX_BIN", value);
        }
        cmd
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        success(
            self.command("git")
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap(),
        )
    }

    fn cli(&self, repo: &Path, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_kw"))
            .env("KEYWARD_REPO", repo)
            .env("KEYWARD_RUNTIME_DIR", self._dir.path().join("runtime"))
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .args(args)
            .output()
            .unwrap()
    }

    fn init(&self) {
        success(self.cli(
            &self.a,
            &[
                "vault",
                "init",
                "--recipient",
                &self.recipient,
                "--remote",
                text(&self.origin),
            ],
        ));
    }

    fn push(&self, repo: &Path) -> Output {
        self.cli(repo, &["vault", "push", "--yes"])
    }

    fn ready(&self) {
        self.init();
        success(self.push(&self.a));
        success(self.cli(&self.b, &["vault", "clone", text(&self.origin)]));
    }

    fn edit(&self, repo: &Path, content: &str) {
        let file = self._dir.path().join("source");
        fs::write(&file, content).unwrap();
        success(self.cli(repo, &["host", "import", "--yes", text(&file)]));
    }

    fn snapshot(&self, repo: &Path) -> (String, String, Vec<u8>) {
        (
            self.git(repo, &["rev-parse", "HEAD"]),
            self.git(repo, &["ls-files", "--stage"]),
            fs::read(repo.join("vault.toml")).unwrap(),
        )
    }

    /// Every commit reachable on the remote branch.
    fn remote_commits(&self) -> Vec<String> {
        self.git(&self.origin, &["rev-list", "main"])
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[test]
fn vault_with_plaintext_comment_is_rejected_on_import_and_push() {
    let f = Fixture::new();
    f.init();
    success(f.push(&f.a));
    let (head, index, clean) = f.snapshot(&f.a);
    let mut commented = clean.clone();
    commented.extend_from_slice(b"\n# fixture plaintext\n");
    let incoming = f._dir.path().join("incoming.toml");
    fs::write(&incoming, &commented).unwrap();

    failure(
        f.cli(&f.a, &["vault", "import", "--yes", text(&incoming)]),
        "must not contain TOML comments",
    );
    assert_eq!(fs::read(f.a.join("vault.toml")).unwrap(), clean);

    fs::write(f.a.join("vault.toml"), &commented).unwrap();
    failure(f.push(&f.a), "must not contain TOML comments");
    assert_eq!(f.git(&f.origin, &["rev-parse", "main"]), head);
    assert_eq!(f.snapshot(&f.a), (head, index, commented));
}

/// Rewrites a working vault as sshp, keyward's former name, saved it.
fn as_saved_by_sshp(repo: &Path) {
    let file = repo.join("vault.toml");
    let text = fs::read_to_string(&file).unwrap();
    let header = "[secrets.KEYWARD_VAULT]";
    assert_eq!(text.matches(header).count(), 1, "{text}");
    fs::write(&file, text.replace(header, "[secrets.SSHP_VAULT]")).unwrap();
}

fn record_name(text: &str) -> &'static str {
    match (text.contains("KEYWARD_VAULT"), text.contains("SSHP_VAULT")) {
        (true, false) => "KEYWARD_VAULT",
        (false, true) => "SSHP_VAULT",
        _ => panic!("not one vault record: {text}"),
    }
}

#[test]
fn vaults_saved_before_the_rename_sync_as_they_are() {
    let f = Fixture::new();
    f.init();
    f.edit(&f.a, "Host before\n    HostName before.example\n");
    as_saved_by_sshp(&f.a);
    success(f.push(&f.a));
    let show = || f.git(&f.origin, &["show", "main:vault.toml"]);
    assert_eq!(record_name(&show()), "SSHP_VAULT");
    // A clone validates a version sealed under the former name.
    success(f.cli(&f.b, &["vault", "clone", text(&f.origin)]));
    assert_eq!(f.snapshot(&f.a), f.snapshot(&f.b));
    assert!(success(f.cli(&f.b, &["host", "export"])).contains("Host before"));

    // The next save, and the remote from then on, use the new name.
    f.edit(&f.a, "Host after\n    HostName after.example\n");
    success(f.push(&f.a));
    assert_eq!(record_name(&show()), "KEYWARD_VAULT");
    // A pull validates the new version over a working vault in the old name.
    success(f.cli(&f.b, &["vault", "pull"]));
    assert_eq!(f.snapshot(&f.a), f.snapshot(&f.b));
    assert!(success(f.cli(&f.b, &["host", "export"])).contains("Host after"));

    // A version with both names is still refused.
    let file = f.a.join("vault.toml");
    let saved = fs::read_to_string(&file).unwrap();
    let record = &saved[saved.find("[secrets.KEYWARD_VAULT]").unwrap()..];
    let both = format!("{saved}\n{}", record.replace("KEYWARD_VAULT", "SSHP_VAULT"));
    fs::write(&file, &both).unwrap();
    f.git(&f.a, &["add", "--", "vault.toml"]);
    f.git(&f.a, &["commit", "-m", "Two records"]);
    f.git(&f.a, &["push", "origin", "main"]);
    let before = f.snapshot(&f.b);
    failure(f.cli(&f.b, &["vault", "pull"]), "invalid vault snapshot");
    assert_eq!(f.snapshot(&f.b), before);
}

#[test]
fn git_round_trip_and_status() {
    let f = Fixture::new();
    f.init();
    let status: serde_json::Value =
        serde_json::from_str(&success(f.cli(&f.a, &["vault", "status", "--json"]))).unwrap();
    assert_eq!(status["commit"], serde_json::Value::Null);
    assert_eq!(status["remote"]["state"], "empty");

    // Untracked files are left untouched and must never appear in a commit.
    fs::write(f.a.join("local-only"), "not for Git").unwrap();
    success(f.push(&f.a));
    assert_eq!(
        f.git(&f.origin, &["ls-tree", "--name-only", "main"]),
        "vault.toml\n"
    );
    assert_eq!(
        fs::read_to_string(f.a.join("local-only")).unwrap(),
        "not for Git"
    );

    fs::create_dir(&f.b).unwrap();
    success(f.cli(&f.b, &["vault", "clone", text(&f.origin)]));
    assert_eq!(f.snapshot(&f.a), f.snapshot(&f.b));
    assert_eq!(
        fs::metadata(f.b.join("vault.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!f.b.join("local-only").exists());

    f.edit(&f.a, "Host alice\n    HostName alice.example\n");
    success(f.push(&f.a));
    assert_ne!(f.snapshot(&f.a), f.snapshot(&f.b));
    success(f.cli(&f.b, &["vault", "pull"]));
    assert_eq!(f.snapshot(&f.a), f.snapshot(&f.b));
    assert!(success(f.cli(&f.b, &["host", "export"])).contains("Host alice"));
    let status: serde_json::Value =
        serde_json::from_str(&success(f.cli(&f.b, &["vault", "status", "--json"]))).unwrap();
    assert_eq!(status["branch"], "main");
    assert_eq!(status["upstream"], "origin/main");
    assert_eq!(
        (status["ahead"].clone(), status["behind"].clone()),
        (0.into(), 0.into())
    );
    assert_eq!(status["clean"], true);
    assert_eq!(status["commit"], f.git(&f.b, &["rev-parse", "HEAD"]).trim());
    assert_eq!(status["remote"]["state"], "synced");
    assert_eq!(status["unpushed"], serde_json::json!([]));

    // --offline never contacts the remote; without it an unreachable remote
    // is reported, not an error.
    fs::rename(&f.origin, f._dir.path().join("offline.git")).unwrap();
    let offline = success(f.cli(&f.b, &["vault", "status", "--offline"]));
    assert!(offline.contains("not contacted (--offline)"), "{offline}");
    let online = success(f.cli(&f.b, &["vault", "status"]));
    assert!(online.contains("could not be reached"), "{online}");
}

#[test]
fn unpushed_changes_are_merged_never_overwritten() {
    let f = Fixture::new();
    f.ready();
    f.edit(&f.a, "Host alice\n    HostName alice.example\n");
    success(f.push(&f.a));
    f.edit(&f.b, "Host bob\n    HostName bob.example\n");
    let dirty = f.snapshot(&f.b);
    let push = failure(f.push(&f.b), "has not merged");
    assert_eq!(push, CONFLICT);
    assert_eq!(f.snapshot(&f.b), dirty);
    // A manual commit (an old habit) changes nothing about that.
    f.git(&f.b, &["add", "--", "vault.toml"]);
    f.git(&f.b, &["commit", "-m", "Local edit"]);
    assert_eq!(failure(f.push(&f.b), "has not merged"), CONFLICT);

    let merged = success(f.cli(&f.b, &["vault", "pull"]));
    assert!(merged.contains("Merged as v"), "{merged}");
    let config = success(f.cli(&f.b, &["host", "export"]));
    assert_eq!(
        config,
        "Host alice\n    HostName alice.example\nHost bob\n    HostName bob.example\n"
    );
    success(f.push(&f.b));
    success(f.cli(&f.a, &["vault", "pull"]));
    assert_eq!(success(f.cli(&f.a, &["host", "export"])), config);
    assert_eq!(f.remote_commits().len(), 1);
}

#[test]
fn rejects_a_foreign_staged_file_without_consuming_the_index() {
    let f = Fixture::new();
    f.ready();
    fs::write(f.b.join("private"), "never stage this via kw").unwrap();
    f.git(&f.b, &["add", "--", "private"]);
    let before = f.snapshot(&f.b);
    failure(f.push(&f.b), "staged changes");
    failure(f.cli(&f.b, &["vault", "pull"]), "staged changes");
    assert_eq!(f.snapshot(&f.b), before);
}

#[test]
fn invalid_vault_does_not_advance_working_copy_or_publish_clone() {
    let f = Fixture::new();
    f.ready();
    let before = f.snapshot(&f.b);
    fs::write(f.a.join("vault.toml"), "invalid vault data").unwrap();
    f.git(&f.a, &["add", "--", "vault.toml"]);
    f.git(&f.a, &["commit", "-m", "Invalid snapshot"]);
    f.git(&f.a, &["push", "origin", "main"]);

    failure(f.cli(&f.b, &["vault", "pull"]), "invalid vault snapshot");
    assert_eq!(f.snapshot(&f.b), before);
    let status: serde_json::Value =
        serde_json::from_str(&success(f.cli(&f.b, &["vault", "status", "--json"]))).unwrap();
    assert!(
        status["remote"]["error"]
            .as_str()
            .unwrap()
            .contains("could not be opened"),
        "{status}"
    );
    let rejected = f._dir.path().join("rejected");
    failure(
        f.cli(&rejected, &["vault", "clone", text(&f.origin)]),
        "invalid vault snapshot",
    );
    assert!(!rejected.exists());
}

#[test]
fn foreign_files_are_refused_at_the_tip_and_never_published_again() {
    let f = Fixture::new();
    f.ready();
    let before = f.snapshot(&f.b);
    fs::write(f.a.join("foreign"), "could have been a plaintext key").unwrap();
    f.git(&f.a, &["add", "--", "foreign"]);
    f.git(&f.a, &["commit", "-m", "Add foreign file"]);
    failure(f.push(&f.a), "unsafe Git tree");
    f.git(&f.a, &["push", "origin", "main"]);
    failure(f.cli(&f.b, &["vault", "pull"]), "unsafe Git tree");
    assert_eq!(f.snapshot(&f.b), before);
    let rejected = f._dir.path().join("rejected");
    fs::create_dir(&rejected).unwrap();
    failure(
        f.cli(&rejected, &["vault", "clone", text(&f.origin)]),
        "unsafe Git tree",
    );
    assert_eq!(fs::read_dir(&rejected).unwrap().count(), 0);

    // Removed from the tip, it is only in older history: the latest version
    // is valid, and the next push drops that history from the branch.
    f.git(&f.a, &["rm", "-q", "--", "foreign"]);
    f.git(&f.a, &["commit", "-m", "Remove foreign file"]);
    f.git(&f.a, &["push", "origin", "main"]);
    assert_eq!(f.remote_commits().len(), 3);
    success(f.cli(&f.b, &["vault", "pull"]));
    f.edit(&f.b, "Host after\n");
    success(f.push(&f.b));
    let commits = f.remote_commits();
    assert_eq!(commits.len(), 1);
    assert_eq!(
        f.git(&f.origin, &["ls-tree", "-r", "--name-only", &commits[0]]),
        "vault.toml\n"
    );
}

#[test]
fn rejects_symlink_vaults_and_preserves_nonempty_clone_destination() {
    let f = Fixture::new();
    f.ready();
    let before = f.snapshot(&f.b);
    fs::remove_file(f.a.join("vault.toml")).unwrap();
    symlink("/path/which/must/not/be/used", f.a.join("vault.toml")).unwrap();
    failure(f.push(&f.a), "must not be a symlink");
    f.git(&f.a, &["add", "--", "vault.toml"]);
    f.git(&f.a, &["commit", "-m", "Replace vault with symlink"]);
    f.git(&f.a, &["push", "origin", "main"]);
    failure(f.cli(&f.b, &["vault", "pull"]), "unsafe Git tree");
    failure(
        f.cli(&f.b, &["vault", "clone", text(&f.origin)]),
        "not an empty directory",
    );
    assert_eq!(f.snapshot(&f.b), before);
}

#[test]
fn clone_uses_sole_branch_if_bare_remote_head_points_nowhere() {
    let f = Fixture::new();
    f.git(&f.origin, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    f.ready();
    assert_eq!(f.git(&f.b, &["branch", "--show-current"]), "main\n");
    f.edit(&f.b, "Host new\n    HostName new.example\n");
    success(f.push(&f.b));
    success(f.cli(&f.a, &["vault", "pull"]));
    assert_eq!(f.snapshot(&f.a), f.snapshot(&f.b));
}

#[test]
fn pull_of_an_unchanged_remote_keeps_local_commits_and_edits() {
    let f = Fixture::new();
    f.ready();
    f.edit(&f.a, "Host committed\n");
    f.git(&f.a, &["add", "--", "vault.toml"]);
    f.git(&f.a, &["commit", "-m", "Local commit"]);
    f.edit(&f.a, "Host uncommitted\n");
    let before = f.snapshot(&f.a);
    let pulled = success(f.cli(&f.a, &["vault", "pull"]));
    assert!(pulled.contains("are not pushed yet"), "{pulled}");
    assert_eq!(f.snapshot(&f.a), before);
    success(f.push(&f.a));
    success(f.cli(&f.b, &["vault", "pull"]));
    assert!(success(f.cli(&f.b, &["host", "export"])).contains("Host uncommitted"));
}

#[test]
fn local_merge_commits_are_never_published() {
    let f = Fixture::new();
    f.ready();
    f.git(&f.a, &["checkout", "-q", "-b", "another"]);
    f.git(&f.a, &["commit", "-q", "--allow-empty", "-m", "New branch"]);
    f.git(&f.a, &["checkout", "-q", "main"]);
    f.git(&f.a, &["merge", "-q", "--no-ff", "--no-edit", "another"]);
    f.edit(&f.a, "Host merged\n");
    success(f.push(&f.a));
    let commits = f.remote_commits();
    assert_eq!(commits.len(), 1, "{commits:?}");
    let parents = f.git(&f.origin, &["rev-list", "--parents", "-n1", "main"]);
    assert_eq!(parents.split_whitespace().count(), 1, "a root commit");
    success(f.cli(&f.b, &["vault", "pull"]));
    assert!(success(f.cli(&f.b, &["host", "export"])).contains("Host merged"));
}
