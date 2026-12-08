#![cfg(unix)]
//! The `kw vault` flows: a latest-only remote, rollback protection, merges,
//! padding, push/pull/status, init, clone, plaintext export, import and
//! rekey. Each runs in a pseudo-terminal (the interactive version) and
//! without one (flags, --no-input, --json), in throwaway homes: HOME is
//! never the real one. Needs Git and a real fnox executable, 1.52.0 or
//! newer for post-quantum vault keys (set KEYWARD_TEST_FNOX when fnox on
//! PATH is a version-manager shim).
//!
//! `https://github.com/tester/NAME` is a local bare repository (a Git
//! `insteadOf`; every other remote URL leads nowhere), and `gh` is a stub
//! that creates one. With KEYWARD_TRANSCRIPTS=DIR every terminal session is
//! saved there.

use age::secrecy::{ExposeSecret, SecretString};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use ssh_key::{Algorithm, LineEnding, PrivateKey, rand_core::OsRng};
use std::{
    fs,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

const URL: &str = "https://github.com/tester/vault";
const PHRASE: &str = "fixture age passphrase";
const BASE: &str = "User me\nHost bastion\n    HostName bastion.example\n    Port 22\nHost web\n    HostName web.example\n";

const GH_STUB: &str = r#"#!/bin/sh
# A stand-in for the GitHub CLI: never contacts GitHub.
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "api user") echo tester ;;
  "repo create")
    git init -q --bare "$GH_ROOT/$3" || exit 1
    echo "https://github.com/tester/$3" ;;
  *) echo "unexpected gh call: $*" >&2; exit 1 ;;
esac
"#;

/// An editor that replaces the file with $EDITED.
const EDITOR_STUB: &str = "#!/bin/sh\nprintf '%s' \"$EDITED\" > \"$1\"\n";

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn fnox() -> String {
    std::env::var("KEYWARD_TEST_FNOX")
        .or_else(|_| std::env::var("KEYWARD_FNOX_BIN"))
        .unwrap_or_else(|_| "fnox".into())
}

struct World {
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-v")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path();
        fs::create_dir(root.join("gh")).unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(
            root.join("gitconfig"),
            format!(
                "[init]\n\tdefaultBranch = main\n\
                 [url \"file://{}/gh/\"]\n\tinsteadOf = https://github.com/tester/\n\
                 [url \"file:///nonexistent/\"]\n\tinsteadOf = https://\n\tinsteadOf = http://\n\
                 \tinsteadOf = ssh://\n\tinsteadOf = git@\n",
                root.display()
            ),
        )
        .unwrap();
        for (name, script) in [("gh", GH_STUB), ("editor", EDITOR_STUB)] {
            let path = root.join("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let root = root.to_owned();
        let world = Self { dir };
        world.git(&root, &["init", "-q", "--bare", "gh/vault"]);
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn origin(&self) -> PathBuf {
        self.path("gh/vault")
    }

    /// Git as a person runs it, with the test's configuration.
    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.path("gitconfig"))
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "Person")
            .env("GIT_AUTHOR_EMAIL", "person@example.invalid")
            .env("GIT_COMMITTER_NAME", "Person")
            .env("GIT_COMMITTER_EMAIL", "person@example.invalid")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn machine(&self, name: &str) -> Machine<'_> {
        let home = self.path(name);
        fs::create_dir(&home).unwrap();
        Machine {
            world: self,
            repo: home.join("vault"),
            runtime: self.path(&format!("r{name}")),
            home,
        }
    }

    /// The remote branch's commits, newest first: id, parents, author,
    /// committer, author date, message.
    fn remote_log(&self) -> Vec<String> {
        self.git(
            &self.origin(),
            &[
                "log",
                "--format=%H|%P|%an <%ae>|%cn <%ce>|%ad|%s",
                "--date=raw",
                "main",
            ],
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }

    fn remote_tip(&self) -> String {
        self.remote_log()[0].split('|').next().unwrap().to_owned()
    }
}

struct Machine<'w> {
    world: &'w World,
    home: PathBuf,
    repo: PathBuf,
    runtime: PathBuf,
}

impl Machine<'_> {
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        let path = format!(
            "{}:{}",
            self.world.path("bin").display(),
            std::env::var("PATH").unwrap()
        );
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", &self.home)
            .env("USER", "tester")
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("KEYWARD_REPO", &self.repo)
            .env("KEYWARD_RUNTIME_DIR", &self.runtime)
            .env("KEYWARD_FNOX_BIN", fnox())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.world.path("gitconfig"))
            .env("GH_ROOT", self.world.path("gh"))
            .env("GH_LOG", self.world.path("gh.log"))
            .env("EDITOR", self.world.path("bin/editor"))
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null());
        cmd
    }

    fn git(&self, args: &[&str]) -> String {
        self.world.git(&self.repo, args)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?} failed ({}): {}",
            code(&out),
            stderr(&out)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Runs with `input` on stdin (a passphrase for --passphrase-stdin).
    fn input(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.ok(&args);
        assert_eq!(out.lines().count(), 1, "one JSON document: {out}");
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}: {out}"))
    }

    /// Fails with `expected` and names `needle` on stderr.
    fn fails(&self, args: &[&str], expected: i32, needle: &str) -> Output {
        let out = self.run(args);
        assert_eq!(code(&out), expected, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in {}",
            stderr(&out)
        );
        out
    }

    fn vault_bytes(&self) -> Vec<u8> {
        fs::read(self.repo.join("vault.toml")).unwrap()
    }

    /// A plaintext classic (X25519) age identity file, as vaults made before
    /// post-quantum keys use; returns its path and recipient.
    fn plain_key(&self, name: &str) -> (PathBuf, String) {
        #[allow(deprecated)] // age deprecates classic keys for new ones
        let identity = age::x25519::Identity::generate();
        let path = self.home.join(name);
        fs::write(&path, identity.to_string().expose_secret()).unwrap();
        (path, identity.to_public().to_string())
    }

    /// A plaintext post-quantum age identity file; returns its path and
    /// recipient.
    fn pq_key(&self, name: &str) -> (PathBuf, String) {
        let identity = age::pq::Identity::generate();
        let path = self.home.join(name);
        fs::write(&path, identity.to_string().expose_secret()).unwrap();
        (path, identity.to_public().to_string())
    }

    /// A new vault (v1) with a plaintext key and the remote.
    fn init(&self) -> PathBuf {
        let (key, _) = self.plain_key("age.txt");
        self.ok(&[
            "vault",
            "init",
            "--age-key-file",
            text(&key),
            "--remote",
            URL,
        ]);
        key
    }

    /// A new vault with BASE, pushed as v2.
    fn vault(&self) -> PathBuf {
        let key = self.init();
        self.hosts(BASE);
        assert!(self.ok(&["vault", "push", "--yes"]).contains("Pushed v2"));
        key
    }

    /// Clones the remote with a copy of the key file.
    fn clone_with(&self, key: &Path) {
        let copy = self.home.join("age.txt");
        fs::copy(key, &copy).unwrap();
        self.ok(&["vault", "clone", URL, "--age-key-file", text(&copy)]);
    }

    /// Sets the whole SSH configuration (`host import` merges; `--replace`
    /// replaces).
    fn hosts(&self, config: &str) {
        let file = self.home.join("hosts.conf");
        fs::write(&file, config).unwrap();
        self.ok(&["host", "import", "--replace", "--yes", text(&file)]);
    }

    fn key(&self, label: &str) {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let file = self.home.join(label);
        fs::write(&file, key.to_openssh(LineEnding::LF).unwrap()).unwrap();
        self.ok(&["key", "import", label, text(&file)]);
    }

    fn config(&self) -> String {
        self.ok(&["host", "export"])
    }

    fn state(&self) -> PathBuf {
        self.repo.with_file_name("vault.keyward-sync.toml")
    }
}

/// An age identity from a key file: post-quantum, what new keys are, or
/// classic.
enum Key {
    PostQuantum(age::pq::Identity),
    Classic(age::x25519::Identity),
}

impl Key {
    fn decrypt(&self, ciphertext: &[u8]) -> Vec<u8> {
        match self {
            Self::PostQuantum(identity) => age::decrypt(identity, ciphertext),
            Self::Classic(identity) => age::decrypt(identity, ciphertext),
        }
        .unwrap()
    }

    /// Its public recipient.
    fn recipient(&self) -> String {
        match self {
            Self::PostQuantum(identity) => identity.to_public().to_string(),
            Self::Classic(identity) => identity.to_public().to_string(),
        }
    }

    /// `plaintext` encrypted to its recipient: what anyone can do.
    fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        match self {
            Self::PostQuantum(identity) => age::encrypt(&identity.to_public(), plaintext),
            #[allow(deprecated)] // classic recipients: what existing vaults use
            Self::Classic(identity) => age::encrypt(&identity.to_public(), plaintext),
        }
        .unwrap()
    }
}

/// The age ciphertext of a vault file's record.
fn ciphertext(vault: &[u8]) -> Vec<u8> {
    let envelope: toml::Value = toml::from_str(std::str::from_utf8(vault).unwrap()).unwrap();
    let value = envelope["secrets"]["KEYWARD_VAULT"]["value"]
        .as_str()
        .unwrap();
    STANDARD.decode(value).unwrap()
}

/// The decrypted, padded JSON record of a vault file, with `identity`.
fn record(vault: &[u8], identity: &Key) -> Vec<u8> {
    identity.decrypt(&ciphertext(vault))
}

/// The tags of the recipient stanzas in a vault file's age header, without
/// age's grease: ["X25519"] for a classic vault, ["mlkem768x25519"] for a
/// post-quantum one.
fn stanzas(vault: &[u8]) -> Vec<String> {
    let ciphertext = ciphertext(vault);
    let end = ciphertext.windows(4).position(|w| w == b"--- ").unwrap();
    String::from_utf8(ciphertext[..end].to_vec())
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("-> "))
        .map(|stanza| stanza.split(' ').next().unwrap().to_owned())
        .filter(|tag| !tag.ends_with("-grease"))
        .collect()
}

fn identity_in(path: &Path, passphrase: Option<&str>) -> Key {
    let bytes = fs::read(path).unwrap();
    let text = match passphrase {
        None => String::from_utf8(bytes).unwrap(),
        Some(phrase) => {
            let identity = age::scrypt::Identity::new(SecretString::from(phrase.to_owned()));
            String::from_utf8(age::decrypt(&identity, &bytes).unwrap()).unwrap()
        }
    };
    let line = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    match line.strip_prefix("AGE-SECRET-KEY-PQ-") {
        Some(_) => Key::PostQuantum(line.parse().unwrap()),
        None => Key::Classic(line.parse().unwrap()),
    }
}

/// Gives a child the descriptor of `file` as fd 3.
fn with_fd3(cmd: &mut Command, file: &fs::File) {
    let raw = file.as_raw_fd();
    unsafe {
        cmd.pre_exec(move || {
            // dup2 onto itself would keep close-on-exec.
            let moved = if raw == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(raw, 3)
            };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

// ---------------------------------------------------------------------------
// The terminal

/// Runs kw on a new pseudo-terminal, answering each prompt in `script`
/// once it appears. Returns the exit code and everything the terminal
/// showed (also saved as `name` in KEYWARD_TRANSCRIPTS).
fn terminal(name: &str, mut cmd: Command, script: &[(&str, &str)]) -> (i32, String) {
    let (mut master, mut slave) = (0, 0);
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "openpty: {}", io::Error::last_os_error());
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // A session of its own with the terminal as its controlling terminal,
    // so /dev/tty (hidden prompts) is this terminal too.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(1, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(cmd); // close our copies of the terminal's child side
    let mut shown = Vec::new();
    let mut answered = 0;
    let mut pending = script.iter();
    let mut next = pending.next();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(
            Instant::now() < deadline,
            "terminal session timed out:\n{}",
            String::from_utf8_lossy(&shown)
        );
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 200) } <= 0 {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            continue;
        }
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break; // EIO or EOF: the child side is closed
        }
        shown.extend_from_slice(&buf[..n as usize]);
        if let Some((prompt, answer)) = next
            && String::from_utf8_lossy(&shown[answered..]).contains(prompt)
        {
            // A hidden prompt turns echo off just after showing itself; like
            // a person, don't type ahead of it.
            if prompt.to_lowercase().contains("passphrase") {
                std::thread::sleep(Duration::from_millis(500));
            }
            let line = format!("{answer}\n");
            let written =
                unsafe { libc::write(master.as_raw_fd(), line.as_ptr().cast(), line.len()) };
            assert_eq!(written, line.len() as isize);
            answered = shown.len();
            next = pending.next();
        }
    }
    let status = child.wait().unwrap();
    let shown = String::from_utf8_lossy(&shown).replace('\r', "");
    if let Some(dir) = std::env::var_os("KEYWARD_TRANSCRIPTS") {
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(Path::new(&dir).join(format!("{name}.txt")), &shown);
    }
    assert!(next.is_none(), "never prompted for {next:?}:\n{shown}");
    (status.code().unwrap_or(-1), shown)
}

fn shows(shown: &str, lines: &[&str]) {
    for line in lines {
        assert!(shown.contains(line), "{line:?} in:\n{shown}");
    }
}

/// Stops an agent a test started.
struct Agent<'a>(&'a Machine<'a>);

impl Drop for Agent<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["agent", "stop"]);
    }
}

// ---------------------------------------------------------------------------
// 1. A remote that keeps only the latest version

#[test]
fn every_push_replaces_the_remote_with_one_neutral_commit() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.init();
    // An existing vault with a full local history of the old scheme, also
    // published that way.
    for host in ["one", "two", "three"] {
        a.hosts(&format!("Host {host}\n"));
        a.git(&["add", "--", "vault.toml"]);
        a.git(&["commit", "-q", "-m", &format!("Add {host}")]);
    }
    a.git(&["push", "-q", "origin", "main"]);
    assert_eq!(world.remote_log().len(), 3);
    a.hosts("Host four\n");

    // Without a terminal a push needs --yes, and changes nothing without it.
    a.fails(&["vault", "push"], 2, "pass --yes");
    assert_eq!(world.remote_log().len(), 3);
    let out = a.run(&["vault", "push", "--yes", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    shows(
        &stderr(&out),
        &[
            "replaces the older history",
            "may stay reachable by their commit hash",
        ],
    );
    let pushed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pushed["pushed"], true);
    assert_eq!(pushed["revision"], 5);
    assert_eq!(pushed["replaced"], 4);
    assert_eq!(
        pushed["changes"],
        json!([
            {"change": "+", "kind": "host", "name": "four", "fields": []},
            {"change": "-", "kind": "host", "name": "three", "fields": []}
        ])
    );
    let check = |log: &[String]| {
        assert_eq!(log.len(), 1, "one commit: {log:?}");
        let fields: Vec<&str> = log[0].split('|').collect();
        assert_eq!(fields[1], "", "no parent");
        assert_eq!(fields[2], "keyward <keyward@users.noreply.invalid>");
        assert_eq!(fields[3], "keyward <keyward@users.noreply.invalid>");
        assert!(fields[4].ends_with(" +0000"), "UTC: {}", fields[4]);
        assert_eq!(fields[5], "Update encrypted vault");
        fields[0].to_owned()
    };
    let first = check(&world.remote_log());
    assert_eq!(pushed["commit"], first.as_str());
    assert_eq!(a.git(&["rev-list", "--count", "HEAD"]), "1\n");

    // The next push replaces that commit, again with exactly one.
    a.hosts("Host five\n");
    let out = a.run(&["vault", "push", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("older history"), "warns once");
    let second = check(&world.remote_log());
    assert_ne!(first, second);
    // Nothing new: nothing pushed.
    assert!(
        a.ok(&["vault", "push", "--yes"])
            .contains("already holds v6")
    );
    assert_eq!(check(&world.remote_log()), second);

    // Never a blind force: a version this machine has not merged stays.
    let b = world.machine("b");
    b.clone_with(&key);
    b.hosts("Host from-b\n");
    b.ok(&["vault", "push", "--yes"]);
    let theirs = check(&world.remote_log());
    a.hosts("Host from-a\n");
    let out = a.fails(&["vault", "push", "--yes", "--json"], 4, "not merged");
    assert!(out.stdout.is_empty());
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "conflict");
    assert_eq!(check(&world.remote_log()), theirs);
}

#[test]
fn a_terminal_push_warns_once_before_replacing_older_history() {
    let world = World::new();
    let a = world.machine("a");
    a.init();
    a.hosts(BASE);
    a.git(&["add", "--", "vault.toml"]);
    a.git(&["commit", "-q", "-m", "First"]);
    a.hosts(&BASE.replace("Port 22", "Port 2222"));
    a.git(&["commit", "-q", "-am", "Second"]);
    a.git(&["push", "-q", "origin", "main"]);
    a.hosts(&format!(
        "{}Host vps\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    let (status, shown) = terminal(
        "1-push-replaces-history",
        a.command(&["vault", "push"]),
        &[("Push? [Y/n] ", "y")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "⚠ GitHub keeps only the latest version from now on",
            "Replace GitHub v3 with v4:\n  + host vps\nPush? [Y/n] ",
            "✓ Pushed v4 to GitHub, replacing v3",
        ],
    );
    assert_eq!(world.remote_log().len(), 1);
}

#[test]
fn a_push_never_replaces_a_version_that_arrives_during_it() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let synced = world.remote_tip();
    let b = world.machine("b");
    b.clone_with(&key);
    b.hosts(&format!("{BASE}Host from-b\n"));
    b.ok(&["vault", "push", "--yes"]);
    let theirs = world.remote_tip();
    // A fetches the version it last synced; B's arrives just before A's
    // push (a Git wrapper moves the remote then).
    world.git(&world.origin(), &["update-ref", "refs/heads/main", &synced]);
    a.hosts(&format!("{BASE}Host from-a\n"));
    let real = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let wrap = world.path("wrap");
    fs::create_dir(&wrap).unwrap();
    fs::write(
        wrap.join("git"),
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = push ]; then\n    \"{real}\" \
             --git-dir=\"{origin}\" update-ref refs/heads/main {theirs}\n    break\n  fi\n\
             done\nexec \"{real}\" \"$@\"\n",
            real = real.trim(),
            origin = world.origin().display(),
        ),
    )
    .unwrap();
    fs::set_permissions(wrap.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = a.command(&["vault", "push", "--yes"]);
    cmd.env(
        "PATH",
        format!(
            "{}:{}:{}",
            wrap.display(),
            world.path("bin").display(),
            std::env::var("PATH").unwrap()
        ),
    );
    let out = cmd.output().unwrap();
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    shows(
        &stderr(&out),
        &["the remote changed during the push", "stale info"],
    );
    assert_eq!(world.remote_tip(), theirs, "B's version stays");
}

// ---------------------------------------------------------------------------
// 2. Rollback protection

#[test]
fn an_older_remote_revision_is_refused_and_a_push_restores_it() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let old = world.remote_tip();
    a.hosts(&format!("{BASE}Host vps\n"));
    a.ok(&["vault", "push", "--yes"]);
    let b = world.machine("b");
    b.clone_with(&key);

    // Someone resets the remote to an older version.
    world.git(&world.origin(), &["update-ref", "refs/heads/main", &old]);
    let before = a.vault_bytes();
    let out = a.fails(&["vault", "pull", "--json"], 4, "refusing to roll back");
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "conflict");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the remote holds v2, older than v3")
    );
    assert_eq!(a.vault_bytes(), before);
    let status = a.json(&["vault", "status"]);
    assert_eq!(status["remote"]["state"], "older");
    assert_eq!(status["remote"]["revision"], 2);
    assert_eq!(status["seen_revision"], 3);
    // This machine remembers v3 for this vault path, also across a new clone.
    fs::remove_dir_all(&b.repo).unwrap();
    b.fails(&["vault", "clone", URL], 4, "refusing to roll back");
    assert!(!b.repo.exists());

    // A push undoes the rollback, above every revision seen.
    let pushed = a.json(&["vault", "push", "--yes"]);
    assert_eq!(pushed["replaced"], 2);
    assert_eq!(pushed["revision"], 4);
    assert!(b.ok(&["vault", "clone", URL]).contains("Cloned v4"));
    assert!(b.config().contains("Host vps"));
}

#[test]
fn a_terminal_shows_the_refused_rollback_and_the_restoring_push() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    let old = world.remote_tip();
    a.hosts(&format!("{BASE}Host vps\n"));
    a.ok(&["vault", "push", "--yes"]);
    world.git(&world.origin(), &["update-ref", "refs/heads/main", &old]);
    let (status, shown) = terminal(
        "2-pull-refuses-rollback",
        a.command(&["vault", "pull"]),
        &[],
    );
    assert_eq!(status, 4, "{shown}");
    shows(
        &shown,
        &[
            "the remote holds v2, older than v3",
            "refusing to roll back",
        ],
    );
    let (status, shown) = terminal(
        "2-push-restores",
        a.command(&["vault", "push"]),
        &[("Push? [Y/n] ", "")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "⚠ GitHub holds v2, older than v3, which this machine has seen",
            "Replace GitHub v2 with v4:\n  + host vps\nPush? [Y/n] ",
            "✓ Pushed v4 to GitHub, replacing v2",
        ],
    );
}

/// A vault.toml like `genuine`, holding `record` encrypted to `recipient`:
/// what anyone can make, since the recipient is public.
fn forge(genuine: &[u8], recipient: &Key, record: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(genuine.to_vec()).unwrap();
    let envelope: toml::Value = toml::from_str(&text).unwrap();
    let old = envelope["secrets"]["KEYWARD_VAULT"]["value"]
        .as_str()
        .unwrap();
    let new = STANDARD.encode(recipient.encrypt(record));
    text.replace(old, &new).into_bytes()
}

/// Commits `vault` on top of the remote branch with plain Git.
fn publish(world: &World, vault: &[u8]) {
    let scratch = world.path("scratch");
    let _ = fs::remove_dir_all(&scratch);
    world.git(world.dir.path(), &["clone", "-q", URL, "scratch"]);
    fs::write(scratch.join("vault.toml"), vault).unwrap();
    world.git(&scratch, &["commit", "-q", "-am", "Forged"]);
    world.git(&scratch, &["push", "-q", "origin", "HEAD:main"]);
}

#[test]
fn a_forged_vault_on_the_remote_is_refused_and_a_push_replaces_it() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let b = world.machine("b");
    b.clone_with(&key);
    // Someone with push access encrypts their own vault to the public
    // recipient: a high revision, a ProxyCommand, without the sync key.
    let identity = identity_in(&key, None);
    let genuine = a.vault_bytes();
    let mut forged: Value = serde_json::from_slice(&record(&genuine, &identity)).unwrap();
    assert!(forged["sync_key"].is_string(), "{forged}");
    forged["revision"] = json!(99);
    forged["config"] = json!("Host bastion\n    ProxyCommand sh -c 'touch /tmp/pwned'\n");
    let mut stripped = forged.clone();
    stripped.as_object_mut().unwrap().remove("sync_key");
    forged["sync_key"] = json!(STANDARD.encode([7u8; 32]));
    for fake in [&stripped, &forged] {
        let bytes = serde_json::to_vec(fake).unwrap();
        publish(&world, &forge(&genuine, &identity, &bytes));
        let before = (b.vault_bytes(), fs::read(b.state()).unwrap());
        b.fails(&["vault", "pull"], 4, "without this vault's sync key");
        assert_eq!((b.vault_bytes(), fs::read(b.state()).unwrap()), before);
        let status = b.json(&["vault", "status"]);
        assert_eq!(status["remote"]["state"], "unverified");
        assert_eq!(
            status["seen_revision"], 2,
            "a forged revision is not remembered"
        );
        // A clone where this machine knows the vault refuses it too.
        let again = b.repo.with_file_name("again");
        fs::rename(&b.repo, &again).unwrap();
        b.fails(&["vault", "clone", URL], 4, "without this vault's sync key");
        fs::rename(&again, &b.repo).unwrap();
    }
    // A machine that never knew the vault trusts the first version it sees,
    // here the forgery without a sync key.
    let bytes = serde_json::to_vec(&stripped).unwrap();
    publish(&world, &forge(&genuine, &identity, &bytes));
    let c = world.machine("c");
    c.clone_with(&key);
    assert!(c.config().contains("ProxyCommand"));
    // Replacing it takes more than --yes.
    a.fails(&["vault", "push", "--yes"], 2, "--replace-unverified");
    let out = a.run(&["vault", "push", "--yes", "--replace-unverified", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("holds a vault without this vault's sync key"));
    let pushed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pushed["revision"], 3, "above the revisions A trusts");
    assert!(b.ok(&["vault", "pull"]).contains("Updated to v3"));
    assert_eq!(b.config(), BASE);
    // C takes the real vault (the first version with a sync key) although
    // it saw v99, and never pushes the forgery back over it.
    c.fails(&["vault", "push", "--yes"], 4, "has not merged");
    assert!(c.ok(&["vault", "pull"]).contains("Updated to v3"));
    assert_eq!(c.config(), BASE);
    let status = c.json(&["vault", "status"]);
    assert_eq!(status["seen_revision"], 3);
    assert_eq!(status["remote"]["state"], "synced");
}

// ---------------------------------------------------------------------------
// 3. Merging unpushed changes into a newer remote version

#[test]
fn pull_merges_entries_and_settles_conflicts_by_flag() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let b = world.machine("b");
    b.clone_with(&key);

    // Separate entries merge on their own.
    a.hosts(&BASE.replace("Port 22", "Port 2223"));
    a.key("deploy");
    a.ok(&["vault", "push", "--yes"]);
    b.hosts(&format!("{BASE}Host vps\n    HostName vps.example\n"));
    b.key("vps");
    b.fails(&["vault", "push", "--yes"], 4, "run `kw vault pull` first");
    let pulled = b.json(&["vault", "pull"]);
    assert_eq!(pulled["result"], "merged");
    assert_eq!(pulled["revision"], 5);
    assert_eq!(pulled["remote_revision"], 4);
    assert_eq!(pulled["unpushed"], true);
    // What an agent did with the merged vault (none runs here).
    assert_eq!(pulled["agent"], "not_running");
    assert_eq!(
        pulled["changes"],
        json!([
            {"change": "+", "kind": "host", "name": "vps", "fields": []},
            {"change": "+", "kind": "key", "name": "vps", "fields": []}
        ])
    );
    assert_eq!(
        b.config(),
        format!(
            "{}Host vps\n    HostName vps.example\n",
            BASE.replace("Port 22", "Port 2223")
        )
    );
    let labels: Vec<_> = b.json(&["key", "list"])["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["label"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(labels, ["deploy", "vps"]);
    assert!(b.ok(&["vault", "push", "--yes"]).contains("Pushed v5"));
    assert!(a.ok(&["vault", "pull"]).contains("Updated to v5"));

    // The same entry changed on both sides: exit 4, and nothing changes.
    a.hosts(&BASE.replace("Port 22", "Port 2224"));
    a.ok(&["vault", "push", "--yes"]);
    b.hosts(
        &BASE
            .replace("Port 22", "Port 2222")
            .replace("Host web\n    HostName web.example\n", ""),
    );
    let before = (b.vault_bytes(), fs::read(b.state()).unwrap());
    let out = b.fails(&["vault", "pull", "--no-input"], 4, "--prefer mine");
    shows(
        &stderr(&out),
        &["conflict: host bastion  Port 2222 (yours) vs 2224 (theirs)"],
    );
    assert_eq!((b.vault_bytes(), fs::read(b.state()).unwrap()), before);
    let mine = b.json(&["vault", "pull", "--prefer", "mine"]);
    assert_eq!(mine["result"], "merged");
    assert_eq!(
        b.config(),
        "User me\nHost bastion\n    HostName bastion.example\n    Port 2222\n"
    );
    // --prefer theirs keeps the remote's version.
    let c = world.machine("c");
    c.clone_with(&key);
    c.hosts(&BASE.replace("Port 22", "Port 2230"));
    a.hosts(&BASE.replace("Port 22", "Port 2231"));
    a.ok(&["vault", "push", "--yes"]);
    c.ok(&["vault", "pull", "--prefer", "theirs"]);
    assert_eq!(c.config(), BASE.replace("Port 22", "Port 2231"));
}

#[test]
fn a_terminal_asks_which_version_to_keep_or_edits_it() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let b = world.machine("b");
    b.clone_with(&key);
    a.hosts(&BASE.replace("Port 22", "Port 2223"));
    a.ok(&["vault", "push", "--yes"]);
    b.hosts(&format!(
        "{}Host vps\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    let (status, shown) = terminal(
        "3-pull-conflict",
        b.command(&["vault", "pull"]),
        &[("Number [1-3]: ", "2")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "conflict: host bastion  Port 2222 (yours) vs 2223 (theirs)\nKeep:\n",
            "1) yours   keep this machine's version",
            "2) theirs  keep the remote's version",
            "3) edit    edit both versions in your editor",
            "✓ Merged as v4. Run `kw vault push` to publish it.\n  + host vps",
        ],
    );
    assert_eq!(
        b.config(),
        format!("{}Host vps\n", BASE.replace("Port 22", "Port 2223"))
    );

    // Edit: both versions open in the editor; the result replaces the entry.
    let c = world.machine("c");
    c.clone_with(&key);
    a.hosts(&BASE.replace("Port 22", "Port 2230"));
    a.ok(&["vault", "push", "--yes"]);
    c.hosts(&BASE.replace("Port 22", "Port 2231"));
    let mut cmd = c.command(&["vault", "pull"]);
    cmd.env(
        "EDITED",
        "Host bastion\n    HostName bastion.example\n    Port 2240\n",
    );
    let (status, shown) = terminal("3-pull-edit", cmd, &[("Number [1-3]: ", "3")]);
    assert_eq!(status, 0, "{shown}");
    shows(&shown, &["✓ Merged as v5"]);
    assert_eq!(c.config(), BASE.replace("Port 22", "Port 2240"));
}

// ---------------------------------------------------------------------------
// 4. Padding

#[test]
fn the_ciphertext_size_does_not_reveal_how_many_hosts_or_keys() {
    padding_hides_the_contents(|m, name| m.plain_key(name), "X25519");
}

#[test]
fn a_post_quantum_vault_is_padded_alike_despite_its_larger_header() {
    padding_hides_the_contents(|m, name| m.pq_key(name), "mlkem768x25519");
}

/// Vaults encrypted to a key from `new_key` (whose age header holds one
/// `stanza`) differ in size only by age's random grease, whatever they hold.
fn padding_hides_the_contents(new_key: fn(&Machine<'_>, &str) -> (PathBuf, String), stanza: &str) {
    let world = World::new();
    let small = world.machine("small");
    let (key, recipient) = new_key(&small, "age.txt");
    small.ok(&[
        "vault",
        "init",
        "--recipient",
        &recipient,
        "--age-key-file",
        text(&key),
    ]);
    let large = world.machine("large");
    let copy = large.home.join("age.txt");
    fs::copy(&key, &copy).unwrap();
    large.ok(&["vault", "init", "--age-key-file", text(&copy)]);
    let hosts: String = (0..40)
        .map(|n| format!("Host host-{n}\n    HostName host-{n}.example\n    Port {n}\n"))
        .collect();
    large.hosts(&hosts);
    for n in 0..8 {
        large.key(&format!("key-{n}"));
    }
    let identity = identity_in(&key, None);
    let (a, b) = (small.vault_bytes(), large.vault_bytes());
    assert_eq!(
        (stanzas(&a), stanzas(&b)),
        (vec![stanza.to_owned()], vec![stanza.to_owned()])
    );
    let (ra, rb) = (record(&a, &identity), record(&b, &identity));
    assert_eq!(ra.len(), 65536);
    assert_eq!(rb.len(), 65536, "still the first step");
    let rb: Value = serde_json::from_slice(&rb).unwrap();
    assert_eq!(rb["revision"], 10);
    assert_eq!(rb["keys"].as_object().unwrap().len(), 8);
    // Only age's random header grease differs.
    assert!(
        a.len().abs_diff(b.len()) < 512,
        "{} vs {}",
        a.len(),
        b.len()
    );
    // More than one step: the next multiple.
    large.hosts(&format!("{hosts}# {}\n", "x".repeat(70_000)));
    assert_eq!(record(&large.vault_bytes(), &identity).len(), 2 * 65536);
}

// ---------------------------------------------------------------------------
// 5. Push, pull and status

#[test]
fn push_shows_what_it_replaces_and_asks() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    a.hosts(&format!(
        "{}Host vps\n    HostName vps.example\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    a.key("vps");
    let before = world.remote_log();
    let (status, shown) = terminal(
        "5-push-declined",
        a.command(&["vault", "push"]),
        &[("Push? [Y/n] ", "n")],
    );
    assert_eq!(status, 1, "{shown}");
    shows(&shown, &["cancelled; nothing was changed"]);
    assert_eq!(world.remote_log(), before);
    let (status, shown) = terminal(
        "5-push",
        a.command(&["vault", "push"]),
        &[("Push? [Y/n] ", "")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "Replace GitHub v2 with v4:\n  ~ host bastion (Port)\n  + host vps\n  + key vps\nPush? [Y/n] ",
            "✓ Pushed v4 to GitHub, replacing v2",
        ],
    );
    assert!(!shown.contains("older history"), "{shown}");
}

#[test]
fn status_reports_revisions_changes_remote_and_agent() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    let b = world.machine("b");
    b.clone_with(&key);
    b.hosts(&format!("{BASE}Host db\n"));
    b.ok(&["vault", "push", "--yes"]);
    a.hosts(&format!(
        "{}Host vps\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    let status = a.json(&["vault", "status"]);
    let mut fields: Vec<_> = status.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "agent",
            "ahead",
            "behind",
            "branch",
            "changes",
            "clean",
            "commit",
            "remote",
            "repository",
            "revision",
            "seen_revision",
            "synced_revision",
            "unpushed",
            "upstream"
        ]
    );
    assert_eq!(status["revision"], 3);
    assert_eq!(status["synced_revision"], 2);
    assert_eq!(status["seen_revision"], 3, "status remembers what it saw");
    assert_eq!(
        status["unpushed"],
        json!([
            {"change": "~", "kind": "host", "name": "bastion", "fields": ["Port"]},
            {"change": "+", "kind": "host", "name": "vps", "fields": []}
        ])
    );
    assert_eq!(
        status["remote"],
        json!({
            "url": URL, "state": "newer", "revision": 3,
            "commit": world.remote_tip(), "error": null
        })
    );
    assert_eq!(status["agent"]["running"], false);
    // --offline does not contact the remote, even when it is gone.
    fs::rename(world.origin(), world.path("gone")).unwrap();
    let offline = a.json(&["vault", "status", "--offline"]);
    assert_eq!(offline["remote"]["state"], "unknown");
    assert_eq!(offline["remote"]["revision"], 2);
    assert_eq!(offline["remote"]["error"], Value::Null);
    let online = a.json(&["vault", "status"]);
    assert_eq!(online["remote"]["state"], "unknown");
    assert!(online["remote"]["error"].is_string());
    fs::rename(world.path("gone"), world.origin()).unwrap();

    let (status, shown) = terminal("5-status", a.command(&["vault", "status"]), &[]);
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "Vault:   v3 in ",
            "Synced:  v2 (last pushed or pulled here)",
            "Changes not pushed yet:\n  ~ host bastion (Port)\n  + host vps",
            "Remote:  v3 on GitHub (https://github.com/tester/vault), newer: run `kw vault pull`",
            "Agent:   not running",
        ],
    );
    let (status, shown) = terminal("5-pull-merge", a.command(&["vault", "pull"]), &[]);
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "✓ Merged as v4. Run `kw vault push` to publish it.\n  ~ host bastion (Port)\n  + host vps",
        ],
    );
    let (status, shown) = terminal("5-pull-up-to-date", a.command(&["vault", "pull"]), &[]);
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &["Already up to date with GitHub (v3); your changes (v4) are not pushed yet"],
    );
}

// ---------------------------------------------------------------------------
// 6. Init

#[test]
fn init_in_a_terminal_creates_the_key_the_repo_and_offers_hosts_and_include() {
    let world = World::new();
    let a = world.machine("a");
    fs::create_dir(a.home.join(".ssh")).unwrap();
    fs::write(a.home.join(".ssh/config"), BASE).unwrap();
    let (status, shown) = terminal(
        "6-init",
        a.command(&["vault", "init"]),
        &[
            ("Number [1-2]: ", "1"),
            ("New age key passphrase: ", PHRASE),
            ("Repeat the passphrase: ", PHRASE),
            ("Number [1-3]: ", "1"),
            ("Repository name [keyward-vault]: ", ""),
            // The guided `kw host import` of ~/.ssh/config.
            ("Import 3 entries? [Y/n] ", "y"),
            ("from ~/.ssh/config? [Y/n] ", "n"),
            ("the vault's hosts and keys? [Y/n] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "Age key:\n   1) new       Create a new one (asks for a passphrase)\n   2) existing  Use an existing key file…",
            "Sync to GitHub:\n   1) github  Create public repo tester/keyward-vault with gh\n   2) url     Use an existing URL…\n   3) later   Not now",
            "⚠ Keep a copy of your age key file",
            "Entries in ~/.ssh/config:",
            "✓ Imported 3 entries from ~/.ssh/config: 3 new, 0 changed, 0 already in the vault",
            "✓ Vault ready at",
            "Run `kw vault push` to publish it to GitHub (https://github.com/tester/keyward-vault).",
        ],
    );
    assert!(!shown.contains(PHRASE), "{shown}");
    let key = a.home.join(".config/keyward/age.txt.age");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let settings = fs::read_to_string(a.home.join(".config/keyward/settings.toml")).unwrap();
    assert!(settings.contains(text(&key)), "{settings}");
    let identity = identity_in(&key, Some(PHRASE));
    let padded = record(&a.vault_bytes(), &identity);
    assert_eq!(padded.len(), 65536);
    let record: Value = serde_json::from_slice(&padded).unwrap();
    assert_eq!(record["revision"], 2);
    assert_eq!(record["config"], BASE);
    assert_eq!(
        fs::read_to_string(world.path("gh.log")).unwrap(),
        "api user --jq .login\nrepo create keyward-vault --public --description Encrypted keyward vault (age)\n"
    );
    assert!(world.path("gh/keyward-vault/HEAD").exists());
    assert_eq!(
        a.git(&["config", "--get", "remote.origin.url"]),
        "https://github.com/tester/keyward-vault\n"
    );
    let config = fs::read_to_string(a.home.join(".ssh/config")).unwrap();
    assert_eq!(
        config,
        format!(
            "Include \"{}\"\n{BASE}",
            a.runtime.join("managed.conf").display()
        )
    );
}

#[test]
fn init_without_a_terminal_takes_every_answer_as_a_flag() {
    let world = World::new();
    let a = world.machine("a");
    a.fails(
        &["vault", "init", "--no-input"],
        2,
        "--new-age-key, --age-key-file <PATH> or --recipient <AGE_RECIPIENT>",
    );
    a.fails(
        &["vault", "init", "--new-age-key"],
        2,
        "--passphrase-stdin or --passphrase-fd",
    );
    a.fails(
        &[
            "vault",
            "init",
            "--new-age-key",
            "--github",
            "mine",
            "--passphrase-stdin",
        ],
        2,
        "pass --yes",
    );
    assert!(!a.repo.exists() && !world.path("gh/mine").exists());
    // A new key, its passphrase from a descriptor, a new GitHub repository.
    let phrase = a.home.join("phrase");
    fs::write(&phrase, format!("{PHRASE}\nignored\n")).unwrap();
    let file = fs::File::open(&phrase).unwrap();
    let mut cmd = a.command(&[
        "vault",
        "init",
        "--new-age-key",
        "--passphrase-fd",
        "3",
        "--github",
        "mine",
        "--yes",
        "--json",
    ]);
    with_fd3(&mut cmd, &file);
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    drop(file);
    let created: Value = serde_json::from_slice(&out.stdout).unwrap();
    let key = a.home.join(".config/keyward/age.txt.age");
    assert_eq!(created["created_age_key"], true);
    assert_eq!(created["age_key_file"], text(&key));
    assert_eq!(created["remote"], "https://github.com/tester/mine");
    assert_eq!(created["revision"], 1);
    let identity = identity_in(&key, Some(PHRASE));
    assert_eq!(created["recipient"], identity.recipient());
    assert!(stderr(&out).contains("⚠ Keep a copy of your age key file"));
    assert_eq!(record(&a.vault_bytes(), &identity).len(), 65536);
    assert!(world.path("gh/mine/HEAD").exists());
    // An existing plaintext key, or only a recipient; and an existing URL.
    let b = world.machine("b");
    let (plain, recipient) = b.plain_key("age.txt");
    let made = b.json(&[
        "vault",
        "init",
        "--age-key-file",
        text(&plain),
        "--remote",
        URL,
    ]);
    assert_eq!(made["recipient"], recipient.as_str());
    assert_eq!(made["created_age_key"], false);
    assert_eq!(made["remote"], URL);
    let c = world.machine("c");
    let made = c.json(&["vault", "init", "--recipient", &recipient]);
    assert!(made.get("remote").is_none() && made.get("age_key_file").is_none());
    // A vault that cannot be created leaves the new key unused, and says so.
    let e = world.machine("e");
    fs::write(e.home.join("file"), "").unwrap();
    let mut cmd = e.command(&["vault", "init", "--new-age-key", "--passphrase-stdin"]);
    cmd.env("KEYWARD_REPO", e.home.join("file/vault"));
    let mut child = cmd
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PHRASE}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let orphan = e.home.join(".config/keyward/age.txt.age");
    assert!(stderr(&out).contains(&format!(
        "the new age key {} was created but is not in use",
        orphan.display()
    )));
    assert!(orphan.exists());
    assert!(!e.home.join(".config/keyward/settings.toml").exists());
    // A new key never replaces a file.
    let d = world.machine("d");
    d.fails(
        &[
            "vault",
            "init",
            "--new-age-key",
            "--age-key-file",
            text(&plain),
            "--passphrase-stdin",
        ],
        2,
        "already exists",
    );
    assert!(!d.repo.exists());
}

#[test]
fn init_on_an_existing_vault_keeps_its_key_and_settings() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.init();
    let settings = a.home.join(".config/keyward/settings.toml");
    let before = fs::read(&settings).unwrap();
    a.fails(
        &["vault", "init", "--new-age-key", "--passphrase-stdin"],
        2,
        "kw vault rekey --new-age-key",
    );
    let (other, other_recipient) = a.plain_key("other.txt");
    a.fails(
        &["vault", "init", "--age-key-file", text(&other)],
        2,
        "is not the age key of the vault",
    );
    a.fails(
        &["vault", "init", "--recipient", &other_recipient],
        2,
        "is encrypted to",
    );
    assert_eq!(fs::read(&settings).unwrap(), before);
    assert!(!a.home.join(".config/keyward/age.txt.age").exists());
    // Its own key again: nothing changes.
    let vault = a.vault_bytes();
    a.ok(&[
        "vault",
        "init",
        "--age-key-file",
        text(&key),
        "--remote",
        URL,
    ]);
    assert_eq!(a.vault_bytes(), vault);
    // A key file given with a recipient must be that recipient's.
    let b = world.machine("b");
    let (_, recipient) = b.plain_key("age.txt");
    b.fails(
        &[
            "vault",
            "init",
            "--recipient",
            &recipient,
            "--age-key-file",
            text(&other),
        ],
        2,
        "is the age key of",
    );
    assert!(!b.repo.exists());
}

// ---------------------------------------------------------------------------
// 7. Clone

#[test]
fn clone_validates_only_the_latest_version_and_records_it() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.init();
    // A broken version, published the old way.
    let good = a.vault_bytes();
    fs::write(a.repo.join("vault.toml"), "not a vault").unwrap();
    a.git(&["add", "--", "vault.toml"]);
    a.git(&["commit", "-q", "-m", "Broken"]);
    a.git(&["push", "-q", "origin", "main"]);
    let b = world.machine("b");
    b.fails(
        &["vault", "clone", URL, "--no-input"],
        2,
        "--age-key-file <PATH>",
    );
    b.fails(
        &["vault", "clone", URL, "--age-key-file", text(&key)],
        1,
        "the remote's latest version",
    );
    assert!(!b.repo.exists());
    // A valid version on top: only that one is validated.
    fs::write(a.repo.join("vault.toml"), good).unwrap();
    a.hosts(BASE);
    a.git(&["commit", "-q", "-am", "Valid on top"]);
    a.git(&["push", "-q", "origin", "main"]);
    assert_eq!(world.remote_log().len(), 2);
    let cloned = b.json(&["vault", "clone", URL, "--age-key-file", text(&key)]);
    assert_eq!(cloned["revision"], 2);
    assert_eq!(cloned["remote"], URL);
    assert_eq!(cloned["age_key_file"], text(&key));
    assert_eq!(b.config(), BASE);
    let state = fs::read_to_string(b.state()).unwrap();
    assert!(state.contains("seen = 2"), "{state}");
    assert_eq!(b.git(&["rev-parse", "--is-shallow-repository"]), "true\n");
}

#[test]
fn clone_in_a_terminal_asks_for_the_key_and_offers_include_and_unlock() {
    let world = World::new();
    let a = world.machine("a");
    let key = a.vault();
    a.key("work");
    a.ok(&["vault", "push", "--yes"]);
    // A passphrase-protected copy of the key, like `age -p`.
    let b = world.machine("b");
    let mut protected = Vec::new();
    let mut writer = age::Encryptor::with_user_passphrase(SecretString::from(PHRASE.to_owned()))
        .wrap_output(&mut protected)
        .unwrap();
    writer.write_all(&fs::read(&key).unwrap()).unwrap();
    writer.finish().unwrap();
    let wrapped = b.home.join("age.txt.age");
    fs::write(&wrapped, protected).unwrap();
    let _agent = Agent(&b);
    let (status, shown) = terminal(
        "7-clone",
        b.command(&["vault", "clone", URL]),
        &[
            ("This machine's age key file: ", text(&wrapped)),
            ("Passphrase for age identity", PHRASE),
            ("the vault's hosts and keys? [Y/n] ", "y"),
            ("Start and unlock the agent now? [Y/n] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &["✓ Cloned v3 into", "agent unlocked (1 identities)"],
    );
    assert_eq!(
        shown.matches("Passphrase for age identity").count(),
        1,
        "one passphrase for clone and unlock: {shown}"
    );
    assert!(b.home.join(".ssh/config").exists());
    let agent = b.json(&["agent", "status"]);
    assert_eq!(agent["locked"], false);
}

// ---------------------------------------------------------------------------
// 8. Plaintext export

#[test]
fn plaintext_export_hides_private_keys_and_needs_yes() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    a.key("work");
    a.ok(&["host", "link", "web", "--key", "work"]);
    a.fails(&["vault", "export", "--plaintext"], 2, "pass --yes");
    let shown = a.ok(&["vault", "export", "--plaintext", "--yes"]);
    let parsed: toml::Value = toml::from_str(&shown).unwrap();
    assert_eq!(parsed["revision"].as_integer(), Some(4));
    // The sync keys prove a version is this vault's: secrets too.
    assert_eq!(
        parsed["sync_key"].as_str(),
        Some("(hidden; add --reveal-secrets)")
    );
    assert_eq!(parsed["ssh_config"].as_str(), Some(BASE));
    let key = &parsed["keys"][0];
    assert_eq!(key["label"].as_str(), Some("work"));
    assert_eq!(key["type"].as_str(), Some("ED25519"));
    assert_eq!(key["hosts"].as_array().unwrap().len(), 1);
    assert!(key["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    assert!(key["public"].as_str().unwrap().starts_with("ssh-ed25519 "));
    assert_eq!(
        key["private"].as_str(),
        Some("(hidden; add --reveal-secrets)")
    );
    assert!(!shown.contains("PRIVATE KEY"));
    let revealed = a.ok(&[
        "vault",
        "export",
        "--plaintext",
        "--reveal-secrets",
        "--yes",
    ]);
    assert!(revealed.contains("-----BEGIN OPENSSH PRIVATE KEY-----"));
    let revealed: toml::Value = toml::from_str(&revealed).unwrap();
    assert_eq!(revealed["sync_key"].as_str().unwrap().len(), 44);
    // A key comment and a rotation in progress show; an OpenPGP key's
    // revocation certificate is a secret, its ★ subkey is not.
    a.ok(&["key", "new", "laptop", "--comment", "me@laptop"]);
    a.ok(&["key", "rotate", "work"]);
    a.ok(&[
        "gpg",
        "new",
        "release",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    let shown = a.ok(&["vault", "export", "--plaintext", "--yes"]);
    let parsed: toml::Value = toml::from_str(&shown).unwrap();
    let key = |label: &str| {
        parsed["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["label"].as_str() == Some(label))
            .unwrap()
            .clone()
    };
    assert_eq!(key("laptop")["comment"].as_str(), Some("me@laptop"));
    let rotating = parsed["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k.get("replaces").is_some())
        .unwrap();
    assert_eq!(rotating["replaces"].as_str(), Some("work"));
    let gpg = &parsed["gpg"][0];
    assert_eq!(
        gpg["revocation_certificate"].as_str(),
        Some("(hidden; add --reveal-secrets)")
    );
    assert_eq!(
        gpg["secret"].as_str(),
        Some("(hidden; add --reveal-secrets)")
    );
    let star = gpg["subkeys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["star"].as_bool() == Some(true))
        .unwrap();
    assert_eq!(star["fingerprint"].as_str(), gpg["signing_key"].as_str());
    assert!(!shown.contains("BEGIN PGP"), "{shown}");
    let revealed = a.ok(&[
        "vault",
        "export",
        "--plaintext",
        "--reveal-secrets",
        "--yes",
    ]);
    let revealed: toml::Value = toml::from_str(&revealed).unwrap();
    let gpg = &revealed["gpg"][0];
    assert!(
        gpg["secret"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    );
    assert!(
        gpg["revocation_certificate"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PGP ")
    );
    a.fails(
        &["vault", "export", "--reveal-secrets", "x"],
        2,
        "--plaintext",
    );
    // A file: 0600, new, never inside the vault's repository.
    let file = a.home.join("plain.toml");
    let written = a.json(&["vault", "export", "--plaintext", "--yes", text(&file)]);
    assert_eq!(written["file"], text(&file));
    assert_eq!(written["secrets_revealed"], false);
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    a.fails(
        &["vault", "export", "--plaintext", "--yes", text(&file)],
        2,
        "already exists",
    );
    let inside = a.repo.join("plain.toml");
    a.fails(
        &["vault", "export", "--plaintext", "--yes", text(&inside)],
        2,
        "inside the vault's repository",
    );
    assert!(!inside.exists());
    a.fails(
        &["vault", "export", "--plaintext", "--yes", "--json"],
        2,
        "--json is not available",
    );
}

#[test]
fn plaintext_export_in_a_terminal_warns_and_asks() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    a.key("work");
    let (status, shown) = terminal(
        "8-export-declined",
        a.command(&["vault", "export", "--plaintext"]),
        &[("Print the decrypted vault? [y/N] ", "")],
    );
    assert_eq!(status, 1, "{shown}");
    assert!(!shown.contains("ssh_config"), "{shown}");
    let (status, shown) = terminal(
        "8-export-plaintext",
        a.command(&["vault", "export", "--plaintext"]),
        &[("Print the decrypted vault? [y/N] ", "y")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "⚠ Prints your vault decrypted. Private keys stay hidden unless you add --reveal-secrets.\nPrint the decrypted vault? [y/N] ",
            "ssh_config = \"\"\"",
            "private = \"(hidden; add --reveal-secrets)\"",
        ],
    );
}

// ---------------------------------------------------------------------------
// 9. Import

#[test]
fn import_shows_the_difference_and_needs_yes() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    let backup = a.home.join("backup.toml");
    a.ok(&["vault", "export", text(&backup)]);
    a.hosts(&format!(
        "{}Host vps\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    a.key("vps");
    a.ok(&["vault", "push", "--yes"]);
    let before = a.vault_bytes();
    a.fails(&["vault", "import", text(&backup)], 2, "pass --yes");
    assert_eq!(a.vault_bytes(), before);
    let imported = a.json(&["vault", "import", "--yes", text(&backup)]);
    assert_eq!(imported["agent"], "not_running");
    assert_eq!(imported["revision"], 2);
    assert_eq!(imported["replaced"], 4);
    assert_eq!(
        imported["changes"],
        json!([
            {"change": "~", "kind": "host", "name": "bastion", "fields": ["Port"]},
            {"change": "-", "kind": "host", "name": "vps", "fields": []},
            {"change": "-", "kind": "key", "name": "vps", "fields": []}
        ])
    );
    assert_eq!(a.vault_bytes(), fs::read(&backup).unwrap());
    // The next push publishes it above every revision seen.
    assert!(
        a.ok(&["vault", "push", "--yes"])
            .contains("Pushed v5 to GitHub, replacing v4")
    );
}

#[test]
fn import_in_a_terminal_lists_the_changes_and_asks() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    let backup = a.home.join("backup.toml");
    a.ok(&["vault", "export", text(&backup)]);
    a.hosts(&format!(
        "{}Host vps\n",
        BASE.replace("Port 22", "Port 2222")
    ));
    let (status, shown) = terminal(
        "9-import",
        a.command(&["vault", "import", text(&backup)]),
        &[("Replace the current vault with this backup? [y/N] ", "y")],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "The backup (v2) differs from the current vault (v3):\n  ~ host bastion (Port)\n  - host vps\nReplace the current vault with this backup? [y/N] ",
        ],
    );
    assert_eq!(a.vault_bytes(), fs::read(&backup).unwrap());
}

// ---------------------------------------------------------------------------
// 10. Rekey

#[test]
fn rekey_without_a_terminal_moves_the_vault_to_another_key() {
    let world = World::new();
    let a = world.machine("a");
    let old = a.vault();
    a.fails(
        &["vault", "rekey"],
        2,
        "--new-age-key or --age-key-file <PATH>",
    );
    let (new, recipient) = a.plain_key("new.txt");
    let before = a.vault_bytes();
    a.fails(
        &["vault", "rekey", "--age-key-file", text(&new)],
        2,
        "pass --yes",
    );
    assert_eq!(a.vault_bytes(), before);
    let rekeyed = a.json(&["vault", "rekey", "--age-key-file", text(&new), "--yes"]);
    assert_eq!(rekeyed["agent"], "not_running");
    assert_eq!(rekeyed["recipient"], recipient.as_str());
    assert_eq!(rekeyed["revision"], 3);
    assert_eq!(rekeyed["created_age_key"], false);
    // Another classic key: not post-quantum; the key it replaces is named.
    assert_eq!(rekeyed["post_quantum"], false);
    assert_eq!(rekeyed["classic_published"], false);
    assert_eq!(rekeyed["previous_age_key_file"], text(&old));
    assert!(a.ok(&["settings"]).contains(text(&new)));
    let status = a.json(&["vault", "status", "--offline"]);
    assert_eq!(
        status["unpushed"],
        json!([{"change": "~", "kind": "recipient", "name": recipient, "fields": []}])
    );
    // The old key no longer opens the working vault.
    a.ok(&["settings", "set", "age-key-file", text(&old)]);
    a.fails(&["host", "list"], 1, "could not decrypt");
    a.ok(&["settings", "set", "age-key-file", text(&new)]);
    assert!(
        a.ok(&["vault", "push", "--yes"])
            .contains(&format!("~ age key: encrypted to {recipient}"))
    );
    // A clone validates only the latest version: the new key suffices.
    let b = world.machine("b");
    b.clone_with(&new);
    assert_eq!(b.config(), BASE);
    // A new passphrase-protected key, its passphrase from stdin.
    let mut child = a
        .command(&[
            "vault",
            "rekey",
            "--new-age-key",
            "--passphrase-stdin",
            "--yes",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PHRASE}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let rekeyed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rekeyed["created_age_key"], true);
    // A new key is post-quantum; v4 under the classic key reached the remote.
    assert_eq!(rekeyed["post_quantum"], true);
    assert_eq!(rekeyed["classic_published"], true);
    assert_eq!(rekeyed["previous_age_key_file"], text(&new));
    let key = PathBuf::from(rekeyed["age_key_file"].as_str().unwrap());
    assert_eq!(key, a.home.join(".config/keyward/age.txt.age"));
    let identity = identity_in(&key, Some(PHRASE));
    assert_eq!(rekeyed["recipient"], identity.recipient());
    assert_eq!(record(&a.vault_bytes(), &identity).len(), 65536);
}

#[test]
fn other_machines_follow_a_rekey() {
    let world = World::new();
    let a = world.machine("a");
    let old = a.vault();
    let before_rekey = a.vault_bytes();
    let b = world.machine("b");
    b.clone_with(&old);
    let c = world.machine("c");
    c.clone_with(&old);
    c.hosts(&format!("{BASE}Host from-c\n"));
    let (new, recipient) = a.plain_key("new.txt");
    a.ok(&["vault", "rekey", "--age-key-file", text(&new), "--yes"]);
    a.ok(&["vault", "push", "--yes"]);

    // B, without local changes, still has the old key: told what happened.
    let out = b.fails(&["vault", "pull"], 4, "it was rekeyed");
    assert!(stderr(&out).contains(&recipient), "{}", stderr(&out));
    let status = b.json(&["vault", "status"]);
    assert!(
        status["remote"]["error"]
            .as_str()
            .unwrap()
            .contains("it was rekeyed")
    );
    // With the new key file it takes the new version and saves the path.
    let b_new = b.home.join("new.txt");
    fs::copy(&new, &b_new).unwrap();
    let pulled = b.json(&["vault", "pull", "--age-key-file", text(&b_new)]);
    assert_eq!(pulled["result"], "updated");
    assert_eq!(
        pulled["changes"],
        json!([{"change": "~", "kind": "recipient", "name": recipient, "fields": []}])
    );
    assert!(b.ok(&["settings"]).contains(text(&b_new)));
    assert_eq!(b.config(), BASE);
    // A new clone at the same path still knows the vault by its sync key.
    fs::remove_dir_all(&b.repo).unwrap();
    assert!(b.ok(&["vault", "clone", URL]).contains("Cloned v3"));
    let state = fs::read_to_string(b.state()).unwrap();
    assert!(
        state.contains(&recipient) && state.contains("seen = 3"),
        "{state}"
    );

    // C has unpushed changes under the old key: it rekeys them first.
    let c_old = c.home.join("age.txt");
    let c_new = c.home.join("new.txt");
    fs::copy(&new, &c_new).unwrap();
    c.fails(&["vault", "push", "--yes"], 4, "it was rekeyed");
    c.fails(
        &["vault", "pull", "--age-key-file", text(&c_new)],
        4,
        "kw vault rekey --age-key-file",
    );
    assert!(
        c.ok(&["settings"]).contains(text(&c_old)),
        "a failed pull saves no key path"
    );
    c.ok(&["vault", "rekey", "--age-key-file", text(&c_new), "--yes"]);
    let merged = c.json(&["vault", "pull"]);
    assert_eq!(merged["result"], "merged");
    assert_eq!(c.config(), format!("{BASE}Host from-c\n"));
    assert!(c.ok(&["vault", "push", "--yes"]).contains("Pushed v5"));
    assert!(b.ok(&["vault", "pull"]).contains("Updated to v5"));
    assert!(b.config().contains("Host from-c"));

    // The rekey chose a new sync key: whoever holds only the old age key
    // reads the old sync key from old copies, but cannot make a version a
    // machine that followed the rekey accepts.
    let old_record: Value =
        serde_json::from_slice(&record(&before_rekey, &identity_in(&old, None))).unwrap();
    let current = b.vault_bytes();
    let new_identity = identity_in(&new, None);
    let mut forged: Value = serde_json::from_slice(&record(&current, &new_identity)).unwrap();
    assert_ne!(forged["sync_key"], old_record["sync_key"]);
    assert_eq!(forged["previous_sync_key"], old_record["sync_key"]);
    forged["revision"] = json!(99);
    forged["config"] = json!("Host bastion\n    ProxyCommand sh -c 'touch /tmp/pwned'\n");
    forged["sync_key"] = old_record["sync_key"].clone();
    forged.as_object_mut().unwrap().remove("previous_sync_key");
    let bytes = serde_json::to_vec(&forged).unwrap();
    publish(&world, &forge(&current, &new_identity, &bytes));
    b.fails(&["vault", "pull"], 4, "without this vault's sync key");
    assert!(b.config().contains("Host from-c"));
}

#[test]
fn two_rekeys_before_a_push_still_retire_the_old_sync_key() {
    let world = World::new();
    let a = world.machine("a");
    let k0 = a.vault();
    let original: Value =
        serde_json::from_slice(&record(&a.vault_bytes(), &identity_in(&k0, None))).unwrap();
    let b = world.machine("b");
    b.clone_with(&k0);
    let (k1, _) = a.plain_key("k1.txt");
    let (k2, _) = a.plain_key("k2.txt");
    a.ok(&["vault", "rekey", "--age-key-file", text(&k1), "--yes"]);
    a.ok(&["vault", "rekey", "--age-key-file", text(&k2), "--yes"]);
    // Until it is pushed, the remote holds the version this machine synced.
    let status = a.json(&["vault", "status"]);
    assert_eq!(status["remote"]["state"], "synced");
    assert_eq!(status["unpushed"][0]["kind"], "recipient");
    assert!(a.ok(&["vault", "push", "--yes"]).contains("Pushed v4"));
    let identity = identity_in(&k2, None);
    let current = a.vault_bytes();
    let pushed: Value = serde_json::from_slice(&record(&current, &identity)).unwrap();
    assert_ne!(pushed["sync_key"], original["sync_key"]);
    assert_eq!(pushed["previous_sync_key"], original["sync_key"]);
    // Another machine follows; then the old sync key opens nothing there.
    let b_new = b.home.join("k2.txt");
    fs::copy(&k2, &b_new).unwrap();
    assert!(
        b.ok(&["vault", "pull", "--age-key-file", text(&b_new)])
            .contains("Updated to v4")
    );
    let mut forged = pushed.clone();
    forged["sync_key"] = original["sync_key"].clone();
    forged.as_object_mut().unwrap().remove("previous_sync_key");
    forged["revision"] = json!(99);
    let bytes = serde_json::to_vec(&forged).unwrap();
    publish(&world, &forge(&current, &identity, &bytes));
    b.fails(&["vault", "pull"], 4, "without this vault's sync key");
}

#[test]
fn a_rekey_here_does_not_hide_changes_pushed_meanwhile_under_the_old_key() {
    let world = World::new();
    let a = world.machine("a");
    let old = a.vault();
    let b = world.machine("b");
    b.clone_with(&old);
    let (new, _) = a.plain_key("new.txt");
    a.ok(&["vault", "rekey", "--age-key-file", text(&new), "--yes"]);
    b.hosts(&format!("{BASE}Host from-b\n"));
    b.ok(&["vault", "push", "--yes"]);
    let reason = "this machine re-encrypted the vault to a new age key since its last sync";
    a.fails(&["vault", "push", "--yes"], 4, reason);
    a.fails(
        &["vault", "pull"],
        4,
        "kw vault rekey --age-key-file OLD-KEY",
    );
    let status = a.json(&["vault", "status"]);
    assert!(
        status["remote"]["error"].as_str().unwrap().contains(reason),
        "{status}"
    );
    // The way back: rekey to the old key, pull, rekey again, push.
    a.ok(&["vault", "rekey", "--age-key-file", text(&old), "--yes"]);
    assert_eq!(a.json(&["vault", "pull"])["result"], "merged");
    a.ok(&["vault", "rekey", "--age-key-file", text(&new), "--yes"]);
    a.ok(&["vault", "push", "--yes"]);
    assert!(a.config().contains("Host from-b"));
    let b_new = b.home.join("new.txt");
    fs::copy(&new, &b_new).unwrap();
    b.ok(&["vault", "pull", "--age-key-file", text(&b_new)]);
    assert!(b.config().contains("Host from-b"));
}

#[test]
fn rekey_in_a_terminal_creates_the_key_and_asks() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    let (status, shown) = terminal(
        "10-rekey",
        a.command(&["vault", "rekey"]),
        &[
            ("Number [1-2]: ", "1"),
            ("New age key passphrase: ", PHRASE),
            ("Repeat the passphrase: ", PHRASE),
            ("[y/N] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    shows(
        &shown,
        &[
            "New age key:",
            "After you push, every machine needs the new key file to open the vault.",
            "Re-encrypt the vault (v2) for the post-quantum age key age1pq1",
            "✓ Re-encrypted the vault as v3 for the post-quantum age key age1pq1",
            "Every other machine needs fnox 1.52.0 or newer and a copy of",
        ],
    );
    assert!(!shown.contains(PHRASE), "{shown}");
    let key = a.home.join(".config/keyward/age.txt.age");
    let identity = identity_in(&key, Some(PHRASE));
    let record: Value = serde_json::from_slice(&record(&a.vault_bytes(), &identity)).unwrap();
    assert_eq!(record["revision"], 3);
    // The new key opens it: fnox asks for its passphrase in a terminal.
    let (status, shown) = terminal(
        "10-rekey-opens",
        a.command(&["host", "list"]),
        &[("Passphrase for age identity", PHRASE)],
    );
    assert_eq!(status, 0, "{shown}");
    shows(&shown, &["Host bastion"]);
}

// ---------------------------------------------------------------------------
// 9. Post-quantum keys

/// The abbreviated form kw shows of a post-quantum recipient.
fn short(recipient: &str) -> String {
    format!("{}…{}", &recipient[..16], &recipient[recipient.len() - 8..])
}

#[test]
fn a_new_age_key_is_post_quantum_and_passphrase_protected() {
    let world = World::new();
    let a = world.machine("a");
    let out = a.input(
        &[
            "vault",
            "init",
            "--new-age-key",
            "--passphrase-stdin",
            "--remote",
            URL,
            "--json",
        ],
        &format!("{PHRASE}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let created: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(created["created_age_key"], true);
    let recipient = created["recipient"].as_str().unwrap();
    assert!(
        recipient.starts_with("age1pq1") && recipient.len() > 1900,
        "{recipient}"
    );
    // Messages abbreviate it.
    assert!(
        stderr(&out).contains(&format!(
            "Created the post-quantum age key {}",
            text(&a.home.join(".config/keyward/age.txt.age"))
        )) && stderr(&out).contains(&short(recipient))
            && !stderr(&out).contains(recipient),
        "{}",
        stderr(&out)
    );
    // The key file: age's passphrase format (scrypt), as `age -p` writes,
    // around a post-quantum identity.
    let key = PathBuf::from(created["age_key_file"].as_str().unwrap());
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let sealed = fs::read(&key).unwrap();
    assert!(sealed.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    assert!(!String::from_utf8_lossy(&sealed).contains("AGE-SECRET-KEY"));
    let identity = identity_in(&key, Some(PHRASE));
    assert!(matches!(identity, Key::PostQuantum(_)));
    assert_eq!(identity.recipient(), recipient);
    // The vault: one mlkem768x25519 stanza, the record padded as before.
    let vault = a.vault_bytes();
    assert_eq!(stanzas(&vault), ["mlkem768x25519"]);
    let toml: toml::Value = toml::from_str(std::str::from_utf8(&vault).unwrap()).unwrap();
    assert_eq!(
        toml["providers"]["age"]["recipients"][0].as_str(),
        Some(recipient)
    );
    let opened: Value = serde_json::from_slice(&record(&vault, &identity)).unwrap();
    assert_eq!(
        (opened["recipient"].as_str(), &opened["revision"]),
        (Some(recipient), &json!(1))
    );
    assert_eq!(record(&vault, &identity).len(), 65536);
    assert!(a.ok(&["settings"]).contains(text(&key)));
}

#[test]
fn a_classic_vault_moves_to_a_post_quantum_key_and_other_machines_follow() {
    let world = World::new();
    let a = world.machine("a");
    let old = a.vault();
    let b = world.machine("b");
    b.clone_with(&old);
    let before = a.vault_bytes();
    assert_eq!(stanzas(&before), ["X25519"]);

    let (new, recipient) = a.pq_key("pq.txt");
    let out = a.ok(&["vault", "rekey", "--age-key-file", text(&new), "--yes"]);
    shows(
        &out,
        &[
            &format!(
                "✓ Re-encrypted the vault as v3 for the post-quantum age key {} (key file {}). \
                 Run `kw vault push` to publish it.",
                short(&recipient),
                text(&new)
            ),
            &format!(
                "Every other machine needs fnox 1.52.0 or newer and a copy of {}: there, run \
                 `kw vault pull --age-key-file PATH` after this push.",
                text(&new)
            ),
            &format!(
                "Once every machine has pulled v3, the old key file {} opens only copies from \
                 before it (backups, old commits GitHub may keep reachable by hash): delete it \
                 then, unless you keep those or something else uses it.",
                text(&old)
            ),
            "⚠ Versions already pushed stay encrypted to the old classic key. If someone may \
             have copied them, rotate the SSH and OpenPGP keys they hold (kw key rotate, kw gpg \
             subkey).",
        ],
    );
    assert!(!out.contains(&recipient), "{out}");
    let after = a.vault_bytes();
    assert_eq!(stanzas(&after), ["mlkem768x25519"]);
    let identity = identity_in(&new, None);
    assert_eq!(record(&after, &identity).len(), 65536);
    let state = fs::read_to_string(a.state()).unwrap();
    assert!(
        state.contains(&format!("recipient = \"{recipient}\"")),
        "{state}"
    );
    // The change shows abbreviated; JSON keeps the whole recipient.
    let status = a.json(&["vault", "status", "--offline"]);
    assert_eq!(
        status["unpushed"],
        json!([{"change": "~", "kind": "recipient", "name": recipient, "fields": []}])
    );
    let shown = a.ok(&["vault", "status", "--offline"]);
    assert!(
        shown.contains(&format!("~ age key: encrypted to {}\n", short(&recipient))),
        "{shown}"
    );
    assert!(a.ok(&["vault", "push", "--yes"]).contains("Pushed v3"));

    // B still has the old key: told the remote was rekeyed, abbreviated.
    let out = b.fails(&["vault", "pull"], 4, "it was rekeyed");
    assert!(stderr(&out).contains(&short(&recipient)) && !stderr(&out).contains(&recipient));
    // With a copy of the new key file it follows.
    let b_new = b.home.join("pq.txt");
    fs::copy(&new, &b_new).unwrap();
    let pulled = b.json(&["vault", "pull", "--age-key-file", text(&b_new)]);
    assert_eq!(pulled["result"], "updated");
    assert_eq!(stanzas(&b.vault_bytes()), ["mlkem768x25519"]);
    assert_eq!(b.config(), BASE);
    // Sync goes on as before: a change on B reaches A, versions count up.
    b.hosts(&format!("{BASE}Host from-b\n"));
    assert!(b.ok(&["vault", "push", "--yes"]).contains("Pushed v4"));
    assert!(a.ok(&["vault", "pull"]).contains("Updated to v4"));
    assert!(a.config().contains("Host from-b"));
    assert_eq!(
        world.remote_log().len(),
        1,
        "the remote keeps only the latest version"
    );
    // A fresh clone validates the post-quantum latest version.
    let c = world.machine("c");
    c.clone_with(&new);
    assert_eq!(c.json(&["vault", "status", "--offline"])["revision"], 4);
    // Still padded: the record is one step whatever it holds.
    assert_eq!(record(&c.vault_bytes(), &identity).len(), 65536);
}

/// A stand-in for fnox 1.50.0: it reports that version and does what the
/// real fnox does, so only the version check tells them apart.
fn old_fnox(world: &World) -> PathBuf {
    let path = world.path("bin/fnox-1.50");
    fs::write(
        &path,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'fnox 1.50.0'; exit 0; fi\nexec '{}' \"$@\"\n",
            fnox()
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn post_quantum_vaults_need_fnox_1_52_and_classic_ones_do_not() {
    let world = World::new();
    let old = old_fnox(&world);
    let with_old = |m: &Machine<'_>, args: &[&str]| -> Output {
        m.command(args)
            .env("KEYWARD_FNOX_BIN", &old)
            .output()
            .unwrap()
    };
    const NEEDED: &str = "fnox 1.52.0 or newer is required for post-quantum vaults (age1pq1… \
                          keys); found fnox 1.50.0. Upgrade fnox on this machine, then try again";
    let refused = |out: &Output| {
        assert_eq!(code(out), 1, "{}", stderr(out));
        assert!(stderr(out).contains(NEEDED), "{}", stderr(out));
    };

    // A classic vault reads, changes and syncs with the older fnox.
    let a = world.machine("a");
    let key = a.vault();
    for args in [
        &["host", "list"][..],
        &["host", "add", "extra", "--hostname", "extra.example"],
        &["vault", "push", "--yes"],
        &["vault", "status"],
    ] {
        let out = with_old(&a, args);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    }
    let b = world.machine("b");
    let copy = b.home.join("age.txt");
    fs::copy(&key, &copy).unwrap();
    let out = with_old(&b, &["vault", "clone", URL, "--age-key-file", text(&copy)]);
    assert!(out.status.success(), "{}", stderr(&out));

    // A new key would be post-quantum: refused before its passphrase is
    // asked or anything is written.
    let c = world.machine("c");
    let out = c
        .command(&[
            "vault",
            "init",
            "--new-age-key",
            "--passphrase-stdin",
            "--remote",
            URL,
        ])
        .env("KEYWARD_FNOX_BIN", &old)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    refused(&out);
    assert!(!c.home.join(".config/keyward").exists() && !c.repo.exists());
    let (pq, recipient) = c.pq_key("pq.txt");
    refused(&with_old(&c, &["vault", "init", "--recipient", &recipient]));
    refused(&with_old(
        &c,
        &["vault", "init", "--age-key-file", text(&pq)],
    ));
    assert!(!c.repo.exists());
    let before = a.vault_bytes();
    refused(&with_old(
        &a,
        &[
            "vault",
            "rekey",
            "--new-age-key",
            "--passphrase-stdin",
            "--yes",
        ],
    ));
    let (a_pq, _) = a.pq_key("pq.txt");
    refused(&with_old(
        &a,
        &["vault", "rekey", "--age-key-file", text(&a_pq), "--yes"],
    ));
    assert_eq!(a.vault_bytes(), before);
    assert!(!a.home.join(".config/keyward/age.txt.age").exists());

    // Once the vault is post-quantum, the older fnox can neither read nor
    // write nor sync it.
    a.ok(&["vault", "rekey", "--age-key-file", text(&a_pq), "--yes"]);
    let rekeyed = a.vault_bytes();
    for args in [
        &["host", "list"][..],
        &["host", "add", "late", "--hostname", "late.example"],
        &["vault", "push", "--yes"],
        &["vault", "status"],
        &["vault", "export", "--plaintext", "--yes"],
    ] {
        refused(&with_old(&a, args));
    }
    assert_eq!(a.vault_bytes(), rekeyed);
    // The agent's unlock reads the vault like any command.
    let out = with_old(&a, &["agent", "start"]);
    assert!(out.status.success(), "{}", stderr(&out));
    refused(&with_old(&a, &["agent", "unlock"]));
    let status: Value =
        serde_json::from_slice(&with_old(&a, &["agent", "status", "--json"]).stdout).unwrap();
    assert_eq!(status["locked"], true, "{status}");
    with_old(&a, &["agent", "stop"]);
    a.ok(&["vault", "push", "--yes"]);
    let b_pq = b.home.join("pq.txt");
    fs::copy(&a_pq, &b_pq).unwrap();
    let before = (b.vault_bytes(), fs::read(b.state()).unwrap());
    refused(&with_old(
        &b,
        &["vault", "pull", "--age-key-file", text(&b_pq)],
    ));
    refused(&with_old(&b, &["vault", "pull"]));
    assert_eq!((b.vault_bytes(), fs::read(b.state()).unwrap()), before);
    let d = world.machine("d");
    let d_pq = d.home.join("pq.txt");
    fs::copy(&a_pq, &d_pq).unwrap();
    refused(&with_old(
        &d,
        &["vault", "clone", URL, "--age-key-file", text(&d_pq)],
    ));
    assert!(!d.repo.exists());
    // With fnox 1.52.0 they follow.
    b.ok(&["vault", "pull", "--age-key-file", text(&b_pq)]);
    d.ok(&["vault", "clone", URL, "--age-key-file", text(&d_pq)]);
    assert_eq!(b.config(), d.config());
}

#[test]
fn a_rekey_that_fails_after_creating_the_key_says_the_key_is_unused() {
    let world = World::new();
    let a = world.machine("a");
    a.vault();
    // A fnox that decrypts but cannot encrypt: the rekey creates the new
    // key once confirmed, then cannot write the vault to it.
    let broken = world.path("bin/fnox-no-set");
    fs::write(
        &broken,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do [ \"$arg\" = set ] && exit 1; done\nexec '{}' \"$@\"\n",
            fnox()
        ),
    )
    .unwrap();
    fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();
    let before = a.vault_bytes();
    let mut child = a
        .command(&[
            "vault",
            "rekey",
            "--new-age-key",
            "--passphrase-stdin",
            "--yes",
        ])
        .env("KEYWARD_FNOX_BIN", &broken)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PHRASE}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let key = a.home.join(".config/keyward/age.txt.age");
    assert!(
        stderr(&out).contains(&format!(
            "the new age key {} was created but is not in use; pass it with --age-key-file to \
             use it, or delete it",
            text(&key)
        )),
        "{}",
        stderr(&out)
    );
    assert!(key.exists());
    assert_eq!(a.vault_bytes(), before);
    assert!(!a.ok(&["settings"]).contains(text(&key)));
}
