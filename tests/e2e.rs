#![cfg(unix)]
//! The three features together, on two machines that share one vault:
//! hosts and keys, OpenPGP keys and git signing, and sync with merges.
//!
//! Each machine is a throwaway HOME with its own vault checkout, settings,
//! runtime directory and agent. `https://github.com/tester/vault` is a local
//! bare repository (through a Git `insteadOf`), and `gh` and `ssh` are stubs:
//! neither the real home, its agent, nor a GitHub account is touched. The
//! age key is a new, passphrase-protected one, so every command that opens
//! the vault runs in a pseudo-terminal and is answered like a person would.
//!
//! Needs git, OpenSSH (ssh-agent, ssh-add, ssh-keygen) and a real fnox
//! binary, 1.52.0 or newer for post-quantum vault keys (KEYWARD_TEST_FNOX when fnox on PATH is a shim). With
//! KEYWARD_TRANSCRIPTS=DIR, each terminal session is saved there; run
//! with --nocapture to see the steps.

use serde_json::Value;
use std::{
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

const URL: &str = "https://github.com/tester/vault";
const PHRASE: &str = "correct horse battery staple";

const GH_STUB: &str = r#"#!/bin/sh
# A stand-in for the GitHub CLI: logs its arguments, never contacts GitHub.
echo "$*" >> "$KW_TEST_STUBS/gh.log"
case "$1" in
  --version) echo "gh version 0.0.0 (keyward test stub)" ;;
  auth) exit 0 ;;
  api) echo "[]" ;;
esac
"#;

const SSH_STUB: &str = r#"#!/bin/sh
# A stand-in for ssh -T git@github.com.
echo "$*" >> "$KW_TEST_STUBS/ssh.log"
exit 1
"#;

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn fnox() -> String {
    std::env::var("KEYWARD_TEST_FNOX")
        .or_else(|_| std::env::var("KEYWARD_FNOX_BIN"))
        .unwrap_or_else(|_| "fnox".into())
}

fn out_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn step(text: &str) {
    println!("\n== {text}");
}

/// What a person types at a prompt: text, or the menu entry with this name.
#[derive(Clone, Copy)]
enum Answer {
    Type(&'static str),
    Pick(&'static str),
}
use Answer::{Pick, Type};

/// The age identity's passphrase, which fnox asks for on the terminal.
const IDENTITY: (&str, Answer) = ("Passphrase for age identity", Type(PHRASE));

struct World {
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-e2e")
            .tempdir_in("/tmp")
            .unwrap();
        let world = Self { dir };
        for sub in ["gh", "bin", "stubs", "transcripts"] {
            fs::create_dir(world.path(sub)).unwrap();
        }
        for (name, script) in [("gh", GH_STUB), ("ssh", SSH_STUB)] {
            let path = world.path("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = Command::new("git")
            .args(["init", "-q", "--bare", "-b", "main"])
            .arg(world.origin())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", out_text(&out));
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn origin(&self) -> PathBuf {
        self.path("gh/vault")
    }

    fn machine(&self, name: &'static str) -> Machine<'_> {
        let home = self.path(name);
        fs::create_dir(&home).unwrap();
        // Git as each person has it: their identity, and GitHub served from
        // the local bare repositories (every other remote leads nowhere).
        fs::write(
            home.join(".gitconfig"),
            format!(
                "[user]\n\tname = Ada Lovelace\n\temail = ada@example.invalid\n\
                 [init]\n\tdefaultBranch = main\n\
                 [url \"file://{}/\"]\n\tinsteadOf = https://github.com/tester/\n\
                 [url \"file:///nonexistent/\"]\n\tinsteadOf = https://\n\
                 \tinsteadOf = ssh://\n\tinsteadOf = git@\n",
                self.path("gh").display()
            ),
        )
        .unwrap();
        Machine {
            world: self,
            name,
            repo: home.join("vault"),
            runtime: self.path(&format!("r{name}")),
            home,
        }
    }

    /// Git in the bare remote, as someone with push access to it.
    fn remote_git(&self, args: &[&str], input: Option<&[u8]>) -> String {
        let mut cmd = Command::new("git");
        cmd.current_dir(self.origin())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Mallory")
            .env("GIT_AUTHOR_EMAIL", "mallory@example.invalid")
            .env("GIT_COMMITTER_NAME", "Mallory")
            .env("GIT_COMMITTER_EMAIL", "mallory@example.invalid")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(input) = input {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(input).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", out_text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    /// Replaces the remote's vault with `bytes` (a version seen earlier),
    /// the way a rollback by someone with push access would.
    fn roll_back_to(&self, bytes: &[u8]) {
        let blob = self.remote_git(&["hash-object", "-w", "--stdin"], Some(bytes));
        let tree = self.remote_git(
            &["mktree"],
            Some(format!("100644 blob {}\tvault.toml\n", blob.trim()).as_bytes()),
        );
        let commit = self.remote_git(
            &["commit-tree", tree.trim(), "-m", "Update encrypted vault"],
            None,
        );
        self.remote_git(&["update-ref", "refs/heads/main", commit.trim()], None);
    }
}

struct Machine<'w> {
    world: &'w World,
    name: &'static str,
    home: PathBuf,
    repo: PathBuf,
    runtime: PathBuf,
}

impl Machine<'_> {
    fn isolate(&self, cmd: &mut Command) {
        let kw_dir = Path::new(env!("CARGO_BIN_EXE_kw")).parent().unwrap();
        cmd.env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}:{}",
                    self.world.path("bin").display(),
                    kw_dir.display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("HOME", &self.home)
            .env("USER", "tester")
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("KEYWARD_REPO", &self.repo)
            .env("KEYWARD_RUNTIME_DIR", &self.runtime)
            .env("KEYWARD_FNOX_BIN", fnox())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.join(".gitconfig"))
            .env("GIT_CEILING_DIRECTORIES", self.world.dir.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GNUPGHOME", self.home.join(".gnupg-unused"))
            .env("KW_TEST_STUBS", self.world.path("stubs"))
            .env("LC_ALL", "C")
            .env("TERM", "dumb")
            .current_dir(&self.home)
            .stdin(Stdio::null());
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        self.isolate(&mut cmd);
        cmd.args(args);
        cmd
    }

    /// kw without a terminal (commands that never open the vault).
    fn ok(&self, args: &[&str]) -> String {
        let out = self.command(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", out_text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        serde_json::from_str(&self.ok(&args)).unwrap()
    }

    /// kw without a terminal, with `input` on stdin.
    fn piped(&self, args: &[&str], input: &str) -> String {
        use std::io::Write;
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
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", out_text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    /// kw in a terminal, in `dir`, answering prompts like a person;
    /// returns the exit code and what the terminal showed.
    fn session_in(
        &self,
        dir: &Path,
        name: &str,
        args: &[&str],
        answers: &[(&str, Answer)],
    ) -> (i32, String) {
        let mut cmd = self.command(args);
        cmd.current_dir(dir);
        let (code, shown) = terminal(cmd, answers);
        if let Some(dir) = std::env::var_os("KEYWARD_TRANSCRIPTS") {
            let _ = fs::create_dir_all(&dir);
            let file = Path::new(&dir).join(format!("e2e-{}-{name}.txt", self.name));
            let _ = fs::write(file, format!("$ kw {}\n{shown}", args.join(" ")));
        }
        println!(
            "{} $ kw {}  (exit {code})",
            self.name.to_uppercase(),
            args.join(" ")
        );
        for line in shown.lines().filter(|l| !l.trim().is_empty()) {
            println!("    {line}");
        }
        (code, shown)
    }

    fn session(&self, name: &str, args: &[&str], answers: &[(&str, Answer)]) -> (i32, String) {
        self.session_in(&self.home.clone(), name, args, answers)
    }

    /// A session that must succeed.
    fn done(&self, name: &str, args: &[&str], answers: &[(&str, Answer)]) -> String {
        let (code, shown) = self.session(name, args, answers);
        assert_eq!(code, 0, "{args:?}:\n{shown}");
        shown
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        self.isolate(&mut cmd);
        let out = cmd.current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", out_text(&out));
        out_text(&out)
    }

    fn project(&self) -> PathBuf {
        let dir = self.home.join("project");
        fs::create_dir(&dir).unwrap();
        self.git(&dir, &["init", "-q"]);
        dir
    }

    /// A signed commit (git runs kw as gpg.program); returns its signature
    /// status and signing key fingerprint, as git reports them after
    /// verifying it through kw.
    fn signed_commit(&self, dir: &Path, message: &str) -> (String, String) {
        self.git(dir, &["commit", "-q", "-S", "--allow-empty", "-m", message]);
        self.git(dir, &["verify-commit", "HEAD"]);
        let shown = self.git(dir, &["log", "-1", "--format=%G?%n%GF"]);
        let mut lines = shown.lines();
        (
            lines.next().unwrap().to_owned(),
            lines.next().unwrap_or_default().to_owned(),
        )
    }

    /// The agent's identities (SSH key fingerprints), as ssh-add lists them.
    fn agent_keys(&self) -> Vec<String> {
        let out = Command::new("ssh-add")
            .args(["-l", "-E", "sha256"])
            .env_clear()
            .env("SSH_AUTH_SOCK", self.runtime.join("agent.sock"))
            .output()
            .unwrap();
        let mut keys: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_owned))
            .collect();
        keys.sort();
        keys
    }

    fn agent(&self) -> Value {
        self.json(&["agent", "status"])
    }

    fn signing_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.agent()["signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["signing_key"].as_str().unwrap().to_owned())
            .collect();
        keys.sort();
        keys
    }

    fn managed(&self) -> String {
        fs::read_to_string(self.runtime.join("managed.conf")).unwrap_or_default()
    }

    fn vault_bytes(&self) -> Vec<u8> {
        fs::read(self.repo.join("vault.toml")).unwrap()
    }
}

impl Drop for Machine<'_> {
    fn drop(&mut self) {
        let _ = self.command(&["agent", "stop"]).output();
    }
}

/// Runs `cmd` on a new pseudo-terminal. Whenever the terminal shows one of
/// `answers`' prompts, it answers it (a prompt may come back, like the
/// identity's passphrase); a menu answer picks the entry with that name.
/// Returns the exit code and everything the terminal showed.
fn terminal(cmd: Command, answers: &[(&str, Answer)]) -> (i32, String) {
    terminal_with(cmd, answers, &mut |_| {})
}

/// Like `terminal`; `before` runs just before each answer is typed, with
/// the prompt it answers (to change the world while a command waits).
fn terminal_with(
    mut cmd: Command,
    answers: &[(&str, Answer)],
    before: &mut dyn FnMut(&str),
) -> (i32, String) {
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
    drop(cmd);
    let mut shown = Vec::new();
    let mut answered = 0;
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
        let fresh = String::from_utf8_lossy(&shown[answered..]).replace('\r', "");
        // A menu (its title is the prompt) is answered once its "Number ["
        // line shows.
        let ready = |at: usize, answer: &Answer| match answer {
            Type(_) => true,
            Pick(_) => fresh[at..].contains("Number ["),
        };
        let Some((prompt, answer)) = answers
            .iter()
            .filter_map(|(prompt, answer)| fresh.find(prompt).map(|at| (at, prompt, answer)))
            .min_by_key(|(at, ..)| *at)
            .filter(|(at, _, answer)| ready(*at, answer))
            .map(|(_, prompt, answer)| (*prompt, *answer))
        else {
            continue;
        };
        let line = match answer {
            Type(text) => text.to_owned(),
            Pick(name) => fresh
                .lines()
                .find_map(|line| {
                    let (number, rest) = line.trim_start().split_once(") ")?;
                    let entry = rest.split_whitespace().next()?;
                    (entry == name).then(|| number.to_owned())
                })
                .unwrap_or_else(|| panic!("no menu entry {name:?} for {prompt:?} in:\n{fresh}")),
        };
        before(prompt);
        // A hidden prompt turns echo off just after showing itself; like a
        // person, don't type ahead of it.
        if prompt.to_lowercase().contains("passphrase") {
            std::thread::sleep(Duration::from_millis(500));
        }
        let line = format!("{line}\n");
        let written = unsafe { libc::write(master.as_raw_fd(), line.as_ptr().cast(), line.len()) };
        assert_eq!(written, line.len() as isize);
        answered = shown.len();
    }
    let status = child.wait().unwrap();
    let shown = String::from_utf8_lossy(&shown).replace('\r', "");
    (status.code().unwrap_or(-1), shown)
}

fn shows(shown: &str, lines: &[&str]) {
    for line in lines {
        assert!(shown.contains(line), "{line:?} in:\n{shown}");
    }
}

#[test]
fn two_machines_share_hosts_keys_and_signing_and_merge_concurrent_changes() {
    let world = World::new();
    let a = world.machine("a");
    let b = world.machine("b");
    // In a terminal, kw offers next steps after creating keys: done.
    let next_done = ("Next step:", Pick("done"));
    let host_done = ("Next:", Pick("Done"));

    step("A: a new vault with a new, passphrase-protected age key");
    let shown = a.done(
        "init",
        &["vault", "init", "--new-age-key", "--remote", URL],
        &[
            ("New age key passphrase", Type(PHRASE)),
            ("Repeat the passphrase", Type(PHRASE)),
            ("so ssh uses the vault's hosts and keys? [Y/n]", Type("y")),
        ],
    );
    shows(&shown, &["✓ Vault ready at"]);
    let age_key = a.home.join(".config/keyward/age.txt.age");
    let protected = fs::read(&age_key).unwrap();
    assert!(
        protected.starts_with(b"age-encryption.org/v1\n-> scrypt ")
            && !String::from_utf8_lossy(&protected).contains("AGE-SECRET-KEY-"),
        "a passphrase-protected age key"
    );

    step("A: a host with a new key, an OpenPGP key, the agent");
    a.done(
        "host-add-vps",
        &[
            "host",
            "add",
            "vps",
            "--hostname",
            "vps.example",
            "--user",
            "deploy",
            "--new-key",
            "ed25519",
        ],
        &[IDENTITY, ("Save? [Y/n]", Type("y")), host_done],
    );
    a.done(
        "gpg-new",
        &[
            "gpg",
            "new",
            "work",
            "--name",
            "Ada Lovelace",
            "--email",
            "ada@example.invalid",
            "--expire",
            "2y",
            "--no-passphrase",
        ],
        &[IDENTITY, next_done],
    );
    a.ok(&["agent", "start"]);
    a.done("unlock", &["agent", "unlock"], &[IDENTITY]);
    let status = a.agent();
    assert_eq!(status["locked"], false);
    assert_eq!(status["identities"], 1);
    let vps_key = a.agent_keys();
    assert_eq!(vps_key.len(), 1);
    let first_subkey = a.signing_keys();
    assert_eq!(first_subkey.len(), 1, "{status}");
    println!("A agent: SSH {vps_key:?}, OpenPGP {first_subkey:?}");

    step("A: kw git setup (GPG) and a signed commit");
    let project_a = a.project();
    a.session_in(
        &project_a,
        "git-setup",
        &["git", "setup", "--repo", "--sign", "gpg:work", "--yes"],
        &[
            IDENTITY,
            ("Sign tags too? [Y/n]", Type("n")),
            ("Push/pull GitHub with", Pick("keep")),
            ("with gh? [Y/n]", Type("n")),
        ],
    );
    let (status, signer) = a.signed_commit(&project_a, "signed on A");
    assert_eq!(
        (status.as_str(), signer.as_str()),
        ("G", first_subkey[0].as_str())
    );
    println!("A commit: %G? = {status}, signed by {signer}");

    step("A: kw vault push");
    let shown = a.done("push", &["vault", "push", "--yes"], &[IDENTITY]);
    shows(&shown, &["✓ Pushed v"]);
    let first_push = a.vault_bytes();

    step("B: kw vault clone with a copy of the age key file, and unlock");
    let b_key = b.home.join("age.txt.age");
    fs::copy(&age_key, &b_key).unwrap();
    let shown = b.done(
        "clone",
        &["vault", "clone", URL, "--age-key-file", text(&b_key)],
        &[
            IDENTITY,
            ("so ssh uses the vault's hosts and keys? [Y/n]", Type("y")),
            ("Start and unlock the agent now? [Y/n]", Type("y")),
        ],
    );
    shows(&shown, &["✓ Cloned v", "agent unlocked"]);
    assert_eq!(b.agent_keys(), vps_key, "B's agent has the host's key");
    assert!(b.managed().contains("Host vps"), "{}", b.managed());
    assert_eq!(b.signing_keys(), first_subkey);

    step("B: kw git setup and a commit signed with the same OpenPGP key");
    let project_b = b.project();
    b.session_in(
        &project_b,
        "git-setup",
        &["git", "setup", "--repo", "--sign", "gpg:work", "--yes"],
        &[
            IDENTITY,
            ("Sign tags too? [Y/n]", Type("n")),
            ("Push/pull GitHub with", Pick("keep")),
            ("with gh? [Y/n]", Type("n")),
        ],
    );
    let (status, signer) = b.signed_commit(&project_b, "signed on B");
    assert_eq!(
        (status.as_str(), signer.as_str()),
        ("G", first_subkey[0].as_str())
    );
    // A's commit verifies on B as well.
    b.git(
        &project_b,
        &["fetch", "-q", text(&project_a), "main:from-a"],
    );
    b.git(&project_b, &["verify-commit", "from-a"]);
    println!("B commit: %G? = {status}, signed by {signer}; A's commit verifies on B");

    step("Both machines change the vault at the same time");
    a.done(
        "host-add-db",
        &[
            "host",
            "add",
            "db",
            "--hostname",
            "db.example",
            "--new-key",
            "ed25519",
        ],
        &[IDENTITY, ("Save? [Y/n]", Type("y")), host_done],
    );
    assert_eq!(a.agent_keys().len(), 2, "A's agent has db's key at once");
    b.done(
        "key-rotate",
        &["key", "rotate", "vps"],
        &[
            IDENTITY,
            ("Next:", Pick("Done")),
            ("Test login to vps with the new key? [Y/n]", Type("n")),
            ("Retire the old key? [y/N]", Type("n")),
        ],
    );
    assert_eq!(
        b.agent_keys().len(),
        2,
        "B's agent has the new vps key at once"
    );
    assert!(b.managed().contains("Host vps"));
    let shown = b.done(
        "gpg-subkey-new",
        &["gpg", "subkey", "new", "work"],
        &[IDENTITY, ("[2y]", Type(""))],
    );
    shows(&shown, &["it is ★ and signs now"]);
    let subkeys = b.signing_keys();
    assert_eq!(subkeys.len(), 2, "B's agent has the new subkey at once");
    let new_subkey = subkeys
        .iter()
        .find(|k| **k != first_subkey[0])
        .unwrap()
        .clone();
    let (status, signer) = b.signed_commit(&project_b, "signed with the new subkey on B");
    assert_eq!(
        (status.as_str(), signer.as_str()),
        ("G", new_subkey.as_str())
    );

    step("A pushes first; B's push is refused until it pulls");
    let shown = a.done("push-db", &["vault", "push", "--yes"], &[IDENTITY]);
    shows(&shown, &["+ host db", "+ key db"]);
    assert!(!shown.contains("~ host vps"), "only db changed:\n{shown}");
    let (code, shown) = b.session("push-refused", &["vault", "push", "--yes"], &[IDENTITY]);
    assert_eq!(code, 4, "{shown}");
    shows(&shown, &["run `kw vault pull` first"]);

    step("B pulls: the changes merge without a conflict; its agent follows");
    let identities = b.agent()["identities"].clone();
    let shown = b.done("pull-merge", &["vault", "pull"], &[IDENTITY]);
    shows(
        &shown,
        &[
            "✓ Merged as v",
            "+ key vps.new (rotation of vps)",
            "✓ Agent is unlocked and up to date",
        ],
    );
    assert!(!shown.contains("conflict"), "{shown}");
    assert_eq!(identities, 2);
    assert_eq!(b.agent()["identities"], 3, "db's key, without an unlock");
    assert!(b.managed().contains("Host db"), "{}", b.managed());
    println!(
        "B agent after the pull (no unlock): SSH {:?}, OpenPGP {:?}",
        b.agent_keys(),
        b.signing_keys()
    );
    b.done("push-merged", &["vault", "push", "--yes"], &[IDENTITY]);

    step("A has not pulled: pushing its older version is refused");
    let (code, shown) = a.session("push-older", &["vault", "push", "--yes"], &[IDENTITY]);
    assert_eq!(code, 4, "{shown}");
    shows(&shown, &["has not merged; run `kw vault pull` first"]);

    step("A pulls: its agent gets B's rotation and subkey without an unlock");
    let shown = a.done("pull", &["vault", "pull"], &[IDENTITY]);
    shows(
        &shown,
        &["✓ Updated to v", "✓ Agent is unlocked and up to date"],
    );
    assert_eq!(a.agent()["identities"], 3);
    assert_eq!(a.agent_keys(), b.agent_keys());
    assert_eq!(a.signing_keys(), b.signing_keys());
    assert!(a.managed().contains("Host vps"));
    println!(
        "A agent after the pull (no unlock): SSH {:?}, OpenPGP {:?}",
        a.agent_keys(),
        a.signing_keys()
    );
    let (status, signer) = a.signed_commit(&project_a, "signed with the new subkey on A");
    assert_eq!(
        (status.as_str(), signer.as_str()),
        ("G", new_subkey.as_str())
    );
    b.git(
        &project_b,
        &["fetch", "-q", text(&project_a), "main:from-a"],
    );
    b.git(&project_b, &["verify-commit", "from-a"]);
    println!("A commit: %G? = {status}, signed by the new subkey {signer}; verifies on B");
    assert_eq!(
        a.vault_bytes(),
        b.vault_bytes(),
        "both machines hold the same vault"
    );

    step("A finishes the rotation: the old key leaves its agent; B's agent is locked meanwhile");
    let old_vps = vps_key[0].clone();
    a.done(
        "rotate-finish",
        &["key", "rotate", "vps", "--finish"],
        &[IDENTITY, ("[y/N]", Type("y")), ("[Y/n]", Type("y"))],
    );
    assert!(
        !a.agent_keys().contains(&old_vps),
        "A's agent dropped the old key"
    );
    assert_eq!(a.agent()["identities"], 2);
    a.done("push-finished", &["vault", "push", "--yes"], &[IDENTITY]);
    b.ok(&["agent", "lock"]);
    let shown = b.done("pull-locked", &["vault", "pull"], &[IDENTITY]);
    shows(
        &shown,
        &[
            "✓ Updated to v",
            "Agent is locked: the change applies at the next `kw agent unlock`",
        ],
    );
    b.done("unlock-again", &["agent", "unlock"], &[IDENTITY]);
    assert_eq!(b.agent_keys(), a.agent_keys());
    assert!(!b.agent_keys().contains(&old_vps));
    println!(
        "Both agents now: SSH {:?} (old vps key {old_vps} gone)",
        a.agent_keys()
    );

    step("Someone rolls the remote back to the first version: pulls refuse it");
    world.roll_back_to(&first_push);
    let (code, shown) = b.session("pull-rollback", &["vault", "pull"], &[IDENTITY]);
    assert_eq!(code, 4, "{shown}");
    shows(&shown, &["refusing to roll back"]);
    let (code, shown) = a.session("pull-rollback", &["vault", "pull"], &[IDENTITY]);
    assert_eq!(code, 4, "{shown}");
    let shown = a.done("push-restore", &["vault", "push", "--yes"], &[IDENTITY]);
    shows(&shown, &["rolled back", "✓ Pushed v"]);
    let shown = b.done("pull-restored", &["vault", "pull"], &[IDENTITY]);
    assert!(
        shown.contains("Updated to v") || shown.contains("up to date"),
        "{shown}"
    );
    println!("\nPassed.");
}

#[test]
fn an_unlock_never_leaves_the_agent_older_than_a_change_saved_meanwhile() {
    let world = World::new();
    let a = world.machine("a");
    // A plaintext age key (nothing asks for it) and an OpenPGP key with a
    // passphrase: kw agent unlock stops at its prompt.
    let identity = age::pq::Identity::generate();
    let key = a.home.join("age.txt");
    {
        use age::secrecy::ExposeSecret;
        fs::write(&key, identity.to_string().expose_secret()).unwrap();
    }
    a.ok(&["vault", "init", "--age-key-file", text(&key)]);
    a.ok(&[
        "host",
        "add",
        "one",
        "--hostname",
        "one.example",
        "--new-key",
        "ed25519",
    ]);
    a.piped(
        &[
            "gpg",
            "new",
            "work",
            "--name",
            "Ada Lovelace",
            "--email",
            "ada@example.invalid",
            "--passphrase",
            "--passphrase-stdin",
        ],
        &format!("{PHRASE}\n"),
    );
    a.ok(&["agent", "start"]);

    step("While unlock waits for the OpenPGP passphrase, another command adds a host");
    let mut asked = 0;
    let mut cmd = a.command(&["agent", "unlock"]);
    cmd.current_dir(&a.home);
    let (code, shown) = terminal_with(
        cmd,
        &[("Passphrase for OpenPGP key work", Type(PHRASE))],
        &mut |_| {
            asked += 1;
            if asked == 1 {
                // The agent is still locked: this save's refresh does nothing.
                let shown = a.ok(&[
                    "host",
                    "add",
                    "two",
                    "--hostname",
                    "two.example",
                    "--new-key",
                    "ed25519",
                ]);
                assert!(shown.contains("Host two added"), "{shown}");
            }
        },
    );
    println!("A $ kw agent unlock  (exit {code})");
    for line in shown.lines().filter(|l| !l.trim().is_empty()) {
        println!("    {line}");
    }
    assert_eq!(code, 0, "{shown}");
    shows(
        &shown,
        &[
            "The vault changed while unlocking; reading it again.",
            "agent unlocked (2 identities)",
        ],
    );
    assert_eq!(asked, 1, "the unchanged OpenPGP key is not asked for again");
    // The agent has the vault as it is now, with the host added meanwhile.
    assert_eq!(a.agent()["identities"], 2);
    assert!(a.managed().contains("Host two"), "{}", a.managed());
    assert_eq!(a.signing_keys().len(), 1, "{}", a.agent());
    println!(
        "A agent: SSH {:?}, OpenPGP {:?}",
        a.agent_keys(),
        a.signing_keys()
    );
}

#[test]
fn an_unlock_that_raced_a_save_locks_the_agent_and_reads_the_vault_again() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        sync::Mutex,
    };
    let world = World::new();
    let a = world.machine("a");
    // A classic key (age deprecates them for new keys): such vaults keep
    // working.
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let key = a.home.join("age.txt");
    {
        use age::secrecy::ExposeSecret;
        fs::write(&key, identity.to_string().expose_secret()).unwrap();
    }
    a.ok(&["vault", "init", "--age-key-file", text(&key)]);
    a.ok(&[
        "host",
        "add",
        "one",
        "--hostname",
        "one.example",
        "--new-key",
        "ed25519",
    ]);

    step("A stand-in agent lets a save land while the unlock snapshot is on its way");
    fs::create_dir_all(&a.runtime).unwrap();
    fs::set_permissions(&a.runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(a.runtime.join("control.sock")).unwrap();
    // Every request the agent got: its op and its payload.
    type Requests = Mutex<Vec<(u8, Vec<u8>)>>;
    let seen = Requests::default();
    let frame = |s: &mut UnixStream| -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        s.read_exact(&mut len).ok()?;
        let mut data = vec![0; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut data).ok()?;
        Some(data)
    };
    let reply = |s: &mut UnixStream, text: &str| {
        let mut data = vec![6u8]; // SUCCESS
        data.extend(text.as_bytes());
        let _ = s.write_all(&(data.len() as u32).to_be_bytes());
        let _ = s.write_all(&data);
    };
    let save = {
        let mut cmd = a.command(&[
            "host",
            "add",
            "two",
            "--hostname",
            "two.example",
            "--new-key",
            "ed25519",
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        Mutex::new(Some(cmd))
    };
    listener.set_nonblocking(true).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                stream.set_nonblocking(false).unwrap();
                let (seen, save) = (&seen, &save);
                scope.spawn(move || {
                    let Some(request) = frame(&mut stream) else {
                        return; // kw checking that an agent runs
                    };
                    let op = request[0];
                    seen.lock().unwrap().push((op, request.clone()));
                    match op {
                        1 => reply(&mut stream, "agent running (locked); auto-lock: restart"),
                        3 => {
                            // The first unlock: a change is saved before the
                            // agent answers. Its refresh finds the agent locked.
                            if let Some(mut cmd) = save.lock().unwrap().take() {
                                let out = cmd.output().unwrap();
                                assert!(out.status.success(), "{}", out_text(&out));
                            }
                            reply(&mut stream, "agent unlocked (1 identities)");
                        }
                        4 => reply(&mut stream, "agent locked"),
                        2 => {
                            reply(&mut stream, "agent stopped");
                        }
                        _ => reply(&mut stream, ""),
                    }
                });
            }
        });
        let out = a.command(&["agent", "unlock"]).output().unwrap();
        println!("A $ kw agent unlock  (exit {:?})", out.status.code());
        for line in out_text(&out).lines() {
            println!("    {line}");
        }
        assert!(out.status.success(), "{}", out_text(&out));
        shows(
            &out_text(&out),
            &["The vault changed while unlocking; reading it again."],
        );
        let _ = a.command(&["agent", "stop"]).output();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    let seen = seen.lock().unwrap();
    let ops: Vec<u8> = seen
        .iter()
        .map(|(op, _)| *op)
        .filter(|op| *op != 1)
        .collect();
    // UNLOCK, then LOCK (never leave the older snapshot), UNLOCK again, STOP.
    assert_eq!(ops, [3, 4, 3, 2], "{ops:?}");
    let unlocks: Vec<String> = seen
        .iter()
        .filter(|(op, _)| *op == 3)
        .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
        .collect();
    assert!(!unlocks[0].contains("Host two") && unlocks[1].contains("Host two"));
    println!("The agent got: unlock (without host two), lock, unlock (with host two)");
    // The OpenPGP certificate cache is the final vault's, never the first
    // attempt's.
    let cache: Value = serde_json::from_slice(
        &fs::read(a.home.join(".config/keyward/openpgp-certs.json")).unwrap(),
    )
    .unwrap();
    let digest: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(a.vault_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert_eq!(cache["digest"], digest.as_str());
}
