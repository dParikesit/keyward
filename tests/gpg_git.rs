#![cfg(unix)]
//! OpenPGP keys made by kw, git signing through kw (GPG and SSH) and
//! `kw git setup | status | reset`, each driven in a pseudo-terminal and by
//! flags alone, in throwaway homes: HOME, the git config, the vault, the
//! agent and GnuPG all live in a temporary directory, and `gh` and `ssh` are
//! stubs, so neither the real home nor a GitHub account is touched.
//!
//! Needs git, OpenSSH (ssh-agent, ssh-keygen), age and a real fnox binary,
//! 1.52.0 or newer (the vault key is post-quantum):
//! set KEYWARD_TEST_FNOX when fnox on PATH is a shim that needs the real HOME.
//! GnuPG is optional (the interoperability check is skipped without it).
//! With KEYWARD_TRANSCRIPTS=DIR, each terminal session is saved there.

use age::secrecy::ExposeSecret;
use serde_json::Value;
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

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn fnox() -> String {
    std::env::var("KEYWARD_TEST_FNOX")
        .or_else(|_| std::env::var("KEYWARD_FNOX_BIN"))
        .unwrap_or_else(|_| "fnox".into())
}

const GH_STUB: &str = r#"#!/bin/sh
# A stand-in for the GitHub CLI: logs its arguments, answers reads from files.
echo "$*" >> "$KW_TEST_STUBS/gh.log"
case "$1" in
  --version) echo "gh version 0.0.0 (keyward test stub)" ;;
  api)
    case "$*" in
      *user/gpg_keys*) cat "$KW_TEST_STUBS/gpg_keys.json" 2>/dev/null || echo "[]" ;;
      *user/ssh_signing_keys*) cat "$KW_TEST_STUBS/ssh_signing_keys.json" 2>/dev/null || echo "[]" ;;
      *user/keys*) cat "$KW_TEST_STUBS/keys.json" 2>/dev/null || echo "[]" ;;
    esac ;;
  gpg-key|ssh-key) cat "$3" >> "$KW_TEST_STUBS/uploaded" ;;
esac
"#;

const SSH_STUB: &str = r#"#!/bin/sh
# A stand-in for ssh -T git@github.com.
echo "$*" >> "$KW_TEST_STUBS/ssh.log"
echo "Hi fixture! You've successfully authenticated, but GitHub does not provide shell access." >&2
exit 1
"#;

struct Env {
    dir: tempfile::TempDir,
    gnupg: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-git")
            .tempdir_in("/tmp")
            .unwrap();
        let gnupg = tempfile::Builder::new()
            .prefix("kw-gpg")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(gnupg.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let env = Self { dir, gnupg };
        for sub in ["home", "stubs", "bin"] {
            fs::create_dir(env.path(sub)).unwrap();
        }
        for (name, script) in [("gh", GH_STUB), ("ssh", SSH_STUB)] {
            let path = env.path("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn home(&self) -> PathBuf {
        self.path("home")
    }

    fn vault_dir(&self) -> PathBuf {
        self.path("vault")
    }

    fn config(&self) -> PathBuf {
        self.home().join(".config/keyward")
    }

    /// The environment of every program a test runs: nothing from the real
    /// home, git config, agent or GnuPG.
    fn isolate(&self, cmd: &mut Command) {
        let kw_dir = Path::new(env!("CARGO_BIN_EXE_kw")).parent().unwrap();
        let path = format!(
            "{}:{}:{}",
            self.path("bin").display(),
            kw_dir.display(),
            std::env::var("PATH").unwrap()
        );
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", self.home())
            .env(
                "USER",
                std::env::var("USER").unwrap_or_else(|_| "fixture".into()),
            )
            .env("XDG_CONFIG_HOME", self.home().join(".config"))
            .env("XDG_DATA_HOME", self.home().join(".local/share"))
            .env("KEYWARD_REPO", self.vault_dir())
            .env("KEYWARD_RUNTIME_DIR", self.path("run"))
            .env("KEYWARD_FNOX_BIN", fnox())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home().join(".gitconfig"))
            .env("GIT_CEILING_DIRECTORIES", self.dir.path())
            .env("GNUPGHOME", self.gnupg.path())
            .env("KW_TEST_STUBS", self.path("stubs"))
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .current_dir(self.home());
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        self.isolate(&mut cmd);
        cmd.args(args);
        cmd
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
        stdout(&out)
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let text = self.ok(&args);
        assert_eq!(text.lines().count(), 1, "one JSON document: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
    }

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

    /// Runs kw with `input` on stdin.
    fn piped(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn git_cmd(&self, dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        self.isolate(&mut cmd);
        cmd.current_dir(dir).args(args);
        cmd
    }

    fn git(&self, dir: &Path, args: &[&str]) -> Output {
        self.git_cmd(dir, args).output().unwrap()
    }

    fn git_ok(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.git(dir, args);
        assert!(
            out.status.success(),
            "git {args:?} failed: {}{}",
            stdout(&out),
            stderr(&out)
        );
        stdout(&out) + &stderr(&out)
    }

    /// A vault with an age identity, and a git identity.
    fn vault(&self) {
        let identity = age::pq::Identity::generate();
        let file = self.path("age.txt");
        fs::write(&file, identity.to_string().expose_secret()).unwrap();
        self.ok(&["settings", "set", "age-key-file", text(&file)]);
        let recipient = identity.to_public().to_string();
        self.ok(&["vault", "init", "--recipient", &recipient]);
        let home = self.home();
        self.git_ok(&home, &["config", "--global", "user.name", "Ada Lovelace"]);
        self.git_ok(
            &home,
            &["config", "--global", "user.email", "ada@example.invalid"],
        );
    }

    fn start(&self) -> Running<'_> {
        self.ok(&["agent", "start"]);
        Running(self)
    }

    fn repo(&self, name: &str) -> PathBuf {
        let dir = self.home().join(name);
        fs::create_dir(&dir).unwrap();
        self.git_ok(&dir, &["init", "-q", "-b", "main"]);
        dir
    }

    /// The signer of a signature over `data`, as `kw --verify` reports it.
    fn verified_by(&self, signature: &[u8], data: &[u8]) -> (i32, String) {
        let sig = self.path("check.sig");
        fs::write(&sig, signature).unwrap();
        let out = self.piped(&["--status-fd=1", "--verify", text(&sig), "-"], data);
        fs::remove_file(sig).unwrap();
        (code(&out), stdout(&out))
    }

    fn stub_log(&self, name: &str) -> String {
        fs::read_to_string(self.path("stubs").join(name)).unwrap_or_default()
    }
}

struct Running<'a>(&'a Env);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["agent", "stop"]);
    }
}

/// Runs `cmd` on a new pseudo-terminal, answering each prompt in `script`
/// once it appears. Returns the exit code and everything the terminal showed.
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
    drop(cmd);
    let mut shown = Vec::new();
    let mut answered = 0;
    let mut pending = script.iter();
    let mut next = pending.next();
    let deadline = Instant::now() + Duration::from_secs(90);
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
            break;
        }
        shown.extend_from_slice(&buf[..n as usize]);
        if let Some((prompt, answer)) = next
            && String::from_utf8_lossy(&shown[answered..]).contains(prompt)
        {
            // A hidden prompt turns echo off just after showing itself.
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
    assert!(next.is_none(), "never prompted for {next:?}:\n{shown}");
    if let Some(dir) = std::env::var_os("KEYWARD_TRANSCRIPTS")
        .or_else(|| std::env::var_os("KEYWARD_TEST_TRANSCRIPTS"))
    {
        fs::create_dir_all(&dir).unwrap();
        fs::write(Path::new(&dir).join(format!("{name}.txt")), &shown).unwrap();
    }
    (status.code().unwrap_or(-1), shown)
}

fn kw_in_terminal(env: &Env, name: &str, args: &[&str], script: &[(&str, &str)]) -> (i32, String) {
    terminal(name, env.command(args), script)
}

/// The fingerprint after `VALIDSIG` (the signing key) and the primary key.
fn validsig(status: &str) -> (String, String) {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
        .unwrap_or_else(|| panic!("no VALIDSIG in {status}"));
    let fields: Vec<_> = line.split(' ').collect();
    (fields[0].to_owned(), fields[9].to_owned())
}

fn subkeys(key: &Value) -> Vec<Value> {
    key["subkeys"].as_array().unwrap().clone()
}

fn star(key: &Value) -> String {
    subkeys(key)
        .into_iter()
        .find(|s| s["star"] == true)
        .map(|s| s["fingerprint"].as_str().unwrap().to_owned())
        .expect("a subkey marked ★")
}

#[test]
fn gpg_new_in_a_terminal_asks_for_each_value_and_offers_the_next_steps() {
    let env = Env::new();
    env.vault();
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-new",
        &["gpg", "new"],
        &[
            ("Name [Ada Lovelace]: ", ""),
            ("Email [ada@example.invalid]: ", ""),
            ("Label [ada]: ", "work"),
            ("Expires (1y, 2y, 5y or never) [2y]: ", "5y"),
            ("Number [1-2]: ", "2"),
            ("New passphrase for the OpenPGP key: ", "extra phrase"),
            ("Repeat the passphrase: ", "extra phrase"),
            ("Number [1-3]: ", "2"),
            ("Number [1-2]: ", "2"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for expected in [
        "Extra passphrase:",
        "None (the vault and agent protect it)",
        "Created OpenPGP key work",
        "(certifies only)",
        "★ Signing:",
        "Next step:",
        "Set up git signing (kw git setup)",
        "Add the public key to GitHub (gh gpg-key add)",
        "Added GPG key work to GitHub.",
    ] {
        assert!(shown.contains(expected), "{expected:?} in {shown}");
    }
    assert!(!shown.contains("extra phrase"), "the passphrase was echoed");
    assert!(env.stub_log("gh.log").contains("gpg-key add"));
    assert!(
        env.stub_log("uploaded")
            .contains("BEGIN PGP PUBLIC KEY BLOCK")
    );
    let key = env.json(&["gpg", "show", "work"]);
    assert_eq!(key["storage"], "vault");
    assert_eq!(
        key["user_ids"],
        serde_json::json!(["Ada Lovelace <ada@example.invalid>"])
    );
    assert_eq!(key["revocation_certificate"], true);
    assert_eq!(key["signing_key"].as_str().unwrap(), star(&key));
    let expires = key["expires"].as_str().unwrap();
    assert!(
        expires.starts_with("2031-") || expires.starts_with("2032-"),
        "{expires}"
    );
    // The extra passphrase protects the key: an unlock without a terminal
    // skips it, one in a terminal asks for it.
    let _agent = env.start();
    let out = env.run(&["agent", "unlock"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("OpenPGP key work: it has a passphrase"),
        "{}",
        stderr(&out)
    );
    let agent = env.json(&["agent", "status"]);
    assert_eq!(agent["signers"], serde_json::json!([]));
    assert_eq!(agent["not_loaded"][0]["label"], "work");
    let (status, shown) = kw_in_terminal(
        &env,
        "agent-unlock-gpg-passphrase",
        &["agent", "unlock"],
        &[
            (
                "Passphrase for OpenPGP key work (Enter skips it): ",
                "wrong",
            ),
            (
                "Passphrase for OpenPGP key work (Enter skips it): ",
                "extra phrase",
            ),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("That passphrase did not unlock the OpenPGP signing key"),
        "{shown}"
    );
    let agent = env.json(&["agent", "status"]);
    assert_eq!(agent["signers"][0]["label"], "work");
    assert_eq!(agent["signers"][0]["signing_key"], key["signing_key"]);
}

#[test]
fn gpg_new_with_flags_only() {
    let env = Env::new();
    env.vault();
    env.fails(&["gpg", "new", "--no-input"], 2, "<LABEL>");
    env.fails(&["gpg", "new", "rel", "--no-input"], 2, "--name <NAME>");
    env.fails(&["gpg", "new", "rel", "--name", "R"], 2, "--email <EMAIL>");
    env.fails(
        &[
            "gpg",
            "new",
            "rel",
            "--name",
            "R",
            "--email",
            "not-an-email",
        ],
        2,
        "invalid email address",
    );
    env.fails(
        &[
            "gpg",
            "new",
            "rel",
            "--name",
            "R <x>",
            "--email",
            "r@example.invalid",
        ],
        2,
        "invalid name",
    );
    let before = env.json(&["gpg", "list"]);
    assert_eq!(before["keys"], serde_json::json!([]));
    let key = env.json(&[
        "gpg",
        "new",
        "rel",
        "--name",
        "Release Bot",
        "--email",
        "release@example.invalid",
        "--expire",
        "1y",
        "--no-input",
    ]);
    assert_eq!(key["label"], "rel");
    assert_eq!(key["storage"], "vault");
    assert_eq!(key["signing_capable"], true);
    assert_eq!(key["revocation_certificate"], true);
    let subs = subkeys(&key);
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["star"], true);
    assert_eq!(subs[0]["signing"], true);
    assert_ne!(
        subs[0]["fingerprint"], key["fingerprint"],
        "the primary only certifies"
    );
    env.fails(
        &[
            "gpg",
            "new",
            "rel",
            "--name",
            "A",
            "--email",
            "a@example.invalid",
        ],
        2,
        "already exists",
    );
    // RSA (--type and --bits, as for SSH keys), with an extra passphrase
    // from stdin. --bits needs RSA, and a size the OpenPGP keys kw makes
    // can have; both are refused before anything is asked.
    let named = |label: &'static str, extra: &[&'static str]| -> Vec<&'static str> {
        let mut args = vec![
            "gpg",
            "new",
            label,
            "--name",
            "Rsa",
            "--email",
            "rsa@example.invalid",
        ];
        args.extend(extra);
        args
    };
    env.fails(
        &named("e", &["--bits", "4096"]),
        2,
        "--bits applies only to RSA keys",
    );
    env.fails(
        &named("r", &["--type", "rsa", "--bits", "1024"]),
        2,
        "OpenPGP RSA keys need --bits 2048, 3072 or 4096",
    );
    let out = env.piped(
        &named(
            "rsa",
            &[
                "--type",
                "rsa",
                "--expire",
                "never",
                "--passphrase",
                "--passphrase-stdin",
                "--json",
            ],
        ),
        b"stdin phrase\n",
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let rsa: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rsa["expires"], Value::Null);
    // 4096 bits unless --bits says otherwise, also for a new subkey.
    let sizes = || -> Vec<usize> {
        use sequoia_openpgp::parse::Parse;
        let cert =
            sequoia_openpgp::Cert::from_bytes(env.ok(&["gpg", "pub", "rsa"]).as_bytes()).unwrap();
        // The primary key, then the subkeys by size.
        let mut sizes: Vec<usize> = cert
            .keys()
            .subkeys()
            .map(|ka| ka.key().mpis().bits().unwrap())
            .collect();
        sizes.sort_unstable();
        sizes.insert(0, cert.primary_key().key().mpis().bits().unwrap());
        sizes
    };
    assert_eq!(sizes(), [4096, 4096]);
    let out = env.piped(
        &[
            "gpg",
            "subkey",
            "new",
            "rsa",
            "--type",
            "rsa",
            "--bits",
            "3072",
            "--passphrase-stdin",
        ],
        b"stdin phrase\n",
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(sizes(), [4096, 3072, 4096]);
    // The least size, and the same refusals before anything else (here no
    // label is given, which would be asked for in a terminal).
    let out = env.piped(
        &[
            "gpg",
            "subkey",
            "new",
            "rsa",
            "--type",
            "rsa",
            "--bits",
            "2048",
            "--no-use",
            "--passphrase-stdin",
        ],
        b"stdin phrase\n",
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(sizes(), [4096, 2048, 3072, 4096]);
    env.fails(
        &["gpg", "subkey", "new", "--type", "rsa", "--bits", "1000"],
        2,
        "OpenPGP RSA keys need --bits 2048, 3072 or 4096",
    );
    env.fails(
        &["gpg", "subkey", "new", "--bits", "2048"],
        2,
        "--bits applies only to RSA keys",
    );
    // --passphrase without a source has nothing to read without a terminal.
    env.fails(
        &[
            "gpg",
            "new",
            "p",
            "--name",
            "P",
            "--email",
            "p@example.invalid",
            "--passphrase",
        ],
        2,
        "--passphrase-stdin or --passphrase-fd",
    );
    let public = env.ok(&["gpg", "pub", "rsa"]);
    assert!(public.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    // The agent gets new keys at once (an unlocked agent), protected ones
    // only from an unlock in a terminal.
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    env.json(&[
        "gpg",
        "new",
        "late",
        "--name",
        "Late",
        "--email",
        "late@example.invalid",
    ]);
    let agent = env.json(&["agent", "status"]);
    let loaded: Vec<_> = agent["signers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["label"].as_str().unwrap())
        .collect();
    assert_eq!(loaded, ["late", "rel"]);
    assert_eq!(agent["not_loaded"][0]["label"], "rsa");
}

#[test]
fn subkeys_the_star_the_default_key_and_revocation() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let key = env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    let first = star(&key);
    // A new subkey becomes ★ and signs at once, without another unlock.
    let added = env.json(&["gpg", "subkey", "new", "work"]);
    let second = star(&added);
    assert_ne!(first, second);
    assert_eq!(added["signing_key"].as_str().unwrap(), second);
    let data = b"payload";
    let sign = |spec: &str| env.piped(&["--status-fd=2", "-bsau", spec], data);
    let out = sign("work");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("[GNUPG:] SIG_CREATED D "));
    assert_eq!(validsig(&env.verified_by(&out.stdout, data).1).0, second);
    // --no-use keeps ★; subkey use moves it.
    let third = env.json(&["gpg", "subkey", "new", "work", "--no-use", "--expire", "1y"]);
    assert_eq!(star(&third), second);
    let listed = env.json(&["gpg", "subkey", "list", "work"]);
    assert_eq!(subkeys(&listed).len(), 3);
    let moved = env.json(&["gpg", "subkey", "use", "work", &first]);
    assert_eq!(star(&moved), first);
    let out = sign("work");
    assert_eq!(validsig(&env.verified_by(&out.stdout, data).1).0, first);
    env.fails(
        &["gpg", "subkey", "use", "work", "0123456789ABCDEF"],
        5,
        "has no subkey",
    );
    // Revoking the ★ subkey: the newest current one signs.
    env.fails(
        &["gpg", "subkey", "revoke", "work", &first],
        2,
        "pass --yes",
    );
    let revoked = env.json(&["gpg", "subkey", "revoke", "work", &first, "--yes"]);
    let subs = subkeys(&revoked);
    let old = subs
        .iter()
        .find(|s| s["fingerprint"] == first.as_str())
        .unwrap();
    assert_eq!(old["revoked"], true);
    assert!(subs.iter().all(|s| s["star"] == false));
    let out = sign("work");
    let (_, status) = env.verified_by(&out.stdout, data);
    assert_ne!(validsig(&status).0, first);
    let exact = format!("{first}!");
    let refused = sign(&exact);
    assert_eq!(code(&refused), 5, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("cannot sign now"));
    // The default key, for programs that name none.
    env.json(&[
        "gpg",
        "new",
        "other",
        "--name",
        "O",
        "--email",
        "o@example.invalid",
    ]);
    let ambiguous = env.piped(&["--status-fd=2", "-bsa"], data);
    assert_eq!(code(&ambiguous), 2, "{}", stderr(&ambiguous));
    let shown = env.json(&["gpg", "use", "other"]);
    assert_eq!(shown["default"], "other");
    assert!(
        env.ok(&["settings"])
            .contains("default-gpg-key = \"other\"")
    );
    let out = env.piped(&["--status-fd=2", "-bsa"], data);
    assert!(out.status.success(), "{}", stderr(&out));
    let other = env.json(&["gpg", "show", "other"]);
    assert_eq!(
        validsig(&env.verified_by(&out.stdout, data).1).1,
        other["fingerprint"].as_str().unwrap()
    );
    let list = env.json(&["gpg", "list"]);
    assert_eq!(list["keys"][0]["label"], "other");
    assert_eq!(list["keys"][0]["default"], true);
    assert_eq!(list["keys"][1]["default"], false);
    assert_eq!(env.json(&["gpg", "use", "--clear"])["default"], Value::Null);
    // Revoking the whole key prints the updated certificate.
    env.fails(&["gpg", "revoke", "work"], 2, "pass --yes");
    let revoked = env.run(&["gpg", "revoke", "work", "--yes"]);
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    assert!(stdout(&revoked).starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let shown = env.json(&["gpg", "show", "work"]);
    assert_eq!(shown["problem"], "revoked certificate");
    assert_eq!(shown["signing_key"], Value::Null);
    let refused = sign("work");
    assert_ne!(code(&refused), 0);
    assert!(
        stderr(&refused).contains("no current signing key"),
        "{}",
        stderr(&refused)
    );
    // A public certificate cannot get subkeys.
    let public = env.path("other.asc");
    fs::write(&public, env.ok(&["gpg", "pub", "other"])).unwrap();
    env.ok(&["gpg", "rm", "other", "--yes"]);
    env.ok(&["gpg", "import", "vendor", text(&public)]);
    env.fails(
        &["gpg", "subkey", "new", "vendor"],
        2,
        "a public certificate",
    );
}

#[test]
fn subkeys_and_revocation_in_a_terminal() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    let first = star(&env.json(&["gpg", "show", "work"]));
    env.json(&["gpg", "subkey", "new", "work", "--no-use"]);
    // Choose the subkey that becomes ★ from a numbered list.
    let listed = env.json(&["gpg", "subkey", "list", "work"]);
    let other = subkeys(&listed)
        .into_iter()
        .map(|s| s["fingerprint"].as_str().unwrap().to_owned())
        .find(|fp| *fp != first)
        .unwrap();
    // The answer may be the listed fingerprint instead of its number.
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-subkey-use",
        &["gpg", "subkey", "use", "work"],
        &[("Number [1-2]: ", &other)],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Subkey:") && shown.contains("★ is now"),
        "{shown}"
    );
    assert_eq!(star(&env.json(&["gpg", "show", "work"])), other);
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-subkey-revoke",
        &["gpg", "subkey", "revoke", "work"],
        &[("Number [1-2]: ", "1"), ("[y/N] ", "y")],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Revoked subkey") && shown.contains("revoked;"),
        "{shown}"
    );
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-revoke-declined",
        &["gpg", "revoke", "work"],
        &[("for good; this cannot be undone? [y/N] ", "n")],
    );
    assert_eq!(status, 1, "{shown}");
    assert!(shown.contains("cancelled"), "{shown}");
    assert_eq!(env.json(&["gpg", "show", "work"])["problem"], Value::Null);
    let (status, shown) =
        kw_in_terminal(&env, "gpg-use", &["gpg", "use"], &[("Number [1-1]: ", "1")]);
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("now signs when a program names no key"),
        "{shown}"
    );
}

#[test]
fn key_choice_follows_the_rules() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let new = |label: &str, name: &str, email: &str| {
        env.json(&["gpg", "new", label, "--name", name, "--email", email])
    };
    let old = new("old", "Ada", "ada@example.invalid");
    let fresh = new("fresh", "Ada Again", "ada@example.invalid");
    new("solo", "Solo", "solo@example.invalid");
    env.json(&["gpg", "subkey", "new", "solo", "--no-use"]);
    let solo = env.json(&["gpg", "show", "solo"]);
    let data = b"choose me";
    let signer = |spec: Option<&str>| -> Result<(String, String), (i32, String)> {
        let mut args = vec!["--status-fd=2", "--detach-sign", "--armor"];
        if let Some(spec) = spec {
            args.extend(["--local-user", spec]);
        }
        let out = env.piped(&args, data);
        if !out.status.success() {
            return Err((code(&out), stderr(&out)));
        }
        let (status, text) = env.verified_by(&out.stdout, data);
        assert_eq!(status, 0, "{text}");
        Ok(validsig(&text))
    };
    let primary = |key: &Value| key["fingerprint"].as_str().unwrap().to_owned();
    // 1. The key the program names: label, fingerprint, long key ID, email.
    assert_eq!(signer(Some("old")).unwrap(), (star(&old), primary(&old)));
    assert_eq!(signer(Some(&primary(&fresh))).unwrap().1, primary(&fresh));
    assert_eq!(
        signer(Some(&primary(&solo)[24..])).unwrap().1,
        primary(&solo)
    );
    assert_eq!(
        signer(Some("solo@example.invalid")).unwrap().1,
        primary(&solo)
    );
    assert_eq!(
        signer(Some("Solo <solo@example.invalid>")).unwrap().1,
        primary(&solo)
    );
    // A subkey fingerprint selects its key; with '!' exactly that subkey.
    let other = subkeys(&solo)
        .into_iter()
        .map(|s| s["fingerprint"].as_str().unwrap().to_owned())
        .find(|fp| *fp != star(&solo))
        .unwrap();
    assert_eq!(signer(Some(&other)).unwrap().0, star(&solo));
    assert_eq!(signer(Some(&format!("{other}!"))).unwrap().0, other);
    // 4. More than one match: refused, with the candidates.
    let (code, err) = signer(Some("ada@example.invalid")).unwrap_err();
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("more than one") && err.contains("old") && err.contains("fresh"),
        "{err}"
    );
    let (code, err) = signer(None).unwrap_err();
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("kw gpg use"), "{err}");
    // 2. No name: this machine's default.
    env.ok(&["gpg", "use", "fresh"]);
    assert_eq!(signer(None).unwrap().1, primary(&fresh));
    let (code, err) = signer(Some("nobody@example.invalid")).unwrap_err();
    assert_eq!(code, 5, "{err}");
    // kw gpg sign follows the same rules.
    let file = env.path("file");
    fs::write(&file, data).unwrap();
    let made = env.json(&[
        "gpg",
        "sign",
        "--key",
        "solo@example.invalid",
        "--armor",
        text(&file),
    ]);
    assert_eq!(made["label"], "solo");
    assert_eq!(made["primary"], primary(&solo).as_str());
    fs::remove_file(env.path("file.asc")).unwrap();
    let made = env.json(&["gpg", "sign", text(&file)]);
    assert_eq!(made["label"], "fresh", "the default key");
}

#[test]
fn git_signs_and_verifies_through_kw_with_gpg_and_ssh() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada Lovelace",
        "--email",
        "ada@example.invalid",
    ]);
    let key = env.json(&["gpg", "show", "work"]);
    // OpenPGP, for all repositories.
    let setup = env.json(&[
        "git",
        "setup",
        "--global",
        "--sign",
        "gpg:work",
        "--sign-tags",
        "--yes",
    ]);
    assert_eq!(setup["test_signature"]["ok"], true, "{setup}");
    assert_eq!(setup["email_matches"], true);
    let repo = env.repo("project");
    fs::write(repo.join("a.txt"), "a\n").unwrap();
    env.git_ok(&repo, &["add", "a.txt"]);
    env.git_ok(&repo, &["commit", "-S", "-q", "-m", "signed with OpenPGP"]);
    let verified = env.git_ok(&repo, &["verify-commit", "HEAD"]);
    assert!(
        verified.contains("Good signature from \"Ada Lovelace <ada@example.invalid>\""),
        "{verified}"
    );
    let log = env.git_ok(&repo, &["log", "--show-signature", "-1"]);
    assert!(log.contains("Good signature"), "{log}");
    let format = env.git_ok(&repo, &["log", "-1", "--format=%G?|%GF|%GP|%GT"]);
    assert_eq!(
        format.trim(),
        format!(
            "G|{}|{}|ultimate",
            key["signing_key"].as_str().unwrap(),
            key["fingerprint"].as_str().unwrap()
        )
    );
    env.git_ok(&repo, &["tag", "-s", "v1", "-m", "signed tag"]);
    assert!(
        env.git_ok(&repo, &["tag", "-v", "v1"])
            .contains("Good signature")
    );
    // Moving ★ needs no git change.
    let moved = env.json(&["gpg", "subkey", "new", "work"]);
    fs::write(repo.join("b.txt"), "b\n").unwrap();
    env.git_ok(&repo, &["add", "b.txt"]);
    env.git_ok(&repo, &["commit", "-q", "-m", "signed by the new ★ subkey"]);
    let format = env.git_ok(&repo, &["log", "-1", "--format=%G?|%GF"]);
    assert_eq!(format.trim(), format!("G|{}", star(&moved)));
    // Stock GnuPG verifies the same commit with the published certificate.
    let gnupg = Command::new("gpg")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if gnupg {
        let public = env.ok(&["gpg", "pub", "work"]);
        let mut import = Command::new("gpg");
        env.isolate(&mut import);
        let mut child = import
            .args(["--batch", "--import"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(public.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        let out = env.git(&repo, &["-c", "gpg.program=gpg", "verify-commit", "HEAD"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stderr(&out).contains("Good signature"), "{}", stderr(&out));
        let mut kill = Command::new("gpgconf");
        env.isolate(&mut kill);
        let _ = kill.args(["--kill", "all"]).status();
    } else {
        eprintln!("skipping the GnuPG check: gpg is not installed");
    }
    // SSH, for one repository.
    let ssh_repo = env.repo("ssh-project");
    let private = env.path("ssh-signing");
    let keygen = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "",
            "-f",
            text(&private),
        ])
        .status()
        .unwrap();
    assert!(keygen.success());
    env.ok(&["key", "import", "signing", text(&private)]);
    fs::remove_file(&private).unwrap();
    env.ok(&["agent", "unlock"]);
    let mut command = env.command(&[
        "git",
        "setup",
        "--repo",
        "--sign",
        "ssh:signing",
        "--sign-tags",
        "--yes",
        "--json",
    ]);
    command.current_dir(&ssh_repo);
    let out = command.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let setup: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(setup["scope"], "repository");
    assert_eq!(setup["sign"], "ssh");
    assert_eq!(setup["test_signature"]["ok"], true, "{setup}");
    let signers = fs::read_to_string(env.config().join("allowed_signers")).unwrap();
    assert!(
        signers.contains("ada@example.invalid namespaces=\"git\" ssh-ed25519 "),
        "{signers}"
    );
    fs::write(ssh_repo.join("c.txt"), "c\n").unwrap();
    env.git_ok(&ssh_repo, &["add", "c.txt"]);
    env.git_ok(&ssh_repo, &["commit", "-S", "-q", "-m", "signed with SSH"]);
    let verified = env.git_ok(&ssh_repo, &["verify-commit", "HEAD"]);
    assert!(
        verified.contains("Good \"git\" signature for ada@example.invalid"),
        "{verified}"
    );
    let log = env.git_ok(&ssh_repo, &["log", "--show-signature", "-1"]);
    assert!(log.contains("Good \"git\" signature"), "{log}");
    env.git_ok(&ssh_repo, &["tag", "-s", "s1", "-m", "ssh tag"]);
    assert!(
        env.git_ok(&ssh_repo, &["tag", "-v", "s1"])
            .contains("Good \"git\" signature")
    );
    assert_eq!(
        env.git_ok(&ssh_repo, &["log", "-1", "--format=%G?"]).trim(),
        "G"
    );
    // The other repository still signs with OpenPGP.
    assert_eq!(
        env.git_ok(&repo, &["log", "-1", "--format=%G?"]).trim(),
        "G"
    );
}

#[test]
fn a_locked_or_stopped_agent_fails_git_cleanly_without_prompting() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    let private = env.path("ssh-signing");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", text(&private)])
            .status()
            .unwrap()
            .success()
    );
    env.ok(&["key", "import", "signing", text(&private)]);
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    env.json(&["git", "setup", "--global", "--sign", "gpg:work", "--yes"]);
    let repo = env.repo("project");
    let ssh_repo = env.repo("ssh-project");
    let mut command = env.command(&["git", "setup", "--repo", "--sign", "ssh:signing", "--yes"]);
    command.current_dir(&ssh_repo);
    assert!(command.status().unwrap().success());
    let commit = |dir: &Path| {
        fs::write(dir.join("f"), format!("{:?}", Instant::now())).unwrap();
        env.git_ok(dir, &["add", "f"]);
        env.git(dir, &["commit", "-q", "-m", "try"])
    };
    assert!(commit(&repo).status.success());
    assert!(commit(&ssh_repo).status.success());
    env.ok(&["agent", "lock"]);
    for dir in [&repo, &ssh_repo] {
        let out = commit(dir);
        assert_ne!(code(&out), 0);
        assert!(
            stderr(&out).contains("keyward agent is locked; run kw agent unlock"),
            "{}",
            stderr(&out)
        );
    }
    // In a terminal too: git runs kw without one, and kw never asks.
    let mut git = env.git_cmd(
        &repo,
        &["commit", "-q", "--allow-empty", "-m", "in a terminal"],
    );
    git.env("TERM", "dumb");
    let (status, shown) = terminal("git-commit-locked", git, &[]);
    assert_ne!(status, 0, "{shown}");
    assert!(
        shown.contains("keyward agent is locked; run kw agent unlock"),
        "{shown}"
    );
    assert!(
        !shown.contains("[Y/n]") && !shown.to_lowercase().contains("passphrase"),
        "{shown}"
    );
    env.ok(&["agent", "stop"]);
    let out = commit(&repo);
    assert!(
        stderr(&out).contains("keyward agent is not running"),
        "{}",
        stderr(&out)
    );
    let out = env.piped(&["--status-fd=2", "-bsau", "work"], b"x");
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    // Verification needs no agent.
    let log = env.git_ok(&repo, &["log", "--show-signature", "-1"]);
    assert!(log.contains("Good signature"), "{log}");
}

#[test]
fn git_setup_status_and_reset_in_a_terminal() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada Lovelace",
        "--email",
        "ada@example.invalid",
    ]);
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let repo = env.repo("project");
    // An earlier signing key, which reset gives back.
    env.git_ok(&repo, &["config", "--local", "user.signingkey", "EARLIER"]);
    let mut setup = env.command(&["git", "setup"]);
    setup.current_dir(&repo);
    let (status, shown) = terminal(
        "git-setup",
        setup,
        &[
            ("Number [1-2]: ", "2"),
            ("Number [1-2]: ", "1"),
            ("Sign tags too? [Y/n] ", ""),
            ("Number [1-2]: ", "1"),
            ("Label for the new SSH key [github]: ", ""),
            ("Add the GPG key work to GitHub with gh? [Y/n] ", "y"),
            (
                "Add the SSH authentication key github to GitHub with gh? [Y/n] ",
                "y",
            ),
            ("Apply? [Y/n] ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for expected in [
        "Apply to:",
        "This repository only (",
        "Sign commits with:",
        "GPG key work (",
        "Don't sign",
        "Push/pull GitHub with:",
        "Create a new key",
        "Leave as is",
        "gpg.program = ",
        "user.signingkey = ",
        "commit.gpgsign = true",
        "tag.gpgsign = true",
        "vault: a new Ed25519 SSH key github for github.com",
        "is a user ID of work; GitHub can show Verified",
        "Added the GPG key work to GitHub.",
        "Added the SSH authentication key github to GitHub.",
        "The agent has SSH key github for github.com.",
        "Test signature: good",
        "ssh -T git@github.com: ok",
    ] {
        assert!(shown.contains(expected), "{expected:?} in {shown}");
    }
    let gh = env.stub_log("gh.log");
    assert!(
        gh.contains("gpg-key add") && gh.contains("--type authentication"),
        "{gh}"
    );
    assert!(env.stub_log("ssh.log").contains("git@github.com"));
    let key = env.json(&["key", "show", "github"]);
    assert_eq!(key["hosts"], serde_json::json!(["github.com"]));
    let local = env.git_ok(&repo, &["config", "--local", "--list"]);
    assert!(
        local.contains("gpg.format=openpgp") && local.contains("commit.gpgsign=true"),
        "{local}"
    );
    assert!(
        !env.home().join(".gitconfig").exists()
            || !fs::read_to_string(env.home().join(".gitconfig"))
                .unwrap()
                .contains("gpgsign")
    );
    // Status: signing in this repository, the GitHub key, what GitHub has.
    fs::write(
        env.path("stubs/gpg_keys.json"),
        format!(
            "[{{\"key_id\": \"{}\", \"subkeys\": []}}]",
            &env.json(&["gpg", "show", "work"])["fingerprint"]
                .as_str()
                .unwrap()[24..]
        ),
    )
    .unwrap();
    let mut status_cmd = env.command(&["git", "status", "--json"]);
    status_cmd.current_dir(&repo);
    let out = status_cmd.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut keys: Vec<_> = status.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["agent", "github", "global", "repository"]);
    let here = &status["repository"]["signing"];
    assert_eq!(here["method"], "gpg");
    assert_eq!(here["key"], "work");
    assert_eq!(here["keyward"], true);
    assert_eq!(here["managed"], true);
    assert_eq!(here["loaded"], true);
    assert_eq!(here["email_matches"], true);
    assert_eq!(here["on_github"], true);
    assert_eq!(status["global"]["method"], "none");
    assert_eq!(status["github"]["key"], "github");
    // The new key reached the unlocked agent with the vault change.
    assert_eq!(status["github"]["loaded"], true, "loaded without an unlock");
    let mut human = env.command(&["git", "status"]);
    human.current_dir(&repo);
    let (code, shown) = terminal("git-status", human, &[]);
    assert_eq!(code, 0, "{shown}");
    assert!(
        shown.contains("GPG key work") && shown.contains("GitHub:"),
        "{shown}"
    );
    // Reset: only what setup set, and the earlier value back.
    let mut reset = env.command(&["git", "reset"]);
    reset.current_dir(&repo);
    let (code, shown) = terminal(
        "git-reset",
        reset,
        &[("Number [1-2]: ", "2"), ("[y/N] ", "y")],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Restored user.signingkey"), "{shown}");
    assert_eq!(
        env.git_ok(&repo, &["config", "--local", "user.signingkey"])
            .trim(),
        "EARLIER"
    );
    let local = env.git_ok(&repo, &["config", "--local", "--list"]);
    assert!(
        !local.contains("gpg.program") && !local.contains("keyward."),
        "{local}"
    );
}

#[test]
fn git_setup_status_and_reset_with_flags_only() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada Lovelace",
        "--email",
        "ada@example.invalid",
    ]);
    env.fails(&["git", "setup", "--no-input"], 2, "--global or --repo");
    env.fails(&["git", "setup", "--global"], 2, "--sign <METHOD>");
    env.fails(
        &["git", "setup", "--global", "--sign", "bogus"],
        2,
        "gpg:LABEL, ssh:KEY or none",
    );
    env.fails(
        &["git", "setup", "--global", "--sign", "gpg:nope"],
        5,
        "no GPG key labelled nope",
    );
    env.fails(
        &["git", "setup", "--repo", "--sign", "none"],
        2,
        "inside a git repository",
    );
    let before = fs::read_to_string(env.home().join(".gitconfig")).unwrap();
    env.fails(
        &["git", "setup", "--global", "--sign", "gpg:work"],
        2,
        "pass --yes",
    );
    assert_eq!(
        fs::read_to_string(env.home().join(".gitconfig")).unwrap(),
        before
    );
    // The agent is locked: the settings apply, the test signature waits.
    let _agent = env.start();
    env.git_ok(
        &env.home(),
        &["config", "--global", "commit.gpgsign", "false"],
    );
    let setup = env.json(&[
        "git", "setup", "--global", "--sign", "gpg:work", "--upload", "--yes",
    ]);
    let mut keys: Vec<_> = setup.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "allowed_signers",
            "email_matches",
            "fingerprint",
            "github_check",
            "github_key",
            "key",
            "repository",
            "reset",
            "scope",
            "set",
            "sign",
            "test_signature",
            "uploaded",
        ]
    );
    assert_eq!(setup["scope"], "global");
    assert_eq!(setup["sign"], "gpg");
    assert_eq!(setup["uploaded"], serde_json::json!(["gpg"]));
    assert_eq!(setup["set"]["commit.gpgsign"], "true");
    assert!(
        setup["set"]["gpg.program"]
            .as_str()
            .unwrap()
            .ends_with("/kw")
    );
    assert_eq!(setup["test_signature"]["ok"], false);
    assert!(
        setup["test_signature"]["message"]
            .as_str()
            .unwrap()
            .contains("locked")
    );
    let status = env.json(&["git", "status"]);
    assert_eq!(status["global"]["loaded"], Value::Null);
    assert_eq!(status["global"]["on_github"], false, "the stub has no keys");
    env.ok(&["agent", "unlock"]);
    let status = env.json(&["git", "status"]);
    assert_eq!(status["global"]["loaded"], true);
    assert_eq!(status["repository"], Value::Null);
    // Switching to no signing undoes what the first setup set.
    let none = env.json(&["git", "setup", "--global", "--sign", "none", "--yes"]);
    assert_eq!(none["set"]["commit.gpgsign"], "false");
    let global = fs::read_to_string(env.home().join(".gitconfig")).unwrap();
    assert!(
        !global.contains("program =") && !global.contains("signingkey"),
        "{global}"
    );
    // Reset needs --yes, then restores commit.gpgsign = false as it was.
    env.fails(&["git", "reset", "--no-input"], 2, "--global or --repo");
    env.fails(&["git", "reset", "--global"], 2, "pass --yes");
    let reset = env.json(&["git", "reset", "--global", "--yes"]);
    assert_eq!(reset["restored"], serde_json::json!(["commit.gpgsign"]));
    assert_eq!(reset["removed"], serde_json::json!(["tag.gpgsign"]));
    let global = fs::read_to_string(env.home().join(".gitconfig")).unwrap();
    assert!(
        global.contains("gpgsign = false") && !global.contains("keyward"),
        "{global}"
    );
    env.fails(
        &["git", "reset", "--global", "--yes"],
        5,
        "made no settings",
    );
}

#[test]
fn git_signs_in_a_terminal_without_asking_anything() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada Lovelace",
        "--email",
        "ada@example.invalid",
    ]);
    env.json(&["git", "setup", "--global", "--sign", "gpg:work", "--yes"]);
    let repo = env.repo("project");
    let mut commit = env.git_cmd(
        &repo,
        &[
            "commit",
            "--allow-empty",
            "-S",
            "-m",
            "signed from a terminal",
        ],
    );
    commit.env("TERM", "dumb");
    let (status, shown) = terminal("git-commit-gpg", commit, &[]);
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("signed from a terminal"), "{shown}");
    let mut log = env.git_cmd(&repo, &["--no-pager", "log", "--show-signature", "-1"]);
    log.env("TERM", "dumb");
    let (status, shown) = terminal("git-log-show-signature", log, &[]);
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("kw: Good signature from \"Ada Lovelace <ada@example.invalid>\""),
        "{shown}"
    );
}

#[test]
fn kw_gpg_sign_in_a_terminal_asks_which_key_when_none_is_named() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    for label in ["alpha", "beta"] {
        env.json(&[
            "gpg",
            "new",
            label,
            "--name",
            "Ada",
            "--email",
            "ada@example.invalid",
        ]);
    }
    let file = env.path("artifact");
    fs::write(&file, b"artifact").unwrap();
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-sign-choose-key",
        &["gpg", "sign", text(&file)],
        &[("Number [1-2]: ", "2")],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Signing key:") && shown.contains("Wrote "),
        "{shown}"
    );
    let beta = env.json(&["gpg", "show", "beta"]);
    let signature = fs::read(env.path("artifact.sig")).unwrap();
    let (code, status) = env.verified_by(&signature, b"artifact");
    assert_eq!(code, 0, "{status}");
    assert_eq!(validsig(&status).1, beta["fingerprint"].as_str().unwrap());
    // A name that matches more than one key is refused, even in a terminal.
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-sign-ambiguous",
        &[
            "gpg",
            "sign",
            "--key",
            "ada@example.invalid",
            "--armor",
            "-o",
            "-",
            text(&file),
        ],
        &[],
    );
    assert_eq!(status, 2, "{shown}");
    assert!(
        shown.contains("matches more than one OpenPGP key")
            && shown.contains("alpha")
            && shown.contains("beta")
            && !shown.contains("Number"),
        "{shown}"
    );
    let (status, shown) = kw_in_terminal(
        &env,
        "gpg-sign-named",
        &[
            "gpg",
            "sign",
            "--key",
            "alpha",
            "--armor",
            "-o",
            "-",
            text(&file),
        ],
        &[],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("BEGIN PGP SIGNATURE"), "{shown}");
}

#[test]
fn ssh_signing_chosen_in_a_terminal() {
    let env = Env::new();
    env.vault();
    let private = env.path("laptop");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", text(&private)])
            .status()
            .unwrap()
            .success()
    );
    env.ok(&["key", "import", "laptop", text(&private)]);
    fs::remove_file(&private).unwrap();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let repo = env.repo("project");
    let mut setup = env.command(&["git", "setup"]);
    setup.current_dir(&repo);
    let (status, shown) = terminal(
        "git-setup-ssh",
        setup,
        &[
            ("Number [1-2]: ", "2"),
            ("Number [1-2]: ", "1"),
            ("Sign tags too? [Y/n] ", "n"),
            ("Number [1-3]: ", "3"),
            (
                "Add the SSH signing key laptop to GitHub with gh? [Y/n] ",
                "n",
            ),
            ("Apply? [Y/n] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for expected in [
        "SSH key laptop (SHA256:",
        "gpg.format = ssh",
        "gpg.ssh.program = ",
        "user.signingkey = key::ssh-ed25519 ",
        "gpg.ssh.allowedSignersFile = ",
        "allowed signers: ada@example.invalid namespaces=\"git\" ssh-ed25519 ",
        "Test signature: good: signed and verified for ada@example.invalid",
    ] {
        assert!(shown.contains(expected), "{expected:?} in {shown}");
    }
    assert!(!shown.contains("tag.gpgsign"), "{shown}");
    assert!(!env.stub_log("gh.log").contains("ssh-key add"));
    let mut commit = env.git_cmd(
        &repo,
        &["commit", "--allow-empty", "-m", "ssh from a terminal"],
    );
    commit.env("TERM", "dumb");
    let (status, shown) = terminal("git-commit-ssh", commit, &[]);
    assert_eq!(status, 0, "{shown}");
    let verified = env.git_ok(&repo, &["verify-commit", "HEAD"]);
    assert!(
        verified.contains("Good \"git\" signature for ada@example.invalid"),
        "{verified}"
    );
}

#[test]
fn git_reports_bad_unknown_revoked_and_retired_signatures() {
    let env = Env::new();
    env.vault();
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let first = star(&env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]));
    env.json(&["git", "setup", "--global", "--sign", "gpg:work", "--yes"]);
    let repo = env.repo("project");
    let commit = |message: &str| {
        env.git_ok(&repo, &["commit", "-q", "--allow-empty", "-m", message]);
        env.git_ok(&repo, &["rev-parse", "HEAD"]).trim().to_owned()
    };
    let verdict = |rev: &str| {
        env.git_ok(&repo, &["log", "-1", "--format=%G?", rev])
            .trim()
            .to_owned()
    };
    let old = commit("signed by the first subkey");
    assert_eq!(verdict(&old), "G");
    // A tampered commit keeps its signature but not its contents.
    let object = env.git_ok(&repo, &["cat-file", "commit", &old]);
    let forged = object.replace("signed by the first subkey", "forged contents");
    let mut hash = env.git_cmd(&repo, &["hash-object", "-t", "commit", "-w", "--stdin"]);
    let mut child = hash
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(forged.as_bytes())
        .unwrap();
    let forged = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(verdict(forged.trim()), "B");
    let out = env.git(&repo, &["verify-commit", forged.trim()]);
    assert!(
        !out.status.success() && stderr(&out).contains("BAD signature"),
        "{}",
        stderr(&out)
    );
    // Rotating: a new ★ subkey, then the first one retired. What the first
    // one signed before stays good; new commits use the new subkey.
    std::thread::sleep(Duration::from_millis(1500));
    let second = star(&env.json(&["gpg", "subkey", "new", "work"]));
    env.json(&["gpg", "subkey", "revoke", "work", &first, "--yes"]);
    assert_eq!(verdict(&old), "G", "retired after it signed");
    let new = commit("signed by the new subkey");
    assert_eq!(verdict(&new), "G");
    // A subkey revoked as compromised: none of its signatures are good.
    env.json(&["gpg", "subkey", "new", "work"]);
    env.json(&[
        "gpg",
        "subkey",
        "revoke",
        "work",
        &second,
        "--compromised",
        "--yes",
    ]);
    assert_eq!(verdict(&new), "R");
    assert_eq!(verdict(&old), "G");
    assert_eq!(verdict(&commit("signed by the third subkey")), "G");
    // Revoking the whole key (its stored certificate, a hard revocation)
    // spoils every signature.
    env.ok(&["gpg", "revoke", "work", "--yes"]);
    assert_eq!(verdict(&old), "R");
    assert_eq!(verdict(&new), "R");
    let out = env.git(&repo, &["verify-commit", &new]);
    assert!(!out.status.success());
    // A key that is not in the vault: no certificate to check with.
    env.ok(&["gpg", "rm", "work", "--yes"]);
    assert_eq!(verdict(&new), "E");
    let log = env.git_ok(&repo, &["log", "--show-signature", "-1"]);
    assert!(log.contains("Can't check signature"), "{log}");
}

#[test]
fn git_setup_without_a_running_agent_skips_the_test_signature() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    // Settings that already have setup's values are left to the user.
    env.git_ok(
        &env.home(),
        &["config", "--global", "gpg.format", "openpgp"],
    );
    env.git_ok(
        &env.home(),
        &["config", "--global", "commit.gpgsign", "true"],
    );
    let setup = env.json(&["git", "setup", "--global", "--sign", "gpg:work", "--yes"]);
    assert_eq!(setup["test_signature"]["ok"], false);
    assert_eq!(setup["test_signature"]["skipped"], true);
    assert!(
        setup["test_signature"]["message"]
            .as_str()
            .unwrap()
            .contains("keyward agent is not running"),
        "{setup}"
    );
    let managed = env.git_ok(
        &env.home(),
        &["config", "--global", "--get-all", "keyward.set"],
    );
    assert!(
        !managed.contains("gpg.format") && !managed.contains("commit.gpgsign"),
        "{managed}"
    );
    let reset = env.json(&["git", "reset", "--global", "--yes"]);
    assert_eq!(
        reset["removed"],
        serde_json::json!(["gpg.program", "user.signingkey"])
    );
    let global = fs::read_to_string(env.home().join(".gitconfig")).unwrap();
    assert!(
        global.contains("format = openpgp") && global.contains("gpgsign = true"),
        "{global}"
    );
}

#[test]
fn an_unusual_git_email_never_reaches_the_allowed_signers_file() {
    let env = Env::new();
    env.vault();
    let private = env.path("laptop");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", text(&private)])
            .status()
            .unwrap()
            .success()
    );
    env.ok(&["key", "import", "laptop", text(&private)]);
    let _agent = env.start();
    env.ok(&["agent", "unlock"]);
    let repo = env.repo("project");
    env.git_ok(
        &repo,
        &["config", "--local", "user.email", "*@example.invalid"],
    );
    let mut setup = env.command(&[
        "git",
        "setup",
        "--repo",
        "--sign",
        "ssh:laptop",
        "--yes",
        "--json",
    ]);
    setup.current_dir(&repo);
    let out = setup.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("is not a plain address"),
        "{}",
        stderr(&out)
    );
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["allowed_signers"], Value::Null);
    assert_eq!(result["test_signature"]["ok"], true, "{result}");
    assert!(!env.config().join("allowed_signers").exists());
}

#[test]
fn unlock_still_works_when_the_certificate_cache_cannot_be_written() {
    let env = Env::new();
    env.vault();
    env.json(&[
        "gpg",
        "new",
        "work",
        "--name",
        "Ada",
        "--email",
        "ada@example.invalid",
    ]);
    let _agent = env.start();
    // Others may write the directory: kw refuses to keep its cache there.
    fs::set_permissions(env.config(), fs::Permissions::from_mode(0o770)).unwrap();
    let out = env.run(&["agent", "unlock"]);
    fs::set_permissions(env.config(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("the OpenPGP certificate cache was not updated"),
        "{}",
        stderr(&out)
    );
    let agent = env.json(&["agent", "status"]);
    assert_eq!(agent["locked"], false);
    assert_eq!(agent["signers"][0]["label"], "work");
}
