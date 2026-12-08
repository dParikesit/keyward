#![cfg(unix)]
//! SSH hosts and keys: `host add/edit/rm/link/import` and `key new/show/
//! rotate/rm`, each driven in a terminal (a pseudo-terminal) and with flags
//! only. Every test has its own HOME, vault, runtime directory and PATH:
//! clipboard, gh, ssh-copy-id and ssh are stubs that record what they get,
//! so nothing reaches a real account or server. Needs fnox 1.52.0 or newer
//! (post-quantum vault keys) and OpenSSH's ssh-agent and ssh-add; set
//! KEYWARD_TEST_FNOX if fnox is a shim that needs the real HOME. With KEYWARD_TRANSCRIPTS=DIR, each terminal session is
//! saved there.

use age::secrecy::ExposeSecret;
use serde_json::Value;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, rand_core::OsRng};
use std::{
    env, fs,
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

/// The real fnox: KEYWARD_TEST_FNOX, else fnox on PATH (resolved through
/// mise when that is a shim, which needs the real HOME).
fn fnox() -> PathBuf {
    if let Some(path) = env::var_os("KEYWARD_TEST_FNOX").or_else(|| env::var_os("KEYWARD_FNOX_BIN"))
    {
        return path.into();
    }
    let found = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("fnox"))
        .find(|path| path.is_file())
        .expect("fnox is not installed; set KEYWARD_TEST_FNOX");
    if found.to_string_lossy().contains("/shims/")
        && let Ok(out) = Command::new("mise").args(["which", "fnox"]).output()
        && out.status.success()
    {
        return PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    }
    found
}

const STUBS: &[(&str, &str)] = &[
    // Copying stands in for installing the key: the stub server accepts it.
    (
        "pbcopy",
        "#!/bin/sh\ncat > \"$STUB_LOG/clipboard\"\n\
         cat \"$STUB_LOG/clipboard\" >> \"$STUB_LOG/authorized_keys\"\n\
         echo >> \"$STUB_LOG/authorized_keys\"\n",
    ),
    (
        "gh",
        "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG/gh.log\"\n\
         [ \"$1 $2\" = \"ssh-key add\" ] && cp \"$3\" \"$STUB_LOG/gh.pub\"\nexit 0\n",
    ),
    (
        "ssh-copy-id",
        "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG/ssh-copy-id.log\"\n\
         while [ $# -gt 0 ]; do\n  [ \"$1\" = -i ] && cp \"$2\" \"$STUB_LOG/copied.pub\"\n  shift\ndone\nexit 0\n",
    ),
    // A server that accepts exactly the key in IdentityFile, if the agent in
    // IdentityAgent holds it, reporting it as `ssh -v` does. With
    // $STUB_LOG/accept-other, it accepts another key instead.
    (
        "ssh",
        "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG/ssh.log\"\nagent=; file=; host=\n\
         while [ $# -gt 0 ]; do\n  case \"$1\" in\n\
           -o) case \"$2\" in IdentityAgent=*) agent=${2#IdentityAgent=};; \
               IdentityFile=*) file=${2#IdentityFile=};; esac; shift;;\n\
           -*) ;;\n  *) [ -z \"$host\" ] && host=$1;;\n  esac\n  shift\ndone\n\
         if [ -e \"$STUB_LOG/accept-other\" ]; then\n\
           echo \"debug1: Server accepts key: $HOME/.ssh/id_other ED25519 SHA256:other\" >&2\n\
           echo \"Authenticated to $host ([127.0.0.1]:22) using \\\"publickey\\\".\" >&2; exit 0\nfi\n\
         key=$(cut -d' ' -f2 \"$file\")\n\
         if SSH_AUTH_SOCK=$agent ssh-add -L 2>/dev/null | grep -q \"$key\" && grep -q \"$key\" \"$STUB_LOG/authorized_keys\" 2>/dev/null; then\n\
           fp=$(ssh-keygen -lf \"$file\" | cut -d' ' -f2)\n\
           echo \"debug1: Server accepts key: $file ED25519 $fp explicit agent\" >&2\n\
           echo \"Authenticated to $host ([127.0.0.1]:22) using \\\"publickey\\\".\" >&2; exit 0\nfi\n\
         echo \"$host: Permission denied (publickey).\" >&2; exit 255\n",
    ),
];

struct Env {
    dir: tempfile::TempDir,
    home: PathBuf,
    repo: PathBuf,
    fnox: PathBuf,
}

impl Env {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-hk")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::set_permissions(home.join(".ssh"), fs::Permissions::from_mode(0o700)).unwrap();
        for sub in ["bin", "log"] {
            fs::create_dir(dir.path().join(sub)).unwrap();
        }
        for (name, script) in STUBS {
            let path = dir.path().join("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            repo: dir.path().join("vault"),
            home,
            dir,
            fnox: fnox(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.path("log").join(name)).unwrap_or_default()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        // Only system tools besides the stubs: no real gh or clipboard.
        let path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", text(&self.path("bin")));
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", &self.home)
            .env("USER", "tester")
            .env("KEYWARD_REPO", &self.repo)
            .env("KEYWARD_RUNTIME_DIR", self.path("run"))
            .env("KEYWARD_FNOX_BIN", &self.fnox)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("STUB_LOG", self.path("log"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null());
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
        String::from_utf8(out.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.extend(["--json", "--no-input"]);
        let text = self.ok(&args);
        assert_eq!(text.lines().count(), 1, "one JSON document: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
    }

    fn fails(&self, args: &[&str], expected: i32, needle: &str) -> Output {
        let mut args = args.to_vec();
        args.push("--no-input");
        let out = self.run(&args);
        assert_eq!(code(&out), expected, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains(needle),
            "{args:?}: expected {needle:?} in {}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
        out
    }

    fn vault_bytes(&self) -> Vec<u8> {
        fs::read(self.repo.join("vault.toml")).unwrap()
    }

    /// A vault whose configuration has a bastion, a wildcard and a Match.
    fn vault(&self) {
        let identity = age::pq::Identity::generate();
        let id = self.path("age.txt");
        fs::write(&id, identity.to_string().expose_secret()).unwrap();
        self.ok(&["settings", "set", "age-key-file", text(&id)]);
        self.ok(&[
            "vault",
            "init",
            "--recipient",
            &identity.to_public().to_string(),
        ]);
        let config = self.path("seed.conf");
        fs::write(
            &config,
            "User me\n\nHost bastion\n    HostName bastion.example\n\n# Defaults\nHost *\n    \
             ServerAliveInterval 30\n\nMatch host *.internal\n    User ops\n",
        )
        .unwrap();
        self.ok(&["host", "import", text(&config), "--no-input"]);
    }

    fn export(&self) -> String {
        self.ok(&["host", "export"])
    }

    fn key(&self, label: &str) -> Value {
        self.json(&["key", "show", label])
    }

    /// Starts and unlocks the agent; it stops when the guard goes.
    fn agent(&self) -> Agent<'_> {
        self.ok(&["agent", "start"]);
        let agent = Agent(self);
        self.ok(&["agent", "unlock"]);
        agent
    }

    /// `ssh-add -L` on the agent's socket: the keys it offers.
    fn offered(&self) -> String {
        let out = Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", self.path("run/agent.sock"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn managed(&self) -> Option<String> {
        fs::read_to_string(self.path("run/managed.conf")).ok()
    }

    /// No file under the test directory holds an unencrypted private key.
    fn no_private_key_files(&self) {
        fn walk(dir: &Path) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path);
                } else if let Ok(bytes) = fs::read(&path) {
                    assert!(
                        !String::from_utf8_lossy(&bytes).contains("PRIVATE KEY"),
                        "plaintext private key at {}",
                        path.display()
                    );
                }
            }
        }
        walk(self.dir.path());
    }
}

struct Agent<'a>(&'a Env);

impl Drop for Agent<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["agent", "stop"]);
    }
}

/// Runs kw on a new pseudo-terminal, answering each prompt in `script` once
/// it appears (after the previous answer). Returns the exit code and what
/// the terminal showed, which `name` saves as a transcript.
fn terminal(env: &Env, name: &str, args: &[&str], script: &[(&str, &str)]) -> (i32, String) {
    terminal_with(env, name, env.command(args), args, script)
}

fn terminal_with(
    env: &Env,
    name: &str,
    mut cmd: Command,
    args: &[&str],
    script: &[(&str, &str)],
) -> (i32, String) {
    let _ = env;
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
            break;
        }
        shown.extend_from_slice(&buf[..n as usize]);
        if let Some((prompt, answer)) = next
            && String::from_utf8_lossy(&shown[answered..]).contains(prompt)
        {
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
    let shown = String::from_utf8_lossy(&shown).replace("\r\n", "\n");
    assert!(next.is_none(), "never prompted for {next:?}:\n{shown}");
    if let Some(dir) = env::var_os("KEYWARD_TRANSCRIPTS") {
        let dir = PathBuf::from(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("{name}.txt")),
            format!("$ kw {}\n{shown}", args.join(" ")),
        )
        .unwrap();
    }
    (status.code().unwrap_or(-1), shown)
}

fn fingerprint(public: &str) -> String {
    PublicKey::from_openssh(public.trim())
        .unwrap()
        .fingerprint(HashAlg::Sha256)
        .to_string()
}

/// The text between `start` and the next line starting with `Host` or
/// `Match` (or the end).
fn block<'a>(config: &'a str, start: &str) -> &'a str {
    let at = config
        .find(start)
        .unwrap_or_else(|| panic!("{start:?} not in {config}"));
    let rest = &config[at..];
    let end = rest[1..]
        .find("\nHost ")
        .into_iter()
        .chain(rest[1..].find("\nMatch "))
        .min()
        .map_or(rest.len(), |i| i + 2);
    &rest[..end]
}

#[test]
fn host_add_in_a_terminal_creates_and_links_a_key_and_the_agent_has_it() {
    let env = Env::new();
    env.vault();
    let _agent = env.agent();
    assert!(env.offered().trim().is_empty() || env.offered().contains("no identities"));
    let (status, shown) = terminal(
        &env,
        "1-host-add",
        &["host", "add"],
        &[
            ("Host alias: ", "vps"),
            ("HostName: ", "vps.example.com"),
            ("User [tester]: ", "root"),
            ("Port [22]: ", "2201"),
            ("Number [1-2, Enter for 1]: ", "2"),
            ("Number [1-4, Enter for 1]: ", ""),
            ("Save? [Y/n] ", ""),
            ("Number [1-3, Enter for 3]: ", "1"),
            ("Number [1-2, Enter for 2]: ", "1"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "Jump through:",
        "New Ed25519 key \"vps\"",
        "(recommended)",
        "New RSA 4096 key \"vps\"",
        "Import from file",
        "Host vps\n    HostName vps.example.com\n    User root\n    Port 2201\n    ProxyJump bastion\n",
        "✓ Host vps added · key vps created and linked (SHA256:",
        "✓ Agent is unlocked and has the key, so `ssh vps` works now",
        "✓ Public key copied to the clipboard",
        "✓ Public key installed with ssh-copy-id",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    let key = env.key("vps");
    assert_eq!(key["hosts"], serde_json::json!(["vps"]));
    assert_eq!(key["comment"], Value::Null, "no comment unless given");
    let line = key["public_key"].as_str().unwrap().to_owned();
    assert!(shown.contains(&format!("\n{line}\n")), "{shown}");
    // The agent got the key without another unlock, with the new host.
    assert!(env.offered().contains(key["public_key"].as_str().unwrap()));
    assert!(
        env.managed()
            .unwrap()
            .contains("Host vps\n    IdentityAgent")
    );
    // The next steps got the public key line.
    assert_eq!(env.log("clipboard"), line);
    assert_eq!(env.log("copied.pub").trim(), line);
    assert!(
        env.log("ssh-copy-id.log").starts_with("-f -i "),
        "{}",
        env.log("ssh-copy-id.log")
    );
    assert!(env.log("ssh-copy-id.log").trim_end().ends_with(" vps"));
    // New hosts go above Host * (and its comment) and Match.
    let export = env.export();
    assert!(
        export.find("Host vps").unwrap() < export.find("# Defaults").unwrap(),
        "{export}"
    );
    env.no_private_key_files();

    // A github.com host: flags only, then GitHub is offered (not ssh-copy-id).
    let (status, shown) = terminal(
        &env,
        "1-host-add-github",
        &[
            "host",
            "add",
            "gh",
            "--hostname",
            "github.com",
            "--user",
            "git",
            "--new-key",
            "ed25519",
        ],
        &[
            ("Number [1-3, Enter for 3]: ", "2"),
            ("Number [1-2, Enter for 2]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Add to GitHub with gh") && !shown.contains("ssh-copy-id"),
        "{shown}"
    );
    assert!(shown.contains("✓ Public key added to GitHub"), "{shown}");
    let gh = env.key("gh");
    assert!(
        env.log("gh.log").starts_with("ssh-key add "),
        "{}",
        env.log("gh.log")
    );
    assert!(env.log("gh.log").contains("--title gh"));
    assert_eq!(
        fingerprint(&env.log("gh.pub")),
        gh["fingerprint"].as_str().unwrap()
    );
}

#[test]
fn host_add_with_flags_only() {
    let env = Env::new();
    env.vault();
    let before = env.vault_bytes();
    env.fails(&["host", "add"], 2, "<ALIAS>");
    env.fails(&["host", "add", "web"], 2, "--hostname <HOST>");
    env.fails(
        &["host", "add", "bastion", "--hostname", "x"],
        2,
        "already exists",
    );
    env.fails(
        &["host", "add", "web", "--hostname", "w", "--jump", "nowhere"],
        5,
        "no Host line names nowhere",
    );
    env.fails(
        &["host", "add", "web", "--hostname", "w", "--key", "nope"],
        5,
        "no SSH key",
    );
    env.fails(
        &["host", "add", "web", "--hostname", "w", "--set", "Bogus=1"],
        2,
        "not an OpenSSH client option",
    );
    env.fails(
        &["host", "add", "web", "--hostname", "w x"],
        2,
        "would not read back",
    );
    env.fails(
        &["host", "add", "w*", "--hostname", "w"],
        2,
        "not a literal SSH host alias",
    );
    assert_eq!(env.vault_bytes(), before, "refused adds changed the vault");

    let added = env.json(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--user",
        "deploy",
        "--port",
        "2222",
        "--jump",
        "bastion",
        "--set",
        "ServerAliveCountMax=3",
        "--new-key",
        "rsa",
        "--bits",
        "2048",
    ]);
    let host = &added["host"];
    assert_eq!(host["name"], "web");
    assert_eq!(host["hostname"], "web.example");
    assert_eq!(host["user"], "deploy");
    assert_eq!(host["port"], 2222);
    assert_eq!(host["jump"], "bastion");
    assert_eq!(host["keys"], serde_json::json!(["web"]));
    assert_eq!(
        host["text"],
        "Host web\n    HostName web.example\n    User deploy\n    Port 2222\n    ProxyJump \
         bastion\n    ServerAliveCountMax 3\n"
    );
    let key = &added["key"];
    assert_eq!(key["label"], "web");
    assert_eq!(key["algorithm"], "ssh-rsa");
    assert_eq!(key["bits"], 2048);
    assert_eq!(key["hosts"], serde_json::json!(["web"]));
    assert_eq!(
        fingerprint(key["public_key"].as_str().unwrap()),
        key["fingerprint"]
    );
    assert_eq!(added["key_created"], true);
    assert_eq!(added["agent"], "not_running");
    // An existing key, by fingerprint; no key at all.
    let fp = key["fingerprint"].as_str().unwrap().to_owned();
    let linked = env.json(&[
        "host",
        "add",
        "web2",
        "--hostname",
        "web2.example",
        "--key",
        &fp,
    ]);
    assert_eq!(linked["key_created"], false);
    assert_eq!(linked["key"]["hosts"], serde_json::json!(["web", "web2"]));
    let bare = env.json(&["host", "add", "plain", "--hostname", "plain.example"]);
    assert_eq!(bare["key"], Value::Null);
    let export = env.export();
    let defaults = export.find("# Defaults").unwrap();
    for alias in ["Host web\n", "Host web2\n", "Host plain\n"] {
        assert!(export.find(alias).unwrap() < defaults, "{export}");
    }
    assert!(export.starts_with("User me\n\nHost bastion\n"), "{export}");
    env.no_private_key_files();
    // A locked agent stays locked; it gets the change at the next unlock.
    let _agent = env.agent();
    env.ok(&["agent", "lock"]);
    let locked = env.json(&[
        "host",
        "add",
        "late",
        "--hostname",
        "late.example",
        "--new-key",
        "ed25519",
    ]);
    assert_eq!(locked["agent"], "locked");
    assert!(env.managed().is_none());
    env.ok(&["agent", "unlock"]);
    assert!(env.managed().unwrap().contains("Host late\n"));
}

#[test]
fn host_edit_in_a_terminal_renames_and_links_follow() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "vps",
        "--hostname",
        "vps.example.com",
        "--user",
        "root",
        "--port",
        "2201",
        "--jump",
        "bastion",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "app",
        "--hostname",
        "app.internal",
        "--jump",
        "vps",
        "--no-input",
    ]);
    let _agent = env.agent();
    let (status, shown) = terminal(
        &env,
        "2-host-edit",
        &["host", "edit", "vps"],
        &[
            ("Host alias [vps]: ", "box"),
            ("HostName [vps.example.com]: ", ""),
            ("User [root]: ", ""),
            ("Port [2201]: ", "2202"),
            ("Number [1-2, Enter for 2]: ", ""),
            ("Number [1-6, Enter for 1]: ", ""),
            ("Save? [Y/n] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "Keep: vps",
        "Changes to vps:",
        "Alias     vps → box",
        "Port      2201 → 2202",
        "✓ Host vps renamed to box",
        "ProxyJump follows in: Host app",
        "✓ Agent is unlocked and up to date",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    let export = env.export();
    assert!(block(&export, "Host box").contains("Port 2202"), "{export}");
    assert!(
        block(&export, "Host app").contains("ProxyJump box"),
        "{export}"
    );
    assert!(!export.contains("Host vps"));
    // The link follows the rename, in the vault and in the agent.
    assert_eq!(env.key("vps")["hosts"], serde_json::json!(["box"]));
    let managed = env.managed().unwrap();
    assert!(managed.contains("Host box\n    IdentityAgent") && !managed.contains("Host vps"));
    // Nothing changed: nothing saved.
    let before = env.vault_bytes();
    let (status, shown) = terminal(
        &env,
        "2-host-edit-unchanged",
        &["host", "edit", "box"],
        &[
            ("Host alias [box]: ", ""),
            ("HostName [vps.example.com]: ", ""),
            ("User [root]: ", ""),
            ("Port [2202]: ", ""),
            ("Number [1-2, Enter for 2]: ", ""),
            ("Number [1-6, Enter for 1]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("No changes."), "{shown}");
    assert_eq!(env.vault_bytes(), before);
    // Enter keeps what is not there (no User line) and a jump that is not
    // an alias.
    env.ok(&[
        "host",
        "add",
        "plain",
        "--hostname",
        "plain.example",
        "--set",
        "ProxyJump=me@jump.example:2222",
        "--no-input",
    ]);
    let before = env.vault_bytes();
    let (status, shown) = terminal(
        &env,
        "2-host-edit-keeps-absent",
        &["host", "edit", "plain"],
        &[
            ("Host alias [plain]: ", ""),
            ("HostName [plain.example]: ", ""),
            ("User []: ", ""),
            ("Port [22]: ", ""),
            ("Number [1-5, Enter for 2]: ", ""),
            ("Number [1-6, Enter for 1]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("me@jump.example:2222  (current)") && shown.contains("No changes."),
        "{shown}"
    );
    assert_eq!(env.vault_bytes(), before);
}

#[test]
fn host_edit_with_flags_and_raw() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "vps",
        "--hostname",
        "vps.example.com",
        "--user",
        "root",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    env.fails(&["host", "edit"], 2, "<ALIAS>");
    env.fails(&["host", "edit", "vps"], 2, "nothing to change");
    env.fails(
        &["host", "edit", "nowhere", "--port", "1"],
        5,
        "no Host line names nowhere",
    );
    env.fails(
        &["host", "edit", "vps", "--rename", "bastion"],
        2,
        "already exists",
    );
    env.fails(
        &["host", "edit", "vps", "--unset", "Nope"],
        2,
        "not an OpenSSH client option",
    );
    env.fails(&["host", "edit", "vps", "--jump", "vps"], 2, "itself");
    let edited = env.json(&[
        "host",
        "edit",
        "vps",
        "--hostname",
        "new.example",
        "--unset",
        "User",
        "--set",
        "ServerAliveCountMax=3",
        "--set",
        "LocalForward=8080 localhost:80",
        "--jump",
        "bastion",
        "--rename",
        "box",
    ]);
    assert_eq!(
        edited["host"]["text"],
        "Host box\n    HostName new.example\n    ProxyJump bastion\n    ServerAliveCountMax 3\n    \
         LocalForward 8080 localhost:80\n"
    );
    assert_eq!(edited["host"]["keys"], serde_json::json!(["vps"]));
    assert_eq!(edited["key"], Value::Null);
    // --new-key makes a new key the host's only key.
    let rekeyed = env.json(&[
        "host",
        "edit",
        "box",
        "--new-key",
        "ed25519",
        "--jump",
        "none",
    ]);
    assert_eq!(rekeyed["key"]["label"], "box");
    assert_eq!(rekeyed["key_created"], true);
    assert_eq!(rekeyed["host"]["keys"], serde_json::json!(["box"]));
    assert_eq!(env.key("vps")["hosts"], serde_json::json!([]));
    assert!(!env.export().contains("ProxyJump"));

    // --raw: the block in $EDITOR. A script stands in for a person.
    let editor = env.path("editor.sh");
    fs::write(
        &editor,
        "#!/bin/sh\nprintf '    Compression yes\\n' >> \"$1\"\nsed -i.bak 's/^Host box$/Host boxed/' \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();
    let out = env
        .command(&["host", "edit", "box", "--raw", "--json", "--no-input"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let raw: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(raw["host"]["name"], "boxed");
    assert!(
        raw["host"]["text"]
            .as_str()
            .unwrap()
            .ends_with("Compression yes\n")
    );
    // A raw rename moves the links too.
    assert_eq!(env.key("box")["hosts"], serde_json::json!(["boxed"]));
    // A raw edit that breaks the entry is refused and changes nothing.
    fs::write(
        &editor,
        "#!/bin/sh\nprintf 'Host one\\nHost two\\n' > \"$1\"\n",
    )
    .unwrap();
    let before = env.vault_bytes();
    let out = env
        .command(&["host", "edit", "boxed", "--raw", "--no-input"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("exactly one entry"),
        "{}",
        stderr(&out)
    );
    assert_eq!(env.vault_bytes(), before);
    // An editor that changes nothing: one JSON object, and no save.
    let out = env
        .command(&["host", "edit", "boxed", "--raw", "--json", "--no-input"])
        .env("EDITOR", "/usr/bin/true")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let unchanged: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(unchanged["agent"], "unchanged");
    assert_eq!(unchanged["host"]["name"], "boxed");
    assert_eq!(env.vault_bytes(), before);
    // Without a terminal, --raw needs an editor of your choice.
    env.fails(
        &["host", "edit", "boxed", "--raw"],
        2,
        "--raw needs $VISUAL or $EDITOR",
    );
    // Taking an alias off a shared line drops its links.
    let shared = env.path("shared.conf");
    fs::write(&shared, "Host s1 s2\n    HostName shared.example\n").unwrap();
    env.ok(&["host", "import", text(&shared), "--no-input"]);
    env.ok(&[
        "key",
        "new",
        "sk",
        "--for",
        "s1",
        "--for",
        "s2",
        "--no-input",
    ]);
    fs::write(
        &editor,
        "#!/bin/sh\nsed -i.bak 's/^Host s1 s2$/Host s1/' \"$1\"\n",
    )
    .unwrap();
    let out = env
        .command(&["host", "edit", "s1", "--raw", "--no-input"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(env.key("sk")["hosts"], serde_json::json!(["s1"]));
}

#[test]
fn host_rm_in_a_terminal_offers_to_delete_the_unused_key() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "vps",
        "--hostname",
        "vps.example.com",
        "--user",
        "root",
        "--port",
        "2201",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let key = env.key("vps");
    let _agent = env.agent();
    assert!(env.offered().contains(key["public_key"].as_str().unwrap()));
    let (status, shown) = terminal(
        &env,
        "3-host-rm",
        &["host", "rm", "vps"],
        &[
            ("Remove host vps? [y/N] ", "y"),
            ("Number [1-2, Enter for 1]: ", "2"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "vps → root@vps.example.com:2201 · key vps (no other host uses it)",
        "Key vps is now unused:",
        "Keep it in the vault",
        "Delete it too",
        "✓ Host vps removed",
        "✓ Key vps deleted",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    env.fails(&["key", "show", "vps"], 5, "no SSH key");
    assert!(!env.export().contains("Host vps"));
    assert!(!env.offered().contains(key["public_key"].as_str().unwrap()));
    // Declining changes nothing.
    env.ok(&[
        "host",
        "add",
        "db",
        "--hostname",
        "db.example",
        "--no-input",
    ]);
    let before = env.vault_bytes();
    let (status, shown) = terminal(
        &env,
        "3-host-rm-declined",
        &["host", "rm", "db"],
        &[("[y/N] ", "")],
    );
    assert_eq!(status, 1, "{shown}");
    assert!(shown.contains("cancelled"), "{shown}");
    assert_eq!(env.vault_bytes(), before);
    // --yes asks nothing, also in a terminal: the unused key stays.
    env.ok(&[
        "host",
        "add",
        "solo",
        "--hostname",
        "solo.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let (status, shown) = terminal(&env, "3-host-rm-yes", &["host", "rm", "solo", "--yes"], &[]);
    assert_eq!(status, 0, "{shown}");
    assert!(
        !shown.contains("is now unused") && shown.contains("key solo stays in the vault"),
        "{shown}"
    );
    assert_eq!(env.key("solo")["hosts"], serde_json::json!([]));
}

#[test]
fn host_rm_with_flags_only() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "web2",
        "--hostname",
        "web2.example",
        "--key",
        "web",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "db",
        "--hostname",
        "db.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "app",
        "--hostname",
        "app.example",
        "--jump",
        "db",
        "--no-input",
    ]);
    let before = env.vault_bytes();
    env.fails(&["host", "rm"], 2, "<ALIAS>");
    env.fails(&["host", "rm", "web"], 2, "pass --yes");
    env.fails(
        &["host", "rm", "nowhere", "--yes"],
        5,
        "no Host line names nowhere",
    );
    assert_eq!(env.vault_bytes(), before);
    // web's key is still used by web2: it stays, linked to web2 only.
    let removed = env.json(&["host", "rm", "web", "--yes", "--delete-unused-key"]);
    assert_eq!(removed["removed"]["name"], "web");
    assert_eq!(removed["deleted_keys"], serde_json::json!([]));
    assert_eq!(env.key("web")["hosts"], serde_json::json!(["web2"]));
    // db's key is unused afterwards: deleted with --delete-unused-key.
    let removed = env.json(&["host", "rm", "db", "--yes", "--delete-unused-key"]);
    assert_eq!(removed["deleted_keys"][0]["label"], "db");
    env.fails(&["key", "show", "db"], 5, "no SSH key");
    // Without it, the key stays, unlinked.
    let removed = env.json(&["host", "rm", "web2", "--yes"]);
    assert_eq!(removed["deleted_keys"], serde_json::json!([]));
    assert_eq!(env.key("web")["hosts"], serde_json::json!([]));
    let out = env.ok(&["host", "rm", "app", "--yes", "--no-input"]);
    assert!(out.contains("✓ Host app removed"), "{out}");
}

#[test]
fn links_stay_valid() {
    let env = Env::new();
    env.vault();
    env.ok(&["key", "new", "k", "--no-input"]);
    // Linking needs a Host line; unlinking does not.
    env.fails(
        &["host", "link", "nowhere", "--key", "k"],
        5,
        "no Host line names nowhere",
    );
    env.ok(&["host", "link", "bastion", "--key", "k", "--no-input"]);
    // In a terminal, link offers the hosts and keys to choose from.
    env.ok(&[
        "host",
        "add",
        "db",
        "--hostname",
        "db.example",
        "--no-input",
    ]);
    let (status, shown) = terminal(
        &env,
        "4-host-link",
        &["host", "link"],
        &[("Number or name [1-2]: ", "db"), ("Number [1-1]: ", "1")],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("Linked k to db"), "{shown}");
    assert_eq!(env.key("k")["hosts"], serde_json::json!(["bastion", "db"]));
    // Renames move links; removals drop them.
    env.ok(&["host", "edit", "db", "--rename", "database", "--no-input"]);
    assert_eq!(
        env.key("k")["hosts"],
        serde_json::json!(["bastion", "database"])
    );
    env.ok(&["host", "rm", "database", "--yes", "--no-input"]);
    assert_eq!(env.key("k")["hosts"], serde_json::json!(["bastion"]));
    // Replacing the whole configuration drops links to aliases it lacks.
    let other = env.path("other.conf");
    fs::write(&other, "Host other\n    HostName other.example\n").unwrap();
    let replaced = env.json(&["host", "import", text(&other), "--replace", "--yes"]);
    assert_eq!(replaced["unlinked"], serde_json::json!(["k → bastion"]));
    assert_eq!(env.key("k")["hosts"], serde_json::json!([]));
}

/// ~/.ssh/config with keyward's Include (not at the top), a global option,
/// hosts with a plain and a protected key file, a host without a key, a
/// wildcard with a key file that stays, and a Match.
fn user_config(env: &Env) -> (String, PrivateKey, PrivateKey) {
    let ssh = env.home.join(".ssh");
    let plain = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    fs::write(ssh.join("a_key"), plain.to_openssh(LineEnding::LF).unwrap()).unwrap();
    fs::write(
        ssh.join("a_key.pub"),
        plain.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    let protected = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let encrypted = protected.encrypt(&mut OsRng, "key phrase").unwrap();
    fs::write(
        ssh.join("b_key"),
        encrypted.to_openssh(LineEnding::LF).unwrap(),
    )
    .unwrap();
    let shared = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    fs::write(
        ssh.join("id_shared"),
        shared.to_openssh(LineEnding::LF).unwrap(),
    )
    .unwrap();
    for name in ["a_key", "b_key", "id_shared"] {
        fs::set_permissions(ssh.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let include = format!("Include \"{}\"\n", text(&env.path("run/managed.conf")));
    let config = format!(
        "# my laptop\nAddKeysToAgent yes\n\nHost alpha\n    HostName alpha.example\n    \
         IdentityFile ~/.ssh/a_key\n\nHost beta\n    HostName beta.example\n    IdentityFile \
         ~/.ssh/b_key\n    IdentityFile ~/.ssh/a_key\n\nHost bastion\n    HostName \
         jump.example\n\nHost *\n    IdentityFile ~/.ssh/id_shared\n\n{include}"
    );
    fs::write(ssh.join("config"), &config).unwrap();
    fs::set_permissions(ssh.join("config"), fs::Permissions::from_mode(0o600)).unwrap();
    (config, plain, protected)
}

#[test]
fn host_import_in_a_terminal_merges_moves_keys_and_cleans_up() {
    let env = Env::new();
    env.vault();
    let (original, plain, protected) = user_config(&env);
    let ssh = env.home.join(".ssh");
    let (status, shown) = terminal(
        &env,
        "5-host-import",
        &["host", "import"],
        &[
            ("and link them? [Y/n] ", ""),
            ("Passphrase for ~/.ssh/b_key: ", "key phrase"),
            ("from ~/.ssh/config? [Y/n] ", ""),
            ("from ~/.ssh? [y/N] ", "y"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "Entries in ~/.ssh/config:",
        "changed  Global (preamble)",
        "new      Host alpha",
        "new      Host beta",
        "changed  Host bastion",
        "changed  Host *  [shared]",
        "~/.ssh/a_key → new key a_key",
        "for alpha, beta",
        "~/.ssh/b_key → new key b_key",
        "passphrase-protected",
        "Import 5 entries and 2 keys and link them?",
        "Remove the 5 imported entries from ~/.ssh/config?",
        "Also delete the 2 private key files from ~/.ssh?",
        "✓ Removed the imported entries from ~/.ssh/config (copy: ~/.ssh/config.before-keyward)",
        "✓ Deleted ~/.ssh/a_key",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    // The keys are in the vault, linked; their IdentityFile lines are gone.
    let fp = |key: &PrivateKey| key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let a = env.key("a_key");
    assert_eq!(a["fingerprint"], fp(&plain).as_str());
    assert_eq!(a["hosts"], serde_json::json!(["alpha", "beta"]));
    assert_eq!(env.key("b_key")["fingerprint"], fp(&protected).as_str());
    let export = env.export();
    assert!(
        !export.contains("a_key") && !export.contains("b_key"),
        "{export}"
    );
    // The wildcard keeps its line; keyward's Include stays out of the vault.
    assert!(
        block(&export, "Host *").contains("IdentityFile ~/.ssh/id_shared"),
        "{export}"
    );
    assert!(!export.contains("managed.conf"));
    assert!(export.contains("AddKeysToAgent yes"));
    // ~/.ssh/config keeps only what was not imported, Include first.
    let include = format!("Include \"{}\"\n", text(&env.path("run/managed.conf")));
    assert_eq!(
        fs::read_to_string(ssh.join("config")).unwrap(),
        format!("{include}# my laptop\n")
    );
    assert_eq!(
        fs::read_to_string(ssh.join("config.before-keyward")).unwrap(),
        original
    );
    assert!(!ssh.join("a_key").exists() && !ssh.join("a_key.pub").exists());
    assert!(!ssh.join("b_key").exists());
    assert!(
        ssh.join("id_shared").exists(),
        "the wildcard still names it"
    );
}

#[test]
fn host_import_with_flags_only() {
    let env = Env::new();
    env.vault();
    let (original, plain, _) = user_config(&env);
    let ssh = env.home.join(".ssh");
    let file = env.path("copy.conf");
    fs::write(&file, &original).unwrap();
    let before = env.vault_bytes();
    // Two entries differ from the vault's: they need --yes.
    env.fails(&["host", "import", text(&file)], 2, "pass --yes");
    env.fails(
        &["host", "import", text(&file), "--remove-imported", "--yes"],
        2,
        "only when importing ~/.ssh/config",
    );
    env.fails(
        &["host", "import", "--with-keys", "--remove-imported"],
        2,
        "pass --yes",
    );
    env.fails(&["host", "import", "--delete-key-files"], 2, "--with-keys");
    assert_eq!(env.vault_bytes(), before);
    assert_eq!(fs::read_to_string(ssh.join("config")).unwrap(), original);
    // Without --with-keys, IdentityFile lines stay.
    let merged = env.json(&["host", "import", text(&file), "--yes"]);
    assert_eq!(
        merged["new"],
        serde_json::json!(["Host alpha", "Host beta"])
    );
    assert_eq!(
        merged["changed"],
        serde_json::json!(["Global (preamble)", "Host bastion", "Host *  [shared]"])
    );
    assert_eq!(merged["keys"], serde_json::json!([]));
    assert!(env.export().contains("IdentityFile ~/.ssh/a_key"));
    // Again: everything is the same, and the vault is not even rewritten.
    let saved = env.vault_bytes();
    let again = env.json(&["host", "import", text(&file)]);
    assert_eq!(again["new"], serde_json::json!([]));
    assert_eq!(again["changed"], serde_json::json!([]));
    assert_eq!(again["agent"], "unchanged");
    assert_eq!(env.vault_bytes(), saved);
    // With keys, from ~/.ssh/config, and cleaning up: the protected key is
    // skipped (no terminal) and keeps its line and file.
    let out = env.run(&[
        "host",
        "import",
        "--with-keys",
        "--remove-imported",
        "--delete-key-files",
        "--yes",
        "--json",
        "--no-input",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("~/.ssh/b_key: passphrase-protected"),
        "{}",
        stderr(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["keys"][0]["label"], "a_key");
    assert_eq!(
        report["keys"][0]["fingerprint"],
        plain
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
            .as_str()
    );
    assert_eq!(
        report["changed"],
        serde_json::json!(["Host alpha", "Host beta"])
    );
    assert_eq!(report["skipped"][0]["file"], "~/.ssh/b_key");
    assert_eq!(report["removed_from"], text(&ssh.join("config")));
    assert_eq!(report["backup"], text(&ssh.join("config.before-keyward")));
    assert_eq!(
        report["deleted"],
        serde_json::json!([text(&ssh.join("a_key")), text(&ssh.join("a_key.pub"))])
    );
    let export = env.export();
    assert!(
        !export.contains("a_key") && block(&export, "Host beta").contains("b_key"),
        "{export}"
    );
    assert!(ssh.join("b_key").exists());
    assert!(
        fs::read_to_string(ssh.join("config"))
            .unwrap()
            .starts_with("Include ")
    );
}

#[test]
fn host_import_keeps_key_files_something_still_uses() {
    let env = Env::new();
    env.vault();
    let ssh = env.home.join(".ssh");
    let mut fingerprints = Vec::new();
    for name in ["a_key", "id_ed25519", "c_key"] {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        fs::write(ssh.join(name), key.to_openssh(LineEnding::LF).unwrap()).unwrap();
        fs::set_permissions(ssh.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        fingerprints.push(key.public_key().fingerprint(HashAlg::Sha256).to_string());
        if name == "a_key" {
            fs::write(
                ssh.join("a_key.pub"),
                key.public_key().to_openssh().unwrap(),
            )
            .unwrap();
        }
    }
    fs::create_dir(ssh.join("config.d")).unwrap();
    fs::write(
        ssh.join("config.d/extra.conf"),
        "Host extra\n    IdentityFile ~/.ssh/c_key\n",
    )
    .unwrap();
    let config = "Include config.d/*\n\nHost alpha\n    HostName alpha.example\n    \
                  IdentityFile ~/.ssh/a_key\n\nHost gamma\n    HostName gamma.example\n    \
                  IdentityFile ~/.ssh/id_ed25519\n\nHost delta\n    HostName delta.example\n    \
                  IdentityFile ~/.ssh/c_key\n";
    fs::write(ssh.join("config"), config).unwrap();
    fs::set_permissions(ssh.join("config"), fs::Permissions::from_mode(0o600)).unwrap();
    // Without taking the entries out, ~/.ssh/config still names every file.
    let report = env.json(&[
        "host",
        "import",
        "--with-keys",
        "--delete-key-files",
        "--yes",
    ]);
    assert_eq!(report["keys"].as_array().unwrap().len(), 3, "{report}");
    assert_eq!(report["deleted"], serde_json::json!([]));
    let reasons: Vec<_> = report["kept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            format!(
                "{}: {}",
                k["file"].as_str().unwrap(),
                k["reason"].as_str().unwrap()
            )
        })
        .collect();
    assert!(
        reasons.contains(&"~/.ssh/a_key: an IdentityFile line still names it".into())
            && reasons
                .contains(&"~/.ssh/id_ed25519: ssh uses it by default for other hosts".into()),
        "{reasons:?}"
    );
    assert_eq!(fs::read_to_string(ssh.join("config")).unwrap(), config);
    // The preamble's Include stays on this machine, out of the vault.
    assert!(!env.export().contains("config.d"));
    // Taken out: only the key file nothing names any more goes.
    let report = env.json(&[
        "host",
        "import",
        "--with-keys",
        "--remove-imported",
        "--delete-key-files",
        "--yes",
    ]);
    assert_eq!(
        report["deleted"],
        serde_json::json!([text(&ssh.join("a_key")), text(&ssh.join("a_key.pub"))])
    );
    let kept: Vec<_> = report["kept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["file"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kept, ["~/.ssh/id_ed25519", "~/.ssh/c_key"], "{report}");
    assert!(ssh.join("id_ed25519").exists() && ssh.join("c_key").exists());
    let include = format!("Include \"{}\"\n", text(&env.path("run/managed.conf")));
    assert_eq!(
        fs::read_to_string(ssh.join("config")).unwrap(),
        format!("{include}Include config.d/*\n")
    );
    for (label, fingerprint) in ["a_key", "id_ed25519", "c_key"].iter().zip(&fingerprints) {
        assert_eq!(env.key(label)["fingerprint"], fingerprint.as_str());
    }
}

#[test]
fn key_new_in_a_terminal_and_the_agent_has_it() {
    let env = Env::new();
    env.vault();
    let _agent = env.agent();
    let (status, shown) = terminal(
        &env,
        "6-key-new",
        &["key", "new"],
        &[
            ("Label for the key: ", "laptop"),
            ("Number [1-3, Enter for 3]: ", "2"),
            ("Number [1-2, Enter for 2]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    let key = env.key("laptop");
    assert!(
        shown.contains("✓ Key laptop created (ED25519 SHA256:"),
        "{shown}"
    );
    assert!(
        shown.contains(key["public_key"].as_str().unwrap()),
        "{shown}"
    );
    assert!(shown.contains("✓ Public key added to GitHub"), "{shown}");
    assert!(
        env.log("gh.log").contains("ssh-key add") && env.log("gh.log").contains("--title laptop")
    );
    // Unlinked keys are loaded too (any host may use them).
    assert!(env.offered().contains(key["public_key"].as_str().unwrap()));
    env.no_private_key_files();
}

#[test]
fn key_new_with_flags_only() {
    let env = Env::new();
    env.vault();
    env.fails(&["key", "new"], 2, "<LABEL>");
    env.fails(
        &["key", "new", "x", "--for", "nowhere"],
        5,
        "no Host line names nowhere",
    );
    env.fails(&["key", "new", "x", "--bits", "2048"], 2, "--bits");
    env.fails(
        &["key", "new", "x", "--type", "rsa", "--bits", "1024"],
        2,
        "2048",
    );
    env.fails(&["key", "new", "bad label"], 2, "invalid key label");
    let key = env.json(&[
        "key",
        "new",
        "deploy",
        "--type",
        "rsa",
        "--bits",
        "2048",
        "--for",
        "bastion",
        "--comment",
        "ci@example",
    ]);
    assert_eq!(key["label"], "deploy");
    assert_eq!(key["algorithm"], "ssh-rsa");
    assert_eq!(key["bits"], 2048);
    assert_eq!(key["comment"], "ci@example");
    assert_eq!(key["hosts"], serde_json::json!(["bastion"]));
    assert_eq!(key["storage"], "age");
    assert_eq!(
        env.ok(&["key", "pub", "deploy"]),
        format!("{} ci@example\n", key["public_key"].as_str().unwrap())
    );
    env.fails(&["key", "new", "deploy"], 2, "already exists");
    env.no_private_key_files();
    // With the agent unlocked, the key is there at once, with its comment.
    let _agent = env.agent();
    env.ok(&[
        "key",
        "new",
        "second",
        "--for",
        "bastion",
        "--comment",
        "second@ci",
        "--no-input",
    ]);
    let second = env.key("second");
    let offered = env.offered();
    assert!(
        offered.contains(&format!(
            "{} second@ci",
            second["public_key"].as_str().unwrap()
        )),
        "{offered}"
    );
}

#[test]
fn key_show_in_a_terminal_offers_to_copy() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "key",
        "new",
        "laptop",
        "--comment",
        "me@laptop",
        "--no-input",
    ]);
    let (status, shown) = terminal(
        &env,
        "7-key-show",
        &["key", "show", "laptop"],
        &[
            ("Number [1-3, Enter for 3]: ", "1"),
            ("Number [1-2, Enter for 2]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "Label:       laptop",
        "Copy to clipboard",
        "Add to GitHub with gh",
        "Done",
        "✓ Public key copied",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    let key = env.key("laptop");
    assert_eq!(
        env.log("clipboard"),
        format!("{} me@laptop", key["public_key"].as_str().unwrap())
    );
    // Without a terminal: no menu; key pub stays one line.
    let shown = env.ok(&["key", "show", "laptop", "--no-input"]);
    assert!(!shown.contains("Copy to clipboard") && shown.contains("Public key:  ssh-ed25519 "));
    assert_eq!(env.ok(&["key", "pub", "laptop"]).lines().count(), 1);
    env.fails(&["key", "show", "nope"], 5, "no SSH key");
}

#[test]
fn key_rotate_in_a_terminal_tests_the_new_key_and_retires_the_old_one() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--user",
        "deploy",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "web2",
        "--hostname",
        "web2.example",
        "--key",
        "web",
        "--no-input",
    ]);
    env.ok(&[
        "host",
        "add",
        "db",
        "--hostname",
        "db.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let old = env.key("web");
    let _agent = env.agent();
    // Not installed yet: the test login fails, and retiring defaults to no.
    let (status, shown) = terminal(
        &env,
        "8-key-rotate-not-installed",
        &["key", "rotate", "db"],
        &[
            ("Number [1-2, Enter for 2]: ", ""),
            ("with the new key? [Y/n] ", ""),
            ("Retire the old key anyway? [y/N] ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains(
            "✗ Could not log in to db with the new key: db: Permission denied (publickey)."
        ),
        "{shown}"
    );
    assert!(
        shown.contains("The old key stays. Later: kw key rotate db --finish"),
        "{shown}"
    );
    assert_eq!(env.key("db.new")["replaces"], "db");
    // The stub server accepts the new key once it is installed; copying it
    // stands in for that here.
    let (status, shown) = terminal(
        &env,
        "8-key-rotate",
        &["key", "rotate", "web"],
        &[
            ("Number [1-2, Enter for 2]: ", "1"),
            ("with the new key? [Y/n] ", ""),
            ("Retire the old key? [Y/n] ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    for needle in [
        "✓ Key web.new created (ED25519 SHA256:",
        "to replace web",
        "Both keys are offered for web, web2. Install the new public key on:",
        "web   deploy@web.example",
        "web2  web2.example",
        "Testing: ssh web with only the new key",
        "✓ Retired the old key",
    ] {
        assert!(shown.contains(needle), "missing {needle:?}:\n{shown}");
    }
    let new = env.key("web");
    assert_ne!(new["fingerprint"], old["fingerprint"]);
    assert_eq!(new["hosts"], serde_json::json!(["web", "web2"]));
    assert_eq!(new["replaces"], Value::Null);
    env.fails(&["key", "show", "web.new"], 5, "no SSH key");
    let offered = env.offered();
    assert!(offered.contains(new["public_key"].as_str().unwrap()));
    assert!(
        !offered.contains(old["public_key"].as_str().unwrap()),
        "old key retired from the agent"
    );
    // The test login used only the new key, through a private agent that
    // is gone afterwards.
    let ssh = env.log("ssh.log");
    assert!(
        ssh.contains("IdentitiesOnly=yes") && ssh.contains("IdentityAgent=/tmp/kw-test"),
        "{ssh}"
    );
    let socket = ssh
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix("IdentityAgent="))
        .unwrap();
    assert!(!Path::new(socket).parent().unwrap().exists(), "{socket}");
    // A server that lets another key in proves nothing about the new key:
    // the login fails, and retiring defaults to no.
    fs::write(env.path("log/accept-other"), "").unwrap();
    let (status, shown) = terminal(
        &env,
        "8-key-rotate-other-key",
        &["key", "rotate", "web"],
        &[
            ("Number [1-2, Enter for 2]: ", ""),
            ("with the new key? [Y/n] ", ""),
            ("Retire the old key anyway? [y/N] ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("✗ web accepted another key, not the new one"),
        "{shown}"
    );
    assert_eq!(env.key("web.new")["replaces"], "web");
}

#[test]
fn key_rotate_with_flags_only() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let old = env.key("web");
    env.fails(&["key", "rotate"], 2, "<KEY>");
    env.fails(&["key", "rotate", "nope"], 5, "no SSH key");
    env.fails(
        &["key", "rotate", "web", "--finish"],
        5,
        "no rotation of web is in progress",
    );
    let started = env.json(&["key", "rotate", "web"]);
    assert_eq!(started["old"]["label"], "web");
    assert_eq!(started["new"]["label"], "web.new");
    assert_eq!(started["new"]["replaces"], "web");
    assert_eq!(started["new"]["comment"], Value::Null);
    assert_eq!(started["new"]["hosts"], serde_json::json!(["web"]));
    assert_eq!(started["agent"], "not_running");
    // Both keys are offered for web in the meantime.
    assert_eq!(env.key("web")["hosts"], serde_json::json!(["web"]));
    let list = env.ok(&["key", "list"]);
    assert!(
        list.contains("web.new\t") && list.contains("\tweb\n"),
        "{list}"
    );
    env.fails(&["key", "rotate", "web"], 2, "is in progress");
    env.fails(
        &["key", "rotate", "web.new"],
        2,
        "is the new key of a rotation",
    );
    let finished = env.json(&["key", "rotate", "web", "--finish"]);
    assert_eq!(finished["removed"]["fingerprint"], old["fingerprint"]);
    assert_eq!(finished["key"]["label"], "web");
    assert_eq!(
        finished["key"]["fingerprint"],
        started["new"]["fingerprint"]
    );
    assert_eq!(finished["key"]["replaces"], Value::Null);
    env.fails(&["key", "show", "web.new"], 5, "no SSH key");
    env.fails(&["key", "rotate", "web", "--finish"], 5, "no rotation");
    // An RSA key rotates to RSA (at least 3072 bits) unless told otherwise.
    env.ok(&[
        "key",
        "new",
        "legacy",
        "--type",
        "rsa",
        "--bits",
        "2048",
        "--no-input",
    ]);
    let rsa = env.json(&["key", "rotate", "legacy", "--type", "ed25519"]);
    assert_eq!(rsa["new"]["algorithm"], "ssh-ed25519");
    env.no_private_key_files();
}

#[test]
fn key_rm_needs_unlink_or_a_terminal_for_a_linked_key() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let before = env.vault_bytes();
    env.fails(&["key", "rm", "web", "--yes"], 2, "pass --unlink");
    env.fails(&["key", "rm", "web", "--unlink"], 2, "pass --yes");
    assert_eq!(env.vault_bytes(), before);
    let (status, shown) = terminal(&env, "9-key-rm", &["key", "rm", "web"], &[("[y/N] ", "y")]);
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Remove SSH key web (SHA256:")
            && shown.contains("and its links to web? [y/N]"),
        "{shown}"
    );
    env.fails(&["key", "show", "web"], 5, "no SSH key");
    env.ok(&["key", "new", "other", "--for", "web", "--no-input"]);
    let removed = env.json(&["key", "rm", "other", "--yes", "--unlink"]);
    assert_eq!(removed["removed"]["hosts"], serde_json::json!(["web"]));
}

#[test]
fn a_change_updates_an_unlocked_agent_without_asking_for_the_passphrase_again() {
    let env = Env::new();
    env.vault();
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    // A passphrase-protected age identity: each kw process asks once.
    let plain = fs::read_to_string(env.path("age.txt")).unwrap();
    let passphrase = age::secrecy::SecretString::from("identity phrase".to_owned());
    let mut protected = Vec::new();
    let mut writer = age::Encryptor::with_user_passphrase(passphrase)
        .wrap_output(&mut protected)
        .unwrap();
    writer.write_all(plain.as_bytes()).unwrap();
    writer.finish().unwrap();
    let wrapped = env.path("age.txt.age");
    fs::write(&wrapped, protected).unwrap();
    env.ok(&["settings", "set", "age-key-file", text(&wrapped)]);
    env.ok(&["agent", "start"]);
    let _agent = Agent(&env);
    let prompt = "Passphrase for age identity";
    let (status, shown) = terminal(
        &env,
        "10-agent-unlock",
        &["agent", "unlock"],
        &[(prompt, "identity phrase")],
    );
    assert_eq!(status, 0, "{shown}");
    let (status, shown) = terminal(
        &env,
        "10-agent-refresh",
        &[
            "host",
            "add",
            "db",
            "--hostname",
            "db.example",
            "--new-key",
            "ed25519",
        ],
        &[
            (prompt, "identity phrase"),
            ("Number [1-3, Enter for 3]: ", ""),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert_eq!(
        shown.matches(prompt).count(),
        1,
        "one passphrase prompt:\n{shown}"
    );
    assert!(
        shown.contains("✓ Agent is unlocked and has the key, so `ssh db` works now"),
        "{shown}"
    );
    let db = env.json(&["agent", "status"]);
    assert_eq!(db["identities"], 2);
    assert!(
        env.managed()
            .unwrap()
            .contains("Host db\n    IdentityAgent")
    );
}

#[test]
fn an_unlocked_agent_stays_unlocked_when_the_vault_moves_to_a_post_quantum_key() {
    let env = Env::new();
    // A classic vault, as made before post-quantum keys (age deprecates
    // classic keys for new ones).
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let classic = env.path("classic.txt");
    fs::write(&classic, identity.to_string().expose_secret()).unwrap();
    env.ok(&["settings", "set", "age-key-file", text(&classic)]);
    env.ok(&[
        "vault",
        "init",
        "--recipient",
        &identity.to_public().to_string(),
    ]);
    env.ok(&[
        "host",
        "add",
        "web",
        "--hostname",
        "web.example",
        "--new-key",
        "ed25519",
        "--no-input",
    ]);
    let _agent = env.agent();
    let offered = env.offered();
    assert_eq!(offered.lines().count(), 1, "{offered}");

    // A new post-quantum key, protected with a passphrase from stdin.
    let mut child = env
        .command(&[
            "vault",
            "rekey",
            "--new-age-key",
            "--passphrase-stdin",
            "--yes",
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
        .write_all(b"new identity phrase\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(
        shown.contains("✓ Re-encrypted the vault as v3 for the post-quantum age key age1pq1")
            && shown.contains(
                "✓ The agent stays unlocked: it holds the re-encrypted vault. The next `kw \
                 agent unlock` asks for the new key's passphrase."
            )
            && shown.contains(&format!(
                "Once every machine has pulled v3, the old key file {} opens only copies from \
                 before it",
                text(&classic)
            )),
        "{shown}"
    );
    // The agent never saw either key file: it holds the re-encrypted
    // vault, offers the same key, and nothing is stale.
    assert_eq!(env.offered(), offered);
    let status = env.json(&["agent", "status"]);
    assert_eq!(status["identities"], 1, "{status}");
    assert_eq!(status["locked"], false, "{status}");
    // Locked, it unlocks with the new key's passphrase.
    env.ok(&["agent", "lock"]);
    let (status, shown) = terminal(
        &env,
        "20-unlock-after-rekey",
        &["agent", "unlock"],
        &[("Passphrase for age identity", "new identity phrase")],
    );
    assert_eq!(status, 0, "{shown}");
    assert_eq!(env.offered(), offered);
}
