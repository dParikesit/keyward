#![cfg(unix)]
//! `kw migrate` on an sshp layout in a throwaway home. The migration runs
//! with that home; the fixture vault is made, and read afterwards, by kw with
//! explicit paths into it. Needs fnox (like cli.rs).

use age::secrecy::ExposeSecret;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt, symlink},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

const OLD_HEADER: &str = "# sshp-managed selected SSH config; replace through sshp.\n";
const NEW_HEADER: &str = "# keyward-managed selected SSH config; replace through kw.\n";

/// Where sshp's agent kept its runtime directory.
#[derive(Clone, Copy, PartialEq)]
enum Runtime {
    /// In `$XDG_RUNTIME_DIR`.
    Xdg,
    /// In `$TMPDIR`, as on a Mac.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    TmpDir,
    /// In ~/.sshp/run, without a private runtime parent.
    Fallback,
}

/// An sshp setup as sshp 0.1 left it: default locations, a stopped agent.
struct Old {
    dir: tempfile::TempDir,
    home: PathBuf,
    /// sshp's agent runtime directory, and keyward's in its place.
    runtime: (PathBuf, PathBuf),
    /// The environment of `kw migrate` besides PATH, HOME and LC_ALL.
    env: Vec<(&'static str, OsString)>,
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn mkdir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn ok(out: Output) -> String {
    assert!(out.status.success(), "{}", stderr(&out));
    String::from_utf8(out.stdout).unwrap()
}

fn gone(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err()
}

/// Every entry below `root`: its mode and its bytes or symlink target.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    fn walk(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
        let meta = fs::symlink_metadata(path).unwrap();
        let content = if meta.is_symlink() {
            fs::read_link(path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else if meta.is_file() {
            fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        let name = path.strip_prefix(root).unwrap().to_owned();
        out.insert(name, (meta.mode(), content));
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(root, &entry.unwrap().path(), out);
            }
        }
    }
    let mut out = BTreeMap::new();
    if fs::symlink_metadata(root).is_ok() {
        walk(root, root, &mut out);
    }
    out
}

fn kinds(report: &Value) -> Vec<&str> {
    report["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect()
}

impl Old {
    fn new() -> Self {
        Self::with(Runtime::Xdg)
    }

    fn with(kind: Runtime) -> Self {
        // Short paths, like the other suites.
        let dir = tempfile::Builder::new()
            .prefix("kw-migrate")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        let run = dir.path().join("run");
        mkdir(&home);
        mkdir(&run);
        let (runtime, env) = match kind {
            // With TMPDIR as a Mac has it too (to the same directory).
            Runtime::Xdg => (
                (run.join("sshp"), run.join("keyward")),
                vec![
                    ("XDG_RUNTIME_DIR", run.clone().into_os_string()),
                    ("TMPDIR", format!("{}/", run.display()).into()),
                ],
            ),
            // macOS's TMPDIR ends with a slash.
            Runtime::TmpDir => (
                (run.join("sshp"), run.join("keyward")),
                vec![("TMPDIR", format!("{}/", run.display()).into())],
            ),
            Runtime::Fallback => (
                (home.join(".sshp/run"), home.join(".keyward/run")),
                Vec::new(),
            ),
        };
        let old = Self {
            dir,
            home,
            runtime,
            env,
        };

        // The age identity where sshp's README suggested it: it must stay.
        let config = old.home.join(".config/sshp");
        mkdir(&config);
        // sshp's keys were classic X25519 ones, which age deprecates.
        #[allow(deprecated)]
        let identity = age::x25519::Identity::generate();
        write(
            &config.join("age.txt"),
            identity.to_string().expose_secret().as_bytes(),
            0o600,
        );
        // A real vault with Git (no commits, no remote) at sshp's location,
        // its record named as sshp named it.
        let vault = old.vault();
        let setup = |args: &[&str]| {
            ok(old
                .kw(args)
                .env("KEYWARD_REPO", &vault)
                .env("XDG_CONFIG_HOME", old.dir.path().join("setup"))
                .output()
                .unwrap())
        };
        setup(&[
            "settings",
            "set",
            "age-key-file",
            text(&config.join("age.txt")),
        ]);
        let recipient = identity.to_public().to_string();
        setup(&["vault", "init", "--recipient", &recipient]);
        let hosts = old.dir.path().join("hosts");
        fs::write(&hosts, "Host work\n    HostName work.example\n").unwrap();
        setup(&["host", "import", text(&hosts)]);
        let file = vault.join("vault.toml");
        let sealed = fs::read_to_string(&file).unwrap();
        let header = "[secrets.KEYWARD_VAULT]";
        assert_eq!(sealed.matches(header).count(), 1, "{sealed}");
        write(
            &file,
            sealed.replace(header, "[secrets.SSHP_VAULT]").as_bytes(),
            0o600,
        );
        fs::remove_file(vault.with_file_name("vault.keyward.lock")).unwrap();
        write(&vault.with_file_name("vault.sshp.lock"), b"", 0o600);

        let settings = format!(
            "age-key-file = \"{}\"\nagent-lock = \"1h\"\n",
            config.join("age.txt").display()
        );
        write(&config.join("settings.toml"), settings.as_bytes(), 0o600);
        write(
            &config.join("fnox.toml"),
            b"[providers.store]\ntype = \"age\"\n",
            0o600,
        );
        write(&config.join(".settings.lock"), b"", 0o600);

        let ssh = old.home.join(".ssh");
        mkdir(&ssh);
        write(&ssh.join("config"), &old.user_config(true), 0o644);
        write(
            &ssh.join("sshp-selected.conf"),
            format!("{OLD_HEADER}Host chosen\n    Port 2200\n").as_bytes(),
            0o600,
        );
        write(&ssh.join(".sshp-config.lock"), b"", 0o600);
        write(&ssh.join(".sshp-selected.lock"), b"", 0o600);
        mkdir(&old.runtime.0);
        write(&old.runtime.0.join("daemon.lock"), b"", 0o600);
        old
    }

    fn vault(&self) -> PathBuf {
        self.home.join(".local/share/sshp/vault")
    }

    /// ~/.ssh/config with the Includes sshp's commands add (`former`) or
    /// keyward's in their place, among bytes that must survive: CRLF,
    /// invalid UTF-8, comments and a missing final newline.
    fn user_config(&self, former: bool) -> Vec<u8> {
        let (runtime, selected) = if former {
            (&self.runtime.0, "sshp-selected.conf")
        } else {
            (&self.runtime.1, "keyward-selected.conf")
        };
        [
            format!("Include \"{}\"\n", runtime.join("managed.conf").display()).as_bytes(),
            b"# mine \xff\r\nHost a\n  HostName a.example\r\n",
            format!(
                "Include \"{}\"\n",
                self.home.join(".ssh").join(selected).display()
            )
            .as_bytes(),
            b"Host *\n\tServerAliveInterval 9",
        ]
        .concat()
    }

    fn kw(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("KEYWARD_RUNTIME_DIR", self.dir.path().join("r"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null());
        // Tool shims (such as mise) may need the real HOME to find fnox.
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

    /// keyward after the migration, at its default locations in the home.
    fn keyward(&self, args: &[&str]) -> Output {
        self.kw(args)
            .env("KEYWARD_REPO", self.home.join(".local/share/keyward/vault"))
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .output()
            .unwrap()
    }

    /// `kw migrate` with the throwaway home as HOME and little else.
    fn migrate_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.home)
            .env("LC_ALL", "C")
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .arg("migrate")
            .args(args)
            .stdin(Stdio::null());
        cmd
    }

    fn migrate(&self, args: &[&str]) -> Output {
        self.migrate_command(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = ok(self.migrate(&args));
        assert_eq!(out.lines().count(), 1, "{out}");
        serde_json::from_str(&out).unwrap()
    }

    fn snapshot(&self) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        snapshot(self.dir.path())
    }

    /// Fails with exit code 1 naming `needle`, and changes nothing.
    fn refuses(&self, needle: &str) {
        let before = self.snapshot();
        let out = self.migrate(&["--yes"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(stderr(&out).contains(needle), "{}", stderr(&out));
        assert!(out.stdout.is_empty());
        assert_eq!(self.snapshot(), before, "a refused migration changed files");
    }

    /// The state after a complete migration of the fixture.
    fn assert_migrated(&self) {
        let home = &self.home;
        let vault = home.join(".local/share/keyward/vault");
        assert!(vault.join(".git").is_dir() && vault.join("vault.toml").is_file());
        assert!(gone(&home.join(".local/share/sshp")));
        assert!(home.join(".config/keyward/settings.toml").is_file());
        assert_eq!(
            fs::read(home.join(".config/keyward/fnox.toml")).unwrap(),
            b"[providers.store]\ntype = \"age\"\n"
        );
        let left: Vec<_> = fs::read_dir(home.join(".config/sshp"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["age.txt"], "only the age identity stays");
        let ssh = home.join(".ssh");
        assert_eq!(
            fs::read(ssh.join("config")).unwrap(),
            self.user_config(false)
        );
        assert_eq!(
            fs::read_to_string(ssh.join("keyward-selected.conf")).unwrap(),
            format!("{NEW_HEADER}Host chosen\n    Port 2200\n")
        );
        for path in [
            ssh.join("sshp-selected.conf"),
            ssh.join(".sshp-config.lock"),
            ssh.join(".sshp-selected.lock"),
            self.runtime.0.clone(),
            home.join(".sshp"),
        ] {
            assert!(gone(&path), "{path:?} is still there");
        }
    }

    fn backups(&self) -> usize {
        fs::read_dir(self.home.join(".local/share/keyward"))
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("migration-backup-")
            })
            .count()
    }
}

#[test]
fn migrates_an_sshp_setup_after_a_verified_backup_and_only_once() {
    let old = Old::new();
    let before = old.snapshot();
    let home = &old.home;

    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    assert_eq!(
        kinds(&report),
        [
            "move", "move", "move", "move", "edit", "edit", "remove", "remove", "remove", "remove",
            "remove", "remove"
        ],
        "{report}"
    );
    assert_eq!(
        report["kept"],
        serde_json::json!([text(&home.join(".config/sshp/age.txt"))])
    );
    assert_eq!(report["warnings"], serde_json::json!([]));

    // The backup: private, and identical to everything before the change.
    let backup = PathBuf::from(report["backup"].as_str().unwrap());
    assert!(backup.starts_with(home.join(".local/share/keyward")));
    let meta = fs::symlink_metadata(&backup).unwrap();
    assert!(meta.is_dir() && meta.mode() & 0o777 == 0o700);
    let copy = |path: &Path| backup.join(path.strip_prefix("/").unwrap());
    let changed = [
        old.vault(),
        home.join(".local/share/sshp/vault.sshp.lock"),
        home.join(".config/sshp/settings.toml"),
        home.join(".config/sshp/fnox.toml"),
        home.join(".config/sshp/.settings.lock"),
        home.join(".ssh/config"),
        home.join(".ssh/sshp-selected.conf"),
        home.join(".ssh/.sshp-config.lock"),
        home.join(".ssh/.sshp-selected.lock"),
        old.runtime.0.clone(),
    ];
    let root = old.dir.path();
    for path in &changed {
        let original: BTreeMap<_, _> = before
            .iter()
            .filter(|(name, _)| root.join(name).starts_with(path))
            .map(|(name, entry)| (root.join(name), entry))
            .collect();
        assert!(!original.is_empty(), "{path:?} was not in the fixture");
        for (name, (mode, bytes)) in original {
            let meta = fs::symlink_metadata(copy(&name)).unwrap();
            assert_eq!(meta.mode() & 0o777, mode & 0o777, "{name:?}");
            assert_eq!(
                &fs::read(copy(&name)).unwrap_or_default(),
                bytes,
                "{name:?}"
            );
        }
    }

    // The vault moved whole, with its Git repository, modes and bytes.
    let vault = home.join(".local/share/keyward/vault");
    let moved: Vec<_> = snapshot(&vault).into_iter().collect();
    let original: Vec<_> = snapshot(&copy(&old.vault())).into_iter().collect();
    assert_eq!(moved, original);
    old.assert_migrated();
    // Settings keep their content (and the age identity path); the identity stays.
    let config = |name: &str| fs::read(home.join(".config").join(name)).unwrap();
    assert_eq!(
        config("keyward/settings.toml"),
        fs::read(copy(&home.join(".config/sshp/settings.toml"))).unwrap()
    );
    let identity = home.join(".config/sshp/age.txt");
    assert_eq!(
        config("sshp/age.txt"),
        before[identity.strip_prefix(root).unwrap()].1
    );
    // Only the Include lines changed; the mode of ~/.ssh/config stayed.
    let ssh = home.join(".ssh");
    assert_eq!(
        fs::metadata(ssh.join("config")).unwrap().mode() & 0o7777,
        0o644
    );
    assert_eq!(
        fs::metadata(ssh.join("keyward-selected.conf"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );

    // The vault opens where it is, with the identity where it was, and is
    // saved under keyward's record name.
    let sealed = fs::read(vault.join("vault.toml")).unwrap();
    assert!(ok(old.keyward(&["host", "export"])).contains("HostName work.example"));
    assert_eq!(
        fs::read(vault.join("vault.toml")).unwrap(),
        sealed,
        "reading re-encrypted"
    );
    let hosts = old.dir.path().join("more-hosts");
    fs::write(&hosts, "Host other\n").unwrap();
    ok(old.keyward(&["host", "import", "--replace", "--yes", text(&hosts)]));
    let resealed = fs::read_to_string(vault.join("vault.toml")).unwrap();
    assert!(resealed.contains("[secrets.KEYWARD_VAULT]") && !resealed.contains("SSHP_VAULT"));
    assert_eq!(ok(old.keyward(&["host", "export"])), "Host other\n");

    // A second run finds nothing to do and changes nothing.
    let after = old.snapshot();
    let again = old.json(&["--yes"]);
    assert_eq!(again["applied"], false);
    assert_eq!(again["actions"], serde_json::json!([]));
    assert_eq!(old.snapshot(), after);
    let out = ok(old.migrate(&[]));
    assert!(out.contains("Nothing to migrate"), "{out}");
    assert_eq!(old.backups(), 1);
}

#[test]
fn shows_the_plan_and_changes_nothing_without_yes() {
    let old = Old::new();
    let before = old.snapshot();
    let out = ok(old.migrate(&[]));
    assert!(out.contains("Dry run: nothing was changed"), "{out}");
    assert!(
        out.contains("(vault repository)") && out.contains("migration-backup-"),
        "{out}"
    );
    for args in [&[][..], &["--dry-run"]] {
        let plan = old.json(args);
        assert_eq!(plan["applied"], false);
        assert_eq!(plan["backup"], Value::Null);
        assert_eq!(plan["actions"].as_array().unwrap().len(), 12, "{plan}");
        assert_eq!(plan["actions"][0]["action"], "move");
        assert_eq!(plan["actions"][0]["from"], text(&old.vault()));
        assert_eq!(
            plan["actions"][0]["to"],
            text(&old.home.join(".local/share/keyward/vault"))
        );
    }
    let conflict = old.migrate(&["--dry-run", "--yes"]);
    assert_eq!(conflict.status.code(), Some(2), "{}", stderr(&conflict));
    assert_eq!(old.snapshot(), before);
}

/// Runs `cmd` on a new pseudo-terminal and answers its question, after
/// `meanwhile` runs.
fn on_terminal(mut cmd: Command, answer: &str, meanwhile: impl FnOnce()) -> (i32, String) {
    let mut meanwhile = Some(meanwhile);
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
    drop(cmd); // close our copies of the terminal's child side
    let mut shown = Vec::new();
    let mut answered = false;
    let deadline = Instant::now() + Duration::from_secs(60);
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
        if !answered && String::from_utf8_lossy(&shown).contains("[y/N]") {
            if let Some(meanwhile) = meanwhile.take() {
                meanwhile();
            }
            let line = format!("{answer}\n");
            let written =
                unsafe { libc::write(master.as_raw_fd(), line.as_ptr().cast(), line.len()) };
            assert_eq!(written, line.len() as isize);
            answered = true;
        }
    }
    let status = child.wait().unwrap();
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(answered, "never asked:\n{shown}");
    (status.code().unwrap_or(-1), shown)
}

#[test]
fn a_terminal_is_shown_the_plan_and_asked() {
    let old = Old::new();
    let before = old.snapshot();
    let (code, shown) = on_terminal(old.migrate_command(&[]), "n", || ());
    assert_eq!(code, 1, "{shown}");
    assert!(
        shown.contains("(vault repository)") && shown.contains("cancelled"),
        "{shown}"
    );
    assert_eq!(old.snapshot(), before);
    // With --json the plan goes to stderr; stdout is the report.
    // What changes while the question is open is not migrated blindly.
    let fnox = old.home.join(".config/sshp/fnox.toml");
    let (code, shown) = on_terminal(old.migrate_command(&[]), "y", || {
        fs::remove_file(&fnox).unwrap()
    });
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("changed while you were asked"), "{shown}");
    assert!(old.vault().is_dir() && gone(&old.home.join(".local/share/keyward")));
    write(&fnox, b"[providers.store]\ntype = \"age\"\n", 0o600);
    assert_eq!(old.snapshot(), before);
    let (code, shown) = on_terminal(old.migrate_command(&["--json"]), "y", || ());
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("\"applied\":true"), "{shown}");
    old.assert_migrated();
}

#[test]
fn refuses_while_sshp_runs_or_keyward_files_exist() {
    let old = Old::new();
    // A running agent holds its daemon lock, in any of sshp's runtime
    // directories; a running command holds its lock.
    let other_runtime = old.home.join(".sshp/run");
    mkdir(&other_runtime);
    write(&other_runtime.join("daemon.lock"), b"", 0o600);
    for (lock, needle) in [
        (old.runtime.0.join("daemon.lock"), "`sshp agent stop`"),
        (other_runtime.join("daemon.lock"), "`sshp agent stop`"),
        (
            old.home.join(".local/share/sshp/vault.sshp.lock"),
            "an sshp command is running",
        ),
        (
            old.home.join(".ssh/.sshp-config.lock"),
            "an sshp command is running",
        ),
    ] {
        let held = File::open(&lock).unwrap();
        held.lock().unwrap();
        old.refuses(needle);
        drop(held);
    }
    // Never replaces keyward's vault, settings, fnox config or selected export.
    for (path, dir) in [
        (old.home.join(".local/share/keyward/vault"), true),
        (old.home.join(".config/keyward/settings.toml"), false),
        (old.home.join(".config/keyward/fnox.toml"), false),
        (old.home.join(".ssh/keyward-selected.conf"), false),
    ] {
        mkdir(path.parent().unwrap());
        if dir {
            mkdir(&path);
        } else {
            write(&path, b"keyward's own\n", 0o600);
        }
        old.refuses("kw migrate never replaces");
        if dir {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }
    // Then it goes ahead, and cleans up both of sshp's runtime directories.
    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    old.assert_migrated();
}

#[test]
fn finds_every_runtime_directory_sshp_can_have_used() {
    // Without a private runtime parent, sshp used ~/.sshp/run.
    let old = Old::with(Runtime::Fallback);
    assert!(old.user_config(true).starts_with(b"Include \""));
    let custom = old.dir.path().join("custom");
    mkdir(&custom);
    write(&custom.join("daemon.lock"), b"", 0o600);
    let mut old = old;
    old.env.extend([
        ("SSHP_RUNTIME_DIR", custom.clone().into_os_string()),
        (
            "SSH_AUTH_SOCK",
            old.runtime.0.join("agent.sock").into_os_string(),
        ),
    ]);
    // An agent in SSHP_RUNTIME_DIR runs: no migration.
    let held = File::open(custom.join("daemon.lock")).unwrap();
    held.lock().unwrap();
    old.refuses("`sshp agent stop`");
    drop(held);
    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    let warnings = report["warnings"].to_string();
    for needle in [
        "SSHP_RUNTIME_DIR is set, but keyward reads KEYWARD_RUNTIME_DIR",
        "SSH_AUTH_SOCK is sshp's agent socket",
        &format!("{}", old.runtime.1.join("agent.sock").display()),
    ] {
        assert!(warnings.contains(needle), "{needle} in {warnings}");
    }
    // A Mac's usual runtime parent, TMPDIR, is missing here.
    assert_eq!(
        warnings.contains("TMPDIR is not your private temporary directory"),
        cfg!(target_os = "macos"),
        "{warnings}"
    );
    old.assert_migrated();
    assert!(gone(&custom));
}

#[cfg(target_os = "macos")]
#[test]
fn finds_sshps_runtime_in_tmpdir_on_a_mac() {
    let old = Old::with(Runtime::TmpDir);
    assert_eq!(old.json(&["--yes"])["applied"], true);
    old.assert_migrated();
}

#[test]
fn finishes_a_migration_that_stopped() {
    let old = Old::new();
    // ~/.config cannot take keyward's settings: the vault moves, then it stops.
    let config = old.home.join(".config");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o500)).unwrap();
    let out = old.migrate(&["--yes"]);
    fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("the migration stopped at")
            && stderr(&out).contains("run kw migrate again"),
        "{}",
        stderr(&out)
    );
    assert!(gone(&old.vault()));
    assert!(old.home.join(".config/sshp/settings.toml").is_file());
    // Run again: it finishes what is left.
    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    assert_eq!(report["actions"][0]["what"], "settings", "{report}");
    old.assert_migrated();
    assert_eq!(old.backups(), 2);
}

#[test]
fn finishes_a_selected_export_that_was_already_written() {
    let old = Old::new();
    // A run that stopped between writing keyward's copy and removing sshp's.
    let ssh = old.home.join(".ssh");
    write(
        &ssh.join("keyward-selected.conf"),
        format!("{NEW_HEADER}Host chosen\n    Port 2200\n").as_bytes(),
        0o600,
    );
    let report = old.json(&["--yes"]);
    let removed = report["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["what"] == "selected export, already moved")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(removed["path"], text(&ssh.join("sshp-selected.conf")));
    old.assert_migrated();
    // Anything else there is still never replaced.
    let other = Old::new();
    write(
        &other.home.join(".ssh/keyward-selected.conf"),
        format!("{NEW_HEADER}Host different\n").as_bytes(),
        0o600,
    );
    other.refuses("kw migrate never replaces");
}

#[test]
fn leaves_a_linked_or_shared_ssh_config_and_says_so() {
    // A symlink (to a dotfiles copy, say) stays a symlink, its target as it was.
    let old = Old::new();
    let ssh = old.home.join(".ssh");
    let dotfile = old.dir.path().join("dotfiles-ssh-config");
    write(&dotfile, &old.user_config(true), 0o600);
    fs::remove_file(ssh.join("config")).unwrap();
    symlink(&dotfile, ssh.join("config")).unwrap();
    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    assert!(!kinds(&report).contains(&"edit"), "{report}");
    assert!(
        report["warnings"]
            .to_string()
            .contains("is not a regular file, so kw migrate leaves it"),
        "{report}"
    );
    assert!(
        fs::symlink_metadata(ssh.join("config"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(fs::read(&dotfile).unwrap(), old.user_config(true));

    // A config others can write is left alone too.
    let old = Old::new();
    let config = old.home.join(".ssh/config");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o664)).unwrap();
    let report = old.json(&["--yes"]);
    assert!(!kinds(&report).contains(&"edit"), "{report}");
    assert!(
        report["warnings"]
            .to_string()
            .contains("is not yours alone"),
        "{report}"
    );
    assert_eq!(fs::read(&config).unwrap(), old.user_config(true));
}

#[test]
fn keeps_which_include_comes_first() {
    let old = Old::new();
    let config = old.home.join(".ssh/config");
    let keyward = format!(
        "Include \"{}\"\n",
        old.runtime.1.join("managed.conf").display()
    );
    // sshp's runtime as another environment named it: only a warning.
    let elsewhere = "Include /elsewhere/sshp/managed.conf\n";
    let original = [
        keyward.as_bytes(),
        elsewhere.as_bytes(),
        &old.user_config(true),
    ]
    .concat();
    write(&config, &original, 0o600);
    let report = old.json(&["--yes"]);
    let edits: Vec<_> = report["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "edit")
        .collect();
    assert_eq!(edits.len(), 2, "{report}");
    // keyward's Include comes first for every host: sshp's line goes.
    assert_eq!(edits[0]["line"], 3);
    assert_eq!(edits[0]["to"], Value::Null);
    assert!(
        edits[1]["to"]
            .as_str()
            .unwrap()
            .contains("keyward-selected.conf")
    );
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains("line 2 mentions an sshp file"),
        "{warnings}"
    );
    let updated = old.user_config(false);
    let rest = &updated[keyward.len()..];
    assert_eq!(
        fs::read(&config).unwrap(),
        [keyward.as_bytes(), elsewhere.as_bytes(), rest].concat()
    );
    assert_eq!(fs::metadata(&config).unwrap().mode() & 0o777, 0o600);

    // keyward's Include later on: removing sshp's line would change what
    // OpenSSH reads first, so it is rewritten in place, with a warning.
    let old = Old::new();
    let config = old.home.join(".ssh/config");
    let keyward = format!(
        "Include \"{}\"\n",
        old.runtime.1.join("managed.conf").display()
    );
    let original = [&old.user_config(true)[..], b"\n", keyward.as_bytes()].concat();
    write(&config, &original, 0o600);
    let report = old.json(&["--yes"]);
    assert_eq!(report["actions"][4]["line"], 1, "{report}");
    assert!(report["actions"][4]["to"].is_string(), "{report}");
    assert!(
        report["warnings"]
            .to_string()
            .contains("too; OpenSSH reads it twice"),
        "{report}"
    );
    assert_eq!(
        fs::read(&config).unwrap(),
        [&old.user_config(false)[..], b"\n", keyward.as_bytes()].concat()
    );

    // Two of sshp's Includes of the same file both become keyward's: the
    // duplicate stays, with a warning.
    let old = Old::new();
    let config = old.home.join(".ssh/config");
    let line = |runtime: &Path| format!("Include \"{}\"\n", runtime.join("managed.conf").display());
    let original = [
        &old.user_config(true)[..],
        b"\n",
        line(&old.runtime.0).as_bytes(),
    ]
    .concat();
    write(&config, &original, 0o600);
    let report = old.json(&["--yes"]);
    assert!(
        report["warnings"]
            .to_string()
            .contains("at line 1 too; OpenSSH reads it twice"),
        "{report}"
    );
    assert_eq!(
        fs::read(&config).unwrap(),
        [
            &old.user_config(false)[..],
            b"\n",
            line(&old.runtime.1).as_bytes()
        ]
        .concat()
    );
}

#[test]
fn never_takes_keywards_own_runtime_for_sshps() {
    // keyward's agent runs in what was sshp's runtime directory.
    let mut old = Old::new();
    let runtime = old.runtime.0.clone();
    old.env
        .push(("KEYWARD_RUNTIME_DIR", runtime.clone().into_os_string()));
    let held = File::open(runtime.join("daemon.lock")).unwrap();
    held.lock().unwrap();
    let report = old.json(&["--yes"]);
    drop(held);
    assert_eq!(report["applied"], true);
    assert!(runtime.join("daemon.lock").is_file());
    // Its Include already names keyward's runtime config: it stays, quietly.
    assert!(
        !report["warnings"]
            .to_string()
            .contains("mentions an sshp file"),
        "{report}"
    );
    let config = fs::read(old.home.join(".ssh/config")).unwrap();
    let expected = old.user_config(true);
    let first = expected.iter().position(|b| *b == b'\n').unwrap() + 1;
    assert_eq!(config[..first], expected[..first]);
    assert!(String::from_utf8_lossy(&config).contains("keyward-selected.conf"));
}

#[test]
fn finds_nothing_in_a_home_without_sshp() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kw"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", dir.path())
        .args(["migrate", "--yes", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let report: Value = serde_json::from_str(&ok(out)).unwrap();
    assert_eq!(report["applied"], false);
    assert_eq!(report["actions"], serde_json::json!([]));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
