#![cfg(unix)]
//! `kw migrate` on an sshp layout in a throwaway home. The migration runs
//! with that home; the fixture vault is made, and read afterwards, by kw with
//! explicit paths into it. Needs fnox (like cli.rs).

use age::secrecy::ExposeSecret;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const OLD_HEADER: &str = "# sshp-managed selected SSH config; replace through sshp.\n";
const NEW_HEADER: &str = "# keyward-managed selected SSH config; replace through kw.\n";

/// An sshp setup as sshp 0.1 left it: default locations, a stopped agent.
struct Old {
    dir: tempfile::TempDir,
    home: PathBuf,
    run: PathBuf,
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

impl Old {
    fn new() -> Self {
        // Short paths, like the other suites (socket paths elsewhere).
        let dir = tempfile::Builder::new()
            .prefix("kw-migrate")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        let run = dir.path().join("run");
        mkdir(&home);
        mkdir(&run);
        let old = Self { dir, home, run };

        // The age identity where sshp's README suggested it: it must stay.
        let config = old.home.join(".config/sshp");
        mkdir(&config);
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
        write(&ssh.join("config"), &old.user_config("sshp"), 0o644);
        write(
            &ssh.join("sshp-selected.conf"),
            format!("{OLD_HEADER}Host chosen\n    Port 2200\n").as_bytes(),
            0o600,
        );
        write(&ssh.join(".sshp-config.lock"), b"", 0o600);
        write(&ssh.join(".sshp-selected.lock"), b"", 0o600);
        mkdir(&old.run.join("sshp"));
        write(&old.run.join("sshp/daemon.lock"), b"", 0o600);
        old
    }

    fn vault(&self) -> PathBuf {
        self.home.join(".local/share/sshp/vault")
    }

    /// ~/.ssh/config with the Includes sshp's commands add, among bytes that
    /// must survive: CRLF, invalid UTF-8, comments and a missing final newline.
    fn user_config(&self, name: &str) -> Vec<u8> {
        [
            format!(
                "Include \"{}\"\n",
                self.run.join(name).join("managed.conf").display()
            )
            .as_bytes(),
            b"# mine \xff\r\nHost a\n  HostName a.example\r\n",
            format!(
                "Include \"{}\"\n",
                self.home
                    .join(format!(".ssh/{name}-selected.conf"))
                    .display()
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

    /// `kw migrate` with the throwaway home as HOME and nothing else set.
    fn migrate(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kw"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.run)
            .env("LC_ALL", "C")
            .arg("migrate")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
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
}

#[test]
fn migrates_an_sshp_setup_after_a_verified_backup_and_only_once() {
    let old = Old::new();
    let before = old.snapshot();
    let home = &old.home;

    let report = old.json(&["--yes"]);
    assert_eq!(report["applied"], true);
    let kinds: Vec<_> = report["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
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
        old.run.join("sshp"),
    ];
    let root = old.dir.path();
    for path in &changed {
        let original: BTreeMap<_, _> = before
            .iter()
            .filter(|(name, _)| root.join(name).starts_with(path))
            .map(|(name, (_, bytes))| (root.join(name), bytes))
            .collect();
        assert!(!original.is_empty(), "{path:?} was not in the fixture");
        for (name, bytes) in original {
            assert_eq!(
                &fs::read(copy(&name)).unwrap_or_default(),
                bytes,
                "{name:?}"
            );
            assert!(fs::symlink_metadata(copy(&name)).is_ok(), "{name:?}");
        }
    }

    // The vault moved whole, with its Git repository and the same bytes.
    let vault = home.join(".local/share/keyward/vault");
    let moved: Vec<_> = snapshot(&vault).into_iter().collect();
    let original: Vec<_> = snapshot(&copy(&old.vault())).into_iter().collect();
    assert_eq!(moved.len(), original.len());
    for ((name, (mode, bytes)), (copied, (_, expected))) in moved.iter().zip(&original) {
        assert_eq!((name, bytes), (copied, expected));
        let was = before[&old
            .vault()
            .join(name)
            .strip_prefix(root)
            .unwrap()
            .to_owned()]
            .0;
        assert_eq!(*mode, was, "{name:?} changed mode");
    }
    assert!(vault.join(".git").is_dir());
    assert!(!home.join(".local/share/sshp").exists());

    // Settings keep their content (and the age identity path); the identity stays.
    let config = |name: &str| fs::read(home.join(".config").join(name)).unwrap();
    assert_eq!(
        config("keyward/settings.toml"),
        fs::read(copy(&home.join(".config/sshp/settings.toml"))).unwrap()
    );
    assert_eq!(
        config("keyward/fnox.toml"),
        b"[providers.store]\ntype = \"age\"\n"
    );
    assert_eq!(
        fs::read_dir(home.join(".config/sshp")).unwrap().count(),
        1,
        "only the age identity stays"
    );
    assert_eq!(
        config("sshp/age.txt"),
        before[&home
            .join(".config/sshp/age.txt")
            .strip_prefix(root)
            .unwrap()
            .to_owned()]
            .1
    );

    // Only the Include lines changed; the mode of ~/.ssh/config stayed.
    let ssh = home.join(".ssh");
    assert_eq!(
        fs::read(ssh.join("config")).unwrap(),
        old.user_config("keyward")
    );
    assert_eq!(
        fs::metadata(ssh.join("config")).unwrap().mode() & 0o7777,
        0o644
    );
    assert_eq!(
        fs::read_to_string(ssh.join("keyward-selected.conf")).unwrap(),
        format!("{NEW_HEADER}Host chosen\n    Port 2200\n")
    );
    assert_eq!(
        fs::metadata(ssh.join("keyward-selected.conf"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    for gone in [
        ssh.join("sshp-selected.conf"),
        ssh.join(".sshp-config.lock"),
        ssh.join(".sshp-selected.lock"),
        old.run.join("sshp"),
    ] {
        assert!(
            fs::symlink_metadata(&gone).is_err(),
            "{gone:?} is still there"
        );
    }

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
    ok(old.keyward(&["host", "import", "--yes", text(&hosts)]));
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
    let backups = fs::read_dir(home.join(".local/share/keyward"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("migration-backup-")
        })
        .count();
    assert_eq!(backups, 1);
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

#[test]
fn refuses_while_sshp_runs_or_keyward_files_exist() {
    let old = Old::new();
    // A running agent holds its daemon lock; a running command, its lock.
    for (lock, needle) in [
        (old.run.join("sshp/daemon.lock"), "`sshp agent stop`"),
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
    // Then it goes ahead.
    assert_eq!(old.json(&["--yes"])["applied"], true);
}

#[test]
fn keeps_one_include_when_keyward_is_already_included() {
    let old = Old::new();
    let config = old.home.join(".ssh/config");
    let keyward = format!(
        "Include \"{}\"\n",
        old.run.join("keyward/managed.conf").display()
    );
    // sshp's runtime as another environment named it: only a warning.
    let elsewhere = "Include /elsewhere/sshp/managed.conf\n";
    let original = [
        keyward.as_bytes(),
        elsewhere.as_bytes(),
        &old.user_config("sshp"),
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
    // The sshp line went; the rest is as before, selected Include rewritten.
    let updated = old.user_config("keyward");
    let rest = &updated[keyward.len()..];
    assert_eq!(
        fs::read(&config).unwrap(),
        [keyward.as_bytes(), elsewhere.as_bytes(), rest].concat()
    );
    assert_eq!(fs::metadata(&config).unwrap().mode() & 0o777, 0o600);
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
