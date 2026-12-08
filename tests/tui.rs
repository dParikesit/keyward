#![cfg(unix)]
//! The editor (`kw` without a command), driven by key scripts on a test
//! screen (debug builds read KEYWARD_TUI_SCRIPT) and once on a real
//! pseudo-terminal. Every test has its own HOME, vault, runtime directory,
//! git configuration and PATH: gh, pbcopy and ssh-copy-id are stubs that
//! record what they get, and `https://github.com/tester/…` is a local bare
//! repository. Needs Git and a real fnox, 1.52.0 or newer for post-quantum
//! vault keys (KEYWARD_TEST_FNOX for a shim).
//! With KEYWARD_TUI_CAPTURES=DIR every screen a script snapshots is kept
//! there, named after the test.

use age::secrecy::ExposeSecret;
use serde_json::Value;
use std::{
    collections::BTreeMap,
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

const STUBS: &[(&str, &str)] = &[
    ("pbcopy", "#!/bin/sh\ncat > \"$STUB_LOG/clipboard\"\n"),
    (
        "gh",
        "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG/gh.log\"\n\
         case \"$1 $2\" in\n  \"api user\") echo tester ;;\n  \"api --paginate\") echo '[]' ;;\nesac\n\
         exit 0\n",
    ),
    (
        "ssh-copy-id",
        "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG/ssh-copy-id.log\"\nexit 0\n",
    ),
];

/// The configuration every test starts from (as `kw host import` reads it).
const CONFIG: &str = "\
# My hosts
AddKeysToAgent yes

Host github.com
    HostName github.com
    User git

# Work: everything goes through the bastion
Host bastion
    HostName bastion.corp.example.com
    User dpk
    Port 2222

Host app-* db-*.internal
    ProxyJump bastion
    User deploy

Host homelab
    HostName 192.168.1.20
    User pi

Host vps
    HostName vps.example.net
    User root

Host *
    ServerAliveInterval 60
";

const PHRASE: &str = "fixture age passphrase";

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

/// A shared remote and the tools every machine uses.
struct World {
    dir: tempfile::TempDir,
    fnox: PathBuf,
}

impl World {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-tui")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path();
        for sub in ["gh", "bin", "log", "work"] {
            fs::create_dir(root.join(sub)).unwrap();
        }
        for (name, script) in STUBS {
            let path = root.join("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            root.join("gitconfig"),
            format!(
                "[init]\n\tdefaultBranch = main\n\
                 [user]\n\tname = Ada Lovelace\n\temail = ada@example.invalid\n\
                 [url \"file://{}/gh/\"]\n\tinsteadOf = https://github.com/tester/\n\
                 [url \"file:///nonexistent/\"]\n\tinsteadOf = https://\n\tinsteadOf = http://\n\
                 \tinsteadOf = ssh://\n\tinsteadOf = git@\n",
                root.display()
            ),
        )
        .unwrap();
        let out = Command::new("git")
            .args(["init", "-q", "--bare"])
            .arg(root.join("gh/vault"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", root.join("gitconfig"))
            .output()
            .unwrap();
        assert!(out.status.success());
        Self { dir, fnox: fnox() }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.path("log").join(name)).unwrap_or_default()
    }

    fn machine(&self, name: &str) -> Machine<'_> {
        let home = self.path(name);
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::set_permissions(home.join(".ssh"), fs::Permissions::from_mode(0o700)).unwrap();
        Machine {
            world: self,
            repo: home.join("vault"),
            runtime: self.path(&format!("r{name}")),
            home,
        }
    }

    /// git config of the tests' global configuration.
    fn git_config(&self, key: &str) -> Option<String> {
        let out = Command::new("git")
            .args(["config", "--global", "--get", key])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.path("gitconfig"))
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

struct Machine<'w> {
    world: &'w World,
    home: PathBuf,
    repo: PathBuf,
    runtime: PathBuf,
}

/// The screens a script snapshotted, by name, and what the editor printed
/// on stderr once the screen was back.
struct Screens {
    shots: BTreeMap<String, String>,
    stderr: String,
}

impl Screens {
    fn get(&self, name: &str) -> &str {
        self.shots
            .get(name)
            .unwrap_or_else(|| panic!("no snapshot {name}; have {:?}", self.shots.keys()))
    }

    /// Asserts that snapshot `name` shows every one of `needles`.
    fn shows(&self, name: &str, needles: &[&str]) {
        let screen = self.get(name);
        for needle in needles {
            assert!(
                screen.contains(needle),
                "snapshot {name} does not show {needle:?}:\n{screen}"
            );
        }
    }

    fn hides(&self, name: &str, needles: &[&str]) {
        let screen = self.get(name);
        for needle in needles {
            assert!(
                !screen.contains(needle),
                "snapshot {name} shows {needle:?}:\n{screen}"
            );
        }
    }
}

impl Machine<'_> {
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        let path = format!(
            "{}:/usr/bin:/bin:/usr/sbin:/sbin",
            text(&self.world.path("bin"))
        );
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", &self.home)
            .env("USER", "tester")
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("KEYWARD_REPO", &self.repo)
            .env("KEYWARD_RUNTIME_DIR", &self.runtime)
            .env("KEYWARD_FNOX_BIN", &self.world.fnox)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.world.path("gitconfig"))
            .env("STUB_LOG", self.world.path("log"))
            .env("LC_ALL", "C")
            // Not inside a git repository: setup applies to all of them.
            .current_dir(self.world.path("work"))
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
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
    }

    /// A vault with the test configuration, its keys (work for bastion,
    /// homelab for homelab only) and an OpenPGP key, pushed to the remote.
    fn seed(&self) {
        let identity = age::pq::Identity::generate();
        let id = self.world.path("age.txt");
        if !id.exists() {
            fs::write(&id, identity.to_string().expose_secret()).unwrap();
        }
        self.ok(&[
            "vault",
            "init",
            "--age-key-file",
            text(&id),
            "--remote",
            "https://github.com/tester/vault",
            "--no-input",
        ]);
        let config = self.home.join("seed.conf");
        fs::write(&config, CONFIG).unwrap();
        self.ok(&["host", "import", text(&config), "--no-input"]);
        self.ok(&["key", "new", "work", "--for", "bastion", "--no-input"]);
        self.ok(&["key", "new", "homelab", "--for", "homelab", "--no-input"]);
        self.ok(&[
            "gpg",
            "new",
            "release",
            "--name",
            "Ada Lovelace",
            "--email",
            "ada@example.invalid",
            "--no-input",
        ]);
        self.ok(&["vault", "push", "--yes", "--no-input"]);
    }

    /// Runs the editor on a `width`×`height` test screen with `script`;
    /// returns its snapshots. The editor must end without an error.
    fn editor(&self, name: &str, size: (u16, u16), script: &str) -> Screens {
        let dumps = self.world.path(&format!("screens-{name}"));
        let file = self.world.path(&format!("{name}.script"));
        fs::write(&file, script).unwrap();
        let out = self
            .command(&[])
            .env("KEYWARD_TUI_SCRIPT", &file)
            .env("KEYWARD_TUI_DUMP", &dumps)
            .env("KEYWARD_TUI_SIZE", format!("{}x{}", size.0, size.1))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the editor failed ({}): {}",
            code(&out),
            stderr(&out)
        );
        let mut screens = BTreeMap::new();
        if let Ok(entries) = fs::read_dir(&dumps) {
            for entry in entries.flatten() {
                let path = entry.path();
                let snap = path.file_stem().unwrap().to_string_lossy().into_owned();
                let screen = fs::read_to_string(&path).unwrap();
                if let Some(dir) = env::var_os("KEYWARD_TUI_CAPTURES") {
                    let dir = PathBuf::from(dir).join(name);
                    fs::create_dir_all(&dir).unwrap();
                    fs::write(dir.join(format!("{snap}.txt")), &screen).unwrap();
                }
                screens.insert(snap, screen);
            }
        }
        Screens {
            shots: screens,
            stderr: stderr(&out),
        }
    }

    fn key(&self, label: &str) -> Value {
        self.json(&["key", "show", label])
    }

    fn keys(&self) -> Vec<String> {
        self.json(&["key", "list"])["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["label"].as_str().unwrap().to_owned())
            .collect()
    }

    fn export(&self) -> String {
        self.ok(&["host", "export"])
    }
}

/// The screen's rows joined, so that a wrapped message reads as one.
fn joined(screen: &str) -> String {
    screen.lines().map(str::trim).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_new_host_with_a_new_key_shows_the_public_key_and_its_actions() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "new-host",
        (120, 34),
        "snap 00-agent-offer\nkey esc\nkey n\nsnap 01-form\n\
         type web-01\nkey tab\ntype web01.example.com\nkey tab\nkey tab\nkey ctrl-u\ntype 2201\n\
         key tab\nkey tab\nkey enter\nsnap 02-key-picker\nkey enter\nsnap 03-form-filled\n\
         key ctrl-s\nsnap 04-key-panel\nkey c\nsnap 05-copied\nkey i\nsnap 06-copy-id\nkey esc\n\
         snap 07-after\nkey q\n",
    );
    screens.shows(
        "00-agent-offer",
        &["The agent is not running", "Start and unlock it now?"],
    );
    screens.shows("01-form", &["New host", "Alias", "HostName", "Jump", "Key"]);
    screens.shows(
        "02-key-picker",
        &[
            "Key for web-01",
            "New Ed25519 key \"web-01\"",
            "(recommended)",
            "New RSA 4096 key \"web-01\"",
            "Use existing: work",
            "Import from file…",
            "No key",
        ],
    );
    screens.shows(
        "03-form-filled",
        &["Host web-01", "HostName web01.example.com", "Port 2201"],
    );
    screens.shows(
        "04-key-panel",
        &[
            "Key web-01 for web-01",
            "✓ Host web-01 added · key web-01 created and linked",
            "Public key",
            "ssh-ed25519",
            "c copy",
            "i ssh-copy-id",
        ],
    );
    // gh only for github.com hosts.
    screens.hides("04-key-panel", &["g add to GitHub"]);
    screens.shows("05-copied", &["✓ Public key copied to the clipboard"]);
    screens.shows("06-copy-id", &["✓ Public key installed with ssh-copy-id"]);
    screens.shows("07-after", &["+web-01", "tester@web01.example.com:2201"]);
    // Saved as `kw host add` saves it: the host, a key linked to it only.
    let host = a.json(&["host", "show", "web-01"]);
    assert_eq!(host["keys"][0]["label"], "web-01");
    let export = a.export();
    assert!(
        export.contains(
            "Host web-01\n    HostName web01.example.com\n    User tester\n    Port 2201\n"
        ),
        "{export}"
    );
    // Above the Host * entry, as host add places it.
    assert!(export.find("Host web-01").unwrap() < export.find("Host *").unwrap());
    let key = a.key("web-01");
    assert_eq!(key["hosts"], serde_json::json!(["web-01"]));
    assert_eq!(
        world.log("clipboard").trim(),
        key["public_key"].as_str().unwrap()
    );
    let copy_id = world.log("ssh-copy-id.log");
    assert!(
        copy_id.contains("-f -i") && copy_id.contains("HostName=web01.example.com"),
        "{copy_id}"
    );
}

#[test]
fn editing_and_renaming_a_host_moves_its_key_links_and_jumps() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let before = a.key("work")["fingerprint"].clone();
    let screens = a.editor(
        "edit-rename",
        (120, 34),
        "key esc\nkey down\nkey down\nsnap 00-bastion\nkey enter\nsnap 01-edit-form\n\
         key ctrl-u\ntype jump\nkey tab\nkey tab\nkey tab\nkey ctrl-u\ntype 2223\n\
         snap 02-changes\nkey ctrl-s\nsnap 03-renamed\nkey q\n",
    );
    screens.shows(
        "00-bastion",
        &[
            "HostName",
            "bastion.corp.example.com",
            "Used by",
            "app-* db-*.internal (ProxyJump)",
            "Comment",
            "# Work: everything goes through the",
        ],
    );
    screens.shows("01-edit-form", &["Edit host bastion", "Keep: work"]);
    screens.shows(
        "02-changes",
        &["Changes to bastion", "bastion → jump", "2222 → 2223"],
    );
    screens.shows(
        "03-renamed",
        &[
            "✓ Host bastion renamed to jump",
            "ProxyJump follows in: Host app-* db-*.internal",
        ],
    );
    let key = a.key("work");
    assert_eq!(key["hosts"], serde_json::json!(["jump"]));
    assert_eq!(key["fingerprint"], before);
    let export = a.export();
    assert!(export.contains("Host jump\n"), "{export}");
    assert!(export.contains("    Port 2223\n"), "{export}");
    assert!(export.contains("    ProxyJump jump\n"), "{export}");
    assert!(!export.contains("Host bastion"), "{export}");
    // The comment that describes the host stays above it.
    assert!(
        export.contains("# Work: everything goes through the bastion\nHost jump\n"),
        "{export}"
    );
}

#[test]
fn removing_a_host_asks_about_its_unused_key_and_undo_restores_both() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let fingerprint = a.key("homelab")["fingerprint"].clone();
    let screens = a.editor(
        "delete-undo",
        (120, 34),
        "key esc\nkey /\ntype homelab\nkey enter\nsnap 00-filtered\nkey d\nsnap 01-confirm\n\
         key y\nsnap 02-unused-key\nkey 2\nsnap 03-removed\nkey esc\nkey u\nsnap 04-undo\n\
         key enter\nsnap 05-undone\nkey q\n",
    );
    screens.shows("00-filtered", &["filter “homelab”", "homelab"]);
    screens.hides("00-filtered", &["bastion"]);
    screens.shows(
        "01-confirm",
        &[
            "Remove host homelab?",
            "homelab → pi@192.168.1.20 · key homelab (no other host uses it)",
            "u undoes it afterwards.",
        ],
    );
    screens.shows(
        "02-unused-key",
        &[
            "Key homelab is now unused",
            "Keep it in the vault",
            "Delete it too",
        ],
    );
    screens.shows(
        "03-removed",
        &[
            "✓ Host homelab removed",
            "✓ Key homelab deleted",
            "u undoes it",
        ],
    );
    screens.shows("04-undo", &["Undo removing host homelab?"]);
    screens.shows("05-undone", &["✓ Undid removing host homelab", "homelab"]);
    // Both are back: the host block, and the same key linked to it.
    assert!(a.export().contains("Host homelab\n"));
    let key = a.key("homelab");
    assert_eq!(key["fingerprint"], fingerprint);
    assert_eq!(key["hosts"], serde_json::json!(["homelab"]));
}

#[test]
fn undo_goes_back_one_change_at_a_time() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let original = a.export();
    let screens = a.editor(
        "undo-twice",
        (120, 34),
        "key esc\nkey down\nkey down\nkey enter\nkey tab\nkey tab\nkey tab\nkey ctrl-u\n\
         type 2224\nkey ctrl-s\nsnap 00-changed\nkey /\ntype homelab\nkey enter\nkey d\nkey y\n\
         key 1\nkey esc\nsnap 01-removed\nkey u\nsnap 02-undo-removal\nkey enter\n\
         snap 03-undone-removal\nkey u\nsnap 04-undo-change\nkey enter\nsnap 05-undone-change\n\
         key u\nsnap 06-nothing-left\nkey q\n",
    );
    screens.shows("00-changed", &["✓ Host bastion changed", "u undo"]);
    screens.shows("01-removed", &["✓ Host homelab removed", "u undo"]);
    screens.shows("02-undo-removal", &["Undo removing host homelab?"]);
    // The earlier change can still be undone after this one was.
    screens.shows(
        "03-undone-removal",
        &["✓ Undid removing host homelab", "u undo"],
    );
    screens.shows("04-undo-change", &["Undo changing host bastion?"]);
    screens.shows("05-undone-change", &["✓ Undid changing host bastion"]);
    screens.hides("05-undone-change", &["u undo"]);
    screens.shows("06-nothing-left", &["Nothing to undo."]);
    assert_eq!(a.export(), original);
    assert_eq!(a.key("homelab")["hosts"], serde_json::json!(["homelab"]));
}

#[test]
fn a_key_is_copied_and_rotated_from_the_keys_tab() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let old = a.key("work");
    let screens = a.editor(
        "copy-rotate",
        (120, 34),
        "key esc\nkey 2\nkey /\ntype work\nkey enter\nsnap 00-keys\nkey c\nsnap 01-copied\n\
         key r\nsnap 02-rotate\nkey enter\nsnap 03-rotation-panel\nkey f\nsnap 04-retire\n\
         key y\nsnap 05-retired\nkey q\n",
    );
    screens.shows(
        "00-keys",
        &["SSH keys", "work", "ED25519", "bastion", "Public key"],
    );
    screens.shows(
        "01-copied",
        &["✓ Public key copied to the clipboard (work)"],
    );
    assert_eq!(
        world.log("clipboard").trim(),
        old["public_key"].as_str().unwrap()
    );
    screens.shows(
        "02-rotate",
        &[
            "Rotate key work?",
            "work.new",
            "bastion  dpk@bastion.corp.example.com:2222",
        ],
    );
    screens.shows(
        "03-rotation-panel",
        &[
            "Rotating work",
            "work.new replaces work",
            "Install the new public key on:",
            "t test login",
            "f retire old key",
        ],
    );
    // Not tested: retiring is not the default.
    screens.shows(
        "04-retire",
        &["The new key was not tested", "keep (default)"],
    );
    screens.shows(
        "05-retired",
        &["✓ Retired the old key", "work is now the new key"],
    );
    assert_eq!(a.keys(), ["homelab", "work"]);
    let new = a.key("work");
    assert_ne!(new["fingerprint"], old["fingerprint"]);
    assert_eq!(new["hosts"], serde_json::json!(["bastion"]));
}

#[test]
fn an_openpgp_key_is_made_and_its_star_moves() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "gpg",
        (120, 34),
        "key esc\nkey 3\nsnap 00-gpg\nkey n\nsnap 01-form\nkey tab\nkey tab\nkey ctrl-u\n\
         type sign\nkey ctrl-s\nsnap 02-next-step\nkey esc\nkey /\ntype sign\nkey enter\n\
         key a\nsnap 03-subkey-form\nkey ctrl-s\nsnap 04-subkey-added\nkey right\n\
         snap 05-details\nkey *\nsnap 06-star-moved\nkey q\n",
    );
    screens.shows("00-gpg", &["OpenPGP keys", "release", "★"]);
    // The questions of kw gpg new, with git's name and email as defaults.
    screens.shows(
        "01-form",
        &[
            "New OpenPGP key",
            "Ada Lovelace",
            "ada@example.invalid",
            "Expires",
            "2y",
            "Passphrase",
        ],
    );
    screens.shows(
        "02-next-step",
        &[
            "Created OpenPGP key sign",
            "Set up git signing",
            "Add the public key to GitHub",
        ],
    );
    screens.shows("04-subkey-added", &["it is ★ and signs now"]);
    let key = a.json(&["gpg", "show", "sign"]);
    let subkeys = key["subkeys"].as_array().unwrap();
    assert_eq!(subkeys.len(), 2);
    // The first subkey (made with the key) is ★ again after `*` on it.
    let first = subkeys[0]["fingerprint"].as_str().unwrap();
    assert_eq!(subkeys[0]["star"], true, "{key}");
    assert_eq!(key["signing_key"].as_str().unwrap(), first);
    screens.shows("06-star-moved", &["✓ ★ is now", "it signs for sign"]);
}

#[test]
fn git_setup_and_reset_from_the_git_tab() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let fingerprint = a.json(&["gpg", "show", "release"])["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let screens = a.editor(
        "git-setup",
        (120, 34),
        "key esc\nkey 4\nsnap 00-git\nkey s\nsnap 01-form\nkey tab\nkey enter\n\
         snap 02-sign-choices\nkey enter\nkey ctrl-s\nsnap 03-upload\nkey y\nsnap 04-plan\n\
         key enter\nsnap 05-unlock-offer\nkey n\nsnap 05-applied\nkey r\nsnap 06-reset\nkey y\n\
         snap 07-after-reset\nkey q\n",
    );
    screens.shows("00-git", &["kw git status", "does not sign"]);
    screens.shows(
        "01-form",
        &["Set up git signing", "Sign commits with", "GitHub SSH key"],
    );
    screens.shows(
        "02-sign-choices",
        &["gpg:release", "ssh:work", "Don't sign"],
    );
    screens.shows("03-upload", &["Add the GPG key release to GitHub with gh?"]);
    screens.shows(
        "04-plan",
        &[
            "kw git setup will change, for all repositories",
            "gpg.format = openpgp",
            &format!("user.signingkey = {fingerprint}"),
            "commit.gpgsign = true",
            "Apply?",
        ],
    );
    // The test signature needs the agent: setup offers to start it.
    screens.shows(
        "05-unlock-offer",
        &[
            "The agent cannot sign yet",
            "Unlock it now for the test signature?",
        ],
    );
    screens.shows(
        "05-applied",
        &[
            "Git settings applied for all repositories",
            "Test signature: skipped",
        ],
    );
    screens.shows("06-reset", &["Remove the settings kw git setup made"]);
    screens.shows("07-after-reset", &["Removed gpg.format"]);
    // Setup ran through the gh stub, and reset restored git's settings.
    assert!(world.log("gh.log").contains("gpg-key add"));
    assert_eq!(world.git_config("gpg.format"), None);
    assert_eq!(world.git_config("commit.gpgsign"), None);
    assert_eq!(
        world.git_config("user.email").as_deref(),
        Some("ada@example.invalid")
    );
}

#[test]
fn git_setup_writes_what_kw_git_setup_writes() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    a.editor(
        "git-setup-apply",
        (120, 34),
        "key esc\nkey 4\nkey s\nkey ctrl-s\nkey n\nkey enter\nkey n\nkey q\n",
    );
    let fingerprint = a.json(&["gpg", "show", "release"])["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(world.git_config("gpg.format").as_deref(), Some("openpgp"));
    assert_eq!(
        world.git_config("user.signingkey").as_deref(),
        Some(fingerprint.as_str())
    );
    assert_eq!(world.git_config("commit.gpgsign").as_deref(), Some("true"));
    assert!(
        world
            .git_config("gpg.program")
            .is_some_and(|p| p.ends_with("/kw"))
    );
    // Declined: nothing was uploaded.
    assert!(!world.log("gh.log").contains("gpg-key add"));
    // The same status kw git status reports.
    let status = a.json(&["git", "status"]);
    assert_eq!(status["global"]["method"], "gpg");
    assert_eq!(status["global"]["managed"], true);
}

#[test]
fn a_push_after_a_conflicting_pull_publishes_the_chosen_side() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    // Another machine changes vps and pushes; this one changes it too.
    let b = world.machine("b");
    b.ok(&[
        "vault",
        "clone",
        "https://github.com/tester/vault",
        "--age-key-file",
        text(&world.path("age.txt")),
        "--no-input",
    ]);
    b.ok(&["host", "edit", "vps", "--port", "2299", "--no-input"]);
    b.ok(&["vault", "push", "--yes", "--no-input"]);
    a.ok(&["host", "edit", "vps", "--port", "2201", "--no-input"]);
    let screens = a.editor(
        "conflict-push",
        (120, 34),
        "key esc\nkey 5\nsnap 00-vault\nkey P\nsnap 01-push-refused\nkey p\nsnap 02-conflict\n\
         key 3\nsnap 03-edit\nkey esc\nkey 2\nsnap 04-merged\nkey P\nsnap 05-push\nkey enter\n\
         snap 06-pushed\nkey q\n",
    );
    screens.shows(
        "00-vault",
        &["kw vault status", "newer", "~ host vps (Port)"],
    );
    screens.shows(
        "01-push-refused",
        &["error: the remote holds a version of the vault this machine has not merged"],
    );
    screens.shows(
        "02-conflict",
        &[
            "Merge conflict",
            "conflict: host vps  Port 2201 (yours) vs 2299 (theirs)",
            "Yours",
            "Theirs",
            "Edit",
        ],
    );
    screens.shows("03-edit", &["<<<<<<< yours", "=======", ">>>>>>> theirs"]);
    screens.shows("04-merged", &["✓ Merged as v"]);
    screens.shows("05-push", &["Push to GitHub", "Replace GitHub v", "Push?"]);
    screens.shows("06-pushed", &["✓ Pushed v"]);
    // Theirs won the conflict, and both machines now hold the same version.
    let status = a.json(&["vault", "status"]);
    assert_eq!(status["remote"]["state"], "synced", "{status}");
    assert!(status["unpushed"].as_array().unwrap().is_empty());
    b.ok(&["vault", "pull", "--no-input"]);
    assert!(b.export().contains("    Port 2299\n"));
    assert!(!a.export().contains("Port 2201"));
}

#[test]
fn a_protected_age_key_is_asked_for_inside_the_editor_once_per_action() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    // Move the vault to a passphrase-protected key, as kw vault init makes.
    let phrase = world.path("phrase");
    fs::write(&phrase, format!("{PHRASE}\n")).unwrap();
    let key = a.home.join(".config/keyward/age.txt.age");
    let mut rekey = a.command(&[
        "vault",
        "rekey",
        "--new-age-key",
        "--age-key-file",
        text(&key),
        "--passphrase-stdin",
        "--yes",
        "--no-input",
    ]);
    let mut child = rekey.stdin(Stdio::piped()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PHRASE}\n").as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    let screens = a.editor(
        "passphrase",
        (80, 24),
        &format!(
            "snap 00-passphrase\ntype wrong\nkey enter\nsnap 01-wrong\ntype {PHRASE}\nkey enter\n\
             snap 02-opened\nkey esc\nkey down\nkey down\nkey enter\nkey tab\nkey tab\nkey tab\n\
             key ctrl-u\ntype 2224\nkey ctrl-s\nsnap 03-save-asks\ntype {PHRASE}\nkey enter\n\
             snap 04-saved\nkey 5\nsnap 05-vault-asks\ntype {PHRASE}\nkey enter\nsnap 06-vault\n\
             key 1\nkey 5\nsnap 07-vault-again\nkey q\n"
        ),
    );
    screens.shows(
        "00-passphrase",
        &["Passphrase", "~/.config/keyward/age.txt.age", "⏎ unlock"],
    );
    screens.shows(
        "01-wrong",
        &["That passphrase did not open the age key; try again."],
    );
    screens.hides("00-passphrase", &[PHRASE]);
    screens.shows("02-opened", &["The agent is not running", "bastion"]);
    screens.shows("03-save-asks", &["Passphrase", "changing host bastion"]);
    // One answer saved it: loading, saving and reading it again.
    screens.shows("04-saved", &["✓ Host bastion changed", "2224"]);
    // The Vault tab checks the remote on its first visit (one passphrase),
    // and not on each visit after.
    screens.shows(
        "05-vault-asks",
        &["╭ Passphrase", "⏳ Checking the remote…"],
    );
    screens.shows("06-vault", &["Vault:", "Synced:"]);
    screens.hides("06-vault", &["╭ Passphrase"]);
    screens.shows("07-vault-again", &["Vault:", "Synced:"]);
    screens.hides("07-vault-again", &["╭ Passphrase"]);
    for (name, screen) in &screens.shots {
        assert!(!screen.contains(PHRASE), "{name} shows the passphrase");
    }
}

#[test]
fn every_tab_draws_at_three_sizes_and_messages_wrap() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    a.ok(&["host", "edit", "vps", "--port", "2201", "--no-input"]);
    let tabs = "key esc\nsnap 1-hosts\nkey down\nkey down\nsnap 1-hosts-bastion\nkey 2\n\
                snap 2-keys\nkey 3\nsnap 3-gpg\nkey 4\nsnap 4-git\nkey 5\nsnap 5-vault\n\
                key 1\nkey ?\nsnap 6-help\nkey esc\nkey q\n";
    for (width, height) in [(120, 34), (80, 24)] {
        let screens = a.editor(&format!("tabs-{width}x{height}"), (width, height), tabs);
        for (name, screen) in &screens.shots {
            assert_eq!(screen.lines().count(), height as usize, "{name}");
            assert!(
                screen.lines().all(|l| l.chars().count() <= width as usize),
                "{name} is wider than {width}"
            );
            assert!(screen.starts_with(" keyward "), "{name}:\n{screen}");
        }
        screens.shows(
            "1-hosts",
            &["NAME", "TARGET", "KEY", "bastion", "work", "~vps"],
        );
        screens.shows("1-hosts-bastion", &["HostName", "Used by", "Key"]);
        screens.shows("2-keys", &["LABEL", "TYPE", "HOSTS", "AGENT", "homelab"]);
        screens.shows("3-gpg", &["release", "★"]);
        screens.shows("4-git", &["Agent:", "Global:", "GitHub:"]);
        screens.shows("5-vault", &["Vault:", "Synced:", "~ host vps (Port)"]);
        screens.shows("6-help", &["Help · Hosts", "undo the last change"]);
    }
    // Below 80 columns one pane at a time: the list, then the details.
    let screens = a.editor(
        "hosts-60x20",
        (60, 20),
        "key esc\nsnap 1-hosts\nkey down\nkey down\nkey right\nsnap 2-details\nkey left\nkey 2\n\
         snap 3-keys\nkey 3\nsnap 4-gpg\nkey 5\nsnap 5-vault\nkey q\n",
    );
    screens.shows("1-hosts", &["Hosts", "bastion", "homelab"]);
    screens.hides("1-hosts", &["HostName"]);
    screens.shows("2-details", &["HostName", "bastion.corp.example.com"]);
    screens.shows("3-keys", &["SSH keys", "homelab", "work"]);
    screens.shows("4-gpg", &["OpenPGP keys", "release", "★"]);
    // One pane: the changes are listed below the status.
    screens.shows(
        "5-vault",
        &["Vault:", "Changes: 1 not pushed yet", "~ host vps (Port)"],
    );
    for (name, screen) in &screens.shots {
        assert!(
            screen.lines().all(|l| l.chars().count() <= 60),
            "{name} is wider than 60"
        );
    }
}

#[test]
fn a_long_error_is_shown_whole() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    // Another machine pushed: this push is refused with a long reason.
    let b = world.machine("b");
    b.ok(&[
        "vault",
        "clone",
        "https://github.com/tester/vault",
        "--age-key-file",
        text(&world.path("age.txt")),
        "--no-input",
    ]);
    b.ok(&["host", "edit", "vps", "--port", "2299", "--no-input"]);
    b.ok(&["vault", "push", "--yes", "--no-input"]);
    a.ok(&["host", "edit", "vps", "--port", "2201", "--no-input"]);
    let screens = a.editor(
        "long-error",
        (60, 20),
        "key esc\nkey 5\nkey P\nsnap 0-refused\nkey m\nsnap 1-messages\nkey esc\nkey q\n",
    );
    let shown = joined(screens.get("0-refused"));
    assert!(
        shown.contains(
            "error: the remote holds a version of the vault this machine has not merged; run \
             `kw vault pull` first"
        ),
        "{shown}"
    );
    assert!(shown.contains("→ p pulls, in the Vault tab"), "{shown}");
    // m keeps the lines of a message apart.
    screens.shows(
        "1-messages",
        &["Messages (newest first)", "│ → p pulls, in the Vault tab"],
    );
}

/// The real editor on a pseudo-terminal: it takes over the screen, draws,
/// quits on q and gives the terminal back; nothing else writes over it.
#[test]
fn the_editor_runs_on_a_real_terminal_and_restores_it() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let (mut master, mut slave) = (0, 0);
    let mut size = libc::winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        },
        0,
        "openpty: {}",
        io::Error::last_os_error()
    );
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let mut cmd = a.command(&[]);
    cmd.env("TERM", "xterm-256color")
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut shown = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    // Esc closes the unlock offer once it shows; then q quits.
    let mut sent = 0;
    let keys: [&[u8]; 2] = [b"\x1b", b"q"];
    loop {
        assert!(
            Instant::now() < deadline,
            "the editor did not finish:\n{}",
            String::from_utf8_lossy(&shown)
        );
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 300) } <= 0 {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            // A quiet moment after the offer showed, then after Esc.
            let ready = match sent {
                0 => String::from_utf8_lossy(&shown).contains("Start and unlock it now?"),
                1 => true,
                _ => false,
            };
            if ready {
                // The escape alone, then a pause, so it is not read as Alt.
                let key = keys[sent];
                let written =
                    unsafe { libc::write(master.as_raw_fd(), key.as_ptr().cast(), key.len()) };
                assert_eq!(written, key.len() as isize);
                sent += 1;
            }
            continue;
        }
        let mut buf = [0u8; 8192];
        let n = unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        shown.extend_from_slice(&buf[..n as usize]);
    }
    let status = child.wait().unwrap();
    let shown = String::from_utf8_lossy(&shown).into_owned();
    if let Some(dir) = env::var_os("KEYWARD_TUI_CAPTURES") {
        let dir = PathBuf::from(dir).join("pty");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("session.ansi"), &shown).unwrap();
    }
    assert!(status.success(), "exit {status}:\n{shown}");
    assert_eq!(sent, 2, "{shown}");
    // The alternate screen, entered and left; raw mode ends with it.
    assert!(shown.contains("\x1b[?1049h"), "{shown}");
    assert!(shown.contains("\x1b[?1049l"), "{shown}");
    assert!(
        shown.contains("Hosts") && shown.contains("bastion"),
        "{shown}"
    );
    // Nothing kw prints on stderr reached the screen in between.
    let inside = &shown[shown.find("\x1b[?1049h").unwrap()..shown.rfind("\x1b[?1049l").unwrap()];
    assert!(
        !inside.contains("warning:") && !inside.contains("error:"),
        "{inside}"
    );
}

#[test]
fn raw_edits_reordering_and_a_selected_export() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "raw-move-export",
        (120, 34),
        "key esc\nkey down\nkey down\nkey r\nsnap 00-raw\npaste # note\\n\nkey ctrl-s\n\
         snap 01-raw-error\nkey ctrl-home\nkey delete\nkey delete\nkey delete\nkey delete\n\
         key delete\nkey delete\nkey delete\nkey down\nkey end\nkey enter\ntype     Compression yes\n\
         key enter\ntype     Bogus value\nkey ctrl-s\nsnap 02-saved\nkey w\nsnap 03-warnings\n\
         key w\nkey down\nkey down\nkey down\nkey K\nsnap 04-moving\nkey enter\nsnap 05-moved\n\
         key home\nkey down\nkey space\nkey p\nsnap 06-export\nkey i\nsnap 07-install\nkey y\n\
         snap 08-installed\nkey q\n",
    );
    screens.shows("00-raw", &["Edit bastion", "Host bastion", "^S save"]);
    screens.shows(
        "01-raw-error",
        &["✗ the edited text must be exactly one entry"],
    );
    screens.shows("02-saved", &["✓ Host bastion changed", "⚠ 1 warning"]);
    screens.shows(
        "03-warnings",
        &[
            "Warnings (1)",
            "Bogus is not an OpenSSH client option kw knows",
        ],
    );
    screens.shows("04-moving", &["Moving", "⏎ saves the new order"]);
    screens.shows("05-moved", &["✓ Moved vps to entry"]);
    screens.shows(
        "06-export",
        &[
            "Selected export",
            "keyward-selected.conf",
            "Host github.com",
            "⚠",
        ],
    );
    screens.shows("08-installed", &["✓ Installed plaintext at"]);
    // The warnings not cleared are printed once the terminal is back.
    assert!(
        screens
            .stderr
            .contains("warning: Bogus is not an OpenSSH client option"),
        "{}",
        screens.stderr
    );
    let export = a.export();
    assert!(
        export.contains("Host bastion\n    HostName bastion.corp.example.com\n    Compression yes\n    Bogus value\n"),
        "{export}"
    );
    // vps moved above homelab.
    assert!(export.find("Host vps").unwrap() < export.find("Host homelab").unwrap());
    let installed = fs::read_to_string(a.home.join(".ssh/keyward-selected.conf")).unwrap();
    assert!(installed.contains("Host github.com"), "{installed}");
    assert!(!installed.contains("Host bastion"), "{installed}");
}

#[test]
fn openpgp_passphrases_are_asked_inside_the_editor() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let phrase = "fixture openpgp passphrase";
    let mut new = a.command(&[
        "gpg",
        "new",
        "guarded",
        "--name",
        "Ada Lovelace",
        "--email",
        "ada@example.invalid",
        "--passphrase-stdin",
        "--no-input",
    ]);
    let mut child = new.stdin(Stdio::piped()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{phrase}\n").as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    // Started and unlocked from the editor; stopped whatever happens.
    let _stop = Stop(&a);
    let screens = a.editor(
        "openpgp-passphrase",
        (120, 34),
        &format!(
            "snap 00-offer\nkey enter\nsnap 01-openpgp-passphrase\ntype {phrase}\nkey enter\n\
             snap 02-unlocked\nkey 3\nkey /\ntype guarded\nkey enter\nkey a\nkey ctrl-s\n\
             snap 03-primary-passphrase\ntype {phrase}\nkey enter\nsnap 04-subkey\nkey q\n"
        ),
    );
    screens.shows("00-offer", &["Start and unlock it now?"]);
    screens.shows(
        "01-openpgp-passphrase",
        &[
            "Passphrase",
            "Passphrase for OpenPGP key guarded (Enter skips it)",
        ],
    );
    screens.shows("02-unlocked", &["● agent unlocked", "✓ agent unlocked ("]);
    screens.shows(
        "03-primary-passphrase",
        &["Passphrase", "OpenPGP primary key passphrase"],
    );
    screens.shows("04-subkey", &["✓ Added signing subkey", "to guarded"]);
    for (name, screen) in &screens.shots {
        assert!(!screen.contains(phrase), "{name} shows the passphrase");
    }
    // The agent holds the key it asked for, and the new subkey's.
    let status = a.json(&["agent", "status"]);
    assert_eq!(status["locked"], false, "{status}");
    assert!(
        status["signers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["label"] == "guarded"),
        "{status}"
    );
    let key = a.json(&["gpg", "show", "guarded"]);
    assert_eq!(key["subkeys"].as_array().unwrap().len(), 2);
}

/// Stops the agent a test started, whatever happens.
struct Stop<'a>(&'a Machine<'a>);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["agent", "stop"]);
    }
}

#[test]
fn undo_names_the_keys_it_would_delete_and_stops_at_published_ones() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "undo-new-key",
        (120, 34),
        "key esc\nkey 2\nkey n\ntype laptop\nkey ctrl-s\nsnap 00-made\nkey esc\nkey u\n\
         snap 01-undo-asks\nkey enter\nsnap 02-kept\nkey g\nkey y\nsnap 03-published\nkey u\n\
         snap 04-nothing\nkey q\n",
    );
    screens.shows("00-made", &["Key laptop", "✓ Key laptop created", "c copy"]);
    let fingerprint = a.key("laptop")["fingerprint"].as_str().unwrap().to_owned();
    // Undoing it would delete the new key: it says so, and Enter keeps it.
    screens.shows(
        "01-undo-asks",
        &[
            "Undo making key laptop?",
            "This deletes from the vault, for good:",
            &format!("SSH key laptop ({fingerprint})"),
            "cancel (default)",
        ],
    );
    screens.hides("02-kept", &["Undid"]);
    // Once on GitHub, undo no longer reaches the step that made it.
    screens.shows("03-published", &["✓ Public key added to GitHub (laptop)"]);
    screens.shows("04-nothing", &["Nothing to undo."]);
    assert!(world.log("gh.log").contains("ssh-key add"));
    assert_eq!(a.key("laptop")["fingerprint"], fingerprint.as_str());
}

#[test]
fn undo_is_dropped_when_the_vault_changed_meanwhile() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "undo-outdated",
        (120, 34),
        "key esc\nkey down\nkey down\nkey enter\nkey tab\nkey tab\nkey tab\nkey ctrl-u\n\
         type 2224\nkey ctrl-s\nsnap 00-changed\n\
         # Another kw changes the vault meanwhile.\nrun host edit vps --port 2299 --no-input\n\
         key u\nkey enter\nsnap 01-refused\nkey u\nsnap 02-nothing\nkey q\n",
    );
    screens.shows("00-changed", &["✓ Host bastion changed", "u undo"]);
    let refused = joined(screens.get("01-refused"));
    assert!(
        refused
            .contains("undo is no longer possible; its steps are dropped: the vault changed since"),
        "{refused}"
    );
    screens.shows("02-nothing", &["Nothing to undo."]);
    // Both changes stay.
    let export = a.export();
    assert!(
        export.contains("    Port 2224\n") && export.contains("    Port 2299\n"),
        "{export}"
    );
}

#[test]
fn the_export_selection_follows_its_entries() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    // vps is selected; then homelab, above it, goes.
    let screens = a.editor(
        "export-selection",
        (120, 34),
        "key esc\nkey /\ntype vps\nkey enter\nkey space\nkey esc\nkey /\ntype homelab\nkey enter\n\
         key d\nkey y\nkey 1\nkey esc\nsnap 00-selected\nkey p\nsnap 01-preview\nkey esc\nkey q\n",
    );
    screens.shows("00-selected", &["Hosts 6 · 1 selected", "● vps"]);
    screens.shows("01-preview", &["Selected export", "Entries 5", "Host vps"]);
    screens.hides("01-preview", &["ServerAliveInterval"]);
}

#[test]
fn entries_move_without_global_settings_and_under_comments() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    // No global settings: rows and entries are numbered apart.
    let config = a.home.join("plain.conf");
    fs::write(
        &config,
        "Host alpha\n    HostName alpha.example\n\nHost beta\n    HostName beta.example\n\n\
         Host gamma\n    HostName gamma.example\n",
    )
    .unwrap();
    let replace = [
        "host",
        "import",
        text(&config),
        "--replace",
        "--yes",
        "--no-input",
    ];
    a.ok(&replace);
    let screens = a.editor(
        "move-plain",
        (120, 34),
        "key esc\nkey down\nkey K\nsnap 00-moving\nkey enter\nsnap 01-moved\nkey q\n",
    );
    // The details follow the entry that moves.
    // Its change mark stays while it moves.
    screens.shows("00-moving", &["Moving", "╭ beta ", "beta.example", "+beta"]);
    screens.hides("00-moving", &["Global settings"]);
    screens.shows("01-moved", &["✓ Moved beta to entry"]);
    let export = a.export();
    let at = |name: &str| export.find(name).unwrap();
    assert!(
        at("Host beta") < at("Host alpha") && at("Host alpha") < at("Host gamma"),
        "{export}"
    );
    // Comments at the top: a row of their own, which stays first.
    fs::write(&config, format!("# Only comments up here\n\n{export}")).unwrap();
    a.ok(&replace);
    let screens = a.editor(
        "move-comments",
        (120, 34),
        "key esc\nsnap 00-list\nkey down\nkey K\nsnap 01-first\nkey q\n",
    );
    screens.shows(
        "00-list",
        &[
            "Global settings",
            "comments only",
            "Comments at the top of the file; no settings.",
        ],
    );
    screens.shows(
        "01-first",
        &["Moving beta: it cannot go past the global settings"],
    );
    assert!(a.export().starts_with("# Only comments up here\n"));
}

#[test]
fn a_linked_key_is_deleted_only_after_naming_its_hosts() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "delete-linked-key",
        (120, 34),
        "key esc\nkey 2\nkey /\ntype work\nkey enter\nkey d\nsnap 00-asks\nkey enter\n\
         snap 01-kept\nkey d\nkey y\nsnap 02-removed\nkey q\n",
    );
    let asks = joined(screens.get("00-asks"));
    assert!(asks.contains("Remove key work?"), "{asks}");
    assert!(asks.contains("its links to bastion?"), "{asks}");
    screens.shows(
        "00-asks",
        &[
            "It is linked to bastion: those links go too",
            "keep (default)",
        ],
    );
    screens.hides("01-kept", &["Removed"]);
    screens.shows("02-removed", &["✓ Removed key work"]);
    assert_eq!(a.keys(), ["homelab"]);
    let host = a.json(&["host", "show", "bastion"]);
    assert!(host["keys"].as_array().unwrap().is_empty(), "{host}");
}

#[test]
fn an_empty_local_vault_with_a_locked_agent() {
    let world = World::new();
    let a = world.machine("a");
    // A classic key (age deprecates them for new keys): such vaults keep
    // working.
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let id = world.path("age.txt");
    fs::write(&id, identity.to_string().expose_secret()).unwrap();
    a.ok(&["vault", "init", "--age-key-file", text(&id), "--no-input"]);
    a.ok(&["agent", "start"]);
    let _stop = Stop(&a);
    let screens = a.editor(
        "empty-local",
        (120, 34),
        "snap 00-hosts\nkey 2\nsnap 01-keys\nkey 3\nsnap 02-gpg\nkey 5\nsnap 03-vault\nkey U\n\
         snap 04-unlocked\nkey q\n",
    );
    // Nothing to unlock for: no offer.
    screens.shows(
        "00-hosts",
        &[
            "● agent locked",
            "local only",
            "No hosts yet. Press n to add one.",
        ],
    );
    screens.hides("00-hosts", &["Unlock it now?"]);
    screens.shows(
        "01-keys",
        &["No SSH keys yet. Press n to make one, or i to import a key file."],
    );
    screens.shows(
        "02-gpg",
        &["No OpenPGP keys yet. Press n to make one for signing commits."],
    );
    screens.shows("03-vault", &["Remote:  none (local only)"]);
    screens.shows("04-unlocked", &["● agent unlocked", "✓ agent unlocked"]);
}

#[test]
fn resizing_switches_between_one_and_two_panes() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "resize",
        (120, 34),
        "key esc\nkey down\nkey down\nsnap 00-wide\nresize 70 20\nsnap 01-narrow\nkey right\n\
         snap 02-narrow-details\nkey left\nresize 120 34\nsnap 03-wide-again\nkey q\n",
    );
    for name in ["00-wide", "03-wide-again"] {
        screens.shows(
            name,
            &["NAME", "TARGET", "HostName", "bastion.corp.example.com"],
        );
        assert_eq!(screens.get(name).lines().count(), 34);
    }
    screens.shows("01-narrow", &["NAME", "bastion"]);
    screens.hides("01-narrow", &["HostName"]);
    screens.shows(
        "02-narrow-details",
        &["HostName", "bastion.corp.example.com"],
    );
    for name in ["01-narrow", "02-narrow-details"] {
        let screen = screens.get(name);
        assert_eq!(screen.lines().count(), 20, "{name}");
        assert!(screen.lines().all(|l| l.chars().count() <= 70), "{name}");
    }
}

#[test]
fn a_key_file_is_imported_from_the_key_picker() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let file = a.home.join("deploy_key");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "deploy", "-f"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let listed = Command::new("ssh-keygen")
        .arg("-lf")
        .arg(&file)
        .output()
        .unwrap();
    let fingerprint = String::from_utf8_lossy(&listed.stdout)
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    let screens = a.editor(
        "import-from-file",
        (120, 34),
        &format!(
            "key esc\nkey /\ntype vps\nkey enter\nkey k\nsnap 00-picker\nkey 6\nsnap 01-file\n\
             key ctrl-u\ntype {}\nkey enter\nsnap 02-label\nkey ctrl-u\ntype deploy\nkey enter\n\
             snap 03-linked\nkey esc\nkey q\n",
            file.display()
        ),
    );
    screens.shows(
        "00-picker",
        &["Key for vps", "1  Keep: no key", "6  Import from file…"],
    );
    screens.shows("01-file", &["Import from file", "OpenSSH private key file"]);
    screens.shows("02-label", &["Label for the key"]);
    screens.shows("03-linked", &["deploy"]);
    let key = a.key("deploy");
    assert_eq!(key["fingerprint"], fingerprint.as_str());
    assert_eq!(key["hosts"], serde_json::json!(["vps"]));
    // The file is the user's: kw copies it, and leaves it as it was.
    assert!(file.exists());
}

#[test]
fn an_openpgp_key_becomes_the_default_goes_to_github_is_revoked_and_removed() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let screens = a.editor(
        "gpg-lifecycle",
        (120, 34),
        "key esc\nkey 3\nkey s\nsnap 00-default\nkey g\nkey y\nsnap 01-github\nkey r\n\
         snap 02-revoke-asks\nkey y\nsnap 03-certificate\nkey esc\nsnap 03-revoked\nkey d\nsnap 04-remove-asks\nkey y\n\
         snap 05-removed\nkey q\n",
    );
    screens.shows(
        "00-default",
        &[
            "now signs when a program names no key",
            "yes: signs when a program names no key",
        ],
    );
    screens.shows("01-github", &["✓"]);
    assert!(world.log("gh.log").contains("gpg-key add"));
    screens.shows(
        "02-revoke-asks",
        &["Revoke OpenPGP key release?", "revoke", "keep (default)"],
    );
    // The updated certificate, to publish where the key is known.
    screens.shows(
        "03-certificate",
        &["Revoked release", "-----BEGIN PGP PUBLIC KEY BLOCK-----"],
    );
    screens.shows("03-revoked", &["✓ Revoked OpenPGP key release"]);
    screens.shows("04-remove-asks", &["keep (default)"]);
    screens.shows("05-removed", &["✓ Removed OpenPGP key release"]);
    let list = a.json(&["gpg", "list"]);
    assert!(list["keys"].as_array().unwrap().is_empty(), "{list}");
}

#[test]
fn a_vault_backup_is_exported_and_imported_after_a_cancel() {
    let world = World::new();
    let a = world.machine("a");
    a.seed();
    let backup = a.home.join("backup.toml");
    let screens = a.editor(
        "export-import",
        (120, 34),
        &format!(
            "key esc\nkey 5\nkey e\nkey ctrl-u\ntype {b}\nkey enter\nsnap 00-exported\nkey 1\n\
             key down\nkey down\nkey enter\nkey tab\nkey tab\nkey tab\nkey ctrl-u\ntype 2224\n\
             key ctrl-s\nkey 5\nkey i\ntype {b}\nkey enter\nsnap 01-import-asks\nkey enter\n\
             snap 02-cancelled\nkey i\ntype {b}\nkey enter\nkey y\nsnap 03-imported\nkey u\n\
             snap 04-nothing\nkey q\n",
            b = backup.display()
        ),
    );
    screens.shows("00-exported", &["✓ Exported the encrypted vault to"]);
    screens.shows("01-import-asks", &["Import", "replace", "cancel (default)"]);
    // Cancelled: the change made before can still be undone.
    screens.shows("02-cancelled", &["u undo"]);
    screens.shows("03-imported", &["✓ Installed", "as the working vault"]);
    // The import replaced what undo would have put back.
    screens.shows("04-nothing", &["Nothing to undo."]);
    let export = a.export();
    assert!(
        export.contains("    Port 2222\n") && !export.contains("2224"),
        "{export}"
    );
}
