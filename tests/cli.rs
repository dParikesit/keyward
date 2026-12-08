#![cfg(unix)]
//! The command-line contract: noun commands only, prompts only in a
//! terminal, confirmation for destructive steps, `--json` schemas and exit
//! codes. Needs fnox 1.52.0 or newer (its vault key is post-quantum; like
//! sync_git.rs) and OpenSSH's ssh-agent.

use age::secrecy::ExposeSecret;
use sequoia_openpgp::{
    self as pgp,
    cert::CertBuilder,
    policy::StandardPolicy,
    serialize::{
        Serialize as _,
        stream::{Message, Signer},
    },
};
use serde_json::Value;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, rand_core::OsRng};
use std::{
    fs,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant, SystemTime},
};

struct Env {
    dir: tempfile::TempDir,
    repo: PathBuf,
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The sorted keys of a JSON object: the schema contract.
fn fields(value: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn sorted(mut keys: Vec<&str>) -> Vec<&str> {
    keys.sort_unstable();
    keys
}

const KEY_FIELDS: [&str; 9] = [
    "label",
    "algorithm",
    "bits",
    "fingerprint",
    "hosts",
    "storage",
    "public_key",
    "comment",
    "replaces",
];
const GPG_FIELDS: [&str; 10] = [
    "label",
    "fingerprint",
    "storage",
    "user_ids",
    "signing_capable",
    "problem",
    "expires",
    "signing_key",
    "default",
    "revocation_certificate",
];

impl Env {
    fn new() -> Self {
        // Socket paths must stay short (104 bytes on macOS).
        let dir = tempfile::Builder::new()
            .prefix("kw-cli")
            .tempdir_in("/tmp")
            .unwrap();
        fs::create_dir(dir.path().join("config")).unwrap();
        Self {
            repo: dir.path().join("vault"),
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("KEYWARD_REPO", &self.repo)
            .env("KEYWARD_RUNTIME_DIR", self.path("run"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null());
        // Tool shims (such as mise) may need HOME to find fnox.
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
        args.push("--json");
        let text = self.ok(&args);
        assert_eq!(text.lines().count(), 1, "one JSON document: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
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

    /// A vault with an SSH config, an SSH key linked to `work`, and an
    /// OpenPGP signing key. Returns the key and the certificate.
    fn vault(&self) -> (PrivateKey, pgp::Cert) {
        let identity = age::pq::Identity::generate();
        let id = self.path("age.txt");
        fs::write(&id, identity.to_string().expose_secret()).unwrap();
        self.ok(&["settings", "set", "age-key-file", text(&id)]);
        let recipient = identity.to_public().to_string();
        self.ok(&["vault", "init", "--recipient", &recipient]);
        let config = self.path("ssh_config");
        fs::write(
            &config,
            "User me\nHost work\n    HostName work.example\nHost *.test !x.test\n    Port 2\n",
        )
        .unwrap();
        self.ok(&["host", "import", text(&config)]);
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let file = self.path("work_ed25519");
        fs::write(&file, key.to_openssh(LineEnding::LF).unwrap()).unwrap();
        self.ok(&["key", "import", "work", text(&file)]);
        self.ok(&["host", "link", "work", "--key", "work"]);
        let cert = signing_cert();
        let tsk = self.path("release.asc");
        let mut armored = Vec::new();
        cert.as_tsk().armored().serialize(&mut armored).unwrap();
        fs::write(&tsk, armored).unwrap();
        self.ok(&["gpg", "import", "release", text(&tsk)]);
        (key, cert)
    }
}

fn signing_cert() -> pgp::Cert {
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    CertBuilder::new()
        .set_creation_time(hour_ago)
        .add_userid("Fixture <fixture@example.invalid>")
        .add_signing_subkey()
        .generate()
        .unwrap()
        .0
}

fn detached_signature(cert: &pgp::Cert, data: &[u8]) -> Vec<u8> {
    let policy = StandardPolicy::new();
    let keypair = cert
        .keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .next()
        .unwrap()
        .key()
        .clone()
        .into_keypair()
        .unwrap();
    let mut signature = Vec::new();
    let mut signer = Signer::new(Message::new(&mut signature), keypair)
        .unwrap()
        .detached()
        .build()
        .unwrap();
    signer.write_all(data).unwrap();
    signer.finalize().unwrap();
    signature
}

#[test]
fn removed_command_names_are_unknown() {
    let env = Env::new();
    for old in [
        &["init", "--recipient", "age1x"][..],
        &["clone", "file:///x"],
        &["status"],
        &["pull"],
        &["push"],
        &["tui"],
        &["install-config"],
        &["config", "list"],
        &["config", "import", "f"],
        &["config", "export"],
        &["key", "associate", "k", "h"],
        &["key", "disassociate", "k", "h"],
        &["key", "add", "k", "--fnox-secret", "S"],
        &["key", "relink", "k", "--fnox-secret", "S"],
        &["key", "delete", "k"],
        &["key", "remove", "k"],
        &["gpg", "add", "g", "--fnox-secret", "S"],
        &["gpg", "refresh", "g", "f"],
        &["gpg", "delete", "g"],
        &["gpg", "export-public", "g"],
    ] {
        env.fails(old, 2, "unrecognized subcommand");
    }
    // With --json, usage errors are JSON too.
    for args in [
        &["config", "list", "--json"][..],
        &["--json", "key", "list", "--bogus"],
    ] {
        let out = env.fails(args, 2, "\"kind\":\"input\"");
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["error"]["code"], 2);
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn missing_arguments_exit_2_and_name_the_argument_without_a_terminal() {
    let env = Env::new();
    let cert = env.path("cert.asc");
    let cases: &[(&[&str], &str)] = &[
        (&["host", "show"], "<HOST>"),
        (&["host", "link"], "<HOST>"),
        (&["host", "link", "work"], "--key <KEY>"),
        (&["host", "unlink"], "<HOST>"),
        (&["host", "unlink", "work"], "--key <KEY>"),
        (&["key", "show"], "<KEY>"),
        (&["key", "pub"], "<KEY>"),
        (&["key", "import"], "<LABEL>"),
        (
            &["key", "import", "work"],
            "<FILE> or --fnox-secret <SECRET>",
        ),
        (&["key", "rm"], "<KEY>"),
        (&["gpg", "show"], "<LABEL>"),
        (&["gpg", "pub"], "<LABEL>"),
        (&["gpg", "import"], "<LABEL>"),
        (
            &["gpg", "import", "release"],
            "<FILE> or --fnox-secret <SECRET>",
        ),
        (&["gpg", "rm"], "<LABEL>"),
        (&["gpg", "new"], "<LABEL>"),
        (&["gpg", "new", "release"], "--name <NAME>"),
        (&["gpg", "new", "release", "--name", "R"], "--email <EMAIL>"),
        (&["gpg", "use"], "<LABEL> or --clear"),
        (&["gpg", "revoke"], "<LABEL>"),
        (&["gpg", "subkey", "list"], "<LABEL>"),
        (&["gpg", "subkey", "new"], "<LABEL>"),
        (&["gpg", "subkey", "use"], "<LABEL>"),
        (&["gpg", "subkey", "use", "release"], "<SUBKEY>"),
        (&["gpg", "subkey", "revoke", "release"], "<SUBKEY>"),
        (&["gpg", "sign"], "<FILE>"),
        (&["gpg", "sign", "--key", "release"], "<FILE>"),
        (&["gpg", "verify"], "--signer <LABEL> or --cert <FILE>"),
        (&["gpg", "verify", "--cert", text(&cert)], "<SIGNATURE>"),
        (
            &["gpg", "verify", "--signer", "release", "sig.bin"],
            "<FILE>",
        ),
        (&["vault", "init"], "--recipient <AGE_RECIPIENT>"),
        (&["vault", "clone"], "<URL>"),
        (
            &["vault", "clone", "file:///nowhere"],
            "--age-key-file <PATH>",
        ),
        (&["vault", "export"], "<FILE>"),
        (&["vault", "import"], "<FILE>"),
        (&["settings", "set", "age-key-file"], "<PATH>"),
        (&["settings", "set", "agent-lock"], "<POLICY>"),
    ];
    for (args, arg) in cases {
        let mut with_flag = args.to_vec();
        with_flag.push("--no-input");
        let out = env.fails(&with_flag, 2, arg);
        assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
    }
    // The environment rules out prompts the same way, even before any vault exists.
    for (name, value) in [("KEYWARD_NO_INPUT", "1"), ("CI", "true")] {
        let out = env
            .command(&["key", "rm"])
            .env(name, value)
            .output()
            .unwrap();
        assert_eq!(code(&out), 2, "{name}: {}", stderr(&out));
        assert!(stderr(&out).contains("<KEY>"));
    }
    assert!(!env.repo.exists());
    // The editor needs a terminal too.
    env.fails(&[], 2, "needs a terminal");
}

#[test]
fn destructive_commands_need_yes_and_change_nothing_without_it() {
    let env = Env::new();
    let (key, _) = env.vault();
    let backup = env.path("backup.toml");
    env.ok(&["vault", "export", text(&backup)]);
    let other = env.path("other_config");
    fs::write(&other, "Host other\n").unwrap();
    let changed = env.path("changed_config");
    fs::write(&changed, "Host work\n    HostName elsewhere.example\n").unwrap();
    let file = env.path("work_ed25519");
    fs::write(&file, key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    let before = env.vault_bytes();
    let refusals: &[&[&str]] = &[
        &["key", "rm", "work", "--unlink"],
        &["gpg", "rm", "release"],
        &["host", "import", text(&other), "--replace"],
        &["host", "import", text(&changed)],
        &["host", "rm", "work"],
        &["vault", "import", text(&backup)],
        &["key", "import", "work", text(&file), "--replace"],
    ];
    for args in refusals {
        env.fails(args, 2, "pass --yes");
        assert_eq!(env.vault_bytes(), before, "{args:?} changed the vault");
    }
    // A linked key also needs --unlink, even with --yes.
    env.fails(&["key", "rm", "work", "--yes"], 2, "pass --unlink");
    assert_eq!(env.vault_bytes(), before);
    env.ok(&["key", "rm", "work", "--yes", "--unlink"]);
    env.ok(&["gpg", "rm", "release", "-y"]);
    assert_eq!(env.json(&["key", "list"])["keys"], serde_json::json!([]));
    env.ok(&["host", "import", text(&other), "--replace", "--yes"]);
    assert_eq!(env.ok(&["host", "export"]), "Host other\n");
    env.ok(&["vault", "import", text(&backup), "--yes"]);
    assert_eq!(env.vault_bytes(), fs::read(&backup).unwrap());
    let moved = env.json(&["key", "import", "work", text(&file), "--replace", "--yes"]);
    assert_eq!(moved["storage"], "age");
    assert_eq!(moved["hosts"], serde_json::json!(["work"]));
    // Merging a changed entry replaces the vault's once confirmed.
    env.ok(&["host", "import", text(&changed), "--yes"]);
    assert!(
        env.ok(&["host", "export"])
            .contains("HostName elsewhere.example")
    );
}

#[test]
fn a_vault_saved_by_sshp_opens_as_is_and_is_saved_as_keyward_vault() {
    let env = Env::new();
    let (key, _) = env.vault();
    let header = "[secrets.KEYWARD_VAULT]";
    let sealed = String::from_utf8(env.vault_bytes()).unwrap();
    assert_eq!(sealed.matches(header).count(), 1, "{sealed}");
    // sshp, keyward's former name, saved the same record as SSHP_VAULT.
    let former = sealed.replace(header, "[secrets.SSHP_VAULT]");
    fs::write(env.repo.join("vault.toml"), &former).unwrap();
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    assert_eq!(
        env.json(&["key", "show", "work"])["fingerprint"],
        fingerprint.as_str()
    );
    assert!(
        env.ok(&["host", "export"])
            .contains("HostName work.example")
    );
    assert_eq!(env.json(&["gpg", "list"])["keys"][0]["label"], "release");
    // Reading never re-encrypts; export and import carry the file as it is.
    assert_eq!(env.vault_bytes(), former.as_bytes());
    let backup = env.path("former.toml");
    env.ok(&["vault", "export", text(&backup)]);
    assert_eq!(fs::read(&backup).unwrap(), former.as_bytes());
    env.ok(&["vault", "import", "--yes", text(&backup)]);
    assert_eq!(env.vault_bytes(), former.as_bytes());

    // The next save writes the record as KEYWARD_VAULT, with the same contents.
    env.ok(&[
        "host",
        "add",
        "spare",
        "--hostname",
        "spare.example",
        "--key",
        "work",
    ]);
    let saved = String::from_utf8(env.vault_bytes()).unwrap();
    assert!(
        saved.contains(header) && !saved.contains("SSHP_VAULT"),
        "{saved}"
    );
    let shown = env.json(&["key", "show", "work"]);
    assert_eq!(shown["hosts"], serde_json::json!(["work", "spare"]));
    assert_eq!(env.json(&["gpg", "list"])["keys"][0]["label"], "release");

    // Exactly one of the two names: both, or another, is not a vault.
    let record = &saved[saved.find(header).unwrap()..];
    for invalid in [
        format!("{saved}\n{}", record.replace("KEYWARD_VAULT", "SSHP_VAULT")),
        saved.replace("KEYWARD_VAULT", "OTHER_VAULT"),
    ] {
        fs::write(env.repo.join("vault.toml"), &invalid).unwrap();
        env.fails(&["key", "list"], 1, "not a supported fnox age config");
    }
}

#[test]
fn json_output_follows_the_documented_schema() {
    let env = Env::new();
    let (key, cert) = env.vault();
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();

    let list = env.json(&["host", "list"]);
    assert_eq!(fields(&list), ["entries"]);
    let entries = list["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        assert_eq!(
            fields(entry),
            sorted(vec!["entry", "kind", "label", "patterns", "shared", "keys"])
        );
    }
    assert_eq!(entries[0]["kind"], "global");
    assert_eq!(entries[1]["entry"], 2);
    assert_eq!(entries[1]["label"], "Host work");
    assert_eq!(entries[1]["patterns"], serde_json::json!(["work"]));
    assert_eq!(entries[1]["keys"], serde_json::json!(["work"]));
    assert_eq!(entries[2]["shared"], true);

    let shown = env.json(&["host", "show", "work"]);
    assert_eq!(fields(&shown), ["entries", "keys", "name"]);
    assert_eq!(
        shown["entries"][0]["text"],
        "Host work\n    HostName work.example\n"
    );
    assert_eq!(shown["keys"][0]["fingerprint"], fingerprint.as_str());

    let keys = env.json(&["key", "list"]);
    assert_eq!(fields(&keys), ["keys"]);
    let shown = env.json(&["key", "show", &fingerprint]);
    assert_eq!(keys["keys"][0], shown);
    assert_eq!(fields(&shown), sorted(KEY_FIELDS.to_vec()));
    assert_eq!(shown["label"], "work");
    assert_eq!(shown["algorithm"], "ssh-ed25519");
    assert_eq!(shown["bits"], 256);
    assert_eq!(shown["storage"], "age");
    assert_eq!(shown["hosts"], serde_json::json!(["work"]));
    let public = key.public_key().to_openssh().unwrap();
    assert_eq!(shown["public_key"], public.as_str());
    assert_eq!(env.ok(&["key", "pub", "work"]), format!("{public}\n"));

    let second = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let file = env.path("second");
    fs::write(&file, second.to_openssh(LineEnding::LF).unwrap()).unwrap();
    let imported = env.json(&["key", "import", "second", text(&file)]);
    assert_eq!(fields(&imported), sorted(KEY_FIELDS.to_vec()));
    assert_eq!(imported["hosts"], serde_json::json!([]));
    env.ok(&["host", "add", "a.example", "--hostname", "a.example"]);
    env.ok(&["host", "add", "b", "--hostname", "b.example"]);
    let linked = env.json(&["host", "link", "a.example", "b", "--key", "second"]);
    assert_eq!(linked["hosts"], serde_json::json!(["a.example", "b"]));
    let unlinked = env.json(&["host", "unlink", "b", "--key", "second"]);
    assert_eq!(unlinked["hosts"], serde_json::json!(["a.example"]));
    let removed = env.json(&["key", "rm", "second", "--yes", "--unlink"]);
    assert_eq!(fields(&removed), ["removed"]);
    assert_eq!(removed["removed"]["label"], "second");

    let gpg = env.json(&["gpg", "list"]);
    assert_eq!(fields(&gpg), ["keys"]);
    let release = &gpg["keys"][0];
    assert_eq!(fields(release), sorted(GPG_FIELDS.to_vec()));
    assert_eq!(release["fingerprint"], cert.fingerprint().to_hex().as_str());
    assert_eq!(release["storage"], "vault");
    assert_eq!(release["signing_capable"], true);
    assert_eq!(release["problem"], Value::Null);
    assert_eq!(
        release["user_ids"],
        serde_json::json!(["Fixture <fixture@example.invalid>"])
    );
    let shown = env.json(&["gpg", "show", "release"]);
    let mut with_subkeys = GPG_FIELDS.to_vec();
    with_subkeys.push("subkeys");
    assert_eq!(fields(&shown), sorted(with_subkeys));
    let subkey = &shown["subkeys"][0];
    assert_eq!(
        fields(subkey),
        sorted(vec![
            "fingerprint",
            "valid",
            "signing",
            "revoked",
            "created",
            "expires",
            "star"
        ])
    );
    assert_eq!(subkey["signing"], true);
    assert_eq!(subkey["valid"], true);
    let public_cert = env.path("public.asc");
    fs::write(&public_cert, env.ok(&["gpg", "pub", "release"])).unwrap();
    let refreshed = env.json(&["gpg", "import", "release", text(&public_cert), "--refresh"]);
    assert_eq!(fields(&refreshed), sorted(GPG_FIELDS.to_vec()));
    env.fails(
        &["gpg", "import", "vendor", text(&public_cert)],
        2,
        "already stored as release",
    );

    let data = env.path("artifact");
    fs::write(&data, b"artifact").unwrap();
    let signature = env.path("artifact.sig");
    fs::write(&signature, detached_signature(&cert, b"artifact")).unwrap();
    let primary = cert.fingerprint().to_hex();
    for verified in [
        env.json(&["gpg", "verify", "--signer", "release", text(&signature)]),
        env.json(&[
            "gpg",
            "verify",
            "--cert",
            text(&public_cert),
            text(&signature),
        ]),
    ] {
        assert_eq!(fields(&verified), ["primary", "signer"]);
        assert_eq!(verified["primary"], primary.as_str());
        assert_ne!(verified["signer"], primary.as_str(), "signed by the subkey");
    }

    let status = env.json(&["vault", "status"]);
    assert_eq!(
        fields(&status),
        sorted(vec![
            "repository",
            "branch",
            "commit",
            "upstream",
            "ahead",
            "behind",
            "clean",
            "changes",
            "revision",
            "synced_revision",
            "seen_revision",
            "unpushed",
            "remote",
            "agent"
        ])
    );
    assert_eq!(status["repository"], text(&env.repo));
    assert!(status["branch"].is_string());
    assert_eq!(status["commit"], Value::Null);
    assert_eq!(status["clean"], false);
    assert_eq!(
        status["changes"],
        serde_json::json!([{ "path": "vault.toml", "status": "??" }])
    );
    // Never synced: everything is unpushed; no remote is configured. Every
    // save so far counted: init, nine edits and the two `host add`s.
    assert_eq!(status["revision"], 12);
    assert_eq!(status["synced_revision"], Value::Null);
    assert_eq!(status["remote"], Value::Null);
    let unpushed = status["unpushed"].as_array().unwrap();
    assert_eq!(
        unpushed[0],
        serde_json::json!({"change": "+", "kind": "global", "name": "preamble", "fields": []})
    );
    assert_eq!(fields(&unpushed[0]), ["change", "fields", "kind", "name"]);
    assert_eq!(
        fields(&status["agent"]),
        fields(&env.json(&["agent", "status"]))
    );

    let agent = env.json(&["agent", "status"]);
    assert_eq!(
        fields(&agent),
        sorted(vec![
            "running",
            "locked",
            "identities",
            "auto_lock",
            "socket",
            "signers",
            "not_loaded"
        ])
    );
    assert_eq!(agent["running"], false);
    assert_eq!(agent["locked"], true);
    assert_eq!(agent["socket"], text(&env.path("run/agent.sock")));

    let settings = env.json(&["settings"]);
    assert_eq!(
        fields(&settings),
        sorted(vec![
            "file",
            "age_key_file",
            "age_key_file_saved",
            "agent_lock"
        ])
    );
    assert_eq!(settings["age_key_file"], text(&env.path("age.txt")));
    assert_eq!(settings["age_key_file_saved"], true);
    assert_eq!(settings["agent_lock"], "15m");
    let include = env.json(&["settings", "include"]);
    assert_eq!(fields(&include), ["applied", "file", "include"]);
    assert_eq!(include["applied"], false);

    // Errors are JSON on stderr, with the exit code and its name.
    let out = env.fails(&["key", "show", "missing", "--json"], 5, "not_found");
    assert!(out.stdout.is_empty());
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(fields(&error), ["error"]);
    assert_eq!(fields(&error["error"]), ["code", "kind", "message"]);
    assert_eq!(error["error"]["code"], 5);
    // Raw output formats don't pretend to be JSON.
    env.fails(
        &["key", "pub", "work", "--json"],
        2,
        "--json is not available",
    );
    env.fails(&["host", "export", "--json"], 2, "--json is not available");
}

#[test]
fn unknown_names_exit_5() {
    let env = Env::new();
    env.fails(&["key", "list"], 5, "no vault at");
    env.fails(&["host", "list", "--no-input"], 5, "kw vault init");
    env.vault();
    env.fails(&["key", "show", "nope"], 5, "no SSH key");
    env.fails(&["key", "rm", "SHA256:nope", "--yes"], 5, "no SSH key");
    env.fails(&["host", "link", "h", "--key", "nope"], 5, "no SSH key");
    env.fails(&["host", "show", "nope"], 5, "no Host line names");
    env.fails(&["host", "export", "--entry", "9"], 5, "entry 9 not found");
    env.fails(&["gpg", "show", "nope"], 5, "no GPG key labelled nope");
    env.fails(
        &["gpg", "rm", "nope", "--yes"],
        5,
        "no GPG key labelled nope",
    );
    env.fails(
        &["key", "import", "x", "/nonexistent/key"],
        5,
        "does not exist",
    );
    env.fails(
        &["key", "import", "bad/label", "/nonexistent"],
        2,
        "invalid key label",
    );
    env.fails(
        &["host", "link", "a*", "--key", "work"],
        2,
        "not a literal SSH host alias",
    );
}

#[test]
fn signing_with_a_locked_or_stopped_agent_exits_3() {
    let env = Env::new();
    env.vault();
    let data = env.path("artifact");
    fs::write(&data, b"artifact").unwrap();
    let sign = ["gpg", "sign", "--key", "release", text(&data), "--no-input"];
    env.fails(&sign, 3, "agent is not running");
    env.fails(
        &["agent", "unlock", "--no-input"],
        3,
        "agent is not running",
    );
    env.ok(&["agent", "start"]);
    let _running = Running(&env);
    let status = env.json(&["agent", "status"]);
    assert_eq!(status["running"], true);
    assert_eq!(status["locked"], true);
    assert_eq!(status["identities"], Value::Null);
    env.fails(&sign, 3, "agent is locked");
    assert!(!env.path("artifact.sig").exists());
}

/// Runs kw on a new pseudo-terminal, answering each prompt in `script`
/// once it appears. Returns the exit code and everything the terminal showed.
fn terminal(env: &Env, args: &[&str], script: &[(&str, &str)]) -> (i32, String) {
    on_terminal(env, args, script, true)
}

/// Like `terminal`; without `stdin_tty` only stdout and stderr are the terminal.
fn on_terminal(
    env: &Env,
    args: &[&str],
    script: &[(&str, &str)],
    stdin_tty: bool,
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
    let mut cmd = env.command(args);
    if stdin_tty {
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()));
    }
    cmd.stdout(Stdio::from(slave.try_clone().unwrap()))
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
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(next.is_none(), "never prompted for {next:?}:\n{shown}");
    (status.code().unwrap_or(-1), shown)
}

#[test]
fn a_terminal_is_asked_for_missing_arguments_and_confirmations() {
    let env = Env::new();
    env.vault();
    // Every missing argument of key import, including the passphrase of a
    // protected key file on a hidden prompt.
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let protected = key
        .encrypt(&mut OsRng, "fixture passphrase")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap();
    let file = env.path("Laptop Key");
    fs::write(&file, protected).unwrap();
    let (status, shown) = terminal(
        &env,
        &["key", "import"],
        &[
            ("Number [1-2]: ", "1"),
            ("Private key file", text(&file)),
            ("Label for the key [laptop-key]: ", ""),
            ("SSH key passphrase: ", "fixture passphrase"),
        ],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(
        shown.contains("Import from:") && !shown.contains("fixture passphrase"),
        "{shown:?}"
    );
    let imported = env.json(&["key", "show", "laptop-key"]);
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    assert_eq!(imported["fingerprint"], fingerprint.as_str());

    // A selection by name for a missing host, then a declined confirmation.
    let (status, shown) = terminal(&env, &["host", "show"], &[("Number or name", "work")]);
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("HostName work.example"), "{shown}");
    let before = env.vault_bytes();
    let (status, shown) = terminal(
        &env,
        &["key", "rm"],
        &[("Number [1-2]: ", "1"), ("[y/N]", "n")],
    );
    assert_eq!(status, 1, "{shown}");
    assert!(
        shown.contains("Remove SSH key laptop-key") && shown.contains("cancelled"),
        "{shown}"
    );
    assert_eq!(env.vault_bytes(), before);
    let (status, shown) = terminal(&env, &["key", "rm", "laptop-key"], &[("[y/N]", "y")]);
    assert_eq!(status, 0, "{shown}");
    env.fails(&["key", "show", "laptop-key"], 5, "no SSH key");

    // An offer to start and unlock the agent; declining keeps exit code 3.
    let data = env.path("artifact");
    fs::write(&data, b"artifact").unwrap();
    let (status, shown) = terminal(
        &env,
        &["gpg", "sign", "--key", "release", text(&data)],
        &[("Start and unlock it now? [Y/n]", "n")],
    );
    assert_eq!(status, 3, "{shown}");
    // --no-input on a terminal, or input from a pipe: nothing is asked.
    let (status, shown) = terminal(&env, &["key", "rm", "--no-input"], &[]);
    assert_eq!(status, 2, "{shown}");
    assert!(
        shown.contains("<KEY>") && !shown.contains("Number"),
        "{shown}"
    );
    let (status, shown) = on_terminal(&env, &["key", "rm"], &[], false);
    assert_eq!(status, 2, "{shown}");
    assert!(
        shown.contains("<KEY>") && !shown.contains("Number"),
        "{shown}"
    );
}

struct Running<'a>(&'a Env);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["agent", "stop"]);
    }
}

#[test]
fn a_terminal_can_start_and_unlock_the_agent_to_sign() {
    let env = Env::new();
    let (_, cert) = env.vault();
    let _running = Running(&env);
    let data = env.path("artifact");
    fs::write(&data, b"artifact").unwrap();
    let (status, shown) = terminal(
        &env,
        &["gpg", "sign", "--key", "release", text(&data)],
        &[("Start and unlock it now? [Y/n]", "y")],
    );
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("agent unlocked (1 identities)"), "{shown}");
    let public = env.path("release.pub");
    let mut armored = Vec::new();
    cert.armored().serialize(&mut armored).unwrap();
    fs::write(&public, armored).unwrap();
    let signature = env.path("artifact.sig");
    let verified = env.json(&["gpg", "verify", "--cert", text(&public), text(&signature)]);
    assert_eq!(verified["primary"], cert.fingerprint().to_hex().as_str());
    let agent = env.json(&["agent", "status"]);
    assert_eq!(agent["running"], true);
    assert_eq!(agent["locked"], false);
    assert_eq!(agent["identities"], 1);
    assert_eq!(agent["auto_lock"], "900s idle");
    let signer = &agent["signers"][0];
    assert_eq!(fields(signer), ["label", "primary", "signing_key", "stale"]);
    assert_eq!(signer["label"], "release");
    assert_eq!(signer["primary"], cert.fingerprint().to_string().as_str());
    assert_eq!(signer["stale"], false);
    let locked = env.json(&["agent", "lock"]);
    assert_eq!(locked["running"], true);
    assert_eq!(locked["locked"], true);
}

#[test]
fn passphrases_come_from_a_descriptor_or_the_first_line_of_stdin() {
    let env = Env::new();
    env.vault();
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let file = env.path("protected");
    let encrypted = key.encrypt(&mut OsRng, "fd phrase").unwrap();
    fs::write(&file, encrypted.to_openssh(LineEnding::LF).unwrap()).unwrap();
    let secret = env.path("phrase");
    fs::write(&secret, "fd phrase\nignored second line\n").unwrap();
    let phrase = fs::File::open(&secret).unwrap();
    let mut cmd = env.command(&["key", "import", "a", text(&file), "--passphrase-fd", "3"]);
    on_fd3(&mut cmd, phrase.as_raw_fd());
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    drop(phrase);
    // kw inherits whatever its parent left open: a CI runner may leave
    // descriptor 9 open (macOS on GitHub Actions does), so close it first.
    let mut cmd = env.command(&["key", "import", "b", text(&file), "--passphrase-fd", "9"]);
    unsafe {
        cmd.pre_exec(|| {
            libc::close(9);
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("--passphrase-fd 9 is not open"),
        "{}",
        stderr(&out)
    );
    env.ok(&["key", "rm", "a", "--yes"]);
    let piped = |label: &str, input: &[u8]| {
        let mut child = env
            .command(&["key", "import", label, text(&file), "--passphrase-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    let out = piped("a", b"fd phrase\nignored\n");
    assert!(out.status.success(), "{}", stderr(&out));
    env.ok(&["key", "rm", "a", "--yes"]);
    // A wrong passphrase is invalid input; a fnox key takes no passphrase.
    let out = piped("a", b"wrong\n");
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    env.fails(
        &[
            "key",
            "import",
            "d",
            "--fnox-secret",
            "S",
            "--passphrase-stdin",
        ],
        2,
        "cannot be used with",
    );
}

/// Hands the descriptor `raw` to the command as its descriptor 3.
fn on_fd3(cmd: &mut Command, raw: i32) {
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

/// A pipe whose reading end is non-blocking, as a parent can leave one
/// (O_NONBLOCK belongs to the open pipe, shared by every process holding
/// it): a read that finds nothing fails with EAGAIN instead of waiting.
fn nonblocking_pipe() -> (io::PipeReader, io::PipeWriter) {
    let (reader, writer) = io::pipe().unwrap();
    let fd = reader.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    (reader, writer)
}

/// Runs `cmd`, which reads the non-blocking pipe `reader`: `first` is
/// waiting in it, and `rest` follows only once kw has taken `first` and had
/// time to read again. A reader that does not wait has failed by then.
fn trickle(
    mut cmd: Command,
    reader: io::PipeReader,
    mut writer: io::PipeWriter,
    first: &[u8],
    rest: &[u8],
) -> Output {
    writer.write_all(first).unwrap();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(cmd); // our copy of a reading end given as stdin
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut queued: libc::c_int = 0;
        let asked = unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD as _, &mut queued) };
        assert_eq!(asked, 0, "FIONREAD: {}", io::Error::last_os_error());
        if queued == 0 || child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "kw did not read its input");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    if child.try_wait().unwrap().is_none() {
        writer.write_all(rest).unwrap();
    }
    drop(writer);
    drop(reader);
    child.wait_with_output().unwrap()
}

/// stdin or a descriptor may be non-blocking (left so by a CI runner, Node,
/// or any parent sharing the pipe). kw then waits for its input instead of
/// failing with EAGAIN ("Resource temporarily unavailable").
#[test]
fn non_blocking_input_is_waited_for() {
    let env = Env::new();
    let (_, cert) = env.vault();
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let file = env.path("protected");
    let encrypted = key.encrypt(&mut OsRng, "slow phrase").unwrap();
    fs::write(&file, encrypted.to_openssh(LineEnding::LF).unwrap()).unwrap();
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    // Every input is tried; the failures are reported together.
    let mut failed = Vec::new();
    let mut check = |what: &str, out: Output, then: &dyn Fn() -> Option<String>| {
        if !out.status.success() {
            failed.push(format!(
                "{what}: exit {}: {}",
                code(&out),
                stderr(&out).trim()
            ));
        } else if let Some(problem) = then() {
            failed.push(format!("{what}: {problem}"));
        }
    };
    let imported = |label: &'static str| {
        let (env, fingerprint) = (&env, &fingerprint);
        move || {
            let shown = env.json(&["key", "show", label]);
            env.ok(&["key", "rm", label, "--yes"]);
            (shown["fingerprint"] != fingerprint.as_str())
                .then(|| format!("imported {}", shown["fingerprint"]))
        }
    };

    // A passphrase from a descriptor (the CI failure), and from stdin.
    let (reader, writer) = nonblocking_pipe();
    let mut cmd = env.command(&["key", "import", "a", text(&file), "--passphrase-fd", "3"]);
    on_fd3(&mut cmd, reader.as_raw_fd());
    let out = trickle(cmd, reader, writer, b"slow ", b"phrase\nignored\n");
    check("--passphrase-fd", out, &imported("a"));
    let (reader, writer) = nonblocking_pipe();
    let mut cmd = env.command(&["key", "import", "b", text(&file), "--passphrase-stdin"]);
    cmd.stdin(reader.try_clone().unwrap());
    let out = trickle(cmd, reader, writer, b"slow ", b"phrase\n");
    check("--passphrase-stdin", out, &imported("b"));

    // A key, an SSH configuration and signed data, each read from stdin.
    let plain = key.to_openssh(LineEnding::LF).unwrap();
    let (first, rest) = plain.as_bytes().split_at(plain.len() / 2);
    let (reader, writer) = nonblocking_pipe();
    let mut cmd = env.command(&["key", "import", "c", "-"]);
    cmd.stdin(reader.try_clone().unwrap());
    let out = trickle(cmd, reader, writer, first, rest);
    check("key import -", out, &imported("c"));
    let (reader, writer) = nonblocking_pipe();
    let mut cmd = env.command(&["host", "import", "-"]);
    cmd.stdin(reader.try_clone().unwrap());
    let out = trickle(cmd, reader, writer, b"Host slow\n", b"    Port 2222\n");
    check("host import -", out, &|| {
        let shown = env.ok(&["host", "show", "slow"]);
        (!shown.contains("Port 2222")).then(|| format!("imported {shown:?}"))
    });
    let data = b"signed data, sent slowly\n";
    let signature = env.path("data.sig");
    fs::write(&signature, detached_signature(&cert, data)).unwrap();
    let (reader, writer) = nonblocking_pipe();
    let mut cmd = env.command(&[
        "gpg",
        "verify",
        "--signer",
        "release",
        text(&signature),
        "-",
    ]);
    cmd.stdin(reader.try_clone().unwrap());
    let (first, rest) = data.split_at(7);
    let out = trickle(cmd, reader, writer, first, rest);
    check("gpg verify -", out, &|| None);
    assert!(failed.is_empty(), "\n{}", failed.join("\n"));
}

#[test]
fn no_input_keeps_fnox_from_asking_for_a_protected_identity() {
    let env = Env::new();
    env.vault();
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
    let prompt = "Passphrase for age identity";
    let (status, shown) = terminal(&env, &["key", "list", "--no-input"], &[]);
    assert_ne!(status, 0, "{shown}");
    assert!(!shown.contains(prompt), "{shown}");
    let (status, shown) = terminal(&env, &["key", "list"], &[(prompt, "identity phrase")]);
    assert_eq!(status, 0, "{shown}");
    assert!(shown.contains("work"), "{shown}");
}
