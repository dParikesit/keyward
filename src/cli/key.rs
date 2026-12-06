//! `kw key`: SSH keys stored in the vault or in fnox secrets.
use super::{Yes, host::key_choices, pubkey};
use crate::{
    Paths,
    agent::{self, Refreshed},
    config::hosts,
    error::Exit,
    ui::{Choice, PassphraseArgs, Ui},
    vault::{self, KeyInfo, KeyKind, Known, Storage},
};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use ssh_key::PrivateKey;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Subcommand)]
pub enum KeyCommand {
    /// List SSH keys: label, fingerprint, storage and linked hosts
    List,
    /// Show one key: type, fingerprint, linked hosts, storage and public key
    #[command(
        long_about = "Show one key: type, fingerprint, linked hosts, storage and public key. \
        In a terminal, kw then offers to copy the public key to the clipboard or add it to \
        GitHub with gh."
    )]
    Show {
        /// Key label or SHA256 fingerprint
        #[arg(value_name = "KEY")]
        name: Option<String>,
    },
    /// Print only the key's OpenSSH public key line (for authorized_keys)
    Pub {
        /// Key label or SHA256 fingerprint
        #[arg(value_name = "KEY")]
        name: Option<String>,
    },
    /// Create a key pair in memory and store it straight in the vault
    #[command(long_about = NEW_ABOUT)]
    New {
        /// Label for the key: letters, digits, '-', '_' or '.'
        #[arg(value_name = "LABEL")]
        name: Option<String>,
        /// Key type
        #[arg(long = "type", value_name = "TYPE", default_value = "ed25519")]
        kind: KeyKind,
        /// RSA key size, 2048 to 8192 [default: 4096]
        #[arg(long, value_name = "N")]
        bits: Option<usize>,
        /// Link the key to this host alias (repeatable); the alias must exist
        #[arg(long = "for", value_name = "HOST")]
        hosts: Vec<String>,
        /// Comment at the end of the public key line, e.g. you@laptop [default: none]
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,
    },
    /// Import a private key file, or register a key kept in a fnox secret
    #[command(
        long_about = "Import a private key file, or register a key kept in a fnox secret.

With FILE, the Ed25519 or RSA key is copied into the vault, encrypted; the file stays where it \
is. A passphrase-protected file is asked for its passphrase in a terminal; otherwise use \
--passphrase-stdin or --passphrase-fd.

With --fnox-secret, only the secret's name and the public key are stored; each machine \
resolves the private key from its own fnox config at unlock.

With --replace, an existing label moves to the new storage. The key must be the same as the one \
the vault pins for the label; the label and its linked hosts stay."
    )]
    Import {
        /// Label for the key: letters, digits, '-', '_' or '.'
        #[arg(value_name = "LABEL")]
        name: Option<String>,
        /// OpenSSH private key file (Ed25519 or RSA), or - for stdin
        #[arg(conflicts_with = "fnox_secret")]
        file: Option<PathBuf>,
        /// Name of a secret in your local fnox config holding the private key
        #[arg(long, value_name = "SECRET", conflicts_with_all = ["passphrase_stdin", "passphrase_fd"])]
        fnox_secret: Option<String>,
        /// Move an existing label to this storage; the key must match and hosts stay linked
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        #[command(flatten)]
        yes: Yes,
    },
    /// Replace a key with a new one; the old one stays until you finish
    #[command(long_about = ROTATE_ABOUT)]
    Rotate {
        /// Label or SHA256 fingerprint of the key to replace
        #[arg(value_name = "KEY")]
        name: Option<String>,
        /// Retire the old key: remove it and give its label to the new one
        #[arg(long)]
        finish: bool,
        /// Type of the new key [default: the old key's]
        #[arg(long = "type", value_name = "TYPE", conflicts_with = "finish")]
        kind: Option<KeyKind>,
        /// RSA size of the new key [default: the old key's, at least 3072]
        #[arg(long, value_name = "N", conflicts_with = "finish")]
        bits: Option<usize>,
    },
    /// Remove a key from the vault (not its source file or fnox item)
    #[command(
        long_about = "Remove a key from the vault (not its source file or fnox item). A key \
        linked to hosts needs --unlink, which removes those links too; a terminal asks \
        instead, naming the hosts."
    )]
    Rm {
        /// Key label or SHA256 fingerprint
        #[arg(value_name = "KEY")]
        name: Option<String>,
        /// Also remove the key's links to hosts (required for a linked key)
        #[arg(long)]
        unlink: bool,
        #[command(flatten)]
        yes: Yes,
    },
}

const NEW_ABOUT: &str = "\
Create a key pair and store it straight in the vault, encrypted. The private key is \
generated in memory and never written to disk; kw prints the public key line. --for links it \
to existing host aliases (see `kw host add` to add one). An unlocked agent gets the key at \
once. In a terminal, kw then offers to copy the public key or add it to GitHub with gh.";

const ROTATE_ABOUT: &str = "\
Replace a key in two steps, without a moment in which no key works.

`kw key rotate KEY` creates a new key, KEY.new (the same type by default), linked to the \
same hosts. Both keys are offered for those hosts while you install the new public key on \
them; kw prints it and the hosts. In a terminal, kw then offers a test login to the first \
host with only the new key, and to retire the old key.

`kw key rotate KEY --finish` retires the old key: it is removed and the new key takes its \
label. To cancel a rotation, remove the new key instead (`kw key rm KEY.new --unlink`).";

fn choose(p: &Paths, ui: &Ui, name: Option<String>, prompt: &str) -> Result<String> {
    ui.select(name, "<KEY>", prompt, false, || {
        let keys = vault::keys(p)?;
        ensure!(
            !keys.is_empty(),
            Exit::not_found("the vault has no SSH keys")
        );
        Ok(key_choices(&keys))
    })
}

fn show(out: &mut dyn Write, key: &KeyInfo) -> std::io::Result<()> {
    writeln!(out, "Label:       {}", key.label)?;
    writeln!(out, "Type:        {}", key.type_text())?;
    writeln!(out, "Fingerprint: {}", key.fingerprint)?;
    writeln!(out, "Storage:     {}", key.storage_text())?;
    writeln!(
        out,
        "Hosts:       {}",
        if key.hosts.is_empty() {
            "(none)".into()
        } else {
            key.hosts.join(", ")
        }
    )?;
    if let Some(old) = &key.replaces {
        writeln!(
            out,
            "Rotation:    replaces {old} (finish with `kw key rotate {old} --finish`)"
        )?;
    }
    writeln!(out, "Public key:  {}", key.public_line())
}

pub fn run(p: &Paths, ui: &Ui, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::List => {
            #[derive(Serialize)]
            struct List {
                keys: Vec<KeyInfo>,
            }
            let list = List {
                keys: vault::keys(p)?,
            };
            ui.emit(&list, |out| {
                for key in &list.keys {
                    writeln!(
                        out,
                        "{}\t{}\t{}\t{}",
                        key.label,
                        key.fingerprint,
                        key.storage_text(),
                        key.hosts.join(",")
                    )?;
                }
                Ok(())
            })
        }
        KeyCommand::Show { name } => {
            let name = choose(p, ui, name, "Key to show")?;
            let key = vault::load(p)?.key(&name)?;
            vault::forget();
            ui.emit(&key, |out| show(out, &key))?;
            pubkey::next_steps(ui, &key, None, true)
        }
        KeyCommand::Pub { name } => {
            ui.no_json("key pub prints the public key line; use `key show --json`")?;
            let name = choose(p, ui, name, "Key")?;
            let key = vault::load(p)?.key(&name)?;
            writeln!(std::io::stdout().lock(), "{}", key.public_line())?;
            Ok(())
        }
        KeyCommand::New {
            name,
            kind,
            bits,
            hosts,
            comment,
        } => new(p, ui, name, kind, bits, hosts, comment),
        KeyCommand::Import {
            name,
            file,
            fnox_secret,
            replace,
            passphrase,
            yes,
        } => import(p, ui, name, file, fnox_secret, replace, &passphrase, yes),
        KeyCommand::Rotate {
            name,
            finish,
            kind,
            bits,
        } => {
            let name = choose(p, ui, name, "Key to rotate")?;
            if finish {
                finish_rotation(p, ui, &name)
            } else {
                rotate(p, ui, &name, kind, bits)
            }
        }
        KeyCommand::Rm { name, unlink, yes } => {
            let name = choose(p, ui, name, "Key to remove")?;
            let (removed, refreshed) = vault::remove_key(p, &name, |key| {
                let linked = !key.hosts.is_empty();
                if linked && !unlink && (!ui.interactive() || yes.yes) {
                    bail!(Exit::input(format!(
                        "key {} is linked to {}; pass --unlink to remove the key and its links",
                        key.label,
                        key.hosts.join(", ")
                    )));
                }
                ui.confirm(yes.yes, &removal_action(key))
            })?;
            #[derive(Serialize)]
            struct Removed {
                removed: KeyInfo,
            }
            let label = removed.label.clone();
            ui.emit(&Removed { removed }, |out| {
                writeln!(out, "Removed key {label}")?;
                pubkey::report_agent(ui, out, &refreshed, None)
            })
        }
    }
}

/// What `key rm` asks before removing `key` (it names the hosts it
/// unlinks).
pub(crate) fn removal_action(key: &KeyInfo) -> String {
    if key.hosts.is_empty() {
        format!("remove SSH key {} ({})", key.label, key.fingerprint)
    } else {
        format!(
            "remove SSH key {} ({}) and its links to {}",
            key.label,
            key.fingerprint,
            key.hosts.join(", ")
        )
    }
}

/// What a new key needs before it is generated (RSA takes a while): a free
/// label, a valid comment and size, and hosts the configuration defines.
pub(crate) fn check_new(
    vault: &impl Known,
    name: &str,
    kind: KeyKind,
    bits: Option<usize>,
    hosts: &[String],
    comment: Option<&str>,
) -> Result<()> {
    vault::check_label(name, "key")?;
    if let Some(comment) = comment {
        vault::check_comment(comment)?;
    }
    if !hosts.is_empty() {
        vault::check_hosts(hosts)?;
    }
    if kind == KeyKind::Ed25519 && bits.is_some() {
        bail!(Exit::input("--bits applies only to --type rsa"));
    }
    ensure!(
        !vault.has_key(name),
        Exit::input(format!(
            "key label {name} already exists; choose another label"
        ))
    );
    vault.check_defined(hosts)
}

/// The change `key new` saves: a key pair generated in memory, stored
/// encrypted under `name` and linked to `hosts`.
pub(crate) fn save_new(
    p: &Paths,
    name: &str,
    kind: KeyKind,
    bits: Option<usize>,
    hosts: &[String],
    comment: Option<String>,
) -> Result<(KeyInfo, Refreshed)> {
    let key = vault::generate(kind, bits)?;
    vault::change(p, |v| {
        v.insert_key(name, &key, Storage::Age, comment, hosts)
    })
}

fn new(
    p: &Paths,
    ui: &Ui,
    name: Option<String>,
    kind: KeyKind,
    bits: Option<usize>,
    hosts: Vec<String>,
    comment: Option<String>,
) -> Result<()> {
    let name = ui.require(name, "<LABEL>")?;
    if let Some(name) = &name {
        vault::check_label(name, "key")?;
    }
    if let Some(comment) = &comment {
        vault::check_comment(comment)?;
    }
    if !hosts.is_empty() {
        vault::check_hosts(&hosts)?;
    }
    if kind == KeyKind::Ed25519 && bits.is_some() {
        bail!(Exit::input("--bits applies only to --type rsa"));
    }
    // Before generating (RSA takes a while): the label and hosts must fit.
    let vault = vault::load(p)?;
    let name = match name {
        Some(name) => name,
        None => loop {
            let name = ui.prompt_text("Label for the key", None)?;
            match vault::check_label(&name, "key") {
                Ok(()) if !vault.has_label(&name) => break name,
                Ok(()) => eprintln!("key label {name} already exists"),
                Err(e) => eprintln!("{e:#}"),
            }
        },
    };
    check_new(&vault, &name, kind, bits, &hosts, comment.as_deref())?;
    drop(vault);
    if kind == KeyKind::Rsa && !ui.json() {
        eprintln!("Generating an RSA key…");
    }
    let (info, refreshed) = save_new(p, &name, kind, bits, &hosts, comment)?;
    ui.emit(&info, |out| {
        write!(out, "✓ Key {} created ({})", info.label, info.summary())?;
        if info.hosts.is_empty() {
            writeln!(out)?;
        } else {
            writeln!(out, " and linked to {}", info.hosts.join(", "))?;
        }
        let subject = (!info.hosts.is_empty()).then_some("the key");
        pubkey::report_agent(ui, out, &refreshed, subject)?;
        writeln!(out, "{}", info.public_line())
    })?;
    pubkey::next_steps(ui, &info, None, true)
}

#[allow(clippy::too_many_arguments)]
fn import(
    p: &Paths,
    ui: &Ui,
    name: Option<String>,
    file: Option<PathBuf>,
    fnox_secret: Option<String>,
    replace: bool,
    passphrase: &PassphraseArgs,
    yes: Yes,
) -> Result<()> {
    let name = ui.require(name, "<LABEL>")?;
    if file.is_none() && fnox_secret.is_none() {
        ui.require(None::<()>, "<FILE> or --fnox-secret <SECRET>")?;
    }
    if let Some(name) = &name {
        vault::check_label(name, "key")?;
    }
    // Before any prompt or passphrase: there must be a vault to import into.
    vault::require(p)?;
    let (file, fnox_secret) = match (file, fnox_secret) {
        (None, None) => {
            let choice = ui.prompt_select(
                "Import from",
                false,
                &[
                    Choice::new("file", "an OpenSSH private key file"),
                    Choice::new("fnox", "a secret in your local fnox config"),
                ],
            )?;
            if choice == "file" {
                let default = crate::home()?.join(".ssh/id_ed25519");
                let default = default.is_file().then_some(default);
                (
                    Some(ui.path(None, "<FILE>", "Private key file", default.as_deref())?),
                    None,
                )
            } else {
                (None, Some(ui.prompt_text("fnox secret name", None)?))
            }
        }
        given => given,
    };
    if fnox_secret.is_some() && passphrase.given() {
        bail!(Exit::input(
            "--passphrase-stdin and --passphrase-fd apply only to a key file"
        ));
    }
    let name = match name {
        Some(name) => name,
        None => {
            let default = match (&file, &fnox_secret) {
                (Some(file), _) => file
                    .file_name()
                    .and_then(|n| vault::suggest_label(&n.to_string_lossy())),
                (_, Some(secret)) => vault::suggest_label(secret),
                _ => None,
            };
            let name = ui.prompt_text("Label for the key", default.as_deref())?;
            vault::check_label(&name, "key")?;
            name
        }
    };
    let (key, storage) = match (file, fnox_secret) {
        (Some(file), _) => (read_file(ui, &file, passphrase)?, Storage::Age),
        (_, Some(secret)) => (vault::fnox_key(&secret)?, Storage::Fnox(secret)),
        (None, None) => unreachable!("a source was given or chosen"),
    };
    let (info, refreshed) = if replace {
        vault::replace_key(p, &name, &key, storage, |current| {
            ui.confirm(
                yes.yes,
                &format!(
                    "change where key {} is stored (now: {})",
                    current.label,
                    current.storage_text()
                ),
            )
        })?
    } else {
        vault::add_key(p, &name, &key, storage)?
    };
    drop(key);
    ui.emit(&info, |out| {
        writeln!(
            out,
            "{} key {} ({}, {})",
            if replace { "Moved" } else { "Imported" },
            info.label,
            info.fingerprint,
            info.storage_text()
        )?;
        pubkey::report_agent(ui, out, &refreshed, None)
    })
}

fn read_file(ui: &Ui, file: &Path, passphrase: &PassphraseArgs) -> Result<PrivateKey> {
    ensure!(
        !(file == Path::new("-") && passphrase.passphrase_stdin),
        Exit::input("the key and its passphrase cannot both come from stdin")
    );
    let bytes = vault::read_key_file(file)?;
    let given = passphrase.read()?;
    vault::decode_private(&bytes, given, || {
        ui.hidden("SSH key passphrase: ", PassphraseArgs::FLAGS)
    })
}

/// The replacement's label: KEY.new, or KEY.new-2… if that is taken.
fn replacement_label(vault: &impl Known, old: &str) -> String {
    let base = format!("{}.new", &old[..old.len().min(56)]);
    vault::free_label(vault, &base, &[])
}

#[derive(Serialize)]
struct Rotation<'a> {
    /// The key being replaced.
    old: &'a KeyInfo,
    /// Its replacement, offered for the same hosts until --finish.
    new: &'a KeyInfo,
    /// updated, locked, not_running or failed.
    agent: &'static str,
}

/// What `key rotate` makes: a key of `kind` (and `bits`) under `label`,
/// for the hosts of `old`.
pub(crate) struct RotationPlan {
    pub(crate) old: KeyInfo,
    pub(crate) kind: KeyKind,
    pub(crate) bits: Option<usize>,
    pub(crate) label: String,
    /// The hosts to install the new public key on.
    pub(crate) hosts: Vec<hosts::Host>,
}

/// The rotation of key `name`: refused while one is in progress. The new
/// key has the old one's type unless `kind`, RSA at least 3072 bits.
pub(crate) fn rotation(
    vault: &impl Known,
    keys: &[KeyInfo],
    name: &str,
    kind: Option<KeyKind>,
    bits: Option<usize>,
) -> Result<RotationPlan> {
    let old = keys
        .iter()
        .find(|k| k.label == name || (name.starts_with("SHA256:") && k.fingerprint == name))
        .cloned()
        .ok_or_else(|| Exit::not_found(format!("no SSH key with label or fingerprint {name}")))?;
    if let Some(old_label) = &old.replaces {
        bail!(Exit::input(format!(
            "{} is the new key of a rotation in progress; finish it with `kw key rotate \
             {old_label} --finish`",
            old.label
        )));
    }
    if let Some(pending) = keys
        .iter()
        .find(|k| k.replaces.as_deref() == Some(old.label.as_str()))
    {
        bail!(Exit::input(format!(
            "a rotation of {} is in progress (new key {}); finish it with `kw key rotate {} \
             --finish`, or cancel it with `kw key rm {} --unlink`",
            old.label, pending.label, old.label, pending.label
        )));
    }
    let kind = kind.unwrap_or(if old.algorithm == "ssh-rsa" {
        KeyKind::Rsa
    } else {
        KeyKind::Ed25519
    });
    let bits = match kind {
        KeyKind::Rsa => Some(bits.unwrap_or_else(|| {
            if old.algorithm == "ssh-rsa" {
                old.bits.clamp(3072, 8192).div_ceil(8) * 8
            } else {
                vault::DEFAULT_RSA_BITS
            }
        })),
        KeyKind::Ed25519 => bits,
    };
    let label = replacement_label(vault, &old.label);
    let hosts: Vec<hosts::Host> = old
        .hosts
        .iter()
        .filter_map(|h| hosts::host(vault.config_text(), h, &[]))
        .collect();
    Ok(RotationPlan {
        old,
        kind,
        bits,
        label,
        hosts,
    })
}

/// The change `key rotate` saves: the new key, generated in memory, linked
/// to the old key's hosts as its replacement. Returns the old and new key,
/// the new private key (for a test login) and what the agent did.
pub(crate) fn save_rotation(
    p: &Paths,
    plan: &RotationPlan,
) -> Result<(KeyInfo, KeyInfo, PrivateKey, Refreshed)> {
    let key = vault::generate(plan.kind, plan.bits)?;
    let comment = plan.old.comment.clone();
    let ((old, new), refreshed) = vault::change(p, |v| {
        v.start_rotation(&plan.old.label, &plan.label, &key, comment)
    })?;
    Ok((old, new, key, refreshed))
}

fn rotate(
    p: &Paths,
    ui: &Ui,
    name: &str,
    kind: Option<KeyKind>,
    bits: Option<usize>,
) -> Result<()> {
    let vault = vault::load(p)?;
    let plan = rotation(&vault, &vault.keys(), name, kind, bits)?;
    drop(vault);
    if plan.kind == KeyKind::Rsa && !ui.json() {
        eprintln!("Generating an RSA key…");
    }
    let (old, new, key, mut refreshed) = save_rotation(p, &plan)?;
    let hosts = plan.hosts;
    ui.emit(
        &Rotation {
            old: &old,
            new: &new,
            agent: refreshed.name(),
        },
        |out| {
            writeln!(
                out,
                "✓ Key {} created ({}) to replace {}",
                new.label,
                new.summary(),
                old.label
            )?;
            if hosts.is_empty() {
                writeln!(out, "  {} is linked to no host", old.label)?;
            } else {
                writeln!(
                    out,
                    "Both keys are offered for {}. Install the new public key on:",
                    new.hosts.join(", ")
                )?;
                let width = hosts.iter().map(|h| h.name.len()).max().unwrap_or(0);
                for host in &hosts {
                    writeln!(out, "  {:width$}  {}", host.name, host.destination())?;
                }
            }
            pubkey::report_agent(ui, out, &refreshed, Some("both keys"))?;
            writeln!(out, "{}", new.public_line())?;
            if !ui.interactive() || ui.json() {
                writeln!(out, "Then run: kw key rotate {} --finish", old.label)?;
            }
            Ok(())
        },
    )?;
    if !ui.interactive() || ui.json() {
        return Ok(());
    }
    pubkey::next_steps(ui, &new, None, hosts.iter().any(pubkey::is_github))?;
    let mut tested = None;
    if let Some(first) = hosts.first() {
        if matches!(
            refreshed,
            agent::Refreshed::Locked | agent::Refreshed::NotRunning
        ) && ui
            .offer("The agent is not unlocked, so ssh cannot reach the host. Unlock it now?")?
        {
            if matches!(refreshed, agent::Refreshed::NotRunning) {
                agent::start(p, agent::CLI_PREFIX, None)?;
            }
            println!("{}", agent::unlock(p)?);
            refreshed = agent::Refreshed::Updated(0);
        }
        if matches!(refreshed, agent::Refreshed::Updated(_))
            && ui.yes_no(
                &format!("Test login to {} with the new key?", first.name),
                true,
            )?
        {
            let (ok, message) = test_login(&first.name, &key, &new)?;
            println!("{message}");
            tested = Some(ok);
        }
    }
    drop(key);
    // Retiring is the default only once the new key has logged in.
    let retire = match tested {
        Some(true) => ui.yes_no("Retire the old key?", true)?,
        Some(false) => {
            eprintln!(
                "The new key did not log in to {}; retiring the old key now could lock you out.",
                hosts[0].name
            );
            ui.yes_no("Retire the old key anyway?", false)?
        }
        None => {
            if !hosts.is_empty() {
                eprintln!("The new key was not tested; retire the old key once it works.");
            }
            ui.yes_no("Retire the old key?", hosts.is_empty())?
        }
    };
    if retire {
        finish_rotation(p, ui, &old.label)
    } else {
        println!(
            "The old key stays. Later: kw key rotate {} --finish",
            old.label
        );
        Ok(())
    }
}

/// The change `key rotate --finish` saves: the old key goes, and its
/// replacement takes its label. Returns the removed key (none if it was
/// gone already), the key under the old label and what the agent did.
pub(crate) fn save_finish(p: &Paths, name: &str) -> Result<(Option<KeyInfo>, KeyInfo, Refreshed)> {
    let ((removed, key), refreshed) = vault::change(p, |v| v.finish_rotation(name))?;
    Ok((removed, key, refreshed))
}

/// "✓ Retired the old key (…); LABEL is now the new key (…)".
pub(crate) fn finished_line(removed: Option<&KeyInfo>, key: &KeyInfo) -> String {
    match removed {
        Some(old) => format!(
            "✓ Retired the old key ({}); {} is now the new key ({})",
            old.fingerprint, key.label, key.fingerprint
        ),
        None => format!("✓ {} is now the new key ({})", key.label, key.fingerprint),
    }
}

fn finish_rotation(p: &Paths, ui: &Ui, name: &str) -> Result<()> {
    let (removed, key, refreshed) = save_finish(p, name)?;
    #[derive(Serialize)]
    struct Finished<'a> {
        /// The retired key (null if it was already removed).
        removed: Option<&'a KeyInfo>,
        /// The new key, under the old label.
        key: &'a KeyInfo,
        agent: &'static str,
    }
    ui.emit(
        &Finished {
            removed: removed.as_ref(),
            key: &key,
            agent: refreshed.name(),
        },
        |out| {
            writeln!(out, "{}", finished_line(removed.as_ref(), &key))?;
            pubkey::report_agent(ui, out, &refreshed, None)
        },
    )
}

/// The temporary ssh-agent of a test login: it runs as long as its command,
/// a shell reading our pipe, which ends when this is dropped or kw dies.
struct TestAgent(std::process::Child);

impl Drop for TestAgent {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Logs in to `alias` the way `ssh ALIAS` does, but with only the new key:
/// a private, temporary ssh-agent holds it (from memory, for 5 minutes at
/// most) and is the agent ssh uses. Passwords are off; a host key prompt
/// still appears. The login counts only if the server accepted the new
/// key (`ssh -v` names it): other keys the configuration names may log in
/// too.
pub(crate) fn test_login(alias: &str, key: &PrivateKey, info: &KeyInfo) -> Result<(bool, String)> {
    // A short path: socket names are limited (104 bytes on macOS).
    let dir = tempfile::Builder::new()
        .prefix("kw-test")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = dir.path().join("agent");
    let program = Path::new("/usr/bin/ssh-agent");
    let program = if program.exists() {
        program.to_owned()
    } else {
        pubkey::program("ssh-agent").context("ssh-agent is not installed")?
    };
    // With a command, the agent exits soon after the command does.
    let _agent = TestAgent(
        Command::new(program)
            .arg("-a")
            .arg(&socket)
            .args(["-t", "300", "/bin/sh", "-c", "read -r _ || :"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("could not start a test ssh-agent")?,
    );
    let start = Instant::now();
    while !socket.exists() {
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "the test ssh-agent did not start"
        );
        thread::sleep(Duration::from_millis(25));
    }
    agent::add_to(&socket, key, &info.label)?;
    let public = dir.path().join("new.pub");
    fs::write(&public, format!("{}\n", info.public_key))?;
    let option = |name: &str, value: &Path| format!("{name}={}", value.display());
    eprintln!("Testing: ssh {alias} with only the new key…");
    let output = Command::new("ssh")
        .args([
            "-T",
            "-o",
            "LogLevel=DEBUG1",
            "-o",
            "FingerprintHash=sha256",
        ])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", &option("IdentityAgent", &socket)])
        .args(["-o", &option("IdentityFile", &public)])
        .args(["-o", "PreferredAuthentications=publickey"])
        .args([
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
        ])
        .args(["-o", "ConnectTimeout=15", alias, "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("could not run ssh")?;
    let log = String::from_utf8_lossy(&output.stderr);
    let accepted: Vec<&str> = log
        .lines()
        .filter_map(|line| line.split_once("Server accepts key: ").map(|(_, key)| key))
        .collect();
    let authenticated = log.lines().any(|line| line.contains("Authenticated to"));
    if authenticated && accepted.iter().any(|key| key.contains(&info.fingerprint)) {
        return Ok((true, format!("✓ Logged in to {alias} with the new key")));
    }
    if authenticated {
        let other = accepted.last().copied().unwrap_or("not the new key");
        return Ok((
            false,
            format!(
                "✗ {alias} accepted another key, not the new one ({}); the new key is not \
                 installed there yet",
                other.trim()
            ),
        ));
    }
    let reason = log
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty() && !line.starts_with("debug"))
        .unwrap_or("no details");
    Ok((
        false,
        format!("✗ Could not log in to {alias} with the new key: {reason}"),
    ))
}
