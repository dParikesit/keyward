//! `kw host`: the SSH configuration and the keys linked to each host.
pub(crate) mod import;

use super::{Yes, pubkey, visible};
use crate::{
    Paths,
    agent::Refreshed,
    config::{
        self,
        hosts::{self, Host, Op},
    },
    error::Exit,
    ui::{Choice, PassphraseArgs, Ui},
    vault::{self, KeyInfo, KeyKind, Known, Storage, Vault},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::Serialize;
use ssh_key::PrivateKey;
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};

#[derive(Subcommand)]
pub enum HostCommand {
    /// List the numbered entries of the SSH configuration
    #[command(
        long_about = "List the numbered entries of the SSH configuration in source order: \
        the global preamble, Host blocks and Match blocks. `host export --entry` takes these \
        numbers."
    )]
    List,
    /// Show the Host blocks that name an alias, and the keys linked to it
    Show {
        /// Host alias, as written on a Host line or linked to a key
        #[arg(value_name = "HOST")]
        name: Option<String>,
    },
    /// Add a host, with a new or existing key
    #[command(long_about = ADD_ABOUT)]
    Add(AddArgs),
    /// Change a host: its settings, alias or key
    #[command(long_about = EDIT_ABOUT)]
    Edit(EditArgs),
    /// Remove a host and its links to keys
    #[command(long_about = RM_ABOUT)]
    Rm {
        /// Host alias
        #[arg(value_name = "ALIAS")]
        name: Option<String>,
        /// Also delete the keys no other host uses any more
        #[arg(long)]
        delete_unused_key: bool,
        #[command(flatten)]
        yes: Yes,
    },
    /// Link an SSH key to host aliases, so OpenSSH offers only that key for them
    #[command(
        long_about = "Link an SSH key to host aliases, so OpenSSH offers only that key for \
        them. Each alias must be named on a Host line of the configuration (exit code 5 \
        otherwise; add it with `kw host add`)."
    )]
    Link {
        /// Literal host aliases to link (no wildcards)
        #[arg(value_name = "HOST")]
        hosts: Vec<String>,
        /// The key to offer for them: label or SHA256 fingerprint
        #[arg(long, short, value_name = "KEY")]
        key: Option<String>,
    },
    /// Remove links between an SSH key and host aliases
    Unlink {
        /// Literal host aliases to unlink
        #[arg(value_name = "HOST")]
        hosts: Vec<String>,
        /// The linked key: label or SHA256 fingerprint
        #[arg(long, short, value_name = "KEY")]
        key: Option<String>,
    },
    /// Merge hosts (and their keys) from an OpenSSH config file into the vault
    #[command(long_about = import::ABOUT)]
    Import(import::ImportArgs),
    /// Print the whole configuration, or a preview of selected entries
    Export {
        /// Entry numbers from `host list`, comma-separated or repeated
        #[arg(long, value_name = "N", value_delimiter = ',')]
        entry: Vec<usize>,
        /// Write the selected entries to ~/.ssh/keyward-selected.conf (plaintext)
        #[arg(long, requires = "entry")]
        install: bool,
        /// Also add an Include for that file to ~/.ssh/config
        #[arg(long, requires = "install")]
        include: bool,
    },
}

const ADD_ABOUT: &str = "\
Add a host: a Host block for ALIAS, placed above any Match block and any Host line with a \
wildcard (such as Host *), so its settings come first.

With --new-key, a new key named after the host is generated in memory, stored encrypted in \
the vault (never on disk) and linked to the host; --key links an existing key instead. An \
unlocked agent gets the host and key at once.

In a terminal, a missing ALIAS or --hostname starts a guided setup that asks for each \
setting, the jump host and the key, shows the result and asks before saving. Afterwards it \
offers to copy the public key, install it with ssh-copy-id, or add it to GitHub with gh.";

const EDIT_ABOUT: &str = "\
Change a host's own Host block: only the lines that change are rewritten, comments and \
other options stay. --set KEY=VALUE replaces the first KEY line (or adds one), --unset KEY \
removes every KEY line; --unset applies after --set. KEY must be an OpenSSH client option.

--rename gives the host a new alias: the keys linked to it and ProxyJump lines that go \
through it follow. --key or --new-key makes that key the host's only linked key.

--raw opens the block in $VISUAL or $EDITOR (vi by default) instead. In a terminal, without \
any of these flags, kw asks for each setting with the current value as the default.";

const RM_ABOUT: &str = "\
Remove a host's own Host blocks, and the links from keys to it. Entries that name the alias \
together with other patterns stay. A key that no other host uses stays in the vault unless \
you pass --delete-unused-key (a terminal asks). Without a terminal, --yes is required.";

#[derive(Args)]
pub struct AddArgs {
    /// Host alias: letters, digits, '-', '_' and '.'
    #[arg(value_name = "ALIAS")]
    alias: Option<String>,
    /// Real host name or address to connect to (HostName)
    #[arg(long, value_name = "HOST")]
    hostname: Option<String>,
    /// Remote user name (User)
    #[arg(long, value_name = "USER")]
    user: Option<String>,
    /// SSH port (Port) [default: 22]
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Connect through this host alias (ProxyJump)
    #[arg(long, value_name = "ALIAS")]
    jump: Option<String>,
    /// Another OpenSSH option, e.g. ServerAliveInterval=30 (repeatable)
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
    #[command(flatten)]
    key: KeyArgs,
}

#[derive(Args)]
struct KeyArgs {
    /// Link this existing key: label or SHA256 fingerprint
    #[arg(long, value_name = "KEY", conflicts_with = "new_key")]
    key: Option<String>,
    /// Create a key named after the host, in memory and straight into the vault, and link it
    #[arg(long, value_name = "TYPE")]
    new_key: Option<KeyKind>,
    /// RSA key size for --new-key rsa [default: 4096]
    #[arg(long, value_name = "N", requires = "new_key")]
    bits: Option<usize>,
}

impl KeyArgs {
    fn given(&self) -> bool {
        self.key.is_some() || self.new_key.is_some()
    }
}

#[derive(Args)]
pub struct EditArgs {
    /// Host alias
    #[arg(value_name = "ALIAS")]
    alias: Option<String>,
    /// New HostName
    #[arg(long, value_name = "HOST")]
    hostname: Option<String>,
    /// New User
    #[arg(long, value_name = "USER")]
    user: Option<String>,
    /// New Port
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Connect through this host alias (ProxyJump), or none
    #[arg(long, value_name = "ALIAS")]
    jump: Option<String>,
    /// Set an OpenSSH option, e.g. ServerAliveInterval=30 (repeatable)
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
    /// Remove every line of an OpenSSH option (repeatable)
    #[arg(long = "unset", value_name = "KEY")]
    unset: Vec<String>,
    /// Give the host a new alias; linked keys and ProxyJump lines follow
    #[arg(long, value_name = "ALIAS")]
    rename: Option<String>,
    #[command(flatten)]
    key: KeyArgs,
    /// Edit the host's block in $VISUAL or $EDITOR instead
    #[arg(long, conflicts_with_all = [
        "hostname", "user", "port", "jump", "set", "unset", "rename", "key", "new_key"
    ])]
    raw: bool,
}

impl EditArgs {
    fn given(&self) -> bool {
        self.hostname.is_some()
            || self.user.is_some()
            || self.port.is_some()
            || self.jump.is_some()
            || !self.set.is_empty()
            || !self.unset.is_empty()
            || self.rename.is_some()
            || self.key.given()
    }
}

/// Prompt choices: aliases on Host lines and, with `linked`, aliases linked
/// to keys.
fn alias_choices(p: &Paths, linked: bool) -> Result<Vec<Choice>> {
    let vault = vault::load(p)?;
    let keys = vault.keys();
    let mut aliases = config::aliases(&vault.config);
    if linked {
        for host in keys.iter().flat_map(|k| &k.hosts) {
            if !aliases.iter().any(|a| a.eq_ignore_ascii_case(host)) {
                aliases.push(host.clone());
            }
        }
    }
    Ok(aliases
        .into_iter()
        .map(|alias| {
            let linked: Vec<_> = keys
                .iter()
                .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&alias)))
                .map(|k| k.label.as_str())
                .collect();
            let detail = if linked.is_empty() {
                String::new()
            } else {
                format!("key: {}", linked.join(", "))
            };
            Choice::new(visible(&alias), detail)
        })
        .collect())
}

pub(crate) fn key_choices(keys: &[KeyInfo]) -> Vec<Choice> {
    keys.iter()
        .map(|k| {
            Choice::new(
                &k.label,
                format!(
                    "{}  {}  {}",
                    k.type_text(),
                    k.fingerprint,
                    k.hosts.join(",")
                ),
            )
        })
        .collect()
}

/// The hosts to link or unlink: the arguments, else one prompted answer
/// (several aliases may be separated by spaces or commas).
fn hosts(
    p: &Paths,
    ui: &Ui,
    hosts: Vec<String>,
    prompt: &str,
    linked: bool,
) -> Result<Vec<String>> {
    if !hosts.is_empty() {
        return Ok(hosts);
    }
    let answer = ui.prompt_select(prompt, true, &alias_choices(p, linked)?)?;
    Ok(answer
        .split([' ', ','])
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

#[derive(Serialize)]
struct Shown {
    name: String,
    entries: Vec<config::Entry>,
    keys: Vec<KeyInfo>,
}

pub fn run(p: &Paths, ui: &Ui, command: HostCommand) -> Result<()> {
    match command {
        HostCommand::List => {
            let vault = vault::load(p)?;
            let entries = config::entries(&vault.config, &vault.keys());
            #[derive(Serialize)]
            struct List {
                entries: Vec<config::Entry>,
            }
            let list = List { entries };
            ui.emit(&list, |out| {
                for entry in &list.entries {
                    writeln!(out, "{}\t{}", entry.entry, entry.label)?;
                }
                Ok(())
            })
        }
        HostCommand::Show { name } => {
            let name = ui.select(name, "<HOST>", "Host to show", true, || {
                alias_choices(p, true)
            })?;
            let vault = vault::load(p)?;
            let keys: Vec<_> = vault
                .keys()
                .into_iter()
                .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&name)))
                .collect();
            let entries = config::host_entries(&vault.config, &name, &vault.keys());
            ensure!(
                !entries.is_empty() || !keys.is_empty(),
                Exit::not_found(format!(
                    "no Host line names {name:?} and no key is linked to it; see `kw host list`"
                ))
            );
            let shown = Shown {
                name,
                entries,
                keys,
            };
            ui.emit(&shown, |out| {
                for entry in &shown.entries {
                    writeln!(out, "# entry {}", entry.entry)?;
                    let text = entry.text.as_deref().unwrap_or_default();
                    write!(out, "{}", visible_block(text))?;
                    if !text.ends_with('\n') {
                        writeln!(out)?;
                    }
                }
                if shown.entries.is_empty() {
                    writeln!(out, "# no Host line names {}", visible(&shown.name))?;
                }
                for key in &shown.keys {
                    writeln!(out, "# linked key: {} {}", key.label, key.fingerprint)?;
                }
                if shown.keys.is_empty() {
                    writeln!(out, "# no linked key")?;
                }
                Ok(())
            })
        }
        HostCommand::Add(args) => add(p, ui, args),
        HostCommand::Edit(args) => edit(p, ui, args),
        HostCommand::Rm {
            name,
            delete_unused_key,
            yes,
        } => rm(p, ui, name, delete_unused_key, yes),
        HostCommand::Link { hosts: names, key } => {
            if names.is_empty() {
                ui.require(None::<()>, "<HOST>")?;
            }
            ui.require(key.as_ref(), "--key <KEY>")?;
            let names = hosts(p, ui, names, "Host alias to link", false)?;
            vault::check_hosts(&names)?;
            let key = ui.select(key, "--key <KEY>", "Key to offer", false, || {
                Ok(key_choices(&vault::keys(p)?))
            })?;
            let (info, refreshed) = vault::link_hosts(p, &key, &names, true)?;
            ui.emit(&info, |out| {
                writeln!(out, "Linked {} to {}", info.label, names.join(", "))?;
                pubkey::report_agent(ui, out, &refreshed, None)
            })
        }
        HostCommand::Unlink { hosts: names, key } => {
            if names.is_empty() {
                ui.require(None::<()>, "<HOST>")?;
            }
            ui.require(key.as_ref(), "--key <KEY>")?;
            let names = hosts(p, ui, names, "Host alias to unlink", true)?;
            vault::check_hosts(&names)?;
            let key = ui.select(key, "--key <KEY>", "Key to unlink", false, || {
                let keys = vault::keys(p)?;
                let linked: Vec<_> = keys
                    .into_iter()
                    .filter(|k| {
                        k.hosts
                            .iter()
                            .any(|h| names.iter().any(|n| n.eq_ignore_ascii_case(h)))
                    })
                    .collect();
                if linked.is_empty() {
                    bail!(Exit::not_found(format!(
                        "no key is linked to {}",
                        names.join(", ")
                    )));
                }
                Ok(key_choices(&linked))
            })?;
            let (info, refreshed) = vault::link_hosts(p, &key, &names, false)?;
            ui.emit(&info, |out| {
                writeln!(out, "Unlinked {} from {}", info.label, names.join(", "))?;
                pubkey::report_agent(ui, out, &refreshed, None)
            })
        }
        HostCommand::Import(args) => import::run(p, ui, args),
        HostCommand::Export {
            entry,
            install,
            include,
        } => export(p, ui, entry, install, include),
    }
}

/// What `host add` and `host edit` do about the host's key.
pub(crate) enum KeyPlan {
    /// Leave the links as they are.
    Keep,
    /// No key (edit: unlink every key).
    Nothing,
    /// Link an existing key: label or fingerprint.
    Existing(String),
    /// Store a new or imported key under `label` and link it; `comment`
    /// for a generated key.
    New {
        label: String,
        key: Box<PrivateKey>,
        comment: Option<String>,
        what: String,
    },
}

impl KeyPlan {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Keep => "unchanged".into(),
            Self::Nothing => "none".into(),
            Self::Existing(name) => format!("existing key {name}"),
            Self::New { what, .. } => what.clone(),
        }
    }
}

/// Applies a key plan to `alias` inside a vault change. With `only`, the
/// key becomes the alias's only linked key. Returns the key and whether it
/// is new to the vault.
fn apply_key(
    vault: &mut Vault,
    alias: &str,
    plan: KeyPlan,
    only: bool,
) -> Result<Option<(KeyInfo, bool)>> {
    let hosts = [alias.to_owned()];
    let (key, created) = match plan {
        KeyPlan::Keep => return Ok(None),
        KeyPlan::Nothing => {
            if only {
                for key in vault.linked(alias) {
                    vault.link(&key.label, &hosts, false)?;
                }
            }
            return Ok(None);
        }
        KeyPlan::Existing(name) => (vault.link(&name, &hosts, true)?, false),
        KeyPlan::New {
            label,
            key,
            comment,
            ..
        } => {
            let fingerprint = vault::fingerprint(&key)?;
            match vault.key_by_fingerprint(&fingerprint) {
                Some(existing) => (vault.link(&existing.label, &hosts, true)?, false),
                None => (
                    vault.insert_key(&label, &key, Storage::Age, comment, &hosts)?,
                    true,
                ),
            }
        }
    };
    if only {
        for other in vault.linked(alias) {
            if other.label != key.label {
                vault.link(&other.label, &hosts, false)?;
            }
        }
    }
    Ok(Some((key, created)))
}

/// The label a new key for `alias` gets: the alias itself when it is a free
/// label, else a variant of it.
pub(crate) fn label_for(vault: &impl Known, alias: &str) -> String {
    let base = if vault::valid_label(alias) {
        alias.to_owned()
    } else {
        vault::suggest_label(alias).unwrap_or_else(|| "key".into())
    };
    vault::free_label(vault, &base, &[])
}

/// A new key for `alias`, generated in memory.
pub(crate) fn new_key(
    vault: &impl Known,
    alias: &str,
    kind: KeyKind,
    bits: Option<usize>,
) -> Result<KeyPlan> {
    let label = label_for(vault, alias);
    if kind == KeyKind::Rsa {
        eprintln!("Generating an RSA key…");
    }
    let key = vault::generate(kind, bits)?;
    let what = match kind {
        KeyKind::Ed25519 => format!("new Ed25519 key \"{label}\""),
        KeyKind::Rsa => format!(
            "new RSA {} key \"{label}\"",
            bits.unwrap_or(vault::DEFAULT_RSA_BITS)
        ),
    };
    Ok(KeyPlan::New {
        comment: None,
        label,
        key: Box::new(key),
        what,
    })
}

/// The key plan from --key or --new-key.
fn key_from_flags(vault: &Vault, alias: &str, args: &KeyArgs) -> Result<Option<KeyPlan>> {
    if let Some(name) = &args.key {
        vault.key(name)?;
        return Ok(Some(KeyPlan::Existing(name.clone())));
    }
    match args.new_key {
        Some(kind) => Ok(Some(new_key(vault, alias, kind, args.bits)?)),
        None => Ok(None),
    }
}

/// Asks for a value until `check` accepts it.
fn ask(
    ui: &Ui,
    prompt: &str,
    default: Option<&str>,
    check: impl Fn(&str) -> Result<()>,
) -> Result<String> {
    loop {
        let answer = ui.prompt_text(prompt, default)?;
        match check(&answer) {
            Ok(()) => return Ok(answer),
            Err(e) => eprintln!("{e:#}"),
        }
    }
}

/// A new host's alias: a literal alias no Host line names yet.
pub(crate) fn check_alias(vault: &impl Known, alias: &str) -> Result<()> {
    vault::check_hosts(&[alias.to_owned()])?;
    ensure!(
        !vault.defines(alias),
        Exit::input(format!(
            "Host {alias} already exists; change it with `kw host edit {alias}`"
        ))
    );
    Ok(())
}

pub(crate) fn check_port(text: &str) -> Result<()> {
    hosts::check_value("Port", text, true)
}

/// The jump host, if it is a host the configuration defines (exit 5).
pub(crate) fn check_jump(vault: &impl Known, alias: &str, jump: &str) -> Result<()> {
    ensure!(
        !jump.eq_ignore_ascii_case(alias),
        Exit::input(format!("{alias} cannot jump through itself"))
    );
    vault.check_defined(&[jump.to_owned()])
}

/// One choice of the Key menu.
pub(crate) enum Pick {
    /// Editing: keep the current links.
    Keep,
    New(KeyKind),
    Existing(String),
    File,
    Nothing,
}

/// The Key menu of `host add` and `host edit`, which the editor's key
/// picker shows too: keeping the current links first (editing, with
/// `current`), a new Ed25519 key (recommended), a new RSA key, every
/// existing key, a key file, no key.
pub(crate) fn key_menu(
    vault: &impl Known,
    keys: &[KeyInfo],
    alias: &str,
    current: Option<&[KeyInfo]>,
) -> Vec<(Choice, Pick)> {
    let label = label_for(vault, alias);
    let mut menu = Vec::new();
    if let Some(current) = current {
        let labels: Vec<_> = current.iter().map(|k| k.label.as_str()).collect();
        let text = if labels.is_empty() {
            "Keep: no key".into()
        } else {
            format!("Keep: {}", labels.join(", "))
        };
        menu.push((Choice::new(text, "(current)"), Pick::Keep));
    }
    menu.push((
        Choice::new(format!("New Ed25519 key \"{label}\""), "(recommended)"),
        Pick::New(KeyKind::Ed25519),
    ));
    menu.push((
        Choice::new(
            format!("New RSA {} key \"{label}\"", vault::DEFAULT_RSA_BITS),
            "(old servers)",
        ),
        Pick::New(KeyKind::Rsa),
    ));
    for key in keys {
        menu.push((
            Choice::new(format!("Use existing: {}", key.label), key.summary()),
            Pick::Existing(key.label.clone()),
        ));
    }
    menu.push((
        Choice::new("Import from file…", "an OpenSSH private key file"),
        Pick::File,
    ));
    menu.push((Choice::new("No key", ""), Pick::Nothing));
    menu
}

/// The Key menu: new keys, existing keys, a key file, none (and, editing,
/// keeping the current links first).
fn choose_key(ui: &Ui, vault: &Vault, alias: &str, current: Option<&[KeyInfo]>) -> Result<KeyPlan> {
    let (choices, mut picks): (Vec<_>, Vec<_>) = key_menu(vault, &vault.keys(), alias, current)
        .into_iter()
        .unzip();
    let index = ui.menu("Key", &choices, 0)?;
    match picks.swap_remove(index) {
        Pick::Keep => Ok(KeyPlan::Keep),
        Pick::Nothing => Ok(KeyPlan::Nothing),
        Pick::Existing(label) => Ok(KeyPlan::Existing(label)),
        Pick::New(kind) => new_key(vault, alias, kind, None),
        Pick::File => key_file(ui, vault, alias),
    }
}

/// The key file "Import from file…" offers first: ~/.ssh/id_ed25519.
pub(crate) fn default_key_file() -> Result<Option<std::path::PathBuf>> {
    let default = crate::home()?.join(".ssh/id_ed25519");
    Ok(default.is_file().then_some(default))
}

/// The label "Import from file…" suggests for `file`: its name, else the
/// alias, made free.
pub(crate) fn file_label(vault: &impl Known, file: &Path, alias: &str) -> Option<String> {
    file.file_name()
        .and_then(|n| vault::suggest_label(&n.to_string_lossy()))
        .or_else(|| vault::suggest_label(alias))
        .map(|base| vault::free_label(vault, &base, &[]))
}

/// A label for a key new to the vault.
pub(crate) fn check_new_label(vault: &impl Known, label: &str) -> Result<()> {
    vault::check_label(label, "key")?;
    ensure!(
        !vault.has_key(label),
        Exit::input(format!("key label {label} already exists"))
    );
    Ok(())
}

/// The plan for a key read from `file`: the vault's key if it holds it
/// already (with a note saying so), else the key under `label`, which
/// `label` gives once asked (it is not asked for a key the vault has).
pub(crate) fn file_plan(
    vault: &impl Known,
    file: &Path,
    key: PrivateKey,
    label: impl FnOnce() -> Result<String>,
) -> Result<(KeyPlan, Option<String>)> {
    if let Some(existing) = vault.key_labelled(&vault::fingerprint(&key)?) {
        let note = format!("That key is already in the vault as {existing}.");
        return Ok((KeyPlan::Existing(existing), Some(note)));
    }
    let label = label()?;
    check_new_label(vault, &label)?;
    Ok((
        KeyPlan::New {
            what: format!("key {label} from {}", file.display()),
            label,
            key: Box::new(key),
            comment: None,
        },
        None,
    ))
}

/// "Import from file…": a private key file, its passphrase and a label.
fn key_file(ui: &Ui, vault: &Vault, alias: &str) -> Result<KeyPlan> {
    let default = default_key_file()?;
    let file = ui.path(None, "<FILE>", "Private key file", default.as_deref())?;
    let bytes = vault::read_key_file(&file)?;
    let key = vault::decode_private(&bytes, None, || {
        ui.hidden("SSH key passphrase: ", PassphraseArgs::FLAGS)
    })?;
    let (plan, note) = file_plan(vault, &file, key, || {
        let suggestion = file_label(vault, &file, alias);
        ask(ui, "Label for the key", suggestion.as_deref(), |label| {
            check_new_label(vault, label)
        })
    })?;
    if let Some(note) = note {
        eprintln!("{note}");
    }
    Ok(plan)
}

/// The hosts `alias` can jump through (not itself, nor a host that already
/// jumps through it), with their destinations; a current value that is not
/// an alias (user@host:port, a chain) stays choosable, first.
pub(crate) fn jump_options(
    config: &str,
    alias: &str,
    current: Option<&str>,
) -> Vec<(String, String)> {
    let through = hosts::jumps_through(config, alias);
    let mut others: Vec<String> = config::aliases(config)
        .into_iter()
        .filter(|a| !a.eq_ignore_ascii_case(alias) && !through.contains(&format!("Host {a}")))
        .collect();
    if let Some(current) = current
        && !others.iter().any(|o| o.eq_ignore_ascii_case(current))
    {
        others.insert(0, current.to_owned());
    }
    others
        .into_iter()
        .map(|other| {
            let detail = match hosts::host(config, &other, &[]) {
                Some(host) => host.destination(),
                None => "(current)".into(),
            };
            (other, detail)
        })
        .collect()
}

/// The jump menu: none, or another host alias. Returns the chosen alias.
fn choose_jump(
    ui: &Ui,
    vault: &Vault,
    alias: &str,
    current: Option<&str>,
) -> Result<Option<String>> {
    let others = jump_options(&vault.config, alias, current);
    if others.is_empty() {
        return Ok(None);
    }
    let mut choices = vec![Choice::new("none", "connect directly")];
    for (other, detail) in &others {
        choices.push(Choice::new(other.clone(), detail.clone()));
    }
    let default = current
        .and_then(|c| others.iter().position(|(o, _)| o.eq_ignore_ascii_case(c)))
        .map_or(0, |i| i + 1);
    let index = ui.menu("Jump through", &choices, default)?;
    Ok((index > 0).then(|| others[index - 1].0.clone()))
}

/// `--set KEY=VALUE` as an option change, with KEY in its canonical spelling.
pub(crate) fn set_op(text: &str) -> Result<Op> {
    let (key, value) = text.split_once('=').ok_or_else(|| {
        Exit::input(format!(
            "--set takes KEY=VALUE, e.g. ServerAliveInterval=30, not {text:?}"
        ))
    })?;
    let key = hosts::option_name(key.trim())?;
    let value = value.trim();
    hosts::check_value(
        key,
        value,
        ["HostName", "User", "Port", "ProxyJump"].contains(&key),
    )?;
    Ok(Op::Set(key.into(), value.into()))
}

#[derive(Serialize)]
struct Changed<'a> {
    host: &'a Host,
    /// The key the change created or linked, if any.
    key: Option<&'a KeyInfo>,
    /// Whether that key is new to the vault.
    key_created: bool,
    /// updated, locked, not_running or failed.
    agent: &'static str,
}

/// What `host add` and `host edit` saved.
pub(crate) struct Saved {
    pub(crate) host: Host,
    /// The key it created or linked, and whether it is new to the vault.
    pub(crate) key: Option<(KeyInfo, bool)>,
    /// Entries whose ProxyJump followed a rename.
    pub(crate) jumps: Vec<String>,
    pub(crate) refreshed: Refreshed,
}

/// The change `host add` saves: the Host block for `alias` with `ops`, and
/// its key.
pub(crate) fn save_add(p: &Paths, alias: &str, ops: &[Op], plan: KeyPlan) -> Result<Saved> {
    let ((host, key), refreshed) = vault::change(p, |v| {
        hosts::add_host(&mut v.config, alias, ops)?;
        let key = apply_key(v, alias, plan, false)?;
        let host = hosts::host(&v.config, alias, &v.keys()).context("the new host")?;
        Ok((host, key))
    })?;
    Ok(Saved {
        host,
        key,
        jumps: Vec::new(),
        refreshed,
    })
}

/// The change `host edit` saves: `ops` in the host's own block, a rename
/// (links and ProxyJump lines follow), and its key, which becomes its only
/// linked key.
pub(crate) fn save_edit(
    p: &Paths,
    alias: &str,
    ops: &[Op],
    rename: Option<&str>,
    plan: KeyPlan,
) -> Result<Saved> {
    let rename = rename.filter(|new| *new != alias);
    let (((host, key), jumps), refreshed) = vault::change(p, |v| {
        hosts::edit_host(&mut v.config, alias, ops, rename)?;
        let mut jumps = Vec::new();
        if let Some(new) = rename {
            v.rename_links(alias, new);
            jumps = hosts::rename_jumps(&mut v.config, alias, new);
        }
        let name = rename.unwrap_or(alias);
        let key = apply_key(v, name, plan, true)?;
        let host = hosts::host(&v.config, name, &v.keys()).context("the edited host")?;
        Ok(((host, key), jumps))
    })?;
    Ok(Saved {
        host,
        key,
        jumps,
        refreshed,
    })
}

fn add(p: &Paths, ui: &Ui, args: AddArgs) -> Result<()> {
    let alias = ui.require(args.alias, "<ALIAS>")?;
    let hostname = ui.require(args.hostname, "--hostname <HOST>")?;
    let guided = alias.is_none() || hostname.is_none();
    let vault = vault::load(p)?;
    let alias = match alias {
        Some(alias) => {
            check_alias(&vault, &alias)?;
            alias
        }
        None => ask(ui, "Host alias", None, |a| check_alias(&vault, a))?,
    };
    let hostname = match hostname {
        Some(hostname) => {
            hosts::check_value("HostName", &hostname, true)?;
            hostname
        }
        None => ask(ui, "HostName", None, |h| {
            hosts::check_value("HostName", h, true)
        })?,
    };
    let user = match args.user {
        Some(user) => Some(user),
        None if guided => {
            let default = std::env::var("USER").ok().filter(|u| !u.is_empty());
            Some(ask(ui, "User", default.as_deref(), |u| {
                hosts::check_value("User", u, true)
            })?)
        }
        None => None,
    };
    if let Some(user) = &user {
        hosts::check_value("User", user, true)?;
    }
    let port = match args.port {
        Some(port) => Some(port),
        None if guided => Some(ask(ui, "Port", Some("22"), check_port)?.parse()?),
        None => None,
    };
    let jump = match args.jump {
        Some(jump) if jump != "none" => {
            check_jump(&vault, &alias, &jump)?;
            Some(jump)
        }
        Some(_) => None,
        None if guided => choose_jump(ui, &vault, &alias, None)?,
        None => None,
    };
    let mut ops = add_ops(hostname, user, port, jump);
    for set in &args.set {
        ops.push(set_op(set)?);
    }
    let plan = match key_from_flags(&vault, &alias, &args.key)? {
        Some(plan) => plan,
        None if guided => choose_key(ui, &vault, &alias, None)?,
        None => KeyPlan::Nothing,
    };
    if guided {
        let mut err = std::io::stderr().lock();
        writeln!(err)?;
        write!(err, "{}", hosts::new_block(&vault.config, &alias, &ops))?;
        writeln!(err, "Key: {}", plan.describe())?;
        drop(err);
        if !ui.yes_no("Save?", true)? {
            bail!(Exit::failed("cancelled; nothing was changed"));
        }
    }
    drop(vault);
    let Saved {
        host,
        key,
        refreshed,
        ..
    } = save_add(p, &alias, &ops, plan)?;
    let created = key.as_ref().is_some_and(|(_, created)| *created);
    let key = key.map(|(key, _)| key);
    let changed = Changed {
        host: &host,
        key: key.as_ref(),
        key_created: created,
        agent: refreshed.name(),
    };
    ui.emit(&changed, |out| {
        match &key {
            Some(key) => writeln!(
                out,
                "✓ Host {} added · key {} {} ({})",
                host.name,
                key.label,
                if created {
                    "created and linked"
                } else {
                    "linked"
                },
                key.fingerprint
            )?,
            None => writeln!(out, "✓ Host {} added", host.name)?,
        }
        let subject = format!(
            "{}, so `ssh {}` works now",
            if key.is_some() { "the key" } else { "the host" },
            host.name
        );
        pubkey::report_agent(ui, out, &refreshed, Some(&subject))?;
        if let Some(key) = &key {
            writeln!(out, "{}", key.public_line())?;
        }
        Ok(())
    })?;
    if let Some(key) = &key {
        pubkey::next_steps(
            ui,
            key,
            pubkey::ssh_copy_id(&host, &refreshed),
            pubkey::is_github(&host),
        )?;
    }
    Ok(())
}

/// The settings of a new host, as `host add` writes them: HostName, then
/// User, Port (unless 22) and ProxyJump when given.
pub(crate) fn add_ops(
    hostname: String,
    user: Option<String>,
    port: Option<u16>,
    jump: Option<String>,
) -> Vec<Op> {
    let mut ops = vec![Op::Set("HostName".into(), hostname)];
    if let Some(user) = user {
        ops.push(Op::Set("User".into(), user));
    }
    if let Some(port) = port.filter(|&port| port != 22) {
        ops.push(Op::Set("Port".into(), port.to_string()));
    }
    if let Some(jump) = jump {
        ops.push(Op::Set("ProxyJump".into(), jump));
    }
    ops
}

/// The host's own block, or the error explaining why it has none.
pub(crate) fn existing(config: &str, keys: &[KeyInfo], alias: &str) -> Result<Host> {
    if let Some(host) = hosts::host(config, alias, keys) {
        return Ok(host);
    }
    let shared = hosts::shared_entries(config, alias);
    if shared.is_empty() {
        bail!(Exit::not_found(format!(
            "no Host line names {alias}; see `kw host list`"
        )))
    }
    bail!(Exit::input(format!(
        "{alias} is named only on shared entries ({}); change those with `kw host edit {alias} \
         --raw` or in the editor (kw)",
        shared.join("; ")
    )))
}

fn edit(p: &Paths, ui: &Ui, args: EditArgs) -> Result<()> {
    let name = ui.select(args.alias.clone(), "<ALIAS>", "Host to edit", false, || {
        alias_choices(p, false)
    })?;
    if args.raw {
        return raw_edit(p, ui, &name);
    }
    let vault = vault::load(p)?;
    let current = existing(&vault.config, &vault.keys(), &name)?;
    let alias = current.name.clone();
    let guided = !args.given();
    ensure!(
        !guided || ui.interactive(),
        Exit::input(
            "nothing to change: pass --hostname, --user, --port, --jump, --set, --unset, \
             --rename, --key, --new-key or --raw (no prompts without a terminal)"
        )
    );
    let mut ops = Vec::new();
    let mut rename = args.rename.clone();
    let plan;
    let mut changes: Vec<(&str, String, String)> = Vec::new();
    if guided {
        let new_alias = ask(ui, "Host alias", Some(&alias), |a| {
            if a.eq_ignore_ascii_case(&alias) {
                Ok(())
            } else {
                check_alias(&vault, a)
            }
        })?;
        if new_alias != alias {
            changes.push(("Alias", alias.clone(), new_alias.clone()));
            rename = Some(new_alias);
        }
        // Enter keeps the current value, also when there is none.
        for (key, now) in [("HostName", &current.hostname), ("User", &current.user)] {
            let answer = ask(ui, key, Some(now.as_deref().unwrap_or("")), |v| {
                if v.is_empty() {
                    Ok(())
                } else {
                    hosts::check_value(key, v, true)
                }
            })?;
            if !answer.is_empty() && now.as_deref() != Some(&answer) {
                changes.push((key, now.clone().unwrap_or_default(), answer.clone()));
                ops.push(Op::Set(key.into(), answer));
            }
        }
        let port_now = current.port.unwrap_or(22).to_string();
        let port = ask(ui, "Port", Some(&port_now), check_port)?;
        if port != port_now {
            changes.push(("Port", port_now, port.clone()));
            ops.push(Op::Set("Port".into(), port));
        }
        let jump = choose_jump(ui, &vault, &alias, current.jump.as_deref())?;
        if jump.as_deref() != current.jump.as_deref() {
            changes.push((
                "ProxyJump",
                current.jump.clone().unwrap_or("none".into()),
                jump.clone().unwrap_or("none".into()),
            ));
            ops.push(match jump {
                Some(jump) => Op::Set("ProxyJump".into(), jump),
                None => Op::Unset("ProxyJump".into()),
            });
        }
        let linked = vault.linked(&alias);
        plan = choose_key(ui, &vault, &alias, Some(&linked))?;
        if !matches!(plan, KeyPlan::Keep) {
            let now: Vec<_> = linked.iter().map(|k| k.label.as_str()).collect();
            changes.push(("Key", now.join(", "), plan.describe()));
        }
        if changes.is_empty() {
            let unchanged = Changed {
                host: &current,
                key: None,
                key_created: false,
                agent: "unchanged",
            };
            return ui.emit(&unchanged, |out| writeln!(out, "No changes."));
        }
        let mut err = std::io::stderr().lock();
        writeln!(err, "\nChanges to {alias}:")?;
        for (what, from, to) in &changes {
            let from = if from.is_empty() { "(none)" } else { from };
            writeln!(err, "  {what:<9} {from} → {to}")?;
        }
        drop(err);
        if !ui.yes_no("Save?", true)? {
            bail!(Exit::failed("cancelled; nothing was changed"));
        }
    } else {
        if let Some(hostname) = &args.hostname {
            hosts::check_value("HostName", hostname, true)?;
            ops.push(Op::Set("HostName".into(), hostname.clone()));
        }
        if let Some(user) = &args.user {
            hosts::check_value("User", user, true)?;
            ops.push(Op::Set("User".into(), user.clone()));
        }
        if let Some(port) = args.port {
            ops.push(Op::Set("Port".into(), port.to_string()));
        }
        if let Some(jump) = &args.jump {
            if jump == "none" {
                ops.push(Op::Unset("ProxyJump".into()));
            } else {
                check_jump(&vault, &alias, jump)?;
                ops.push(Op::Set("ProxyJump".into(), jump.clone()));
            }
        }
        for set in &args.set {
            ops.push(set_op(set)?);
        }
        for key in &args.unset {
            ops.push(Op::Unset(hosts::option_name(key.trim())?.into()));
        }
        if let Some(new) = &rename
            && !new.eq_ignore_ascii_case(&alias)
        {
            check_alias(&vault, new)?;
        }
        plan = key_from_flags(&vault, rename.as_deref().unwrap_or(&alias), &args.key)?
            .unwrap_or(KeyPlan::Keep);
    }
    drop(vault);
    let rename = rename.filter(|new| *new != alias);
    let Saved {
        host,
        key,
        jumps,
        refreshed,
    } = save_edit(p, &alias, &ops, rename.as_deref(), plan)?;
    let created = key.as_ref().is_some_and(|(_, created)| *created);
    let key = key.map(|(key, _)| key);
    let changed = Changed {
        host: &host,
        key: key.as_ref(),
        key_created: created,
        agent: refreshed.name(),
    };
    ui.emit(&changed, |out| {
        match &rename {
            Some(_) => writeln!(out, "✓ Host {alias} renamed to {}", host.name)?,
            None => writeln!(out, "✓ Host {} changed", host.name)?,
        }
        if !jumps.is_empty() {
            writeln!(out, "  ProxyJump follows in: {}", jumps.join(", "))?;
        }
        if let Some(key) = &key {
            writeln!(
                out,
                "  key {} {} ({})",
                key.label,
                if created {
                    "created and linked"
                } else {
                    "linked"
                },
                key.fingerprint
            )?;
        }
        pubkey::report_agent(ui, out, &refreshed, None)?;
        if let Some(key) = key.as_ref().filter(|_| created) {
            writeln!(out, "{}", key.public_line())?;
        }
        Ok(())
    })?;
    if let Some(key) = key.as_ref().filter(|_| created) {
        pubkey::next_steps(
            ui,
            key,
            pubkey::ssh_copy_id(&host, &refreshed),
            pubkey::is_github(&host),
        )?;
    }
    Ok(())
}

/// Checks the edited text of the entry `index` that `hosts::raw_block`
/// gave for `alias` in `original`: the configuration with it, and the new
/// alias when the block now names one new literal alias instead (a rename).
pub(crate) fn raw_checked(
    original: &str,
    index: usize,
    alias: &str,
    edited: &str,
) -> Result<(String, Option<String>)> {
    let mut config = original.to_owned();
    hosts::replace_raw(&mut config, index, edited)?;
    let defined = |c: &str, a: &str| config::aliases(c).iter().any(|d| d.eq_ignore_ascii_case(a));
    if defined(&config, alias) {
        return Ok((config, None));
    }
    // The alias left the configuration: a rename when the block now
    // names one new literal alias.
    let header = config::entries(edited, &[]);
    let patterns = header
        .first()
        .map(|e| e.patterns.clone())
        .unwrap_or_default();
    match patterns.as_slice() {
        [new]
            if vault::check_hosts(std::slice::from_ref(new)).is_ok()
                && config::aliases(original)
                    .iter()
                    .all(|a| !a.eq_ignore_ascii_case(new)) =>
        {
            Ok((config, Some(new.clone())))
        }
        _ => bail!(Exit::input(format!(
            "the edited block no longer names {alias}; keep it on the Host line, or give the \
             block one new alias to rename it"
        ))),
    }
}

/// The change `host edit --raw` saves: `config` (from `raw_checked`) in
/// place of `original`, which the vault must still hold; links follow a
/// rename and go with aliases the edit took out. Returns the host (none if
/// it is now named only on shared entries) and the entries whose ProxyJump
/// followed.
pub(crate) fn save_raw(
    p: &Paths,
    alias: &str,
    original: &str,
    config: String,
    renamed: Option<&str>,
) -> Result<(Option<Host>, Vec<String>, Refreshed)> {
    let name = renamed.unwrap_or(alias).to_owned();
    let ((host, jumps), refreshed) = vault::change(p, |v| {
        ensure!(
            v.config == original,
            "the vault's configuration changed while the editor was open; nothing was saved"
        );
        v.config = config;
        let mut jumps = Vec::new();
        if let Some(new) = renamed {
            v.rename_links(alias, new);
            jumps = hosts::rename_jumps(&mut v.config, alias, new);
        }
        // Aliases the edit took out (`Host a b` became `Host a`) lose their links.
        v.drop_removed_links(original);
        let host = hosts::host(&v.config, &name, &v.keys());
        Ok((host, jumps))
    })?;
    Ok((host, jumps, refreshed))
}

/// `host edit --raw`: the block in an editor, checked, then saved.
fn raw_edit(p: &Paths, ui: &Ui, alias: &str) -> Result<()> {
    let vault = vault::load(p)?;
    let original = vault.config.clone();
    let keys = vault.keys();
    let (index, text) = hosts::raw_block(&original, alias).ok_or_else(|| {
        Exit::not_found(format!("no Host line names {alias}; see `kw host list`"))
    })?;
    drop(vault);
    let dir = tempfile::Builder::new()
        .prefix("kw-edit")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let file = dir.path().join("host.conf");
    std::fs::write(&file, crate::source::to_bytes(&text))?;
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|e| !e.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|e| !e.trim().is_empty())
        });
    let editor = match editor {
        Some(editor) => editor,
        // vi needs a terminal; without one, only a chosen editor can run.
        None if ui.interactive() => "vi".into(),
        None => bail!(Exit::input(
            "--raw needs $VISUAL or $EDITOR without a terminal (vi needs one)"
        )),
    };
    let (config, renamed, edited) = loop {
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{editor} \"$1\""), "sh"])
            .arg(&file)
            .status()
            .with_context(|| format!("could not run the editor ({editor})"))?;
        ensure!(status.success(), "the editor ({editor}) failed ({status})");
        let edited = crate::source::from_bytes(&std::fs::read(&file)?);
        if edited == text {
            #[derive(Serialize)]
            struct Unchanged {
                host: Option<Host>,
                agent: &'static str,
            }
            let unchanged = Unchanged {
                host: hosts::host(&original, alias, &keys),
                agent: "unchanged",
            };
            return ui.emit(&unchanged, |out| writeln!(out, "No changes."));
        }
        match raw_checked(&original, index, alias, &edited) {
            Ok((config, renamed)) => break (config, renamed, edited),
            Err(e) if ui.interactive() => {
                eprintln!("error: {e:#}");
                if !ui.yes_no("Edit again?", true)? {
                    bail!(Exit::failed("cancelled; nothing was changed"));
                }
            }
            Err(e) => return Err(e),
        }
    };
    for option in hosts::unknown_options(&edited) {
        eprintln!("warning: {}", unknown_option(&option));
    }
    let name = renamed.clone().unwrap_or_else(|| alias.to_owned());
    let (host, jumps, refreshed) = save_raw(p, alias, &original, config, renamed.as_deref())?;
    #[derive(Serialize)]
    struct Raw<'a> {
        host: Option<&'a Host>,
        agent: &'static str,
    }
    ui.emit(
        &Raw {
            host: host.as_ref(),
            agent: refreshed.name(),
        },
        |out| {
            match &renamed {
                Some(new) => writeln!(out, "✓ Host {alias} renamed to {new}")?,
                None => writeln!(out, "✓ Host {name} changed")?,
            }
            if !jumps.is_empty() {
                writeln!(out, "  ProxyJump follows in: {}", jumps.join(", "))?;
            }
            pubkey::report_agent(ui, out, &refreshed, None)
        },
    )
}

/// The warning for an option `hosts::unknown_options` found.
pub(crate) fn unknown_option(option: &str) -> String {
    format!("{option} is not an OpenSSH client option kw knows; ssh stops at an unknown option")
}

/// What `host rm` removes, and what it asks about first.
pub(crate) struct Removal {
    pub(crate) alias: String,
    /// "alias → destination · key …", the line it shows before asking.
    pub(crate) line: String,
    /// Linked keys no other host uses: each is kept or deleted too.
    pub(crate) unused: Vec<KeyInfo>,
    /// Other entries whose ProxyJump goes through the host.
    pub(crate) jumps: Vec<String>,
    /// Shared entries that name the alias and stay.
    pub(crate) shared: Vec<String>,
}

/// What removing the host `name` means, from the vault's configuration and
/// keys.
pub(crate) fn removal(config: &str, keys: &[KeyInfo], name: &str) -> Result<Removal> {
    let host = existing(config, keys, name)?;
    let alias = host.name.clone();
    let defines = |h: &str| {
        config::aliases(config)
            .iter()
            .any(|d| d.eq_ignore_ascii_case(h))
    };
    let others = |key: &KeyInfo| -> Vec<String> {
        key.hosts
            .iter()
            .filter(|h| !h.eq_ignore_ascii_case(&alias) && defines(h))
            .cloned()
            .collect()
    };
    let linked: Vec<&KeyInfo> = keys
        .iter()
        .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&alias)))
        .collect();
    let mut line = format!("{alias} → {}", host.destination());
    if linked.is_empty() {
        line.push_str(" · no key");
    }
    for key in &linked {
        let others = others(key);
        if others.is_empty() {
            line.push_str(&format!(" · key {} (no other host uses it)", key.label));
        } else {
            line.push_str(&format!(
                " · key {} (also {})",
                key.label,
                others.join(", ")
            ));
        }
    }
    let unused: Vec<KeyInfo> = linked
        .iter()
        .filter(|key| others(key).is_empty())
        .map(|key| (*key).clone())
        .collect();
    let jumps: Vec<String> = hosts::jumps_through(config, &alias)
        .into_iter()
        .filter(|label| *label != format!("Host {alias}"))
        .collect();
    let shared = hosts::shared_entries(config, &alias);
    Ok(Removal {
        alias,
        line,
        unused,
        jumps,
        shared,
    })
}

/// The change `host rm` saves: the host's own blocks and links go, and the
/// keys of `delete` (labels) that no host uses after that.
pub(crate) fn save_rm(
    p: &Paths,
    alias: &str,
    delete: &[String],
) -> Result<(Host, Vec<KeyInfo>, Refreshed)> {
    let ((removed, deleted), refreshed) = vault::change(p, |v| {
        let removed = existing(&v.config, &v.keys(), alias)?;
        hosts::remove_host(&mut v.config, alias)?;
        v.drop_links(alias);
        let mut deleted = Vec::new();
        for label in delete {
            let still_used = v
                .key(label)
                .is_ok_and(|key| key.hosts.iter().any(|h| v.defines(h)));
            if v.has_label(label) && !still_used {
                deleted.push(v.delete_key(label)?);
            }
        }
        Ok((removed, deleted))
    })?;
    Ok((removed, deleted, refreshed))
}

/// The question `host rm` asks about each unused key.
pub(crate) fn unused_question(key: &KeyInfo) -> (String, [Choice; 2]) {
    (
        format!("Key {} is now unused", key.label),
        [
            Choice::new("Keep it in the vault", ""),
            Choice::new("Delete it too", ""),
        ],
    )
}

fn rm(p: &Paths, ui: &Ui, name: Option<String>, delete_unused: bool, yes: Yes) -> Result<()> {
    let name = ui.select(name, "<ALIAS>", "Host to remove", false, || {
        alias_choices(p, false)
    })?;
    let vault = vault::load(p)?;
    let Removal {
        alias,
        line,
        unused,
        jumps,
        shared,
        ..
    } = removal(&vault.config, &vault.keys(), &name)?;
    drop(vault);
    if ui.interactive() && !yes.yes {
        eprintln!("{line}");
        if !jumps.is_empty() {
            eprintln!("  still jumps through {alias}: {}", jumps.join(", "));
        }
    }
    ui.confirm(yes.yes, &format!("remove host {alias}"))?;
    let mut delete = Vec::new();
    for key in &unused {
        let gone = delete_unused
            || (ui.interactive() && !yes.yes && {
                let (question, choices) = unused_question(key);
                ui.menu(&question, &choices, 0)? == 1
            });
        if gone {
            delete.push(key.label.clone());
        }
    }
    let (removed, deleted, refreshed) = save_rm(p, &alias, &delete)?;
    #[derive(Serialize)]
    struct Removed<'a> {
        removed: &'a Host,
        deleted_keys: &'a [KeyInfo],
        agent: &'static str,
    }
    ui.emit(
        &Removed {
            removed: &removed,
            deleted_keys: &deleted,
            agent: refreshed.name(),
        },
        |out| {
            writeln!(out, "✓ Host {alias} removed")?;
            for key in &deleted {
                writeln!(out, "✓ Key {} deleted ({})", key.label, key.fingerprint)?;
            }
            for key in unused
                .iter()
                .filter(|k| !deleted.iter().any(|d| d.label == k.label))
            {
                writeln!(
                    out,
                    "  key {} stays in the vault, linked to no host",
                    key.label
                )?;
            }
            if !shared.is_empty() {
                writeln!(out, "  still named on: {}", shared.join("; "))?;
            }
            if !jumps.is_empty() {
                writeln!(out, "  still jump through {alias}: {}", jumps.join(", "))?;
            }
            pubkey::report_agent(ui, out, &refreshed, None)
        },
    )
}

/// Raw block text for a terminal; tabs and line endings stay.
fn visible_block(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\t' | '\r') {
                '�'
            } else {
                c
            }
        })
        .collect()
}

fn export(p: &Paths, ui: &Ui, entry: Vec<usize>, install: bool, include: bool) -> Result<()> {
    ensure!(
        !include || install,
        Exit::input("--include requires --install")
    );
    if entry.is_empty() {
        ensure!(
            !install,
            Exit::input("--install requires explicit --entry selections")
        );
        ui.no_json("host export prints OpenSSH configuration; use --install for a JSON result")?;
        let config = vault::load(p)?.config;
        std::io::stdout()
            .lock()
            .write_all(&crate::source::to_bytes(&config))?;
        return Ok(());
    }
    if !install {
        ui.no_json("host export prints OpenSSH configuration; use --install for a JSON result")?;
    }
    let config = vault::load(p)?.config;
    let preview = config::Selection::new(&config, &entry.into_iter().collect())?;
    let mut notes = std::io::stderr().lock();
    for warning in &preview.warnings {
        writeln!(notes, "warning: {warning}")?;
    }
    if install {
        let message = preview.install(include)?;
        #[derive(Serialize)]
        struct Installed<'a> {
            file: &'a std::path::Path,
            include: bool,
        }
        let installed = Installed {
            file: &preview.file,
            include,
        };
        if ui.json() {
            drop(notes);
            ui.emit(&installed, |_| Ok(()))?;
        } else {
            writeln!(notes, "{message}")?;
        }
    } else {
        writeln!(
            notes,
            "Proposed Include (not installed): {}",
            preview.include_line.trim_end()
        )?;
        std::io::stdout()
            .lock()
            .write_all(&crate::source::to_bytes(&preview.text))?;
    }
    Ok(())
}
