//! `sshp key`: SSH keys stored in the vault or in fnox secrets.
use super::{Yes, host::key_choices};
use crate::{
    Paths,
    error::Exit,
    ui::{Choice, PassphraseArgs, Ui},
    vault::{self, KeyInfo, Storage},
};
use anyhow::{Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum KeyCommand {
    /// List SSH keys: label, fingerprint, storage and linked hosts
    List,
    /// Show one key: type, fingerprint, linked hosts, storage and public key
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
    /// Remove a key from the vault (not its source file or fnox item)
    Rm {
        /// Key label or SHA256 fingerprint
        #[arg(value_name = "KEY")]
        name: Option<String>,
        #[command(flatten)]
        yes: Yes,
    },
}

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
    writeln!(out, "Public key:  {}", key.public_key)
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
            ui.emit(&key, |out| show(out, &key))
        }
        KeyCommand::Pub { name } => {
            ui.no_json("key pub prints the public key line; use `key show --json`")?;
            let name = choose(p, ui, name, "Key")?;
            let key = vault::load(p)?.key(&name)?;
            writeln!(std::io::stdout().lock(), "{}", key.public_key)?;
            Ok(())
        }
        KeyCommand::Import {
            name,
            file,
            fnox_secret,
            replace,
            passphrase,
            yes,
        } => import(p, ui, name, file, fnox_secret, replace, &passphrase, yes),
        KeyCommand::Rm { name, yes } => {
            let name = choose(p, ui, name, "Key to remove")?;
            let removed = vault::remove_key(p, &name, |key| {
                ui.confirm(
                    yes.yes,
                    &format!("remove SSH key {} ({})", key.label, key.fingerprint),
                )
            })?;
            #[derive(Serialize)]
            struct Removed {
                removed: KeyInfo,
            }
            let label = removed.label.clone();
            ui.emit(&Removed { removed }, |out| {
                writeln!(out, "Removed key {label}")
            })
        }
    }
}

/// A default label from a key file name, e.g. id_ed25519 for ~/.ssh/id_ed25519.
fn label_from(source: &str) -> Option<String> {
    let label: String = source
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_start_matches(['-', '_', '.']);
    (!label.is_empty() && vault::valid_label(label)).then(|| label.to_owned())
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
                    .and_then(|n| label_from(&n.to_string_lossy())),
                (_, Some(secret)) => label_from(secret),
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
    let info = if replace {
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
    ui.emit(&info, |out| {
        writeln!(
            out,
            "{} key {} ({}, {})",
            if replace { "Moved" } else { "Imported" },
            info.label,
            info.fingerprint,
            info.storage_text()
        )
    })
}

fn read_file(ui: &Ui, file: &Path, passphrase: &PassphraseArgs) -> Result<ssh_key::PrivateKey> {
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
