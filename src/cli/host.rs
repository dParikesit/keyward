//! `sshp host`: the SSH configuration and the keys linked to each host.
use super::{Yes, visible};
use crate::{
    Paths, config,
    error::Exit,
    ui::{Choice, Ui},
    vault::{self, KeyInfo},
};
use anyhow::{Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use std::{io::Write, path::PathBuf};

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
    /// Link an SSH key to host aliases, so OpenSSH offers only that key for them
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
    /// Replace the whole SSH configuration with an OpenSSH config file
    Import {
        /// OpenSSH config file, or - for stdin [default: ~/.ssh/config]
        file: Option<PathBuf>,
        #[command(flatten)]
        yes: Yes,
    },
    /// Print the whole configuration, or a preview of selected entries
    Export {
        /// Entry numbers from `host list`, comma-separated or repeated
        #[arg(long, value_name = "N", value_delimiter = ',')]
        entry: Vec<usize>,
        /// Write the selected entries to ~/.ssh/sshp-selected.conf (plaintext)
        #[arg(long, requires = "entry")]
        install: bool,
        /// Also add an Include for that file to ~/.ssh/config
        #[arg(long, requires = "install")]
        include: bool,
    },
}

/// Prompt choices: aliases on Host lines and aliases linked to keys.
fn alias_choices(p: &Paths) -> Result<Vec<Choice>> {
    let vault = vault::load(p)?;
    let keys = vault.keys();
    let mut aliases = config::aliases(&vault.config);
    for host in keys.iter().flat_map(|k| &k.hosts) {
        if !aliases.iter().any(|a| a.eq_ignore_ascii_case(host)) {
            aliases.push(host.clone());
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
fn hosts(p: &Paths, ui: &Ui, hosts: Vec<String>, prompt: &str) -> Result<Vec<String>> {
    if !hosts.is_empty() {
        return Ok(hosts);
    }
    let answer = ui.prompt_select(prompt, true, &alias_choices(p)?)?;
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
            let name = ui.select(name, "<HOST>", "Host to show", true, || alias_choices(p))?;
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
                    "no Host line names {name:?} and no key is linked to it; see `sshp host list`"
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
        HostCommand::Link { hosts: names, key } => {
            if names.is_empty() {
                ui.require(None::<()>, "<HOST>")?;
            }
            ui.require(key.as_ref(), "--key <KEY>")?;
            let names = hosts(p, ui, names, "Host alias to link")?;
            vault::check_hosts(&names)?;
            let key = ui.select(key, "--key <KEY>", "Key to offer", false, || {
                Ok(key_choices(&vault::keys(p)?))
            })?;
            let info = vault::link_hosts(p, &key, &names, true)?;
            ui.emit(&info, |out| {
                writeln!(out, "Linked {} to {}", info.label, names.join(", "))
            })
        }
        HostCommand::Unlink { hosts: names, key } => {
            if names.is_empty() {
                ui.require(None::<()>, "<HOST>")?;
            }
            ui.require(key.as_ref(), "--key <KEY>")?;
            let names = hosts(p, ui, names, "Host alias to unlink")?;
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
            let info = vault::link_hosts(p, &key, &names, false)?;
            ui.emit(&info, |out| {
                writeln!(out, "Unlinked {} from {}", info.label, names.join(", "))
            })
        }
        HostCommand::Import { file, yes } => {
            let file = match file {
                Some(file) => file,
                None => crate::home()?.join(".ssh/config"),
            };
            let text = config::read_source(&file)?;
            let count = config::import(p, text, |current, new| {
                ui.confirm(
                    yes.yes,
                    &format!(
                        "replace the vault's SSH configuration ({current} entries) with {} \
                         ({new} entries)",
                        file.display()
                    ),
                )
            })?;
            #[derive(Serialize)]
            struct Imported {
                entries: usize,
            }
            ui.emit(&Imported { entries: count }, |out| {
                writeln!(out, "Imported {count} entries from {}", file.display())
            })
        }
        HostCommand::Export {
            entry,
            install,
            include,
        } => export(p, ui, entry, install, include),
    }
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
