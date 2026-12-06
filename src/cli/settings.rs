//! `sshp settings`: this machine's preferences, never synced, plus the
//! one-time OpenSSH Include.
use crate::{
    Paths, integration,
    settings::{self, AgentLock},
    ui::{Choice, Ui},
};
use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum SettingsCommand {
    /// Show this machine's settings (the default)
    Show,
    /// Save a setting on this machine
    Set {
        #[command(subcommand)]
        setting: Setting,
    },
    /// Print the Include line for the agent's runtime config, or add it to ~/.ssh/config
    #[command(
        long_about = "Print the Include line for the agent's runtime config, or add it \
to ~/.ssh/config.

OpenSSH reads the keys and host settings of an unlocked agent through this Include. Put it at \
the top of ~/.ssh/config so managed hosts take precedence; --apply prepends it once."
    )]
    Include {
        /// Prepend the Include to ~/.ssh/config (only once)
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand)]
pub enum Setting {
    /// Path of this machine's age identity (plaintext or passphrase-protected)
    AgeKeyFile {
        /// Identity file; saved as an absolute path
        path: Option<PathBuf>,
    },
    /// When the agent locks again (from the next agent start)
    AgentLock {
        /// Lock policy
        policy: Option<AgentLock>,
    },
}

#[derive(Serialize)]
struct Shown {
    file: PathBuf,
    age_key_file: PathBuf,
    /// False when age_key_file is the default location, not a saved path.
    age_key_file_saved: bool,
    agent_lock: &'static str,
}

fn show(ui: &Ui) -> Result<()> {
    let mut saved = settings::load()?;
    let shown = Shown {
        file: settings::path()?,
        age_key_file: settings::identity_or_default(&saved)?,
        age_key_file_saved: saved.age_key_file.is_some(),
        agent_lock: saved.agent_lock.name(),
    };
    saved.age_key_file = Some(shown.age_key_file.clone());
    let text = toml::to_string(&saved)?;
    ui.emit(&shown, |out| write!(out, "{text}"))
}

pub fn run(p: &Paths, ui: &Ui, command: Option<SettingsCommand>) -> Result<()> {
    match command.unwrap_or(SettingsCommand::Show) {
        SettingsCommand::Show => show(ui),
        SettingsCommand::Set {
            setting: Setting::AgeKeyFile { path },
        } => {
            let current = settings::identity_path()?;
            let path = ui.path(
                path,
                "<PATH>",
                "age identity file",
                current.is_file().then_some(current.as_path()),
            )?;
            settings::set_identity(p, &path)?;
            show(ui)
        }
        SettingsCommand::Set {
            setting: Setting::AgentLock { policy },
        } => {
            let policy = match policy {
                Some(policy) => policy,
                None => {
                    let current = settings::load()?.agent_lock;
                    ui.require(None::<()>, "<POLICY>")?;
                    let choices: Vec<_> = AgentLock::value_variants()
                        .iter()
                        .map(|v| {
                            let current = if *v == current { " (current)" } else { "" };
                            Choice::new(v.name(), format!("{}{current}", v.describe()))
                        })
                        .collect();
                    let name = ui.prompt_select("Agent lock policy", false, &choices)?;
                    AgentLock::from_str(&name, false)
                        .map_err(anyhow::Error::msg)
                        .context("invalid policy")?
                }
            };
            settings::set_agent_lock(p, policy)?;
            show(ui)
        }
        SettingsCommand::Include { apply } => {
            let file = p.managed_config();
            if apply {
                p.prepare_runtime()?;
                integration::install_include(&file)?;
            }
            let line = integration::include_line(&file)?;
            #[derive(Serialize)]
            struct Include<'a> {
                include: &'a str,
                file: PathBuf,
                applied: bool,
            }
            let include = Include {
                include: line.trim_end(),
                file,
                applied: apply,
            };
            ui.emit(&include, |out| write!(out, "{line}"))
        }
    }
}
