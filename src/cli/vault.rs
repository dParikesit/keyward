//! `sshp vault`: create, clone, synchronize, back up and restore the vault.
use super::Yes;
use crate::{Paths, error::Exit, settings, sync, ui::Ui, vault};
use anyhow::{Result, bail};
use clap::Subcommand;
use serde::Serialize;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum VaultCommand {
    /// Create an encrypted vault and its Git repository
    Init {
        /// Public age recipient (age1…) whose identity can open the vault
        #[arg(long, value_name = "AGE_RECIPIENT")]
        recipient: Option<String>,
        /// Git URL to push to (origin); omit for a local-only vault
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
    },
    /// Clone a vault from its Git remote and validate it
    Clone {
        /// Git URL of the vault repository
        url: Option<String>,
        /// This machine's age identity file; the path is saved in settings
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
    },
    /// Show the vault's branch and local changes, without contacting the remote
    Status,
    /// Commit the encrypted vault and push it to origin (never forces)
    Push,
    /// Fetch and fast-forward to the remote vault after validating it
    Pull {
        /// Save this machine's age identity path first (if it moved)
        #[arg(long, value_name = "PATH")]
        age_key_file: Option<PathBuf>,
    },
    /// Write an encrypted, validated copy of the vault (no Git needed)
    Export {
        /// New file to create, or - for stdout
        file: Option<PathBuf>,
    },
    /// Validate an encrypted vault file and make it the working vault
    Import {
        /// Encrypted vault file, or - for stdin
        file: Option<PathBuf>,
        #[command(flatten)]
        yes: Yes,
    },
}

/// The recipient of a plaintext identity at the configured path, as the
/// default answer when `vault init` asks for one.
fn default_recipient() -> Option<String> {
    let path = settings::identity_path().ok()?;
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    let text = Zeroizing::new(fs::read_to_string(&path).ok()?);
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("AGE-SECRET-KEY-"))
        .find_map(|line| line.parse::<age::x25519::Identity>().ok())
        .map(|identity| identity.to_public().to_string())
}

#[derive(Serialize)]
struct Repository<'a> {
    repository: &'a Path,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    age_key_file: Option<PathBuf>,
}

#[derive(Serialize)]
struct Commit {
    commit: String,
}

pub fn run(p: &Paths, ui: &Ui, command: VaultCommand) -> Result<()> {
    match command {
        VaultCommand::Init { recipient, remote } => {
            // Only read the identity to suggest an answer when asking.
            let suggested = (recipient.is_none() && ui.interactive())
                .then(default_recipient)
                .flatten();
            let recipient = ui.text(
                recipient,
                "--recipient <AGE_RECIPIENT>",
                "Public age recipient (age1…)",
                suggested.as_deref(),
            )?;
            vault::parse_recipient(&recipient)?;
            vault::init(p, &recipient)?;
            sync::init(p, remote.as_deref())?;
            let created = Repository {
                repository: &p.repo,
                recipient: Some(recipient),
                remote,
                age_key_file: None,
            };
            ui.emit(&created, |out| {
                writeln!(out, "Vault ready at {}", p.repo.display())
            })
        }
        VaultCommand::Clone { url, age_key_file } => {
            let url = ui.text(url, "<URL>", "Git URL of the vault", None)?;
            let identity = match age_key_file {
                Some(path) => Some(path),
                None if settings::load()?.age_key_file.is_some() => None,
                None if ui.interactive() => {
                    let default = settings::default_identity()?;
                    Some(ui.path(
                        None,
                        "--age-key-file <PATH>",
                        "This machine's age identity file",
                        default.is_file().then_some(default.as_path()),
                    )?)
                }
                None if settings::default_identity()?.is_file() => None,
                None => bail!(Exit::input(
                    "no age identity is configured on this machine; pass --age-key-file <PATH>"
                )),
            };
            if let Some(path) = &identity {
                settings::set_identity(p, path)?;
            }
            sync::clone_repo(p, &url)?;
            let cloned = Repository {
                repository: &p.repo,
                recipient: None,
                remote: Some(url),
                age_key_file: Some(settings::identity_path()?),
            };
            ui.emit(&cloned, |out| {
                writeln!(out, "Cloned the vault into {}", p.repo.display())
            })
        }
        VaultCommand::Status => {
            if ui.json() {
                let status = sync::status_info(p)?;
                ui.emit(&status, |_| Ok(()))
            } else {
                std::io::stdout().lock().write_all(&sync::status(p)?)?;
                Ok(())
            }
        }
        VaultCommand::Push => {
            let commit = sync::push(p)?;
            ui.emit(&Commit { commit }, |out| writeln!(out, "Pushed the vault"))
        }
        VaultCommand::Pull { age_key_file } => {
            if let Some(path) = age_key_file {
                settings::set_identity(p, &path)?;
            }
            let commit = sync::pull(p)?;
            ui.emit(&Commit { commit }, |out| {
                writeln!(out, "The vault is up to date with origin")
            })
        }
        VaultCommand::Export { file } => {
            let file = ui.path(file, "<FILE>", "File to create", None)?;
            if file == Path::new("-") {
                ui.no_json("vault export - writes the vault to stdout")?;
                return vault::export(p, &file);
            }
            vault::export(p, &file)?;
            #[derive(Serialize)]
            struct Exported<'a> {
                file: &'a Path,
            }
            ui.emit(&Exported { file: &file }, |out| {
                writeln!(out, "Exported the encrypted vault to {}", file.display())
            })
        }
        VaultCommand::Import { file, yes } => {
            let file = ui.path(file, "<FILE>", "Encrypted vault file", None)?;
            vault::import(p, &file, || {
                ui.confirm(
                    yes.yes,
                    &format!(
                        "replace the working vault at {} with {}",
                        p.repo.display(),
                        file.display()
                    ),
                )
            })?;
            let imported = Repository {
                repository: &p.repo,
                recipient: None,
                remote: None,
                age_key_file: None,
            };
            ui.emit(&imported, |out| {
                writeln!(out, "Installed {} as the working vault", file.display())
            })
        }
    }
}
