//! The `sshp` command line: one module per noun. All of them share the
//! interaction layer (`crate::ui`: prompts, confirmations, JSON output) and
//! the exit codes (`crate::error`).
mod agent;
mod gpg;
mod host;
mod key;
mod settings;
mod vault;

use crate::{
    Paths,
    error::{self, Exit},
    ui::Ui,
};
use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand};
use std::process::ExitCode;

const AFTER_HELP: &str = "\
Run sshp without a command to open the configuration editor.

Missing arguments are asked for only when stdin and stdout are a terminal;
--no-input, SSHP_NO_INPUT=1 or CI turn prompts off.

Exit codes: 0 ok, 1 failed, 2 missing or invalid input, 3 agent locked or
not running, 4 sync conflict or remote newer, 5 not found.";

#[derive(Parser)]
#[command(
    name = "sshp",
    version,
    about = "Keep OpenSSH configuration, SSH keys and OpenPGP keys in an encrypted Git vault",
    after_help = AFTER_HELP
)]
pub struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct Global {
    /// Print results as JSON on stdout, and errors as JSON on stderr
    #[arg(long, global = true)]
    json: bool,
    /// Never prompt; fail with exit code 2 when input is missing
    #[arg(long, global = true)]
    no_input: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Hosts in the SSH configuration, and the keys linked to them
    Host {
        #[command(subcommand)]
        command: host::HostCommand,
    },
    /// SSH keys stored in the vault or in fnox secrets
    Key {
        #[command(subcommand)]
        command: key::KeyCommand,
    },
    /// OpenPGP keys: store them, sign files and verify signatures
    Gpg {
        #[command(subcommand)]
        command: gpg::GpgCommand,
    },
    /// The encrypted vault: create, clone, sync, back up and restore
    Vault {
        #[command(subcommand)]
        command: vault::VaultCommand,
    },
    /// The signing agent that holds unlocked keys
    Agent {
        #[command(subcommand)]
        command: crate::agent::AgentCommand,
    },
    /// This machine's settings, kept outside the vault
    Settings {
        #[command(subcommand)]
        command: Option<settings::SettingsCommand>,
    },
}

/// Confirmation for commands that replace or delete data.
#[derive(Args, Debug)]
pub(crate) struct Yes {
    /// Replace or delete without asking (required when not in a terminal)
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Runs `sshp` and returns its exit code.
pub fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return usage(err),
    };
    let ui = Ui::new(cli.global.no_input, cli.global.json);
    finish(run(cli.command, &ui), ui.json())
}

/// Help and version print as usual. Other parse errors exit 2, as JSON on
/// stderr when --json appears among the arguments.
fn usage(err: clap::Error) -> ExitCode {
    use clap::error::ErrorKind;
    let json = std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--json");
    if !json
        || matches!(
            err.kind(),
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
        )
    {
        err.exit();
    }
    let text = err.render().to_string();
    let message = text.trim().trim_start_matches("error: ");
    finish(Err(Exit::input(message).into()), true)
}

/// Reports an error on stderr (as JSON with `json`) and maps it to its exit code.
pub fn finish(result: Result<()>, json: bool) -> ExitCode {
    let Err(err) = result else {
        return ExitCode::SUCCESS;
    };
    let code = error::code(&err);
    if json {
        let report = serde_json::json!({
            "error": { "code": code as u8, "kind": code.kind(), "message": format!("{err:#}") }
        });
        eprintln!("{report}");
    } else {
        eprintln!("error: {err:#}");
    }
    ExitCode::from(code as u8)
}

fn run(command: Option<Command>, ui: &Ui) -> Result<()> {
    // Verifying against a certificate file needs no vault, home or settings.
    if let Some(Command::Gpg { command }) = &command
        && let Some(result) = gpg::without_vault(command, ui)
    {
        return result;
    }
    let p = Paths::discover()?;
    match command {
        None => {
            ui.no_json("sshp without a command opens the interactive editor")?;
            ensure!(
                ui.interactive(),
                Exit::input(
                    "sshp without a command opens the configuration editor, which needs a \
                     terminal; see `sshp --help` for commands"
                )
            );
            crate::config::tui(&p)
        }
        Some(Command::Host { command }) => host::run(&p, ui, command),
        Some(Command::Key { command }) => key::run(&p, ui, command),
        Some(Command::Gpg { command }) => gpg::run(&p, ui, command),
        Some(Command::Vault { command }) => vault::run(&p, ui, command),
        Some(Command::Agent { command }) => agent::run(&p, ui, command),
        Some(Command::Settings { command }) => settings::run(&p, ui, command),
    }
}

/// Replaces control characters before text from the vault reaches a terminal.
pub(crate) fn visible(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '�' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn every_argument_and_command_has_help() {
        fn walk(cmd: &clap::Command, path: &str) {
            for arg in cmd.get_arguments() {
                let id = arg.get_id().as_str();
                if !["help", "version"].contains(&id) && !arg.is_hide_set() {
                    assert!(arg.get_help().is_some(), "{path}: {id} has no help");
                }
            }
            for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
                let path = format!("{path} {}", sub.get_name());
                assert!(sub.get_about().is_some(), "{path} has no help");
                walk(sub, &path);
            }
        }
        Cli::command().debug_assert();
        walk(&Cli::command(), "sshp");
    }
}
