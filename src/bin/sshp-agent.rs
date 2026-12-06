use clap::Parser;
use sshp::{
    Paths,
    agent::{AgentCommand, standalone_cmd},
};
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Run or control the sshp OpenSSH signing agent")]
struct Cli {
    #[command(subcommand)]
    command: AgentCommand,
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    sshp::cli::finish(
        Paths::discover().and_then(|p| standalone_cmd(&p, command)),
        false,
    )
}
