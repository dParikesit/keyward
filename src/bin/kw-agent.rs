use clap::Parser;
use keyward::{
    Paths,
    agent::{AgentCommand, standalone_cmd},
};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "kw-agent",
    version,
    about = "Run or control the keyward OpenSSH signing agent"
)]
struct Cli {
    #[command(subcommand)]
    command: AgentCommand,
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    keyward::cli::finish(
        Paths::discover().and_then(|p| standalone_cmd(&p, command)),
        false,
    )
}
