//! `sshp agent`: the signing agent. `sshp-agent` has the same commands with
//! plain-text output (`crate::agent::standalone_cmd`).
use crate::{
    Paths,
    agent::{self, AgentCommand, CLI_PREFIX},
    error::Code,
    ui::Ui,
};
use anyhow::Result;
use std::io::Write;

/// The agent's reply as text, or its status after the command as JSON.
fn report(p: &Paths, ui: &Ui, text: Option<String>) -> Result<()> {
    if ui.json() {
        return ui.emit(&agent::status(p)?, |_| Ok(()));
    }
    let text = text.as_deref().unwrap_or("agent not running");
    writeln!(std::io::stdout().lock(), "{text}")?;
    Ok(())
}

pub fn run(p: &Paths, ui: &Ui, command: AgentCommand) -> Result<()> {
    match command {
        AgentCommand::Start {
            foreground: true, ..
        }
        | AgentCommand::Watchdog => {
            ui.no_json("the agent runs in the foreground")?;
            agent::dispatch(p, command, CLI_PREFIX)
        }
        AgentCommand::Start {
            foreground: false,
            idle_timeout,
        } => match agent::start(p, CLI_PREFIX, idle_timeout)? {
            Some(text) if !ui.json() => {
                let socket = agent::socket(p);
                report(
                    p,
                    ui,
                    Some(format!("{text}\nSSH_AUTH_SOCK={}", socket.display())),
                )
            }
            Some(text) => report(p, ui, Some(text)),
            None => report(p, ui, Some("agent already running".into())),
        },
        AgentCommand::Unlock => {
            let reply = match agent::unlock(p) {
                Err(e)
                    if crate::error::code(&e) == Code::Locked
                        && ui.offer("The agent is not running. Start it now?")? =>
                {
                    agent::start(p, CLI_PREFIX, None)?;
                    agent::unlock(p)?
                }
                reply => reply?,
            };
            report(p, ui, Some(reply))
        }
        AgentCommand::Status => {
            let status = agent::status(p)?;
            ui.emit(&status, |out| writeln!(out, "{}", status.text))
        }
        AgentCommand::Lock => {
            let reply = agent::lock(p)?;
            report(p, ui, reply)
        }
        AgentCommand::Stop => {
            let reply = agent::stop(p)?;
            report(p, ui, reply)
        }
    }
}
