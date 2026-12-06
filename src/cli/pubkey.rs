//! What to do with a public key once it exists, in a terminal: copy it to
//! the clipboard, install it on the server with ssh-copy-id, or add it to
//! GitHub with gh. And how the agent took a change.
use crate::{
    agent::Refreshed,
    config::hosts::Host,
    ui::{Choice, Ui},
    vault::KeyInfo,
};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::OsString,
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Stdio},
};

/// An executable file named `name` on PATH.
pub(crate) fn program(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// The clipboard command of this desktop: pbcopy, wl-copy or xclip.
fn clipboard() -> Option<(PathBuf, &'static [&'static str])> {
    let wayland = env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let x11 = env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    if let Some(path) = program("pbcopy") {
        return Some((path, &[]));
    }
    if wayland && let Some(path) = program("wl-copy") {
        return Some((path, &[]));
    }
    if x11 && let Some(path) = program("xclip") {
        return Some((path, &["-selection", "clipboard"]));
    }
    None
}

/// Hosts whose SSH accounts take keys on a website, not in authorized_keys.
const FORGES: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "ssh.dev.azure.com",
    "git.sr.ht",
];

fn hostname(host: &Host) -> &str {
    host.hostname.as_deref().unwrap_or(&host.name)
}

/// Whether the host is github.com (where `gh ssh-key add` installs a key).
pub(crate) fn is_github(host: &Host) -> bool {
    hostname(host).eq_ignore_ascii_case("github.com")
}

/// The ssh-copy-id arguments that install a key on `host`, when that makes
/// sense: ssh-copy-id is installed, the host is a server (not a Git forge
/// or a `git` account) and ssh can reach it. With the agent updated, ssh
/// resolves the alias as `ssh ALIAS` would (and may use any key to log
/// in); otherwise the vault's HostName, User and Port are passed along (a
/// ProxyJump alias would not resolve).
pub(crate) fn ssh_copy_id(host: &Host, refreshed: &Refreshed) -> Option<Vec<OsString>> {
    program("ssh-copy-id")?;
    if FORGES
        .iter()
        .any(|f| hostname(host).eq_ignore_ascii_case(f))
        || host.user.as_deref() == Some("git")
    {
        return None;
    }
    let mut args: Vec<OsString> = Vec::new();
    if matches!(refreshed, Refreshed::Updated(_)) {
        // The agent offers only the new key for the host, which the server
        // does not have yet: let ssh log in with any other key too.
        args.extend(["-o".into(), "IdentitiesOnly=no".into()]);
    } else {
        if host.jump.is_some() {
            return None;
        }
        if let Some(name) = &host.hostname {
            args.extend(["-o".into(), format!("HostName={name}").into()]);
        }
        if let Some(user) = &host.user {
            args.extend(["-o".into(), format!("User={user}").into()]);
        }
        if let Some(port) = host.port {
            args.extend(["-p".into(), port.to_string().into()]);
        }
    }
    args.push(host.name.clone().into());
    Some(args)
}

/// Something to do with a public key.
pub(crate) enum Step {
    Copy(PathBuf, &'static [&'static str]),
    CopyId(Vec<OsString>),
    GitHub(PathBuf),
}

impl Step {
    /// What it says when it worked.
    pub(crate) fn done(&self) -> &'static str {
        match self {
            Step::Copy(..) => "Public key copied to the clipboard",
            Step::CopyId(_) => "Public key installed with ssh-copy-id",
            Step::GitHub(_) => "Public key added to GitHub",
        }
    }

    /// Whether it may ask something on the terminal (ssh-copy-id logs in
    /// to the server, which can ask for a password).
    pub(crate) fn needs_terminal(&self) -> bool {
        matches!(self, Step::CopyId(_))
    }
}

/// What can be done with a public key here: copy it (a clipboard program
/// is installed), install it with ssh-copy-id (`copy_id` from
/// `ssh_copy_id`), add it to GitHub (`github`, and gh is installed).
pub(crate) fn steps(copy_id: Option<Vec<OsString>>, github: bool) -> Vec<(Choice, Step)> {
    let mut steps = Vec::new();
    if let Some((path, args)) = clipboard() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        steps.push((
            Choice::new("Copy to clipboard", name),
            Step::Copy(path, args),
        ));
    }
    if let Some(args) = copy_id {
        let target = args
            .last()
            .map(|a| a.to_string_lossy().into_owned())
            .unwrap_or_default();
        steps.push((
            Choice::new("Install with ssh-copy-id", format!("on {target}")),
            Step::CopyId(args),
        ));
    }
    if github && let Some(gh) = program("gh") {
        steps.push((
            Choice::new("Add to GitHub with gh", "gh ssh-key add"),
            Step::GitHub(gh),
        ));
    }
    steps
}

/// In a terminal (and without --json), offers what to do with the public
/// key until the user picks Done: copy it, install it with ssh-copy-id
/// (`copy_id` from `ssh_copy_id`), add it to GitHub (`github`).
pub(crate) fn next_steps(
    ui: &Ui,
    key: &KeyInfo,
    copy_id: Option<Vec<OsString>>,
    github: bool,
) -> Result<()> {
    if !ui.interactive() || ui.json() {
        return Ok(());
    }
    let mut steps = steps(copy_id, github);
    while !steps.is_empty() {
        let mut choices: Vec<_> = steps
            .iter()
            .map(|(c, _)| Choice::new(c.value.clone(), c.detail.clone()))
            .collect();
        choices.push(Choice::new("Done", ""));
        let pick = ui.menu("Next", &choices, choices.len() - 1)?;
        if pick == steps.len() {
            break;
        }
        let (choice, step) = steps.remove(pick);
        match run(&step, key, true) {
            Ok(()) => println!("✓ {}", step.done()),
            Err(e) => eprintln!("warning: {}: {e:#}", choice.value),
        }
    }
    Ok(())
}

/// The public key in a new private directory, as a .pub file for tools.
fn public_file(key: &KeyInfo) -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::Builder::new()
        .prefix("kw-pub")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = dir.path().join(format!("{}.pub", key.label));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(file, "{}", key.public_line())?;
    Ok((dir, path))
}

/// Runs `command`: on the terminal (`terminal`), else with its output
/// collected, so that a full-screen interface stays intact; what it said
/// goes into the error.
fn status(command: &mut Command, what: &str, terminal: bool) -> Result<()> {
    if terminal {
        let status = command
            .status()
            .with_context(|| format!("could not run {what}"))?;
        ensure!(status.success(), "{what} failed ({status})");
        return Ok(());
    }
    let out = command
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("could not run {what}"))?;
    ensure!(
        out.status.success(),
        "{what} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Does `step` for `key`. With `terminal`, the program may use the terminal
/// (as the CLI runs it); without, its output is collected.
pub(crate) fn run(step: &Step, key: &KeyInfo, terminal: bool) -> Result<()> {
    match step {
        Step::Copy(path, args) => {
            let mut child = Command::new(path)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(if terminal {
                    Stdio::inherit()
                } else {
                    Stdio::null()
                })
                .spawn()
                .with_context(|| format!("could not run {}", path.display()))?;
            child
                .stdin
                .take()
                .context("no clipboard input")?
                .write_all(key.public_line().as_bytes())?;
            let status = child.wait()?;
            ensure!(status.success(), "{} failed ({status})", path.display());
            Ok(())
        }
        Step::CopyId(args) => {
            let (_dir, file) = public_file(key)?;
            status(
                Command::new("ssh-copy-id")
                    .args(["-f", "-i"])
                    .arg(&file)
                    .args(args),
                "ssh-copy-id",
                terminal,
            )
        }
        Step::GitHub(gh) => {
            let (_dir, file) = public_file(key)?;
            status(
                Command::new(gh)
                    .args(["ssh-key", "add"])
                    .arg(&file)
                    .args(["--title", &key.label]),
                "gh ssh-key add",
                terminal,
            )
        }
    }
}

/// How the agent took a change, for people: None when there is nothing
/// worth saying (`Updated` without `subject`, or no agent with `quiet`).
/// `subject` names what became usable, e.g. "the key, so `ssh vps` works now".
pub(crate) fn agent_line(refreshed: &Refreshed, subject: Option<&str>) -> Option<String> {
    match refreshed {
        Refreshed::Updated(_) => Some(match subject {
            Some(subject) => format!("✓ Agent is unlocked and has {subject}"),
            None => "✓ Agent is unlocked and up to date".into(),
        }),
        Refreshed::Locked => {
            Some("Agent is locked: the change applies at the next `kw agent unlock`".into())
        }
        Refreshed::NotRunning => subject.map(|_| {
            "Agent is not running: `kw agent start`, then `kw agent unlock` to use it".into()
        }),
        Refreshed::Failed(_) | Refreshed::Unchanged => None,
    }
}

/// Warns on stderr when the agent could not take a change (also with --json).
pub(crate) fn agent_warning(refreshed: &Refreshed) {
    if let Refreshed::Failed(reason) = refreshed {
        eprintln!(
            "warning: the agent did not take the change ({reason}); run `kw agent unlock` to \
             load it"
        );
    }
}

/// Prints `agent_line` (people) and `agent_warning`.
pub(crate) fn report_agent(
    ui: &Ui,
    out: &mut dyn Write,
    refreshed: &Refreshed,
    subject: Option<&str>,
) -> std::io::Result<()> {
    agent_warning(refreshed);
    if !ui.json()
        && let Some(line) = agent_line(refreshed, subject)
    {
        writeln!(out, "{line}")?;
    }
    Ok(())
}
