//! The interaction layer shared by every command.
//!
//! A command is interactive only when stdin and stdout are terminals and the
//! user did not rule prompts out (`--no-input`, `KEYWARD_NO_INPUT`, `CI`). Then a
//! missing argument is asked for and a destructive step asks to confirm.
//! Otherwise nothing prompts: a missing argument exits 2 naming it, and a
//! confirmation needs `--yes`. Prompts go to stderr, so stdout stays data
//! (human text, or JSON with `--json`).
use crate::error::Exit;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    cell::RefCell,
    env,
    fs::File,
    io::{self, BufRead, IsTerminal, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
    path::{Path, PathBuf},
    ptr,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

pub const MAX_PASSPHRASE: usize = 4096;

static NO_INPUT: AtomicBool = AtomicBool::new(false);

/// Answers kw's hidden prompts while a full-screen interface (the editor)
/// owns the terminal: a passphrase is then asked inside it, never on the
/// terminal underneath. Registered for the thread that runs the interface;
/// every vault operation it starts runs on that thread.
pub trait Prompter {
    /// A hidden answer to `prompt` (it may be empty); an error when the
    /// person cancels.
    fn hidden(&self, prompt: &str) -> anyhow::Result<Zeroizing<String>>;
    /// The identity in the passphrase-protected age key file `path`,
    /// decrypted (its `AGE-SECRET-KEY-…` lines), for fnox to open the vault
    /// with instead of the file.
    fn age_identity(&self, path: &Path) -> anyhow::Result<Zeroizing<String>>;
}

thread_local! {
    static PROMPTER: RefCell<Option<Rc<dyn Prompter>>> = const { RefCell::new(None) };
}

/// Routes hidden prompts on this thread to `prompter` (None: the terminal
/// again).
pub fn set_prompter(prompter: Option<Rc<dyn Prompter>>) {
    PROMPTER.with(|slot| *slot.borrow_mut() = prompter);
}

/// The prompter of this thread, while a full-screen interface runs.
pub fn prompter() -> Option<Rc<dyn Prompter>> {
    PROMPTER.with(|slot| slot.borrow().clone())
}

fn env_flag(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
}

/// The user ruled out prompts: `--no-input`, `KEYWARD_NO_INPUT=1` or `CI`.
/// fnox then never prompts either (e.g. for a protected age identity).
pub fn no_input() -> bool {
    NO_INPUT.load(Ordering::Relaxed) || env_flag("KEYWARD_NO_INPUT") || env_flag("CI")
}

/// One option of a selection prompt.
#[derive(Clone)]
pub struct Choice {
    pub value: String,
    pub detail: String,
}

impl Choice {
    pub fn new(value: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            detail: detail.into(),
        }
    }
}

pub struct Ui {
    interactive: bool,
    json: bool,
}

impl Ui {
    pub fn new(no_input_flag: bool, json: bool) -> Self {
        if no_input_flag {
            NO_INPUT.store(true, Ordering::Relaxed);
        }
        // Inside the editor its prompter answers (only hidden prompts reach it).
        let interactive = prompter().is_some()
            || (!no_input() && io::stdin().is_terminal() && io::stdout().is_terminal());
        Self { interactive, json }
    }

    pub fn interactive(&self) -> bool {
        self.interactive
    }

    pub fn json(&self) -> bool {
        self.json
    }

    fn missing(arg: &str) -> anyhow::Error {
        Exit::input(format!(
            "missing required argument {arg} (no prompts without a terminal, or with \
             --no-input, KEYWARD_NO_INPUT or CI)"
        ))
        .into()
    }

    /// Fails with exit code 2 unless an absent value can be asked for.
    pub fn require<T>(&self, value: Option<T>, arg: &str) -> Result<Option<T>> {
        match value {
            Some(value) => Ok(Some(value)),
            None if self.interactive => Ok(None),
            None => Err(Self::missing(arg)),
        }
    }

    fn ask(&self, prompt: &str) -> Result<String> {
        // The editor owns the terminal: it asks its own questions, and only
        // hidden prompts may reach it from below.
        if prompter().is_some() {
            bail!("kw cannot ask {:?} inside the editor", prompt.trim());
        }
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
        drop(err);
        let line = stdin_line()?;
        if line.is_empty() {
            bail!(Exit::input("no answer given (end of input)"));
        }
        Ok(line.trim().to_owned())
    }

    /// A text value: the argument, else a prompt (Enter takes the default).
    pub fn text(
        &self,
        value: Option<String>,
        arg: &str,
        prompt: &str,
        default: Option<&str>,
    ) -> Result<String> {
        let Some(value) = self.require(value, arg)? else {
            return self.prompt_text(prompt, default);
        };
        Ok(value)
    }

    pub fn prompt_text(&self, prompt: &str, default: Option<&str>) -> Result<String> {
        loop {
            let answer = match default {
                Some(default) => self.ask(&format!("{prompt} [{default}]: "))?,
                None => self.ask(&format!("{prompt}: "))?,
            };
            match (answer.is_empty(), default) {
                (false, _) => return Ok(answer),
                (true, Some(default)) => return Ok(default.to_owned()),
                (true, None) => eprintln!("A value is required."),
            }
        }
    }

    /// A path value; a prompted answer may start with ~/.
    pub fn path(
        &self,
        value: Option<PathBuf>,
        arg: &str,
        prompt: &str,
        default: Option<&Path>,
    ) -> Result<PathBuf> {
        let Some(value) = self.require(value, arg)? else {
            let default = default.map(|p| p.display().to_string());
            return expand_home(&self.prompt_text(prompt, default.as_deref())?);
        };
        Ok(value)
    }

    /// One of `choices`: the argument, else a numbered list. With `other`, the
    /// answer may also be a value that is not listed.
    pub fn select(
        &self,
        value: Option<String>,
        arg: &str,
        prompt: &str,
        other: bool,
        choices: impl FnOnce() -> Result<Vec<Choice>>,
    ) -> Result<String> {
        let Some(value) = self.require(value, arg)? else {
            return self.prompt_select(prompt, other, &choices()?);
        };
        Ok(value)
    }

    pub fn prompt_select(&self, prompt: &str, other: bool, choices: &[Choice]) -> Result<String> {
        if choices.is_empty() {
            return if other {
                self.prompt_text(prompt, None)
            } else {
                Err(Exit::not_found(format!("nothing to choose for: {prompt}")).into())
            };
        }
        let width = choices.iter().map(|c| c.value.len()).max().unwrap_or(0);
        let mut err = io::stderr().lock();
        writeln!(err, "{prompt}:")?;
        for (i, choice) in choices.iter().enumerate() {
            writeln!(
                err,
                "  {:>2}) {:width$}  {}",
                i + 1,
                choice.value,
                choice.detail
            )?;
        }
        drop(err);
        let hint = if other {
            format!("Number or name [1-{}]: ", choices.len())
        } else {
            format!("Number [1-{}]: ", choices.len())
        };
        loop {
            let answer = self.ask(&hint)?;
            if let Ok(n) = answer.parse::<usize>()
                && (1..=choices.len()).contains(&n)
            {
                return Ok(choices[n - 1].value.clone());
            }
            if let Some(choice) = choices.iter().find(|c| c.value == answer) {
                return Ok(choice.value.clone());
            }
            if other && !answer.is_empty() {
                return Ok(answer);
            }
            eprintln!("Choose one of the listed numbers.");
        }
    }

    /// One of `choices`, by number; Enter takes the choice at index
    /// `default`. Returns the index. Only for a terminal session.
    pub fn menu(&self, prompt: &str, choices: &[Choice], default: usize) -> Result<usize> {
        if !self.interactive || choices.is_empty() {
            bail!(Exit::input(format!("{prompt}: needs a terminal")));
        }
        let default = default.min(choices.len() - 1);
        let width = choices.iter().map(|c| c.value.len()).max().unwrap_or(0);
        let mut err = io::stderr().lock();
        writeln!(err, "{prompt}:")?;
        for (i, choice) in choices.iter().enumerate() {
            let line = format!("  {:>2}) {:width$}  {}", i + 1, choice.value, choice.detail);
            writeln!(err, "{}", line.trim_end())?;
        }
        drop(err);
        let hint = format!("Number [1-{}, Enter for {}]: ", choices.len(), default + 1);
        loop {
            let answer = self.ask(&hint)?;
            if answer.is_empty() {
                return Ok(default);
            }
            if let Ok(n) = answer.parse::<usize>()
                && (1..=choices.len()).contains(&n)
            {
                return Ok(n - 1);
            }
            eprintln!("Choose one of the listed numbers.");
        }
    }

    /// A yes-or-no question; Enter takes `default`. Only for a terminal
    /// session (use `confirm` for steps that need --yes without one).
    pub fn yes_no(&self, question: &str, default: bool) -> Result<bool> {
        if !self.interactive {
            bail!(Exit::input(format!("{question} needs a terminal")));
        }
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        loop {
            match self
                .ask(&format!("{question} {hint} "))?
                .to_lowercase()
                .as_str()
            {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => eprintln!("Answer y or n."),
            }
        }
    }

    /// Ask before a destructive or replacing step. `action` completes "Do you
    /// want to …", e.g. "remove SSH key work". Without a terminal, `yes` must
    /// be set; a declined prompt changes nothing and fails.
    pub fn confirm(&self, yes: bool, action: &str) -> Result<()> {
        if yes {
            return Ok(());
        }
        if !self.interactive {
            bail!(Exit::input(format!(
                "refusing to {action} without confirmation; pass --yes"
            )));
        }
        let mut first = action.chars();
        let question = first
            .next()
            .map(|c| c.to_uppercase().chain(first).collect::<String>())
            .unwrap_or_default();
        loop {
            match self
                .ask(&format!("{question}? [y/N] "))?
                .to_lowercase()
                .as_str()
            {
                "y" | "yes" => return Ok(()),
                "" | "n" | "no" => bail!(Exit::failed("cancelled; nothing was changed")),
                _ => eprintln!("Answer y or n."),
            }
        }
    }

    /// Offer an optional step, such as unlocking the agent. Without a
    /// terminal the answer is always no.
    pub fn offer(&self, question: &str) -> Result<bool> {
        if !self.interactive {
            return Ok(false);
        }
        loop {
            match self
                .ask(&format!("{question} [Y/n] "))?
                .to_lowercase()
                .as_str()
            {
                "" | "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => eprintln!("Answer y or n."),
            }
        }
    }

    /// A hidden prompt on the terminal. Without one, fails naming the flags
    /// that supply the secret instead.
    pub fn hidden(&self, prompt: &str, flags: &str) -> Result<Zeroizing<String>> {
        if let Some(prompter) = prompter() {
            let value = prompter.hidden(prompt)?;
            if value.len() > MAX_PASSPHRASE {
                bail!(Exit::input("hidden input is too large"));
            }
            return Ok(value);
        }
        if !self.interactive {
            bail!(Exit::input(format!(
                "{} needed; pass {flags} (no prompts without a terminal)",
                prompt.trim_end().trim_end_matches(':')
            )));
        }
        let value = Zeroizing::new(
            rpassword::prompt_password(prompt).context("could not read hidden input")?,
        );
        if value.len() > MAX_PASSPHRASE {
            bail!(Exit::input("hidden input is too large"));
        }
        Ok(value)
    }

    /// Print `value` as one JSON document with `--json`, else the human text.
    pub fn emit<T: Serialize>(
        &self,
        value: &T,
        human: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> Result<()> {
        let mut out = io::stdout().lock();
        if self.json {
            serde_json::to_writer(&mut out, value).context("could not encode JSON")?;
            writeln!(out)?;
        } else {
            human(&mut out)?;
        }
        out.flush()?;
        Ok(())
    }

    /// For commands whose output is a file format rather than a report.
    pub fn no_json(&self, why: &str) -> Result<()> {
        if self.json {
            bail!(Exit::input(format!("--json is not available here: {why}")));
        }
        Ok(())
    }
}

/// Where a passphrase comes from when it is not typed at a prompt.
#[derive(clap::Args, Debug, Default)]
pub struct PassphraseArgs {
    /// Read the passphrase from the first line of standard input
    #[arg(long, conflicts_with = "passphrase_fd")]
    pub passphrase_stdin: bool,
    /// Read the passphrase from this open file descriptor (for example 3 with 3<file)
    #[arg(long, value_name = "FD")]
    pub passphrase_fd: Option<i32>,
}

impl PassphraseArgs {
    pub fn given(&self) -> bool {
        self.passphrase_stdin || self.passphrase_fd.is_some()
    }

    pub const FLAGS: &str = "--passphrase-stdin or --passphrase-fd";

    /// The passphrase from stdin or the descriptor, if one was named.
    pub fn read(&self) -> Result<Option<Zeroizing<String>>> {
        if self.passphrase_stdin {
            if io::stdin().is_terminal() {
                bail!(Exit::input(
                    "--passphrase-stdin needs piped input; in a terminal, leave it out for a \
                     hidden prompt"
                ));
            }
            let stdin = io::stdin();
            return read_secret(stdin.lock(), stdin.as_fd(), "--passphrase-stdin").map(Some);
        }
        let Some(fd) = self.passphrase_fd else {
            return Ok(None);
        };
        if fd < 0 {
            bail!(Exit::input(
                "--passphrase-fd needs a non-negative descriptor"
            ));
        }
        // Duplicate it, so reading never closes a descriptor we don't own.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            bail!(Exit::input(format!("--passphrase-fd {fd} is not open")));
        }
        // Keep the inherited descriptor (and what it can still read) away from
        // fnox, Git and an agent this command may start.
        if fd > 2 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let file = unsafe { File::from_raw_fd(dup) };
        read_secret(io::BufReader::new(&file), file.as_fd(), "--passphrase-fd").map(Some)
    }
}

/// Waits until `fd` has input, reached its end or has an error to report.
///
/// An inherited descriptor may be non-blocking: O_NONBLOCK belongs to the
/// open pipe or terminal, which every process holding it shares, so a
/// parent (a CI runner, Node) can leave it set, and a read with nothing to
/// read yet then fails with EAGAIN instead of waiting. kw waits here rather
/// than clear the flag, which would change it for those processes too.
pub fn wait_readable(fd: BorrowedFd<'_>) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    let mut poll = libc::pollfd {
        fd: raw,
        events: libc::POLLIN,
        revents: 0,
    };
    while unsafe { libc::poll(&mut poll, 1, -1) } < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    if poll.revents & libc::POLLNVAL == 0 {
        return Ok(());
    }
    // poll(2) on macOS does not support most devices (a pseudo-terminal
    // works) and reports them as invalid; select(2) does.
    if usize::try_from(raw).map_or(true, |fd| fd >= libc::FD_SETSIZE) {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    loop {
        let mut set = unsafe { std::mem::zeroed::<libc::fd_set>() };
        unsafe {
            libc::FD_ZERO(&mut set);
            libc::FD_SET(raw, &mut set);
        }
        let ready = unsafe {
            libc::select(
                raw + 1,
                &mut set,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if ready >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Input that waits ([`wait_readable`]) when its descriptor is non-blocking,
/// instead of failing with EAGAIN. Use it for anything read from stdin, a
/// descriptor, or a path that may name one (a FIFO, `/dev/fd/N`).
pub struct Waiting<R>(pub R);

impl<R: Read + AsFd> Read for Waiting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_readable(self.0.as_fd())?,
                read => return read,
            }
        }
    }
}

/// Appends input up to and including the first newline (or up to the end of
/// input, or until `out` holds `limit` bytes) to `out`, waiting like
/// [`Waiting`] when `fd`, the descriptor under `reader`, is non-blocking.
/// Nothing after the newline is consumed. `out` never grows past `limit`,
/// so a secret in a buffer sized for it is never reallocated.
pub fn read_line(
    reader: &mut impl BufRead,
    fd: BorrowedFd<'_>,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<()> {
    while out.len() < limit {
        let (used, end) = match reader.fill_buf() {
            Ok([]) => return Ok(()),
            Ok(available) => {
                let available = &available[..available.len().min(limit - out.len())];
                let (used, end) = match available.iter().position(|&b| b == b'\n') {
                    Some(newline) => (newline + 1, true),
                    None => (available.len(), false),
                };
                out.extend_from_slice(&available[..used]);
                (used, end)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait_readable(fd)?;
                continue;
            }
            Err(e) => return Err(e),
        };
        reader.consume(used);
        if end {
            break;
        }
    }
    Ok(())
}

/// One line from stdin (with its newline; empty at the end of input).
pub fn stdin_line() -> Result<String> {
    let stdin = io::stdin();
    let mut line = Vec::new();
    read_line(&mut stdin.lock(), stdin.as_fd(), &mut line, usize::MAX)?;
    String::from_utf8(line).map_err(|_| anyhow::anyhow!("stdin did not contain valid UTF-8"))
}

/// The first line of secret input, without its line ending. `fd` is the
/// descriptor `reader` reads.
pub fn read_secret(
    mut reader: impl BufRead,
    fd: BorrowedFd<'_>,
    label: &str,
) -> Result<Zeroizing<String>> {
    // Sized up front: no reallocation leaves a copy behind in freed memory.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE + 3));
    read_line(&mut reader, fd, &mut bytes, MAX_PASSPHRASE + 2)
        .with_context(|| format!("could not read the passphrase from {label}"))?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.len() > MAX_PASSPHRASE {
        bail!(Exit::input("passphrase is too large"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Exit::input(format!("the passphrase from {label} must be UTF-8")))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Expands a leading ~/ in a typed path.
pub fn expand_home(text: &str) -> Result<PathBuf> {
    Ok(match text.strip_prefix("~/") {
        Some(rest) => crate::home()?.join(rest),
        None if text == "~" => crate::home()?,
        None => PathBuf::from(text),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::fd::OwnedFd, thread, time::Duration};

    fn set_nonblocking(fd: BorrowedFd<'_>) {
        let raw = fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }

    /// Writes `parts` one by one, each after a pause.
    fn feed(mut writer: impl Write + Send + 'static, parts: &'static [&'static [u8]]) {
        thread::spawn(move || {
            for part in parts {
                thread::sleep(Duration::from_millis(50));
                writer.write_all(part).unwrap();
            }
        });
    }

    #[test]
    fn a_non_blocking_pipe_is_waited_for() {
        let (reader, writer) = io::pipe().unwrap();
        set_nonblocking(reader.as_fd());
        let mut byte = [0u8; 1];
        let plain = (&reader).read(&mut byte).unwrap_err();
        assert_eq!(plain.kind(), io::ErrorKind::WouldBlock);
        feed(writer, &[b"pass", b"phrase\nnext line\n", b"last"]);
        let mut line = Vec::new();
        let mut buffered = io::BufReader::new(&reader);
        read_line(&mut buffered, reader.as_fd(), &mut line, 64).unwrap();
        assert_eq!(line, b"passphrase\n");
        line.clear();
        read_line(&mut buffered, reader.as_fd(), &mut line, 64).unwrap();
        assert_eq!(line, b"next line\n");
        // To the end of input (the writer closes after "last").
        let mut rest = buffered.buffer().to_vec();
        Waiting(&reader).read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"last");
    }

    #[test]
    fn a_line_stops_at_its_limit_and_takes_nothing_after_it() {
        let mut input = &b"abcdef\nghi"[..];
        let fd = io::stdin();
        let mut line = Vec::new();
        read_line(&mut input, fd.as_fd(), &mut line, 3).unwrap();
        assert_eq!((&line[..], input), (&b"abc"[..], &b"def\nghi"[..]));
        line.clear();
        read_line(&mut input, fd.as_fd(), &mut line, 64).unwrap();
        assert_eq!((&line[..], input), (&b"def\n"[..], &b"ghi"[..]));
        line.clear();
        read_line(&mut input, fd.as_fd(), &mut line, 64).unwrap();
        assert_eq!((&line[..], input), (&b"ghi"[..], &b""[..]));
    }

    /// macOS poll(2) reports a device such as /dev/null as invalid; select(2)
    /// waits for it instead.
    #[test]
    fn a_device_is_waited_for_too() {
        let null = File::open("/dev/null").unwrap();
        wait_readable(null.as_fd()).unwrap();
    }

    /// What `ask` reads: a terminal left non-blocking.
    #[test]
    fn a_non_blocking_terminal_is_waited_for() {
        let (mut master, mut slave) = (0, 0);
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0, "openpty: {}", io::Error::last_os_error());
        let master = File::from(unsafe { OwnedFd::from_raw_fd(master) });
        let slave = File::from(unsafe { OwnedFd::from_raw_fd(slave) });
        set_nonblocking(slave.as_fd());
        let mut byte = [0u8; 1];
        let plain = (&slave).read(&mut byte).unwrap_err();
        assert_eq!(plain.kind(), io::ErrorKind::WouldBlock);
        // A copy: the terminal stays open (no hangup) while the line is read.
        feed(master.try_clone().unwrap(), &[b"yes\n"]);
        let mut line = Vec::new();
        read_line(
            &mut io::BufReader::new(&slave),
            slave.as_fd(),
            &mut line,
            64,
        )
        .unwrap();
        assert_eq!(line, b"yes\n");
    }
}
