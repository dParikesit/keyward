//! `kw` without a command: a full-screen editor for the vault, with a tab
//! for each part of it (hosts, SSH keys, OpenPGP keys, git signing, sync).
//!
//! Every change goes through the same functions as the matching command,
//! with the same checks and errors, and an unlocked agent follows it at
//! once. Questions the commands ask on the terminal (confirmations, the
//! key menu, passphrases, merge conflicts) are asked in the editor instead:
//! while it runs, nothing else writes to the terminal. What kw and the
//! programs it runs print on stderr is collected and shown as warnings.
mod app;
mod data;
mod forms;
mod gitview;
mod hostsview;
mod input;
mod keysview;
mod modal;
#[cfg(debug_assertions)]
mod script;
mod theme;
mod vaultview;
mod widgets;

use crate::{Paths, error::Exit, ui::Prompter};
use anyhow::{Result, bail, ensure};
use crossterm::{
    cursor::Show,
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{
        Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    buffer::Buffer as Cells,
    layout::{Rect, Size},
    style::{Color, Modifier},
};
use std::{
    cell::RefCell,
    io::{self, BufRead, IsTerminal, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
    thread,
};
use zeroize::Zeroizing;

pub(crate) use modal::{Flow, Modal};

/// Opens the editor on the vault at `p`; `interactive`: kw may prompt
/// (stdin and stdout are a terminal, and prompts are not ruled out).
pub fn run(p: &Paths, interactive: bool) -> Result<()> {
    #[cfg(debug_assertions)]
    if let Some(script) = std::env::var_os("KEYWARD_TUI_SCRIPT") {
        crate::vault::require(p)?;
        return script::scripted(p, Path::new(&script));
    }
    ensure!(
        interactive && io::stdin().is_terminal() && io::stdout().is_terminal(),
        Exit::input(
            "kw without a command opens the configuration editor, which needs a terminal; see \
             `kw --help` for commands"
        )
    );
    // Fail as the commands do when there is no vault, before taking over
    // the screen.
    crate::vault::require(p)?;
    let screen = Rc::new(Screen::real()?);
    session(p, screen)
}

fn session(p: &Paths, screen: Rc<Screen>) -> Result<()> {
    let warnings = {
        let prompter = Rc::new(Asker::new(screen.clone()));
        crate::ui::set_prompter(Some(prompter.clone()));
        let _unset = Unset;
        let mut app = app::App::new(p.clone(), prompter);
        if !screen.captures_stderr() {
            app.warnings.push(
                "kw could not take over its error output: what the programs it runs print may \
                 show over the screen"
                    .into(),
            );
        }
        app.start(&screen);
        loop {
            screen.frame(|f| app.draw(f))?;
            let Some(event) = screen.next_event()? else {
                break;
            };
            app.event(event, &screen);
            if app.quit {
                break;
            }
        }
        app.collect(&screen);
        std::mem::take(&mut app.warnings)
    };
    // The terminal back first (the screen's last owner), then the warnings
    // not cleared, where they stay readable.
    drop(screen);
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

/// Hands prompts back to the terminal when the editor ends.
struct Unset;

impl Drop for Unset {
    fn drop(&mut self) {
        crate::ui::set_prompter(None);
        crate::vault::forget();
    }
}

// ---------------------------------------------------------------------------
// The screen: a terminal, or a test screen driven by a script.

enum Term {
    Real(Terminal<CrosstermBackend<io::Stdout>>),
    #[cfg(debug_assertions)]
    Test(Terminal<ratatui::backend::TestBackend>),
}

impl Term {
    fn draw(&mut self, render: impl FnOnce(&mut Frame)) -> Result<Cells> {
        Ok(match self {
            Term::Real(t) => t.draw(render)?.buffer.clone(),
            #[cfg(debug_assertions)]
            Term::Test(t) => t.draw(render)?.buffer.clone(),
        })
    }

    fn size(&self) -> Result<Size> {
        Ok(match self {
            Term::Real(t) => t.size()?,
            #[cfg(debug_assertions)]
            Term::Test(t) => t.size()?,
        })
    }
}

/// Where events come from.
enum Input {
    Terminal,
    #[cfg(debug_assertions)]
    Script(script::Script),
}

/// The terminal (or test screen) the editor draws on, shared by the main
/// loop and everything that asks a question while an action runs.
pub(crate) struct Screen {
    inner: RefCell<Inner>,
}

struct Inner {
    term: Term,
    input: Input,
    /// The last frame of the main screen: questions are drawn over it.
    background: Cells,
    /// The last frame drawn, of any kind (for script snapshots).
    last: Cells,
    stderr: Option<Capture>,
}

impl Screen {
    fn real() -> Result<Self> {
        enable_raw_mode()?;
        // From here on the terminal must be restored, also after a panic,
        // whose message then reaches it.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let saved = SAVED_STDERR.load(std::sync::atomic::Ordering::SeqCst);
            if saved >= 0 {
                unsafe { libc::dup2(saved, 2) };
            }
            restore_terminal();
            hook(info);
        }));
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        let term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        let stderr = Capture::start().ok();
        Ok(Self {
            inner: RefCell::new(Inner {
                term: Term::Real(term),
                input: Input::Terminal,
                background: Cells::empty(Rect::default()),
                last: Cells::empty(Rect::default()),
                stderr,
            }),
        })
    }

    /// Draws the main screen; questions asked later are drawn over it.
    pub(crate) fn frame(&self, render: impl FnOnce(&mut Frame)) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        let cells = inner.term.draw(render)?;
        inner.background = cells.clone();
        inner.last = cells;
        Ok(())
    }

    /// The size of the screen now.
    pub(crate) fn size(&self) -> Size {
        self.inner.borrow().term.size().unwrap_or(Size::new(80, 24))
    }

    /// Draws a question over the main screen, dimmed.
    fn overlay(&self, render: impl FnOnce(&mut Frame)) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        let background = inner.background.clone();
        let cells = inner.term.draw(|f| {
            let area = f.area();
            let buffer = f.buffer_mut();
            for y in area.top()..area.bottom() {
                for x in area.left()..area.right() {
                    if let Some(cell) = background.cell((x, y))
                        && background.area.contains((x, y).into())
                    {
                        let mut cell = cell.clone();
                        cell.set_fg(Color::DarkGray);
                        cell.modifier.remove(Modifier::BOLD | Modifier::REVERSED);
                        cell.set_bg(Color::Reset);
                        buffer[(x, y)] = cell;
                    }
                }
            }
            render(f);
        })?;
        inner.last = cells;
        Ok(())
    }

    /// The next key, paste or resize; None when the input ends (a script).
    pub(crate) fn next_event(&self) -> Result<Option<Event>> {
        let mut inner = self.inner.borrow_mut();
        loop {
            let inner = &mut *inner;
            match &mut inner.input {
                Input::Terminal => match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Release => continue,
                    event => return Ok(Some(event)),
                },
                #[cfg(debug_assertions)]
                Input::Script(script) => match script.next()? {
                    script::Step::End => return Ok(None),
                    script::Step::Event(event) => return Ok(Some(event)),
                    script::Step::Snap(name) => script.snap(&name, &inner.last)?,
                    script::Step::Resize(width, height) => {
                        if let Term::Test(t) = &mut inner.term {
                            t.backend_mut().resize(width, height);
                            t.resize(Rect::new(0, 0, width, height))?;
                        }
                        return Ok(Some(Event::Resize(width, height)));
                    }
                },
            }
        }
    }

    /// Asks `modal` over the main screen until it is answered.
    pub(crate) fn ask<M: Modal>(&self, modal: &mut M) -> Result<M::Out> {
        loop {
            self.overlay(|f| modal.draw(f))?;
            match self.next_event()? {
                None => bail!(Exit::failed("cancelled: the input ended")),
                Some(Event::Key(key)) => {
                    // Ctrl-C closes a question as Esc does.
                    let key = if key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
                    } else {
                        key
                    };
                    if let Flow::Done(out) = modal.key(key) {
                        return Ok(out);
                    }
                }
                Some(Event::Paste(mut text)) => {
                    modal.paste(&text);
                    // It may have been a passphrase.
                    zeroize::Zeroize::zeroize(&mut text);
                }
                Some(_) => {}
            }
        }
    }

    /// kw's stderr goes to the warnings, not over the screen.
    fn captures_stderr(&self) -> bool {
        self.inner.borrow().stderr.is_some()
    }

    /// Lines kw and the programs it ran wrote to stderr meanwhile.
    pub(crate) fn stderr(&self) -> Vec<String> {
        // Programs may still be writing; what arrives later shows next time.
        self.inner
            .borrow()
            .stderr
            .as_ref()
            .map(Capture::take)
            .unwrap_or_default()
    }

    /// Runs `f` on the plain terminal, for a program that may ask
    /// something there (ssh-copy-id asks for the server's password), then
    /// returns to the editor after Enter.
    pub(crate) fn suspend<T>(&self, title: &str, f: impl FnOnce() -> T) -> Result<T> {
        let mut inner = self.inner.borrow_mut();
        #[cfg(debug_assertions)]
        if matches!(inner.term, Term::Test(_)) {
            drop(inner);
            return Ok(f());
        }
        if let Some(capture) = &inner.stderr {
            capture.pause();
        }
        disable_raw_mode()?;
        execute!(
            io::stdout(),
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        )?;
        println!("kw: {title}");
        let out = f();
        print!("\nPress Enter to return to kw ");
        io::stdout().flush()?;
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
        enable_raw_mode()?;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableBracketedPaste,
            Clear(ClearType::All)
        )?;
        if let Some(capture) = &inner.stderr {
            capture.resume();
        }
        #[allow(irrefutable_let_patterns)]
        if let Term::Real(t) = &mut inner.term {
            t.clear()?;
        }
        Ok(out)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let inner = self.inner.get_mut();
        // The terminal first: what the capture still holds is printed on it.
        #[allow(irrefutable_let_patterns)]
        if let Term::Real(_) = inner.term {
            restore_terminal();
        }
        if let Some(capture) = inner.stderr.take() {
            capture.stop();
        }
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
}

// ---------------------------------------------------------------------------
// stderr: while the editor runs, kw's warnings and those of the programs it
// starts (fnox, git, gh) go to a pipe, not over the screen.

/// The terminal's stderr while kw's goes to the pipe (-1: not captured),
/// for the panic hook.
static SAVED_STDERR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

struct Capture {
    /// The terminal's stderr, put back when the editor pauses or ends.
    saved: OwnedFd,
    pipe: OwnedFd,
    lines: Arc<Mutex<Vec<String>>>,
    reader: Option<thread::JoinHandle<()>>,
}

impl Capture {
    fn start() -> Result<Self> {
        let mut fds: [RawFd; 2] = [0; 2];
        ensure!(
            unsafe { libc::pipe(fds.as_mut_ptr()) } == 0,
            "could not create a pipe for stderr"
        );
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [&read, &write] {
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let saved = unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 3) };
        ensure!(saved >= 0, "could not keep stderr");
        let saved = unsafe { OwnedFd::from_raw_fd(saved) };
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let reader = thread::spawn(move || {
            let mut file = std::fs::File::from(read);
            let mut pending = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match file.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pending.extend_from_slice(&chunk[..n]);
                        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = pending.drain(..=end).collect();
                            let text = String::from_utf8_lossy(&line).trim_end().to_owned();
                            if !text.is_empty() {
                                sink.lock().unwrap().push(text);
                            }
                        }
                    }
                }
            }
            let text = String::from_utf8_lossy(&pending).trim_end().to_owned();
            if !text.is_empty() {
                sink.lock().unwrap().push(text);
            }
        });
        let capture = Self {
            saved,
            pipe: write,
            lines,
            reader: Some(reader),
        };
        capture.resume();
        Ok(capture)
    }

    fn resume(&self) {
        let _ = io::stderr().flush();
        unsafe { libc::dup2(self.pipe.as_raw_fd(), 2) };
        SAVED_STDERR.store(self.saved.as_raw_fd(), std::sync::atomic::Ordering::SeqCst);
    }

    fn pause(&self) {
        let _ = io::stderr().flush();
        SAVED_STDERR.store(-1, std::sync::atomic::Ordering::SeqCst);
        unsafe { libc::dup2(self.saved.as_raw_fd(), 2) };
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.lines.lock().unwrap())
    }

    fn stop(mut self) {
        self.pause();
        // The reader ends once no copy of the pipe's write end is left
        // (programs still running may hold one: then it is left behind).
        let reader = self.reader.take();
        drop(self.pipe);
        if let Some(reader) = reader {
            // A moment for the reader to take what is still in the pipe.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
            while !reader.is_finished() && std::time::Instant::now() < deadline {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            if reader.is_finished() {
                let _ = reader.join();
            }
        }
        // What came last goes to the terminal, now that it is back.
        for line in std::mem::take(&mut *self.lines.lock().unwrap()) {
            eprintln!("{line}");
        }
    }
}

// ---------------------------------------------------------------------------
// Passphrases: asked in the editor, never on the terminal underneath.

/// The editor's prompter. It keeps a protected age identity it decrypted
/// only while one action runs (one prompt per action, as one per command),
/// then forgets it.
pub(crate) struct Asker {
    screen: Rc<Screen>,
    identity: RefCell<Option<(PathBuf, Zeroizing<String>)>>,
    /// An action runs: the identity may be kept until it ends.
    acting: std::cell::Cell<bool>,
}

impl Asker {
    fn new(screen: Rc<Screen>) -> Self {
        Self {
            screen,
            identity: RefCell::new(None),
            acting: std::cell::Cell::new(false),
        }
    }

    pub(crate) fn begin(&self) {
        self.acting.set(true);
    }

    pub(crate) fn end(&self) {
        self.acting.set(false);
        self.identity.borrow_mut().take();
    }
}

impl Prompter for Asker {
    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>> {
        let mut modal = modal::Passphrase::new(prompt.trim().trim_end_matches(':'), None);
        let answer = self.screen.ask(&mut modal)?;
        answer.ok_or_else(|| Exit::failed("cancelled; nothing was changed").into())
    }

    fn age_identity(&self, path: &Path) -> Result<Zeroizing<String>> {
        if let Some((cached, identity)) = &*self.identity.borrow()
            && cached == path
        {
            return Ok(identity.clone());
        }
        let mut error = None;
        for _ in 0..3 {
            let mut modal = modal::Passphrase::new(
                &format!(
                    "The vault opens with the age key {}. Its passphrase:",
                    widgets::tilde(path)
                ),
                error.take(),
            );
            let Some(passphrase) = self.screen.ask(&mut modal)? else {
                bail!(Exit::failed("cancelled; the vault stays closed"));
            };
            match crate::age_key::unlock(path, || Ok(passphrase)) {
                Ok(identity) => {
                    if self.acting.get() {
                        *self.identity.borrow_mut() = Some((path.to_owned(), identity.clone()));
                    }
                    return Ok(identity);
                }
                Err(e) if format!("{e:#}").contains(crate::age_key::WRONG_PASSPHRASE) => {
                    error = Some("That passphrase did not open the age key; try again.".into());
                }
                Err(e) => return Err(e),
            }
        }
        bail!(Exit::input(crate::age_key::WRONG_PASSPHRASE))
    }
}
