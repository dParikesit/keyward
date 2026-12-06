//! Scripts (debug builds only): the editor on a test screen, fed keys from
//! a file, writing snapshots of the screen. The tests drive it this way
//! (KEYWARD_TUI_SCRIPT, KEYWARD_TUI_DUMP, KEYWARD_TUI_SIZE).
use super::{Capture, Inner, Input, Screen, Term, session};
use crate::Paths;
use anyhow::{Context, Result, bail};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend, buffer::Buffer as Cells, layout::Rect};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
};

pub(super) enum Step {
    Event(Event),
    Snap(String),
    Resize(u16, u16),
    End,
}

pub(super) struct Script {
    lines: std::collections::VecDeque<String>,
    /// Characters of a `type` line still to send.
    typing: std::collections::VecDeque<char>,
    dumps: PathBuf,
}

impl Script {
    pub(super) fn next(&mut self) -> Result<Step> {
        if let Some(c) = self.typing.pop_front() {
            return Ok(Step::Event(Event::Key(KeyEvent::new(
                KeyCode::Char(c),
                KeyModifiers::NONE,
            ))));
        }
        let Some(line) = self.lines.pop_front() else {
            return Ok(Step::End);
        };
        let line = line.trim_end_matches(['\r', '\n']);
        let (command, arg) = line.split_once(' ').unwrap_or((line, ""));
        Ok(match command {
            "" | "#" => return self.next(),
            "key" => Step::Event(Event::Key(parse_key(arg)?)),
            "type" => {
                self.typing.extend(arg.chars());
                return self.next();
            }
            // \n in a pasted text is a line break.
            "paste" => Step::Event(Event::Paste(arg.replace("\\n", "\n"))),
            "snap" => Step::Snap(arg.to_owned()),
            // Another kw changing the vault meanwhile: `run host edit …`.
            "run" => {
                let status = std::process::Command::new(std::env::current_exe()?)
                    .args(arg.split_whitespace())
                    .env_remove("KEYWARD_TUI_SCRIPT")
                    .stdin(std::process::Stdio::null())
                    .status()?;
                anyhow::ensure!(status.success(), "script: kw {arg} failed ({status})");
                return self.next();
            }
            "resize" => {
                let (w, h) = arg.split_once(' ').context("resize W H")?;
                Step::Resize(w.parse()?, h.parse()?)
            }
            _ if command.starts_with('#') => return self.next(),
            other => bail!("unknown script command {other:?}"),
        })
    }

    pub(super) fn snap(&self, name: &str, cells: &Cells) -> Result<()> {
        let text = super::widgets::screen_text(cells);
        std::fs::write(self.dumps.join(format!("{name}.txt")), text)
            .with_context(|| format!("write snapshot {name}"))
    }
}

fn parse_key(spec: &str) -> Result<KeyEvent> {
    let mut modifiers = KeyModifiers::NONE;
    let mut name = spec;
    loop {
        if let Some(rest) = name.strip_prefix("ctrl-") {
            modifiers |= KeyModifiers::CONTROL;
            name = rest;
        } else if let Some(rest) = name.strip_prefix("alt-") {
            modifiers |= KeyModifiers::ALT;
            name = rest;
        } else if let Some(rest) = name.strip_prefix("shift-") {
            modifiers |= KeyModifiers::SHIFT;
            name = rest;
        } else {
            break;
        }
    }
    let code = match name.to_ascii_lowercase().as_str() {
        "enter" => KeyCode::Enter,
        "esc" => KeyCode::Esc,
        "tab" => KeyCode::Tab,
        "backtab" => KeyCode::BackTab,
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "pageup" => KeyCode::PageUp,
        "pagedown" => KeyCode::PageDown,
        "backspace" => KeyCode::Backspace,
        "delete" => KeyCode::Delete,
        "space" => KeyCode::Char(' '),
        f if f.starts_with('f') && f.len() > 1 && f[1..].parse::<u8>().is_ok() => {
            KeyCode::F(f[1..].parse()?)
        }
        _ if name.chars().count() == 1 => KeyCode::Char(name.chars().next().unwrap()),
        _ => bail!("unknown key {spec:?}"),
    };
    Ok(KeyEvent::new(code, modifiers))
}

pub(super) fn scripted(p: &Paths, script: &Path) -> Result<()> {
    let text = std::fs::read_to_string(script).context("read the editor script")?;
    let (width, height) = match std::env::var("KEYWARD_TUI_SIZE") {
        Ok(size) => {
            let (w, h) = size.split_once('x').context("KEYWARD_TUI_SIZE is WxH")?;
            (w.parse()?, h.parse()?)
        }
        Err(_) => (120, 34),
    };
    let dumps = std::env::var_os("KEYWARD_TUI_DUMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&dumps)?;
    let term = Terminal::new(TestBackend::new(width, height))?;
    let screen = Rc::new(Screen {
        inner: RefCell::new(Inner {
            term: Term::Test(term),
            input: Input::Script(Script {
                lines: text.lines().map(str::to_owned).collect(),
                typing: Default::default(),
                dumps,
            }),
            background: Cells::empty(Rect::default()),
            last: Cells::empty(Rect::default()),
            stderr: Capture::start().ok(),
        }),
    });
    session(p, screen)
}
