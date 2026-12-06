//! The editor's main screen: the top bar, the tabs with a list and details,
//! warnings, messages and the key bar; and what every key does.
use super::{
    Asker, Screen,
    data::Data,
    input::Buffer,
    modal::{Choose, Confirm, Info},
    theme, widgets,
};
use crate::{Paths, agent, ui::Choice, vault};
use anyhow::Result;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::Style,
    symbols::border,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};
use std::{collections::BTreeSet, rc::Rc};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Hosts,
    Keys,
    Gpg,
    Git,
    Vault,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Hosts, Tab::Keys, Tab::Gpg, Tab::Git, Tab::Vault];

    pub fn name(self) -> &'static str {
        match self {
            Tab::Hosts => "Hosts",
            Tab::Keys => "Keys",
            Tab::Gpg => "GPG",
            Tab::Git => "Git",
            Tab::Vault => "Vault",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    List,
    Details,
}

/// A list's place: its selection and filter.
#[derive(Default)]
pub struct Place {
    pub selected: usize,
    pub offset: usize,
    pub filter: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Good,
    Error,
}

pub struct Message {
    pub level: Level,
    pub text: String,
}

/// An action that can be undone: the vault before it (ciphertext), and the
/// digest of the vault it left.
pub struct Undo {
    pub what: String,
    pub before: Vec<u8>,
    pub after: [u8; 32],
    /// The keys the action made (fingerprints): undoing it deletes them.
    pub created: Vec<String>,
    /// Those keys as the undo question names them.
    pub lost: Vec<String>,
}

/// Reordering in progress: the configuration with the entry moved, not
/// saved yet.
pub struct Moving {
    pub config: String,
    /// The moved entry's index in `config`.
    pub index: usize,
    pub name: String,
    /// Why the last step did not move it.
    pub note: Option<&'static str>,
}

pub struct App {
    pub p: Paths,
    pub data: Option<Data>,
    pub tab: Tab,
    pub focus: Focus,
    /// Hosts, Keys and GPG lists.
    pub places: [Place; 3],
    pub detail_scroll: u16,
    /// The subkey selected in the GPG details.
    pub subkey: usize,
    /// The filter being typed.
    pub filter: Option<Buffer>,
    pub messages: Vec<Message>,
    pub warnings: Vec<String>,
    pub warnings_open: bool,
    pub undo: Vec<Undo>,
    /// Entries selected for a selected export, by name (see
    /// `Data::entry_name`), so that the selection follows them.
    pub export: BTreeSet<(String, String)>,
    /// The Vault tab contacted the remote in this session.
    pub remote_checked: bool,
    pub moving: Option<Moving>,
    /// `kw git status`, read when the Git tab opens.
    pub git: Option<Result<Vec<String>, String>>,
    pub git_managed: bool,
    /// What is running, shown while it runs.
    pub busy: Option<String>,
    /// The data was read during the running action (no second read).
    pub fresh: bool,
    pub quit: bool,
    pub asker: Rc<Asker>,
    /// The last screen width (one pane below 80 columns).
    pub width: u16,
}

impl App {
    pub fn new(p: Paths, asker: Rc<Asker>) -> Self {
        Self {
            p,
            data: None,
            tab: Tab::Hosts,
            focus: Focus::List,
            places: Default::default(),
            detail_scroll: 0,
            subkey: 0,
            filter: None,
            messages: Vec::new(),
            warnings: Vec::new(),
            warnings_open: false,
            undo: Vec::new(),
            export: BTreeSet::new(),
            remote_checked: false,
            moving: None,
            git: None,
            git_managed: false,
            busy: None,
            fresh: false,
            quit: false,
            asker,
            width: 120,
        }
    }

    /// Reads the vault, then offers to unlock a locked agent.
    pub fn start(&mut self, screen: &Screen) {
        self.width = screen.size().width;
        self.act(screen, "Opening the vault", false, |_, _| Ok(()));
        if self.data.is_none() {
            // Without the vault there is nothing to show: say why and stop.
            if let Some(Message { text, .. }) = self.messages.last() {
                let mut info = Info::new(
                    "The vault could not be opened",
                    widgets::wrapped(text, 70, theme::bad()),
                )
                .style(theme::bad());
                let _ = screen.ask(&mut info);
            }
            self.quit = true;
            return;
        }
        self.offer_unlock(screen, None);
    }

    // -----------------------------------------------------------------------
    // Actions

    /// Runs `f` as one action: a protected age key is asked for once, the
    /// view is read again afterwards, what kw wrote to stderr becomes
    /// warnings, and an error becomes the message. With `undoable`, the
    /// vault before it is kept for `u`.
    pub fn act(
        &mut self,
        screen: &Screen,
        what: &str,
        undoable: bool,
        f: impl FnOnce(&mut Self, &Screen) -> Result<()>,
    ) -> bool {
        self.busy = Some(format!("{what}…"));
        let _ = screen.frame(|frame| self.draw(frame));
        self.asker.begin();
        vault::record_saves();
        let said = self.messages.len();
        self.fresh = false;
        // The keys before, to tell which ones undoing it would delete.
        let keys_before = self.data.as_ref().map(Data::fingerprints);
        let result = f(self, screen);
        let saves = vault::take_saves();
        if !self.fresh {
            let online = self.data.as_ref().is_some_and(|d| d.online) && self.tab == Tab::Vault;
            self.reload(online);
        }
        if !saves.is_empty() {
            if undoable {
                let before = saves.first().map(|s| s.before.clone()).unwrap_or_default();
                let after = saves.last().map(|s| s.after).unwrap_or_default();
                let (created, lost) = match (&keys_before, &self.data) {
                    (Some(old), Some(data)) if self.fresh => data.new_keys(old),
                    // Not known: the undo question says so, and asks no.
                    _ => (
                        Vec::new(),
                        vec!["any key it made (the vault could not be read again to tell)".into()],
                    ),
                };
                self.undo.push(Undo {
                    what: what.to_owned(),
                    before,
                    after,
                    created,
                    lost,
                });
            } else {
                // Earlier undo steps would put back what this changed.
                self.undo.clear();
            }
        }
        self.asker.end();
        vault::forget();
        self.busy = None;
        self.collect(screen);
        let ok = match result {
            Ok(()) => true,
            Err(e) => {
                self.error(&e);
                false
            }
        };
        // What the action said is one message, as a command's output is.
        if self.messages.len() > said + 1 {
            let parts: Vec<Message> = self.messages.drain(said..).collect();
            let level = if parts.iter().any(|m| m.level == Level::Error) {
                Level::Error
            } else if parts.iter().any(|m| m.level == Level::Good) {
                Level::Good
            } else {
                Level::Info
            };
            let text = parts
                .into_iter()
                .map(|m| m.text)
                .collect::<Vec<_>>()
                .join("\n");
            self.messages.push(Message { level, text });
        }
        // What comes next (a panel, a question) shows over the new state.
        let _ = screen.frame(|frame| self.draw(frame));
        ok
    }

    /// Reads the vault again (inside an action).
    pub fn reload(&mut self, online: bool) {
        match Data::load(&self.p, online) {
            Ok(data) => {
                // Entries removed or renamed leave the export selection.
                self.export
                    .retain(|(kind, name)| data.names.iter().any(|(k, n)| k == kind && n == name));
                self.data = Some(data);
                self.fresh = true;
                self.clamp();
            }
            Err(e) => self.error(&e),
        }
    }

    /// Takes what kw wrote to stderr as warnings.
    pub fn collect(&mut self, screen: &Screen) {
        let lines = screen.stderr();
        if lines.is_empty() {
            return;
        }
        for line in lines {
            // Progress notes of the commands are not warnings.
            if line.starts_with("Generating an RSA key") {
                continue;
            }
            let line = line
                .strip_prefix("warning: ")
                .or_else(|| line.strip_prefix("Warning: "))
                .unwrap_or(&line)
                .to_owned();
            if !self.warnings.contains(&line) {
                self.warnings.push(line);
            }
        }
    }

    pub fn say(&mut self, level: Level, text: impl Into<String>) {
        let text = text.into();
        let text = text.trim_end().to_owned();
        if !text.is_empty() {
            self.messages.push(Message { level, text });
        }
    }

    /// The last message, as lines for a panel.
    pub fn last_message_lines(&self) -> Vec<Line<'static>> {
        let Some(message) = self.messages.last() else {
            return Vec::new();
        };
        let mut lines: Vec<Line<'static>> = message
            .text
            .lines()
            .map(|l| Line::styled(l.to_owned(), level_style(message.level)))
            .collect();
        lines.push(Line::raw(""));
        lines
    }

    pub fn error(&mut self, e: &anyhow::Error) {
        let text = format!("{e:#}");
        if text.starts_with("cancelled") {
            self.say(Level::Info, capitalize(&text));
        } else if let Some(hint) = key_hint(&text) {
            // The commands' advice, and the editor's key for it.
            self.say(Level::Error, format!("error: {text}\n→ {hint}"));
        } else {
            self.say(Level::Error, format!("error: {text}"));
        }
    }

    /// What the agent did with a change, as the commands say it (with the
    /// editor's key for unlocking).
    pub fn agent_said(&mut self, refreshed: &agent::Refreshed, subject: Option<&str>) {
        match refreshed {
            agent::Refreshed::Failed(reason) => self.warnings.push(format!(
                "the agent did not take the change ({reason}); U unlocks it again to load it"
            )),
            agent::Refreshed::Locked => self.say(
                Level::Info,
                "Agent is locked: the change applies when you unlock it (U)",
            ),
            agent::Refreshed::NotRunning if subject.is_some() => self.say(
                Level::Info,
                "Agent is not running: U starts and unlocks it, so ssh can use the key",
            ),
            _ => {
                if let Some(line) = crate::cli::pubkey::agent_line(refreshed, subject) {
                    self.say(Level::Good, line);
                }
            }
        }
    }

    /// Asks to confirm; false when declined.
    pub fn confirm(&self, screen: &Screen, modal: Confirm) -> Result<bool> {
        let mut modal = modal;
        screen.ask(&mut modal)
    }

    // -----------------------------------------------------------------------
    // The agent

    /// Offers to start and unlock the agent when it is not unlocked (at
    /// startup, and before steps that need it). `why` says what for.
    pub fn offer_unlock(&mut self, screen: &Screen, why: Option<&str>) -> bool {
        let Some(data) = &self.data else {
            return false;
        };
        if data.agent.running && !data.agent.locked {
            return true;
        }
        let has_keys = !data.keys.is_empty() || !data.gpg.is_empty();
        if why.is_none() && !has_keys {
            return false;
        }
        let (title, mut text) = if data.agent.running {
            (
                "The agent is locked",
                "ssh, git and kw cannot use the vault's keys until it is unlocked.".to_owned(),
            )
        } else {
            (
                "The agent is not running",
                "ssh, git and kw cannot use the vault's keys until it is started and unlocked."
                    .to_owned(),
            )
        };
        if let Some(why) = why {
            text = why.to_owned();
        }
        let question = if data.agent.running {
            "Unlock it now?"
        } else {
            "Start and unlock it now?"
        };
        let modal = Confirm::new(
            title,
            vec![
                Line::raw(text),
                Line::raw(""),
                Line::styled(question, theme::bold()),
            ],
        )
        .labels("unlock", "not now");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return false;
        }
        self.unlock(screen)
    }

    /// Starts the agent if needed and unlocks it (U).
    pub fn unlock(&mut self, screen: &Screen) -> bool {
        self.act(screen, "Unlocking the agent", false, |app, _| {
            let p = app.p.clone();
            if !agent::status(&p)?.running {
                agent::start(&p, agent::CLI_PREFIX, None)?;
            }
            let reply = agent::unlock(&p)?;
            app.say(Level::Good, format!("✓ {reply}"));
            Ok(())
        })
    }

    pub fn lock(&mut self, screen: &Screen) {
        self.act(screen, "Locking the agent", false, |app, _| {
            match agent::lock(&app.p)? {
                Some(reply) => app.say(Level::Good, format!("✓ {reply}")),
                None => app.say(Level::Info, "The agent is not running."),
            }
            Ok(())
        });
    }

    // -----------------------------------------------------------------------
    // Undo

    pub fn undo(&mut self, screen: &Screen) {
        let Some(last) = self.undo.last() else {
            self.say(Level::Info, "Nothing to undo.");
            return;
        };
        let mut lines = vec![
            Line::from(vec![
                Span::raw("Undo "),
                Span::styled(last.what.clone(), theme::bold()),
                Span::raw("?"),
            ]),
            Line::styled(
                "The hosts and keys go back to what they were before it, as a new revision.",
                theme::dim(),
            ),
        ];
        // Keys it made go too: say which, and make no the answer to Enter.
        let modal = if last.lost.is_empty() {
            Confirm::new("Undo", lines)
        } else {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "This deletes from the vault, for good:",
                theme::bad(),
            ));
            for name in &last.lost {
                lines.push(Line::styled(format!("  {name}"), theme::bad()));
            }
            lines.push(Line::styled(
                "Copies given out (GitHub, servers, the clipboard) stay where they are.",
                theme::dim(),
            ));
            Confirm::new("Undo", lines).danger()
        };
        if !self
            .confirm(screen, modal.labels("undo", "cancel"))
            .unwrap_or(false)
        {
            return;
        }
        let undo = self.undo.pop().expect("an undo step");
        // `act` drops undo steps after a change it does not record; the
        // earlier steps still apply to the vault this one puts back.
        let mut earlier = std::mem::take(&mut self.undo);
        let what = undo.what.clone();
        let mut outdated = false;
        let ok = self.act(screen, "Undoing", false, |app, _| {
            let refreshed = match vault::restore(&app.p, &undo.before, undo.after) {
                Ok(refreshed) => refreshed,
                // Changed since (a pull, an import, another kw): no step
                // applies any more.
                Err(e) if crate::error::code(&e) == crate::error::Code::Conflict => {
                    outdated = true;
                    return Err(e.context("undo is no longer possible; its steps are dropped"));
                }
                Err(e) => return Err(e),
            };
            app.say(Level::Good, format!("✓ Undid {what}"));
            app.agent_said(&refreshed, None);
            Ok(())
        });
        if ok {
            // The vault now has the entries the step before expects, as a
            // new revision.
            if let Some(next) = earlier.last_mut()
                && let Ok(digest) = vault::working_digest(&self.p)
            {
                next.after = digest;
            }
        } else if outdated {
            earlier.clear();
        } else {
            earlier.push(undo);
        }
        self.undo = earlier;
    }

    /// Keys were given out (to GitHub, to a server): undo no longer goes
    /// back past the step that made them, which would delete them.
    pub fn published(&mut self, fingerprints: &[String]) {
        if let Some(step) = self
            .undo
            .iter()
            .rposition(|u| u.created.iter().any(|f| fingerprints.contains(f)))
        {
            self.undo.drain(..=step);
        }
    }

    // -----------------------------------------------------------------------
    // Lists

    pub fn place(&mut self) -> Option<&mut Place> {
        match self.tab {
            Tab::Hosts => Some(&mut self.places[0]),
            Tab::Keys => Some(&mut self.places[1]),
            Tab::Gpg => Some(&mut self.places[2]),
            _ => None,
        }
    }

    pub fn place_ref(&self) -> Option<&Place> {
        match self.tab {
            Tab::Hosts => Some(&self.places[0]),
            Tab::Keys => Some(&self.places[1]),
            Tab::Gpg => Some(&self.places[2]),
            _ => None,
        }
    }

    /// The rows the current list shows (indexes into its data), filtered.
    pub fn rows(&self) -> Vec<usize> {
        let Some(data) = &self.data else {
            return Vec::new();
        };
        let filter = self
            .place_ref()
            .map(|p| p.filter.to_lowercase())
            .unwrap_or_default();
        let matches = |text: &str| filter.is_empty() || text.to_lowercase().contains(&filter);
        match self.tab {
            Tab::Hosts => (0..data.entries.len())
                .filter(|&i| {
                    let e = &data.entries[i];
                    let target = e
                        .view
                        .host
                        .as_ref()
                        .map(|h| h.destination())
                        .unwrap_or_default();
                    matches(&format!("{} {} {}", e.name(), target, e.keys.join(" ")))
                })
                .collect(),
            Tab::Keys => (0..data.keys.len())
                .filter(|&i| {
                    let k = &data.keys[i].info;
                    matches(&format!(
                        "{} {} {} {}",
                        k.label,
                        k.fingerprint,
                        k.hosts.join(" "),
                        k.type_text()
                    ))
                })
                .collect(),
            Tab::Gpg => (0..data.gpg.len())
                .filter(|&i| {
                    let k = &data.gpg[i].info;
                    matches(&format!(
                        "{} {} {}",
                        k.label,
                        k.fingerprint,
                        k.user_ids.join(" ")
                    ))
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The data index of the selected row.
    pub fn current(&self) -> Option<usize> {
        let rows = self.rows();
        let place = self.place_ref()?;
        rows.get(place.selected).copied()
    }

    /// Keeps selections inside their lists.
    pub fn clamp(&mut self) {
        let tab = self.tab;
        for (i, t) in [Tab::Hosts, Tab::Keys, Tab::Gpg].into_iter().enumerate() {
            self.tab = t;
            let n = self.rows().len();
            let place = &mut self.places[i];
            place.selected = place.selected.min(n.saturating_sub(1));
        }
        self.tab = tab;
    }

    /// Selects the row of data index `index` in the current list.
    pub fn select(&mut self, index: usize) {
        if let Some(row) = self.rows().iter().position(|&i| i == index)
            && let Some(place) = self.place()
        {
            place.selected = row;
        }
    }

    fn step(&mut self, delta: isize) {
        let n = self.rows().len();
        if let Some(place) = self.place() {
            if n == 0 {
                place.selected = 0;
                return;
            }
            let next = (place.selected as isize + delta).clamp(0, n as isize - 1);
            place.selected = next as usize;
        }
        self.detail_scroll = 0;
        self.subkey = 0;
    }

    fn switch(&mut self, tab: Tab, screen: &Screen) {
        if self.tab == tab {
            return;
        }
        self.tab = tab;
        self.focus = Focus::List;
        self.detail_scroll = 0;
        self.filter = None;
        match tab {
            Tab::Git if self.git.is_none() => self.read_git(screen),
            // Once a session; then f or F5 (with a protected age key each
            // check asks its passphrase).
            Tab::Vault if !self.remote_checked => self.fetch(screen),
            _ => {}
        }
    }

    /// One pane below 80 columns.
    pub fn single(&self) -> bool {
        self.width < 80
    }

    // -----------------------------------------------------------------------
    // Events

    pub fn event(&mut self, event: Event, screen: &Screen) {
        match event {
            Event::Key(key) => self.key(key, screen),
            Event::Resize(width, _) => self.width = width,
            Event::Paste(text) => {
                if let Some(filter) = &mut self.filter {
                    filter.paste(&text, false);
                    let filter = filter.text.clone();
                    if let Some(place) = self.place() {
                        place.filter = filter;
                        place.selected = 0;
                    }
                }
            }
            _ => {}
        }
        self.collect(screen);
    }

    fn key(&mut self, key: KeyEvent, screen: &Screen) {
        self.width = screen.size().width;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        // The filter takes the keys while it is typed.
        if let Some(filter) = &mut self.filter {
            match key.code {
                KeyCode::Esc => {
                    self.filter = None;
                    if let Some(place) = self.place() {
                        place.filter.clear();
                        place.selected = 0;
                    }
                }
                KeyCode::Enter | KeyCode::Down | KeyCode::Up => {
                    self.filter = None;
                    if key.code != KeyCode::Enter {
                        self.step(if key.code == KeyCode::Down { 1 } else { -1 });
                    }
                }
                _ => {
                    filter.key(key, false);
                    let text = filter.text.clone();
                    if let Some(place) = self.place() {
                        place.filter = text;
                        place.selected = 0;
                    }
                }
            }
            return;
        }
        if self.moving.is_some() {
            self.moving_key(key, screen);
            return;
        }
        // Keys of the tab first.
        let handled = match self.tab {
            Tab::Hosts => self.hosts_key(key, screen),
            Tab::Keys => self.keys_key(key, screen),
            Tab::Gpg => self.gpg_key(key, screen),
            Tab::Git => self.git_key(key, screen),
            Tab::Vault => self.vault_key(key, screen),
        };
        if handled {
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char(c @ '1'..='5') => {
                self.switch(Tab::ALL[c as usize - '1' as usize], screen)
            }
            KeyCode::Tab => self.switch(Tab::ALL[(self.tab.index() + 1) % 5], screen),
            KeyCode::BackTab => self.switch(Tab::ALL[(self.tab.index() + 4) % 5], screen),
            KeyCode::Char('?') => self.help(screen),
            KeyCode::Char('w') if !self.warnings.is_empty() => {
                self.warnings_open = !self.warnings_open
            }
            KeyCode::Char('W') => {
                self.warnings.clear();
                self.warnings_open = false;
            }
            KeyCode::Char('m') => self.show_messages(screen),
            KeyCode::Char('U') => {
                self.unlock(screen);
            }
            KeyCode::Char('L') => self.lock(screen),
            KeyCode::Char('u') => self.undo(screen),
            KeyCode::F(5) => {
                // One action (one passphrase): the Vault tab checks the
                // remote while it reads the vault.
                if self.tab == Tab::Vault {
                    self.fetch(screen);
                } else {
                    self.act(screen, "Reading the vault", false, |_, _| Ok(()));
                }
                if self.tab == Tab::Git {
                    self.read_git(screen);
                }
            }
            KeyCode::Char('r') if ctrl => {
                self.act(screen, "Reading the vault", false, |_, _| Ok(()));
            }
            KeyCode::Char('/') if self.place_ref().is_some() => {
                let current = self
                    .place_ref()
                    .map(|p| p.filter.clone())
                    .unwrap_or_default();
                self.filter = Some(Buffer::line(&current));
                self.focus = Focus::List;
            }
            KeyCode::Esc => {
                if self.focus == Focus::Details {
                    self.focus = Focus::List;
                } else if let Some(place) = self.place()
                    && !place.filter.is_empty()
                {
                    place.filter.clear();
                    place.selected = 0;
                }
            }
            KeyCode::Down if self.focus == Focus::List => self.step(1),
            KeyCode::Up if self.focus == Focus::List => self.step(-1),
            KeyCode::PageDown if self.focus == Focus::List => self.step(10),
            KeyCode::PageUp if self.focus == Focus::List => self.step(-10),
            KeyCode::Home if self.focus == Focus::List => self.step(-(isize::MAX / 2)),
            KeyCode::End if self.focus == Focus::List => self.step(isize::MAX / 2),
            KeyCode::Down => self.detail_scroll = self.detail_scroll.saturating_add(1),
            KeyCode::Up => self.detail_scroll = self.detail_scroll.saturating_sub(1),
            KeyCode::Right if self.place_ref().is_some() => self.focus = Focus::Details,
            KeyCode::Left => self.focus = Focus::List,
            _ => {}
        }
    }

    fn help(&mut self, screen: &Screen) {
        let mut lines = Vec::new();
        let section = |lines: &mut Vec<Line<'static>>, title: &str, keys: &[(&str, &str)]| {
            lines.push(Line::styled(title.to_owned(), theme::bold()));
            for (key, what) in keys {
                lines.push(Line::from(vec![
                    Span::styled(format!("  {key:<10}"), theme::keycap()),
                    Span::raw((*what).to_owned()),
                ]));
            }
            lines.push(Line::raw(""));
        };
        section(&mut lines, "Everywhere", GLOBAL_HELP);
        match self.tab {
            Tab::Hosts => section(&mut lines, "Hosts", super::hostsview::HELP),
            Tab::Keys => section(&mut lines, "Keys", super::keysview::HELP),
            Tab::Gpg => section(&mut lines, "GPG", super::keysview::GPG_HELP),
            Tab::Git => section(&mut lines, "Git", super::gitview::HELP),
            Tab::Vault => section(&mut lines, "Vault", super::vaultview::HELP),
        }
        lines.push(Line::styled(
            "Every change is saved to the encrypted vault at once, as the matching kw command \
             does, and an unlocked agent has it right away. u undoes the last change made here.",
            theme::dim(),
        ));
        let mut info = Info::new(&format!("Help · {}", self.tab.name()), lines);
        let _ = screen.ask(&mut info);
    }

    fn show_messages(&mut self, screen: &Screen) {
        if self.messages.is_empty() {
            return;
        }
        let mut lines = Vec::new();
        for message in self.messages.iter().rev().take(50) {
            for (i, line) in message.text.lines().enumerate() {
                let style = if i == 0 {
                    level_style(message.level)
                } else {
                    style_rest(message.level)
                };
                lines.push(Line::styled(line.to_owned(), style));
            }
            lines.push(Line::raw(""));
        }
        let mut info = Info::new("Messages (newest first)", lines).wide();
        let _ = screen.ask(&mut info);
    }

    // -----------------------------------------------------------------------
    // Drawing

    pub fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        self.width = area.width;
        if area.height < 3 || area.width < 10 {
            f.render_widget(Paragraph::new("kw: screen too small"), area);
            return;
        }
        let status = self.status_lines(area.width as usize);
        let max_status = (area.height as usize / 4).max(1);
        let status_height = status.len().clamp(1, max_status) as u16;
        let warnings = self.warning_lines(area.width.saturating_sub(4) as usize);
        let warning_height = if warnings.is_empty() {
            0
        } else if self.warnings_open {
            (warnings.len() as u16 + 2).min(area.height / 3).max(3)
        } else {
            1
        };
        let [top, main, warn_area, status_area, keys_area] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(warning_height),
            Constraint::Length(status_height),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_top(f, top);
        match self.tab {
            Tab::Hosts | Tab::Keys | Tab::Gpg => self.draw_panes(f, main),
            Tab::Git => self.draw_git(f, main),
            Tab::Vault => self.draw_vault(f, main),
        }
        self.draw_warnings(f, warn_area, warnings);
        self.draw_status(f, status_area, status, status_height as usize);
        let keys = self.keys_for_bar();
        f.render_widget(
            Paragraph::new(widgets::keybar_fit(&keys, keys_area.width as usize)),
            keys_area,
        );
    }

    fn draw_top(&self, f: &mut Frame, area: Rect) {
        let tabs = |compact: bool| {
            let mut left = vec![Span::styled(" keyward ", theme::bold().fg(theme::ACCENT))];
            for (i, tab) in Tab::ALL.iter().enumerate() {
                let text = if compact && *tab != self.tab {
                    format!(" {} ", i + 1)
                } else {
                    format!(" {} {} ", i + 1, tab.name())
                };
                let style = if *tab == self.tab {
                    theme::tab_active()
                } else {
                    theme::tab()
                };
                left.push(Span::styled(text, style));
            }
            left
        };
        // The widest that fits: full tabs and status, then shorter ones.
        let width = area.width as usize;
        let (left, right) = [(false, false), (true, false), (true, true)]
            .into_iter()
            .map(|(compact, narrow)| (tabs(compact), self.top_status(narrow)))
            .find(|(l, r)| Line::from(l.clone()).width() + Line::from(r.clone()).width() <= width)
            .unwrap_or_else(|| (tabs(true), self.top_status(true)));
        let used = Line::from(left.clone()).width() + Line::from(right.clone()).width();
        let gap = width.saturating_sub(used);
        let mut spans = left;
        spans.push(Span::raw(" ".repeat(gap)));
        spans.extend(right);
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    /// The agent, the vault's version and its sync state.
    fn top_status(&self, narrow: bool) -> Vec<Span<'static>> {
        let Some(data) = &self.data else {
            return vec![Span::styled("vault not open ", theme::bad())];
        };
        let mut spans = Vec::new();
        let (dot, text, style) = match (data.agent.running, data.agent.locked) {
            (true, false) => ("●", "unlocked", theme::good()),
            (true, true) => ("●", "locked", theme::warn()),
            (false, _) => ("○", "agent off", theme::bad()),
        };
        spans.push(Span::styled(format!("{dot} "), style));
        spans.push(Span::styled(
            if narrow {
                text.to_owned()
            } else {
                format!("agent {text}").replace("agent agent", "agent")
            },
            style,
        ));
        spans.push(Span::styled("  │  ", theme::dim()));
        spans.push(Span::styled(format!("v{}", data.revision), theme::bold()));
        let unpushed = data.unpushed();
        if unpushed > 0 {
            spans.push(Span::styled(
                if narrow {
                    format!(" ↑{unpushed}")
                } else {
                    format!(" ↑{unpushed} unpushed")
                },
                theme::warn(),
            ));
        }
        if let Some(remote) = data.sync.as_ref().and_then(|s| s.remote.as_ref()) {
            let name = crate::sync::remote_name(&remote.url);
            let name = match (name == "GitHub", narrow) {
                (true, true) => "GH".to_owned(),
                (true, false) => "GitHub".to_owned(),
                (false, true) => "remote".to_owned(),
                (false, false) => name.to_owned(),
            };
            let version = remote
                .revision
                .map(|r| format!(" v{r}"))
                .unwrap_or_default();
            let (text, style) = match remote.state {
                "synced" if unpushed == 0 => (format!("{name}{version} ✓"), theme::good()),
                "synced" => (format!("{name}{version}"), theme::plain()),
                "newer" => (format!("{name}{version} ↓ newer"), theme::accent()),
                "older" => (format!("{name}{version} rolled back"), theme::bad()),
                "unverified" => (format!("{name}{version} unverified"), theme::bad()),
                "empty" => (format!("{name} empty"), theme::warn()),
                _ if remote.error.is_some() => (format!("{name} unreachable"), theme::warn()),
                _ => (format!("{name}{version}"), theme::dim()),
            };
            spans.push(Span::styled("  ", theme::dim()));
            spans.push(Span::styled(text, style));
        } else if data.sync.is_some() && !narrow {
            spans.push(Span::styled("  local only", theme::dim()));
        }
        spans.push(Span::raw(" "));
        spans
    }

    fn draw_panes(&mut self, f: &mut Frame, area: Rect) {
        let single = self.single();
        let (list, details) = if single {
            match self.focus {
                Focus::List => (Some(area), None),
                Focus::Details => (None, Some(area)),
            }
        } else {
            let list = if area.width >= 110 { 55 } else { 50 };
            let [list, details] = Layout::horizontal([
                Constraint::Percentage(list),
                Constraint::Percentage(100 - list),
            ])
            .areas(area);
            (Some(list), Some(details))
        };
        if let Some(list) = list {
            let focused = self.focus == Focus::List || single;
            match self.tab {
                Tab::Hosts => self.draw_hosts(f, list, focused),
                Tab::Keys => self.draw_keys(f, list, focused),
                _ => self.draw_gpg(f, list, focused),
            }
        }
        if let Some(details) = details {
            let focused = self.focus == Focus::Details;
            match self.tab {
                Tab::Hosts => self.draw_host_details(f, details, focused),
                Tab::Keys => self.draw_key_details(f, details, focused),
                _ => self.draw_gpg_details(f, details, focused),
            }
        }
    }

    fn warning_lines(&self, width: usize) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        for warning in &self.warnings {
            for (i, line) in widgets::wrap(warning, width.saturating_sub(2))
                .into_iter()
                .enumerate()
            {
                let mark = if i == 0 { "⚠ " } else { "  " };
                lines.push(Line::styled(format!("{mark}{line}"), theme::warn()));
            }
        }
        lines
    }

    fn draw_warnings(&self, f: &mut Frame, area: Rect, lines: Vec<Line<'static>>) {
        if area.height == 0 {
            return;
        }
        let n = self.warnings.len();
        if !self.warnings_open {
            let text = Line::from(vec![
                Span::styled(
                    format!(" ⚠ {n} warning{} ", if n == 1 { "" } else { "s" }),
                    theme::warn(),
                ),
                Span::styled("w", theme::keycap()),
                Span::styled(" show  ", theme::dim()),
                Span::styled("W", theme::keycap()),
                Span::styled(" clear", theme::dim()),
            ]);
            f.render_widget(Paragraph::new(text), area);
            return;
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(border::ROUNDED)
            .border_style(theme::warn())
            .title(Span::styled(format!(" Warnings ({n}) "), theme::warn()))
            .title_bottom(widgets::keybar(&[("w", "hide"), ("W", "clear")]));
        let inner = block.inner(area);
        f.render_widget(block, area);
        // The newest at the bottom stay in view.
        let skip = lines.len().saturating_sub(inner.height as usize);
        f.render_widget(
            Paragraph::new(lines.into_iter().skip(skip).collect::<Vec<_>>()),
            Rect::new(
                inner.x + 1,
                inner.y,
                inner.width.saturating_sub(1),
                inner.height,
            ),
        );
    }

    fn status_lines(&self, width: usize) -> Vec<Line<'static>> {
        if let Some(busy) = &self.busy {
            let line = Line::styled(format!(" ⏳ {busy}"), theme::accent());
            return widgets::wrap_line(&line, width, 3);
        }
        if let Some(filter) = &self.filter {
            let line = Line::from(vec![
                Span::styled(" / ", theme::keycap()),
                Span::raw(filter.text.clone()),
                Span::styled("▏", theme::accent()),
                Span::styled("   ⏎ keep  esc clear", theme::dim()),
            ]);
            return widgets::wrap_line(&line, width, 3);
        }
        if let Some(moving) = &self.moving {
            let rest = match moving.note {
                Some(note) => Span::styled(format!(": {note}"), theme::warn()),
                None => Span::styled(
                    ": J/K or ↑↓ move it, ⏎ saves the new order, esc puts it back",
                    theme::dim(),
                ),
            };
            let line = Line::from(vec![
                Span::styled(" Moving ", theme::warn()),
                Span::styled(moving.name.clone(), theme::bold()),
                rest,
            ]);
            return widgets::wrap_line(&line, width, 1);
        }
        let Some(message) = self.messages.last() else {
            let hint = match self.tab {
                Tab::Hosts => {
                    "Changes are saved to the encrypted vault at once; u undoes the last one."
                }
                Tab::Keys => {
                    "Private keys stay encrypted in the vault; the agent offers them to ssh."
                }
                Tab::Gpg => "kw signs for git with the ★ subkey; the primary key only certifies.",
                Tab::Git => {
                    "How git signs here and for all repositories, as kw git status shows it."
                }
                Tab::Vault => {
                    "The vault on this machine and on GitHub, as kw vault status shows it."
                }
            };
            // Only where it fits: the key bar and ? say the rest.
            if widgets::width(hint) < width {
                return vec![Line::styled(format!(" {hint}"), theme::dim())];
            }
            return vec![Line::raw("")];
        };
        let style = level_style(message.level);
        let mut lines = Vec::new();
        for (i, line) in widgets::wrap(&message.text, width.saturating_sub(2))
            .into_iter()
            .enumerate()
        {
            let style = if i == 0 {
                style
            } else {
                style_rest(message.level)
            };
            lines.push(Line::styled(format!(" {line}"), style));
        }
        lines
    }

    fn draw_status(&self, f: &mut Frame, area: Rect, lines: Vec<Line<'static>>, room: usize) {
        if lines.len() > room && room > 0 {
            let mut shown: Vec<Line> = lines.into_iter().take(room - 1).collect();
            shown.push(Line::from(vec![
                Span::styled(" … ", theme::dim()),
                Span::styled("m", theme::keycap()),
                Span::styled(" shows the whole message", theme::dim()),
            ]));
            f.render_widget(Paragraph::new(shown), area);
        } else {
            f.render_widget(Paragraph::new(lines), area);
        }
    }

    fn keys_for_bar(&self) -> Vec<(&'static str, &'static str)> {
        if self.data.is_none() {
            return vec![("q", "quit")];
        }
        if self.filter.is_some() {
            return vec![("⏎", "keep filter"), ("esc", "clear"), ("↑↓", "move")];
        }
        if self.moving.is_some() {
            return vec![("J/K", "move"), ("⏎", "save order"), ("esc", "cancel")];
        }
        let mut keys = match (self.tab, self.focus) {
            (Tab::Hosts, Focus::List) => super::hostsview::BAR.to_vec(),
            (Tab::Hosts, Focus::Details) => vec![("↑↓", "scroll"), ("←", "list")],
            (Tab::Keys, Focus::List) => super::keysview::BAR.to_vec(),
            (Tab::Keys, Focus::Details) => vec![("↑↓", "scroll"), ("c", "copy"), ("←", "list")],
            (Tab::Gpg, Focus::List) => super::keysview::GPG_BAR.to_vec(),
            (Tab::Gpg, Focus::Details) => super::keysview::GPG_DETAIL_BAR.to_vec(),
            (Tab::Git, _) => super::gitview::BAR.to_vec(),
            (Tab::Vault, _) => super::vaultview::BAR.to_vec(),
        };
        if !self.undo.is_empty() {
            keys.push(("u", "undo"));
        }
        if self.data.as_ref().is_some_and(|d| d.agent.locked) {
            keys.push(("U", "unlock"));
        }
        keys.extend([("?", "help"), ("q", "quit")]);
        keys
    }

    /// A pane: rounded, accent when focused, with a title.
    pub fn pane(
        &self,
        f: &mut Frame,
        area: Rect,
        title: Vec<Span<'static>>,
        focused: bool,
    ) -> Rect {
        let style = if focused {
            theme::focused()
        } else {
            theme::unfocused()
        };
        let mut spans = vec![Span::styled(" ", style)];
        spans.extend(title.into_iter().map(|s| {
            if focused {
                s
            } else {
                let style = s.style.fg(theme::DIM);
                Span::styled(s.content, style)
            }
        }));
        spans.push(Span::styled(" ", style));
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(border::ROUNDED)
            .border_style(style)
            .title(Line::from(spans));
        let inner = block.inner(area);
        f.render_widget(block, area);
        inner
    }

    /// A table in a pane: a header row and rows, the selected one
    /// highlighted and kept in view.
    #[allow(clippy::too_many_arguments)]
    pub fn table(
        &mut self,
        f: &mut Frame,
        area: Rect,
        header: Line<'static>,
        rows: Vec<Line<'static>>,
        focused: bool,
        empty: &str,
    ) {
        if area.height == 0 {
            return;
        }
        f.render_widget(
            Paragraph::new(header),
            Rect::new(area.x, area.y, area.width, 1),
        );
        let body = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(1),
        );
        if rows.is_empty() {
            let text = match self.place_ref() {
                Some(p) if !p.filter.is_empty() => format!("Nothing matches “{}”.", p.filter),
                _ => empty.to_owned(),
            };
            f.render_widget(
                Paragraph::new(widgets::wrapped(&text, body.width as usize, theme::dim())),
                body,
            );
            return;
        }
        let height = body.height as usize;
        let Some(place) = self.place() else { return };
        if place.selected < place.offset {
            place.offset = place.selected;
        }
        if height > 0 && place.selected >= place.offset + height {
            place.offset = place.selected + 1 - height;
        }
        place.offset = place.offset.min(rows.len().saturating_sub(height.max(1)));
        let (selected, offset) = (place.selected, place.offset);
        let mut lines = Vec::new();
        for (i, row) in rows.into_iter().enumerate().skip(offset).take(height) {
            if i == selected {
                let style = if focused {
                    theme::selected()
                } else {
                    theme::selected_unfocused()
                };
                let text: String = row.spans.iter().map(|s| s.content.as_ref()).collect();
                let pad = (body.width as usize).saturating_sub(widgets::width(&text));
                lines.push(Line::styled(format!("{text}{}", " ".repeat(pad)), style));
            } else {
                lines.push(row);
            }
        }
        f.render_widget(Paragraph::new(lines), body);
    }
}

const GLOBAL_HELP: &[(&str, &str)] = &[
    ("1-5 Tab", "switch tab (Hosts, Keys, GPG, Git, Vault)"),
    ("↑↓", "move in the list; PgUp/PgDn, Home/End"),
    ("→ / ←", "into the details pane and back"),
    ("/", "filter the list (esc clears)"),
    ("u", "undo the last change made here"),
    ("U / L", "unlock (starting it if needed) / lock the agent"),
    ("w / W", "show or hide / clear the warnings"),
    ("m", "every message, in full"),
    ("F5", "read the vault again (Vault tab: also GitHub)"),
    ("?", "this help"),
    ("q ^C", "quit"),
];

/// The editor's key for a command a message advises (in backticks, with
/// arguments perhaps, but no options the key could not take).
pub(crate) fn key_hint(text: &str) -> Option<&'static str> {
    const HINTS: &[(&str, &str)] = &[
        ("kw vault pull", "p pulls, in the Vault tab"),
        ("kw agent unlock", "U unlocks the agent"),
        ("kw agent start", "U starts and unlocks the agent"),
        ("kw host add", "n adds a host, in the Hosts tab"),
        ("kw key new", "n makes a key, in the Keys tab"),
        ("kw gpg new", "n makes a key, in the GPG tab"),
        ("kw git setup", "s sets up signing, in the Git tab"),
    ];
    // What is inside backticks: every second piece.
    text.split('`').skip(1).step_by(2).find_map(|quoted| {
        HINTS.iter().find_map(|(command, hint)| {
            let rest = quoted.strip_prefix(command)?;
            (rest.is_empty() || rest.starts_with(' ') && !rest.contains("--")).then_some(*hint)
        })
    })
}

pub fn level_style(level: Level) -> Style {
    match level {
        Level::Info => theme::plain(),
        Level::Good => theme::good(),
        Level::Error => theme::bad(),
    }
}

fn style_rest(level: Level) -> Style {
    match level {
        Level::Error => theme::bad(),
        _ => theme::plain(),
    }
}

pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// The width of the labels in a details pane.
pub const LABEL: usize = 12;

/// A labelled row of the details pane.
pub fn detail(label: &str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![Span::styled(format!("{label:<LABEL$}"), theme::dim())];
    spans.extend(value);
    Line::from(spans)
}

/// Details lines wrapped to `width`, continuations under the values.
pub fn wrap_details(lines: Vec<Line<'static>>, width: usize) -> Vec<Line<'static>> {
    lines
        .iter()
        .flat_map(|line| {
            let label = line
                .spans
                .first()
                .is_some_and(|s| s.content.len() == LABEL && s.style == theme::dim());
            // Other lines (source text, a fingerprint) go on below their
            // own indentation.
            let indent = if label {
                LABEL
            } else {
                let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
                (text.len() - text.trim_start().len() + 2).min(width / 2)
            };
            widgets::wrap_line(line, width, indent)
        })
        .collect()
}

/// Choices for a menu, as (label, detail).
pub fn choices(items: &[(&str, &str)]) -> Vec<Choice> {
    items.iter().map(|(v, d)| Choice::new(*v, *d)).collect()
}

/// Asks to choose one of `items`; None when cancelled.
pub fn choose(screen: &Screen, modal: Choose) -> Result<Option<usize>> {
    let mut modal = modal;
    screen.ask(&mut modal)
}

#[cfg(test)]
mod tests {
    use super::key_hint;

    #[test]
    fn a_command_named_in_a_message_gets_the_editors_key() {
        assert_eq!(
            key_hint("the remote is newer; run `kw vault pull` first"),
            Some("p pulls, in the Vault tab")
        );
        assert_eq!(
            key_hint("no host web; add it first with `kw host add web`"),
            Some("n adds a host, in the Hosts tab")
        );
        // Options the key cannot take, or no command: no hint.
        assert_eq!(key_hint("run `kw vault pull --age-key-file PATH`"), None);
        assert_eq!(key_hint("run kw vault pull"), None);
        assert_eq!(key_hint("see `kw vault pulled`"), None);
    }
}
