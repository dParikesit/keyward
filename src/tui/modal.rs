//! Questions over the main screen: a confirmation, a choice, a passphrase,
//! a line of text, a text editor, a panel of actions. Each runs until it is
//! answered (see `Screen::ask`); Esc always cancels.
use super::{input::Buffer, theme, widgets};
use crate::ui::Choice;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};
use zeroize::Zeroizing;

/// Whether a question is answered.
pub enum Flow<T> {
    Stay,
    Done(T),
}

pub trait Modal {
    type Out;
    fn draw(&mut self, f: &mut Frame);
    fn key(&mut self, key: KeyEvent) -> Flow<Self::Out>;
    fn paste(&mut self, _text: &str) {}
}

fn is_ctrl(key: KeyEvent, c: char) -> bool {
    key.code == KeyCode::Char(c) && key.modifiers.contains(KeyModifiers::CONTROL)
}

/// Ctrl-S or F2: save.
pub fn is_save(key: KeyEvent) -> bool {
    is_ctrl(key, 's') || key.code == KeyCode::F(2)
}

fn body_lines(body: &[Line<'static>], max: usize) -> Vec<Line<'static>> {
    // Wrap each line, keeping its styles; it goes on under its own
    // indentation, a `key = value` line under its value.
    let mut out = Vec::new();
    for line in body {
        if line.width() <= max {
            out.push(line.clone());
            continue;
        }
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        let lead = text.len() - text.trim_start().len();
        let indent = match text.find(" = ") {
            Some(i) if lead > 0 && i + 3 <= max / 2 => i + 3,
            _ => lead,
        };
        out.extend(widgets::wrap_line(line, max, indent.min(max / 2)));
    }
    out
}

/// The width a dialog's text wants: its longest line, at most 76.
fn want(body: &[Line<'static>], min: usize) -> usize {
    body.iter()
        .map(Line::width)
        .max()
        .unwrap_or(0)
        .clamp(min, 76)
}

/// The width the key hints of a dialog need on its bottom border.
fn keys_width(keys: &[(&str, &str)]) -> usize {
    widgets::keybar(keys).width() + 2
}

/// The width a dialog's title needs on its top border (at most 76).
fn title_width(title: &str) -> usize {
    (widgets::width(title) + 4).min(76)
}

// ---------------------------------------------------------------------------

/// Yes or no. Enter takes the default; y and n answer.
pub struct Confirm {
    pub title: String,
    pub body: Vec<Line<'static>>,
    pub yes: String,
    pub no: String,
    pub default: bool,
    /// Red: the step deletes or replaces something.
    pub danger: bool,
}

impl Confirm {
    pub fn new(title: &str, body: Vec<Line<'static>>) -> Self {
        Self {
            title: title.to_owned(),
            body,
            yes: "yes".into(),
            no: "no".into(),
            default: true,
            danger: false,
        }
    }

    /// A step that deletes or replaces data: red, and No unless y is typed.
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self.default = false;
        self
    }

    pub fn labels(mut self, yes: &str, no: &str) -> Self {
        self.yes = yes.into();
        self.no = no.into();
        self
    }

    pub fn default(mut self, default: bool) -> Self {
        self.default = default;
        self
    }
}

impl Modal for Confirm {
    type Out = bool;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let style = if self.danger {
            theme::bad()
        } else {
            theme::accent()
        };
        let enter = if self.default { &self.yes } else { &self.no };
        let enter = format!("{enter} (default)");
        let keys = [
            ("y", self.yes.as_str()),
            ("n", self.no.as_str()),
            ("⏎", &enter),
        ];
        let max = want(&self.body, 30)
            .max(keys_width(&keys))
            .max(title_width(&self.title));
        let (width, _) = widgets::dialog_size(area, max, 0);
        let lines = body_lines(&self.body, width as usize - 4);
        let (width, height) = widgets::dialog_size(area, max, lines.len() + 2);
        let rect = widgets::centered(area, width, height);
        let inner = widgets::dialog(f, rect, &self.title, style, &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let mut text = lines;
        text.push(Line::raw(""));
        let (yes, no) = if self.default {
            (theme::selected(), theme::dim())
        } else {
            (theme::dim(), theme::selected())
        };
        text.push(Line::from(vec![
            Span::styled(format!(" {} ", self.yes), yes),
            Span::raw("  "),
            Span::styled(format!(" {} ", self.no), no),
        ]));
        f.render_widget(Paragraph::new(text), inner);
    }

    fn key(&mut self, key: KeyEvent) -> Flow<bool> {
        match key.code {
            KeyCode::Char('y' | 'Y') => Flow::Done(true),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Flow::Done(false),
            KeyCode::Enter => Flow::Done(self.default),
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::Char('h' | 'l') => {
                self.default = !self.default;
                Flow::Stay
            }
            _ => Flow::Stay,
        }
    }
}

// ---------------------------------------------------------------------------

/// One of a list. ↑↓ and Enter, or the item's number.
pub struct Choose {
    pub title: String,
    pub body: Vec<Line<'static>>,
    pub items: Vec<Choice>,
    pub selected: usize,
    /// Items that cannot be chosen now (shown dim), with why.
    pub disabled: Vec<Option<String>>,
    pub style: Style,
}

impl Choose {
    pub fn new(title: &str, items: Vec<Choice>) -> Self {
        let disabled = vec![None; items.len()];
        Self {
            title: title.to_owned(),
            body: Vec::new(),
            items,
            selected: 0,
            disabled,
            style: theme::accent(),
        }
    }

    pub fn body(mut self, body: Vec<Line<'static>>) -> Self {
        self.body = body;
        self
    }

    pub fn selected(mut self, index: usize) -> Self {
        self.selected = index.min(self.items.len().saturating_sub(1));
        self
    }

    fn step(&mut self, down: bool) {
        let n = self.items.len();
        if n == 0 {
            return;
        }
        self.selected = if down {
            (self.selected + 1) % n
        } else {
            (self.selected + n - 1) % n
        };
    }
}

impl Modal for Choose {
    type Out = Option<usize>;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let label_width = self
            .items
            .iter()
            .map(|c| widgets::width(&c.value))
            .max()
            .unwrap_or(0);
        let item_width = self
            .items
            .iter()
            .map(|c| label_width + 6 + widgets::width(&c.detail))
            .max()
            .unwrap_or(0);
        let keys = [("↑↓", "move"), ("⏎", "choose"), ("esc", "cancel")];
        let max = want(&self.body, 30)
            .max(item_width.min(76))
            .max(keys_width(&keys))
            .max(title_width(&self.title));
        let (width, _) = widgets::dialog_size(area, max, 0);
        let body = body_lines(&self.body, width as usize - 4);
        let gap = usize::from(!body.is_empty());
        let (width, height) = widgets::dialog_size(area, max, body.len() + gap + self.items.len());
        let rect = widgets::centered(area, width, height);
        let inner = widgets::dialog(f, rect, &self.title, self.style, &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let mut lines = body;
        if gap > 0 {
            lines.push(Line::raw(""));
        }
        let room = (inner.height as usize).saturating_sub(lines.len()).max(1);
        let first = self.selected.saturating_sub(room - 1);
        for (i, item) in self.items.iter().enumerate().skip(first).take(room) {
            let number = if i < 9 {
                format!("{} ", i + 1)
            } else {
                "  ".into()
            };
            let selected = i == self.selected;
            let disabled = self.disabled.get(i).is_some_and(Option::is_some);
            let (label, detail) = if selected {
                (theme::selected(), theme::selected())
            } else if disabled {
                (theme::dim(), theme::dim())
            } else {
                (theme::bold(), theme::dim())
            };
            let label_text = widgets::cell(&item.value, label_width);
            let detail_text = match &self.disabled.get(i) {
                Some(Some(why)) => why.clone(),
                _ => item.detail.clone(),
            };
            let room = (inner.width as usize).saturating_sub(label_width + 6);
            lines.push(Line::from(vec![
                Span::styled(number, theme::dim()),
                Span::styled(format!(" {label_text} "), label),
                Span::styled(
                    format!(" {} ", widgets::fit(&detail_text, room)),
                    if selected { detail } else { theme::dim() },
                ),
            ]));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Option<usize>> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Flow::Done(None),
            KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
                self.step(false);
                Flow::Stay
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                self.step(true);
                Flow::Stay
            }
            KeyCode::Home => {
                self.selected = 0;
                Flow::Stay
            }
            KeyCode::End => {
                self.selected = self.items.len().saturating_sub(1);
                Flow::Stay
            }
            KeyCode::Enter if !self.items.is_empty() => {
                if self
                    .disabled
                    .get(self.selected)
                    .is_some_and(Option::is_some)
                {
                    Flow::Stay
                } else {
                    Flow::Done(Some(self.selected))
                }
            }
            KeyCode::Char(c @ '1'..='9') => {
                let i = c as usize - '1' as usize;
                if i < self.items.len() && self.disabled.get(i).is_none_or(Option::is_none) {
                    Flow::Done(Some(i))
                } else {
                    Flow::Stay
                }
            }
            _ => Flow::Stay,
        }
    }
}

// ---------------------------------------------------------------------------

/// A hidden answer: dots on the screen. Enter gives it (empty too), Esc
/// cancels.
pub struct Passphrase {
    prompt: String,
    error: Option<String>,
    buffer: Buffer,
}

impl Passphrase {
    pub fn new(prompt: &str, error: Option<String>) -> Self {
        Self {
            prompt: prompt.to_owned(),
            error,
            buffer: Buffer::secret(),
        }
    }
}

impl Modal for Passphrase {
    type Out = Option<Zeroizing<String>>;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let mut body = vec![Line::raw(self.prompt.clone())];
        if let Some(error) = &self.error {
            body.push(Line::styled(error.clone(), theme::bad()));
        }
        let max = want(&body, 44).max(title_width("Passphrase"));
        let (width, _) = widgets::dialog_size(area, max, 0);
        let lines = body_lines(&body, width as usize - 4);
        let (width, height) = widgets::dialog_size(area, max, lines.len() + 2);
        let rect = widgets::centered(area, width, height);
        let keys = [("⏎", "unlock"), ("esc", "cancel")];
        let inner = widgets::dialog(f, rect, "Passphrase", theme::warn(), &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let count = lines.len() as u16;
        f.render_widget(Paragraph::new(lines), inner);
        if inner.height > count + 1 {
            let field = Rect::new(inner.x, inner.y + count + 1, inner.width, 1);
            f.render_widget(
                Paragraph::new(Span::styled("› ", theme::warn())),
                Rect::new(field.x, field.y, 2, 1),
            );
            let input = Rect::new(field.x + 2, field.y, field.width.saturating_sub(2), 1);
            self.buffer.draw_line(f, input, theme::input(), true);
        }
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Self::Out> {
        match key.code {
            KeyCode::Esc => Flow::Done(None),
            KeyCode::Enter => {
                Flow::Done(Some(Zeroizing::new(std::mem::take(&mut self.buffer.text))))
            }
            _ => {
                self.buffer.key(key, false);
                Flow::Stay
            }
        }
    }

    fn paste(&mut self, text: &str) {
        if !self.buffer.paste(text, false) {
            self.error = Some(ONE_LINE.into());
        }
    }
}

/// Said when a paste has more than one line.
pub(crate) const ONE_LINE: &str = "Only one line can be pasted here.";

// ---------------------------------------------------------------------------

/// A line of text, checked when Enter is pressed.
pub struct Ask<'a> {
    title: String,
    body: Vec<Line<'static>>,
    pub buffer: Buffer,
    error: Option<String>,
    check: super::forms::Check<'a>,
}

impl<'a> Ask<'a> {
    pub fn new(title: &str, body: Vec<Line<'static>>, value: &str) -> Self {
        Self {
            title: title.to_owned(),
            body,
            buffer: Buffer::line(value),
            error: None,
            check: Box::new(|_| Ok(())),
        }
    }

    pub fn check(mut self, check: impl Fn(&str) -> anyhow::Result<()> + 'a) -> Self {
        self.check = Box::new(check);
        self
    }
}

impl Modal for Ask<'_> {
    type Out = Option<String>;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let mut body = self.body.clone();
        if let Some(error) = &self.error {
            body.push(Line::styled(error.clone(), theme::bad()));
        }
        let max = want(&body, 50).max(title_width(&self.title));
        let (width, _) = widgets::dialog_size(area, max, 0);
        let lines = body_lines(&body, width as usize - 4);
        let (width, height) = widgets::dialog_size(area, max, lines.len() + 2);
        let rect = widgets::centered(area, width, height);
        let keys = [("⏎", "ok"), ("esc", "cancel")];
        let inner = widgets::dialog(f, rect, &self.title, theme::accent(), &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let count = lines.len() as u16;
        f.render_widget(Paragraph::new(lines), inner);
        if inner.height > count + 1 {
            let y = inner.y + count + 1;
            f.render_widget(
                Paragraph::new(Span::styled("› ", theme::accent())),
                Rect::new(inner.x, y, 2, 1),
            );
            let input = Rect::new(inner.x + 2, y, inner.width.saturating_sub(2), 1);
            self.buffer.draw_line(f, input, theme::input(), true);
        }
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Option<String>> {
        match key.code {
            KeyCode::Esc => Flow::Done(None),
            KeyCode::Enter => match (self.check)(self.buffer.text.trim()) {
                Ok(()) => Flow::Done(Some(self.buffer.text.trim().to_owned())),
                Err(e) => {
                    self.error = Some(format!("{e:#}"));
                    Flow::Stay
                }
            },
            _ => {
                if self.buffer.key(key, false) {
                    self.error = None;
                }
                Flow::Stay
            }
        }
    }

    fn paste(&mut self, text: &str) {
        if self.buffer.paste(text, false) {
            self.error = None;
        } else {
            self.error = Some(ONE_LINE.into());
        }
    }
}

// ---------------------------------------------------------------------------

/// Text in an editor: Ctrl-S saves, Esc twice discards a change.
pub struct Editor {
    title: String,
    note: String,
    pub buffer: Buffer,
    original: String,
    pub error: Option<String>,
    leaving: bool,
}

impl Editor {
    pub fn new(title: &str, note: &str, text: &str) -> Self {
        Self {
            title: title.to_owned(),
            note: note.to_owned(),
            buffer: Buffer::new(text),
            original: text.to_owned(),
            error: None,
            leaving: false,
        }
    }
}

impl Modal for Editor {
    type Out = Option<String>;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        // Below the top bar, above the key bar, across the screen.
        let rect = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(2),
        );
        let keys = [("^S", "save"), ("esc", "cancel")];
        let inner = widgets::dialog(f, rect, &self.title, theme::accent(), &keys);
        let mut info = Vec::new();
        if let Some(error) = &self.error {
            info.extend(widgets::wrapped(
                &format!("✗ {error}"),
                inner.width as usize,
                theme::bad(),
            ));
        } else if self.leaving {
            info.push(Line::styled(
                "Unsaved changes: Esc again discards them.",
                theme::warn(),
            ));
        } else if !self.note.is_empty() {
            info.extend(widgets::wrapped(
                &self.note,
                inner.width as usize,
                theme::dim(),
            ));
        }
        let info_height = (info.len() as u16).min(inner.height / 2);
        let text = Rect::new(
            inner.x,
            inner.y,
            inner.width,
            inner
                .height
                .saturating_sub(info_height + u16::from(info_height > 0)),
        );
        self.buffer.draw_text(f, text);
        if info_height > 0 {
            f.render_widget(
                Paragraph::new(info),
                Rect::new(
                    inner.x,
                    inner.bottom() - info_height,
                    inner.width,
                    info_height,
                ),
            );
        }
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Option<String>> {
        if is_save(key) {
            return Flow::Done(Some(self.buffer.text.clone()));
        }
        if key.code == KeyCode::Esc {
            if self.buffer.text == self.original || self.leaving {
                return Flow::Done(None);
            }
            self.leaving = true;
            return Flow::Stay;
        }
        self.leaving = false;
        if self.buffer.key(key, true) {
            self.error = None;
        }
        Flow::Stay
    }

    fn paste(&mut self, text: &str) {
        self.buffer.paste(text, true);
    }
}

// ---------------------------------------------------------------------------

/// Text to read, scrollable.
pub struct Info {
    title: String,
    lines: Vec<Line<'static>>,
    scroll: usize,
    style: Style,
    keys: Vec<(String, String)>,
    /// Keys that close it with that key (actions offered on the text).
    actions: Vec<char>,
    wide: bool,
}

impl Info {
    pub fn new(title: &str, lines: Vec<Line<'static>>) -> Self {
        Self {
            title: title.to_owned(),
            lines,
            scroll: 0,
            style: theme::accent(),
            keys: vec![("esc".into(), "close".into())],
            actions: Vec::new(),
            wide: false,
        }
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    /// Uses most of the screen.
    pub fn wide(mut self) -> Self {
        self.wide = true;
        self
    }

    /// An action key shown in the key bar; pressing it closes the panel
    /// with that key.
    pub fn action(mut self, key: char, label: &str) -> Self {
        self.actions.push(key);
        self.keys
            .insert(self.keys.len() - 1, (key.to_string(), label.into()));
        self
    }
}

impl Modal for Info {
    /// The action key pressed, or None when closed.
    type Out = Option<char>;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let key_list: Vec<(&str, &str)> = self
            .keys
            .iter()
            .map(|(k, l)| (k.as_str(), l.as_str()))
            .collect();
        let (width, height) = if self.wide {
            (
                area.width.saturating_sub(4).max(20),
                area.height.saturating_sub(2).max(5),
            )
        } else {
            let max = want(&self.lines, 40)
                .max(keys_width(&key_list) + 10)
                .max(title_width(&self.title));
            let (width, _) = widgets::dialog_size(area, max, 0);
            let lines = body_lines(&self.lines, width as usize - 4);
            widgets::dialog_size(area, max, lines.len())
        };
        let rect = widgets::centered(area, width, height);
        let mut keys = key_list;
        let lines = body_lines(&self.lines, width.saturating_sub(4) as usize);
        let room = height.saturating_sub(2) as usize;
        if lines.len() > room {
            keys.insert(0, ("↑↓", "scroll"));
        }
        let inner = widgets::dialog(f, rect, &self.title, self.style, &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        self.scroll = self.scroll.min(lines.len().saturating_sub(room));
        let shown: Vec<Line> = lines.into_iter().skip(self.scroll).take(room).collect();
        f.render_widget(Paragraph::new(shown), inner);
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Option<char>> {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => Flow::Done(None),
            KeyCode::Char(c) if self.actions.contains(&c) => Flow::Done(Some(c)),
            KeyCode::Down | KeyCode::Char('j') => {
                self.scroll += 1;
                Flow::Stay
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.scroll = self.scroll.saturating_sub(1);
                Flow::Stay
            }
            KeyCode::PageDown | KeyCode::Char(' ') => {
                self.scroll += 10;
                Flow::Stay
            }
            KeyCode::PageUp => {
                self.scroll = self.scroll.saturating_sub(10);
                Flow::Stay
            }
            KeyCode::Home => {
                self.scroll = 0;
                Flow::Stay
            }
            KeyCode::End => {
                self.scroll = usize::MAX / 2;
                Flow::Stay
            }
            _ => Flow::Stay,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn done<T>(flow: Flow<T>) -> Option<T> {
        match flow {
            Flow::Done(out) => Some(out),
            Flow::Stay => None,
        }
    }

    #[test]
    fn a_dangerous_confirmation_defaults_to_no() {
        let mut modal = Confirm::new("Remove", vec![]).danger();
        assert_eq!(done(modal.key(key(KeyCode::Enter))), Some(false));
        assert_eq!(done(modal.key(key(KeyCode::Char('y')))), Some(true));
        assert_eq!(done(modal.key(key(KeyCode::Esc))), Some(false));
        let mut modal = Confirm::new("Push", vec![]);
        assert_eq!(done(modal.key(key(KeyCode::Enter))), Some(true));
        assert!(done(modal.key(key(KeyCode::Char('x')))).is_none());
    }

    #[test]
    fn a_choice_takes_arrows_numbers_and_skips_disabled_items() {
        let items = vec![
            Choice::new("a", ""),
            Choice::new("b", ""),
            Choice::new("c", ""),
        ];
        let mut modal = Choose::new("Pick", items);
        modal.disabled[1] = Some("not now".into());
        assert!(done(modal.key(key(KeyCode::Char('2')))).is_none());
        assert_eq!(done(modal.key(key(KeyCode::Char('3')))), Some(Some(2)));
        modal.key(key(KeyCode::Down));
        assert_eq!(done(modal.key(key(KeyCode::Enter))), None);
        modal.key(key(KeyCode::Down));
        assert_eq!(done(modal.key(key(KeyCode::Enter))), Some(Some(2)));
        assert_eq!(done(modal.key(key(KeyCode::Esc))), Some(None));
    }

    #[test]
    fn a_passphrase_is_hidden_and_may_be_empty() {
        let mut modal = Passphrase::new("Passphrase", None);
        for c in "s3cret".chars() {
            modal.key(key(KeyCode::Char(c)));
        }
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(60, 12)).unwrap();
        terminal.draw(|f| modal.draw(f)).unwrap();
        let screen = widgets::screen_text(terminal.backend().buffer());
        assert!(
            screen.contains("••••••") && !screen.contains("s3cret"),
            "{screen}"
        );
        assert_eq!(
            done(modal.key(key(KeyCode::Enter)))
                .flatten()
                .as_deref()
                .map(String::as_str),
            Some("s3cret")
        );
        let mut empty = Passphrase::new("Passphrase", None);
        assert_eq!(
            done(empty.key(key(KeyCode::Enter)))
                .flatten()
                .as_deref()
                .map(String::as_str),
            Some("")
        );
        assert!(
            done(Passphrase::new("x", None).key(key(KeyCode::Esc)))
                .flatten()
                .is_none()
        );
    }

    #[test]
    fn an_answer_is_checked_before_it_is_taken() {
        let mut ask = Ask::new("Label", vec![], "").check(|v| {
            anyhow::ensure!(!v.is_empty(), "a label is needed");
            Ok(())
        });
        assert!(done(ask.key(key(KeyCode::Enter))).is_none());
        assert_eq!(ask.error.as_deref(), Some("a label is needed"));
        ask.key(key(KeyCode::Char('x')));
        assert!(ask.error.is_none());
        assert_eq!(done(ask.key(key(KeyCode::Enter))), Some(Some("x".into())));
    }

    #[test]
    fn the_editor_saves_with_ctrl_s_and_discards_changes_on_a_second_esc() {
        let mut editor = Editor::new("Edit", "", "Host a\n");
        assert_eq!(done(editor.key(key(KeyCode::Esc))), Some(None));
        let mut editor = Editor::new("Edit", "", "Host a\n");
        editor.key(key(KeyCode::Char('#')));
        assert!(done(editor.key(key(KeyCode::Esc))).is_none());
        assert_eq!(done(editor.key(key(KeyCode::Esc))), Some(None));
        let mut editor = Editor::new("Edit", "", "Host a\n");
        editor.key(key(KeyCode::Char('#')));
        let save = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(done(editor.key(save)), Some(Some("#Host a\n".into())));
    }
}
