//! Editable text: a single line in a form, or a whole block in the raw
//! editor. Line endings (LF or CRLF) and non-ASCII text are kept as they
//! are; the screen shows control characters as �.
use super::theme;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};
use zeroize::Zeroize;

/// Text being edited, with a cursor (a byte offset on a char boundary).
pub struct Buffer {
    pub text: String,
    pub cursor: usize,
    top: usize,
    left: u16,
    column: Option<usize>,
    newline: &'static str,
    /// A passphrase: shown as dots, and wiped when dropped.
    secret: bool,
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if self.secret {
            self.text.zeroize();
        }
    }
}

pub(crate) fn line_ending(s: &str) -> &'static str {
    match s.find('\n') {
        Some(i) if i > 0 && s.as_bytes()[i - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

/// Text for the screen: control characters and bidirectional overrides as
/// �, tabs as four spaces. The source keeps them.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\t' => out.push_str("    "),
            c if c.is_control()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                out.push('�');
            }
            c => out.push(c),
        }
    }
    out
}

impl Buffer {
    pub fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            cursor: 0,
            top: 0,
            left: 0,
            column: None,
            newline: line_ending(text),
            secret: false,
        }
    }

    /// One line, with the cursor at its end.
    pub fn line(text: &str) -> Self {
        let mut buffer = Self::new(text);
        buffer.cursor = buffer.text.len();
        buffer
    }

    /// A passphrase field.
    pub fn secret() -> Self {
        let mut buffer = Self::new("");
        buffer.secret = true;
        // Room enough that typing never moves it (and leaves a copy).
        buffer.text = String::with_capacity(1024);
        buffer
    }

    fn insert(&mut self, s: &str) {
        if self.secret && self.text.len() + s.len() > self.text.capacity() {
            // Grown by hand, so that the old copy is wiped, not just freed.
            let mut grown = String::with_capacity((self.text.len() + s.len()) * 2);
            grown.push_str(&self.text);
            self.text.zeroize();
            self.text = grown;
        }
        self.text.insert_str(self.cursor, s);
        self.cursor += s.len();
        self.column = None;
        self.snap_newline();
    }

    /// Pastes `s`. One line takes no line break, but drops one at the end
    /// (as password managers paste it); false when it refused the text.
    pub fn paste(&mut self, s: &str, multiline: bool) -> bool {
        if multiline {
            let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
            self.insert(&normalized.replace('\n', self.newline));
            return true;
        }
        let s = s
            .strip_suffix("\r\n")
            .or_else(|| s.strip_suffix(['\n', '\r']))
            .unwrap_or(s);
        if s.contains(['\r', '\n']) {
            return false;
        }
        self.insert(s);
        true
    }

    fn line_at(&self, at: usize) -> (usize, usize) {
        let start = self.text[..at].rfind('\n').map_or(0, |i| i + 1);
        let lf = self.text[at..].find('\n').map(|i| at + i);
        let end = lf.map_or(self.text.len(), |i| {
            if i > start && self.text.as_bytes()[i - 1] == b'\r' {
                i - 1
            } else {
                i
            }
        });
        (start, end)
    }

    fn previous(&self) -> usize {
        let s = &self.text[..self.cursor];
        if s.ends_with("\r\n") {
            s.len() - 2
        } else {
            s.char_indices().next_back().map_or(0, |(i, _)| i)
        }
    }

    fn next(&self) -> usize {
        let s = &self.text[self.cursor..];
        self.cursor
            + if s.starts_with("\r\n") {
                2
            } else {
                s.chars().next().map_or(0, char::len_utf8)
            }
    }

    fn vertical(&mut self, down: bool) {
        let (start, end) = self.line_at(self.cursor);
        let col = *self
            .column
            .get_or_insert_with(|| self.text[start..self.cursor].chars().count());
        let other = if down {
            let Some(lf) = self.text[end..].find('\n') else {
                return;
            };
            end + lf + 1
        } else {
            if start == 0 {
                return;
            }
            start - 1
        };
        let (start, end) = self.line_at(other);
        self.cursor = self.text[start..end]
            .char_indices()
            .nth(col)
            .map_or(end, |(i, _)| start + i);
    }

    /// Applies an editing key; false if the key is not an editing key.
    pub fn key(&mut self, key: KeyEvent, multiline: bool) -> bool {
        if multiline {
            match key.code {
                KeyCode::Up => {
                    self.vertical(false);
                    return true;
                }
                KeyCode::Down => {
                    self.vertical(true);
                    return true;
                }
                KeyCode::PageUp | KeyCode::PageDown => {
                    for _ in 0..10 {
                        self.vertical(key.code == KeyCode::PageDown);
                    }
                    return true;
                }
                _ => {}
            }
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        self.column = None;
        match key.code {
            KeyCode::Left => self.cursor = self.previous(),
            KeyCode::Right => self.cursor = self.next(),
            KeyCode::Home => self.cursor = if ctrl { 0 } else { self.line_at(self.cursor).0 },
            KeyCode::End => {
                self.cursor = if ctrl {
                    self.text.len()
                } else {
                    self.line_at(self.cursor).1
                }
            }
            KeyCode::Char('a') if ctrl => self.cursor = self.line_at(self.cursor).0,
            KeyCode::Char('e') if ctrl => self.cursor = self.line_at(self.cursor).1,
            KeyCode::Char('u') if ctrl && !multiline => {
                self.text.replace_range(..self.cursor, "");
                self.cursor = 0;
            }
            KeyCode::Enter if multiline => self.insert(self.newline),
            KeyCode::Tab if multiline => self.insert("\t"),
            KeyCode::Backspace => {
                let prev = self.previous();
                self.text.replace_range(prev..self.cursor, "");
                self.cursor = prev;
                self.snap_newline();
            }
            KeyCode::Delete => {
                let next = self.next();
                self.text.replace_range(self.cursor..next, "");
                self.snap_newline();
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !c.is_control() =>
            {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            _ => return false,
        }
        true
    }

    fn snap_newline(&mut self) {
        // Deleting a character can join a formerly separate CR and LF.
        if self.cursor > 0
            && self.text.as_bytes().get(self.cursor - 1..=self.cursor) == Some(b"\r\n")
        {
            self.cursor -= 1;
        }
    }

    /// Draws one line of input in `area`, scrolled so that the cursor
    /// shows; with `focus` the terminal cursor is placed there.
    pub fn draw_line(&mut self, f: &mut Frame, area: Rect, style: Style, focus: bool) {
        if area.is_empty() {
            return;
        }
        let shown = if self.secret {
            "•".repeat(self.text.chars().count())
        } else {
            visible(&self.text)
        };
        let before = if self.secret {
            self.text[..self.cursor].chars().count()
        } else {
            Line::raw(visible(&self.text[..self.cursor])).width()
        };
        let col = before.min(u16::MAX as usize) as u16;
        let width = area.width.max(1);
        self.left = self.left.min(col).max(col.saturating_sub(width - 1));
        let line = Line::from(Span::styled(shown, style));
        f.render_widget(Paragraph::new(line).scroll((0, self.left)), area);
        if focus {
            f.set_cursor_position((area.x + (col - self.left), area.y));
        }
    }

    /// Draws the text as a multi-line editor with line numbers.
    pub fn draw_text(&mut self, f: &mut Frame, area: Rect) {
        if area.is_empty() {
            return;
        }
        let before = &self.text[..self.cursor];
        let row = before.bytes().filter(|&b| b == b'\n').count();
        let lines_total = self.text.split('\n').count();
        let gutter = (lines_total.to_string().len() as u16 + 1).min(area.width / 2);
        let col = Line::raw(visible(before.rsplit('\n').next().unwrap_or("")))
            .width()
            .min(u16::MAX as usize) as u16;
        let text_width = area.width.saturating_sub(gutter).max(1);
        self.top = self
            .top
            .min(row)
            .max((row + 1).saturating_sub(area.height as usize));
        self.left = self.left.min(col).max(col.saturating_sub(text_width - 1));
        let mut source = self.text.split('\n').enumerate().skip(self.top).peekable();
        let mut lines = Vec::new();
        while lines.len() < area.height as usize {
            let Some((n, line)) = source.next() else {
                break;
            };
            let line = if source.peek().is_some() {
                line.strip_suffix('\r').unwrap_or(line)
            } else {
                line
            };
            lines.push((n, visible(line)));
        }
        let numbers: Vec<Line> = lines
            .iter()
            .map(|(n, _)| {
                let style = if *n == row {
                    theme::accent()
                } else {
                    theme::dim()
                };
                Line::styled(
                    format!("{:>width$} ", n + 1, width = gutter as usize - 1),
                    style,
                )
            })
            .collect();
        let body: Vec<Line> = lines.into_iter().map(|(_, l)| Line::raw(l)).collect();
        f.render_widget(
            Paragraph::new(numbers),
            Rect::new(area.x, area.y, gutter, area.height),
        );
        let text_area = Rect::new(area.x + gutter, area.y, text_width, area.height);
        f.render_widget(Paragraph::new(body).scroll((0, self.left)), text_area);
        f.set_cursor_position((
            text_area.x + (col - self.left),
            text_area.y + (row - self.top) as u16,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn raw_buffer_moves_and_edits_utf8_and_crlf_without_transcoding() {
        let input = "東京\nab\r\n終";
        let mut b = Buffer::new(input);
        b.key(key(KeyCode::End), true);
        b.key(key(KeyCode::Down), true);
        assert_eq!(b.cursor, "東京\nab".len());
        b.key(key(KeyCode::Right), true);
        assert_eq!(&b.text[b.cursor..], "終");
        b.key(key(KeyCode::Backspace), true);
        assert_eq!(b.text, "東京\nab終");
        b.key(key(KeyCode::Char('é')), true);
        assert_eq!(b.text, "東京\nabé終");
        b.key(key(KeyCode::Enter), true);
        assert_eq!(b.text, "東京\nabé\n終");
        let mut b = Buffer::new("a\rX\nb");
        b.cursor = 2;
        b.key(key(KeyCode::Delete), true);
        assert_eq!(b.text, "a\r\nb");
        assert_eq!(b.cursor, 1);
    }

    #[test]
    fn a_line_takes_no_line_breaks_and_a_crlf_text_keeps_crlf() {
        let mut line = Buffer::line("web");
        assert!(!line.paste("01\nHost evil", false));
        assert_eq!(line.text, "web");
        assert!(line.paste("-01", false));
        assert_eq!(line.text, "web-01");
        // One line break at the end (a password manager's) is dropped.
        assert!(line.paste("x\r\n", false) && line.paste("y\n", false));
        assert_eq!(line.text, "web-01xy");
        assert!(!line.key(key(KeyCode::Enter), false));
        // A passphrase grows in place, its earlier copy wiped.
        let mut secret = Buffer::secret();
        let room = secret.text.capacity();
        assert!(secret.paste(&"s".repeat(room), false));
        assert!(secret.paste("+", false));
        assert_eq!(secret.text.len(), room + 1);
        assert!(secret.text.capacity() > room);
        let mut text = Buffer::new("Host a\r\n  User b\r\n");
        text.cursor = text.text.len();
        text.paste("Port 2\nX", true);
        assert_eq!(text.text, "Host a\r\n  User b\r\nPort 2\r\nX");
    }
}
