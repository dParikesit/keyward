//! Forms: several fields at once (the questions a command asks one after
//! another), with a live preview of what saving does. Tab moves between
//! fields, Ctrl-S saves, Esc cancels; Enter on a field with a menu opens it.
use super::{
    input::Buffer,
    modal::{Flow, Modal, is_save},
    theme, widgets,
};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::Paragraph,
};

/// A check of a typed value.
pub type Check<'a> = Box<dyn Fn(&str) -> anyhow::Result<()> + 'a>;
type Preview<'a> = Box<dyn Fn(&Form) -> Vec<Line<'static>> + 'a>;
type OnChange<'a> = Box<dyn Fn(&mut Vec<Field<'a>>) + 'a>;

pub enum Kind {
    Text(Buffer),
    Secret(Buffer),
    /// One of a few values, changed with ←/→ or Space.
    Choice(Vec<String>, usize),
    /// A value chosen in a menu that Enter opens.
    Pick(String),
}

pub struct Field<'a> {
    pub label: String,
    pub kind: Kind,
    /// Shown dim after the value.
    pub hint: String,
    pub error: Option<String>,
    /// Checked when the field is left and before saving.
    check: Option<Check<'a>>,
    /// Hidden fields are skipped (an RSA size for an Ed25519 key, say).
    pub hidden: bool,
}

impl<'a> Field<'a> {
    pub fn text(label: &str, value: &str) -> Self {
        Self::new(label, Kind::Text(Buffer::line(value)))
    }

    pub fn secret(label: &str) -> Self {
        Self::new(label, Kind::Secret(Buffer::secret()))
    }

    pub fn choice(label: &str, options: &[&str], selected: usize) -> Self {
        Self::new(
            label,
            Kind::Choice(options.iter().map(|o| (*o).to_owned()).collect(), selected),
        )
    }

    pub fn pick(label: &str, value: &str) -> Self {
        Self::new(label, Kind::Pick(value.to_owned()))
    }

    fn new(label: &str, kind: Kind) -> Self {
        Self {
            label: label.to_owned(),
            kind,
            hint: String::new(),
            error: None,
            check: None,
            hidden: false,
        }
    }

    pub fn hint(mut self, hint: &str) -> Self {
        self.hint = hint.to_owned();
        self
    }

    pub fn check(mut self, check: impl Fn(&str) -> anyhow::Result<()> + 'a) -> Self {
        self.check = Some(Box::new(check));
        self
    }

    pub fn value(&self) -> &str {
        match &self.kind {
            Kind::Text(b) | Kind::Secret(b) => b.text.trim(),
            Kind::Choice(options, i) => &options[*i],
            Kind::Pick(value) => value,
        }
    }

    fn validate(&mut self) -> bool {
        self.error = match &self.check {
            Some(check) if !self.hidden => check(self.value()).err().map(|e| format!("{e:#}")),
            _ => None,
        };
        self.error.is_none()
    }
}

pub enum Out {
    Save,
    Cancel,
    /// Enter on a menu field: the caller opens its menu.
    Pick(usize),
}

pub struct Form<'a> {
    title: String,
    pub fields: Vec<Field<'a>>,
    pub focus: usize,
    /// Lines above the fields.
    pub note: Vec<Line<'static>>,
    /// What saving would do, from the current values.
    preview: Option<Preview<'a>>,
    /// Why the last save failed.
    pub error: Option<String>,
    /// Run when a field changes (to show or hide others).
    on_change: Option<OnChange<'a>>,
    save_label: String,
}

impl<'a> Form<'a> {
    pub fn new(title: &str, fields: Vec<Field<'a>>) -> Self {
        Self {
            title: title.to_owned(),
            fields,
            focus: 0,
            note: Vec::new(),
            preview: None,
            error: None,
            on_change: None,
            save_label: "save".into(),
        }
    }

    pub fn note(mut self, note: Vec<Line<'static>>) -> Self {
        self.note = note;
        self
    }

    pub fn preview(mut self, preview: impl Fn(&Form) -> Vec<Line<'static>> + 'a) -> Self {
        self.preview = Some(Box::new(preview));
        self
    }

    pub fn on_change(mut self, f: impl Fn(&mut Vec<Field<'a>>) + 'a) -> Self {
        f(&mut self.fields);
        self.on_change = Some(Box::new(f));
        self
    }

    pub fn save_label(mut self, label: &str) -> Self {
        self.save_label = label.to_owned();
        self
    }

    pub fn value(&self, index: usize) -> &str {
        self.fields[index].value()
    }

    pub fn choice(&self, index: usize) -> usize {
        match &self.fields[index].kind {
            Kind::Choice(_, i) => *i,
            _ => 0,
        }
    }

    pub fn set_pick(&mut self, index: usize, value: &str) {
        self.fields[index].kind = Kind::Pick(value.to_owned());
        self.fields[index].error = None;
        self.changed();
    }

    /// Takes a secret field's text (and leaves it empty).
    pub fn take_secret(&mut self, index: usize) -> zeroize::Zeroizing<String> {
        match &mut self.fields[index].kind {
            Kind::Secret(b) => zeroize::Zeroizing::new(std::mem::take(&mut b.text)),
            _ => zeroize::Zeroizing::new(String::new()),
        }
    }

    /// Checks every visible field; focuses the first with an error.
    pub fn validate(&mut self) -> bool {
        let mut first = None;
        for (i, field) in self.fields.iter_mut().enumerate() {
            if !field.validate() && first.is_none() {
                first = Some(i);
            }
        }
        if let Some(i) = first {
            self.focus = i;
        }
        first.is_none()
    }

    fn changed(&mut self) {
        if let Some(f) = &self.on_change {
            f(&mut self.fields);
        }
    }

    fn step(&mut self, down: bool) {
        let n = self.fields.len();
        for _ in 0..n {
            self.focus = if down {
                (self.focus + 1) % n
            } else {
                (self.focus + n - 1) % n
            };
            if !self.fields[self.focus].hidden {
                return;
            }
        }
    }
}

impl Modal for Form<'_> {
    type Out = Out;

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let preview = self.preview.as_ref().map(|p| p(self)).unwrap_or_default();
        let label_width = self
            .fields
            .iter()
            .map(|field| widgets::width(&field.label))
            .max()
            .unwrap_or(0);
        let width = area.width.saturating_sub(4).clamp(20, 84);
        let inner_width = width.saturating_sub(4) as usize;
        let mut lines: Vec<Line> = Vec::new();
        for line in &self.note {
            lines.extend(widgets::wrapped(
                &line
                    .spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>(),
                inner_width,
                line.spans.first().map_or(theme::dim(), |s| s.style),
            ));
        }
        if !self.note.is_empty() {
            lines.push(Line::raw(""));
        }
        let mut cursor_row = None;
        let value_x = label_width + 4;
        for (i, field) in self.fields.iter().enumerate() {
            if field.hidden {
                continue;
            }
            let focused = i == self.focus;
            let marker = if focused { "▸ " } else { "  " };
            let label_style = if focused {
                theme::keycap()
            } else {
                theme::plain()
            };
            let mut spans = vec![
                Span::styled(marker, theme::accent()),
                Span::styled(widgets::cell(&field.label, label_width), label_style),
                Span::raw("  "),
            ];
            match &field.kind {
                Kind::Text(_) | Kind::Secret(_) => {
                    // Drawn below, as an input with a cursor.
                    cursor_row = cursor_row.or(focused.then_some(lines.len()));
                    spans.push(Span::raw(""));
                }
                Kind::Choice(options, selected) => {
                    for (n, option) in options.iter().enumerate() {
                        let style = if n == *selected {
                            if focused {
                                theme::selected()
                            } else {
                                theme::bold()
                            }
                        } else {
                            theme::dim()
                        };
                        spans.push(Span::styled(format!(" {option} "), style));
                    }
                }
                Kind::Pick(value) => {
                    let style = if focused {
                        theme::selected()
                    } else {
                        theme::bold()
                    };
                    let room = inner_width.saturating_sub(value_x + 4);
                    spans.push(Span::styled(
                        format!(" {} ▾", widgets::fit(value, room)),
                        style,
                    ));
                }
            }
            if !field.hint.is_empty() && !matches!(field.kind, Kind::Text(_) | Kind::Secret(_)) {
                spans.push(Span::styled(format!("  {}", field.hint), theme::dim()));
            }
            lines.push(Line::from(spans));
            if let Some(error) = &field.error {
                for line in
                    widgets::wrap(&format!("✗ {error}"), inner_width.saturating_sub(value_x))
                {
                    lines.push(Line::from(vec![
                        Span::raw(" ".repeat(value_x)),
                        Span::styled(line, theme::bad()),
                    ]));
                }
            }
        }
        if !preview.is_empty() {
            lines.push(Line::raw(""));
            lines.extend(preview);
        }
        if let Some(error) = &self.error {
            lines.push(Line::raw(""));
            lines.extend(widgets::wrapped(
                &format!("✗ {error}"),
                inner_width,
                theme::bad(),
            ));
        }
        let height = (lines.len() as u16 + 2).min(area.height.saturating_sub(2).max(5));
        let rect = widgets::centered(area, width, height);
        let on_pick = matches!(
            self.fields.get(self.focus).map(|f| &f.kind),
            Some(Kind::Pick(_))
        );
        let on_choice = matches!(
            self.fields.get(self.focus).map(|f| &f.kind),
            Some(Kind::Choice(..))
        );
        let mut keys = vec![("tab", "next field")];
        if on_pick {
            keys.push(("⏎", "choose"));
        }
        if on_choice {
            keys.push(("←→", "change"));
        }
        keys.push(("^S", self.save_label.as_str()));
        keys.push(("esc", "cancel"));
        let inner = widgets::dialog(f, rect, &self.title, theme::accent(), &keys);
        let inner = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        // Keep the focused field in view.
        let focus_row = cursor_row.unwrap_or(0);
        let scroll = (focus_row + 2).saturating_sub(inner.height as usize);
        let shown: Vec<Line> = lines.into_iter().skip(scroll).collect();
        f.render_widget(Paragraph::new(shown), inner);
        // The text fields, as inputs.
        let mut row = self.note.len() as isize;
        if !self.note.is_empty() {
            row = widgets::wrap(
                &self
                    .note
                    .iter()
                    .map(|l| {
                        l.spans
                            .iter()
                            .map(|s| s.content.as_ref())
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                inner_width,
            )
            .len() as isize
                + 1;
        }
        let focus = self.focus;
        for (i, field) in self.fields.iter_mut().enumerate() {
            if field.hidden {
                continue;
            }
            let y = row - scroll as isize;
            if let Kind::Text(buffer) | Kind::Secret(buffer) = &mut field.kind
                && y >= 0
                && (y as u16) < inner.height
            {
                let x = inner.x + value_x as u16;
                let room = inner.width.saturating_sub(value_x as u16 + 1);
                let width = if room < 8 { room } else { room.min(44) };
                let input = Rect::new(x, inner.y + y as u16, width, 1);
                let style = if i == focus {
                    theme::input()
                } else {
                    theme::plain()
                };
                buffer.draw_line(f, input, style, i == focus);
                if !field.hint.is_empty() && buffer.text.is_empty() && i != focus {
                    f.render_widget(
                        Paragraph::new(Span::styled(field.hint.clone(), theme::dim())),
                        input,
                    );
                }
            }
            row += 1;
            if let Some(error) = &field.error {
                row += widgets::wrap(&format!("✗ {error}"), inner_width.saturating_sub(value_x))
                    .len() as isize;
            }
        }
    }

    fn key(&mut self, key: KeyEvent) -> Flow<Out> {
        if is_save(key) {
            return Flow::Done(Out::Save);
        }
        let index = self.focus;
        match key.code {
            KeyCode::Esc => return Flow::Done(Out::Cancel),
            KeyCode::Tab | KeyCode::Down => {
                self.fields[index].validate();
                self.step(true);
                return Flow::Stay;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.fields[index].validate();
                self.step(false);
                return Flow::Stay;
            }
            _ => {}
        }
        let field = &mut self.fields[index];
        match &mut field.kind {
            Kind::Pick(_) => match key.code {
                KeyCode::Enter | KeyCode::Char(' ') => return Flow::Done(Out::Pick(index)),
                _ => {}
            },
            Kind::Choice(options, selected) => match key.code {
                KeyCode::Left | KeyCode::Char('h') => {
                    *selected = (*selected + options.len() - 1) % options.len();
                    field.error = None;
                    self.changed();
                }
                KeyCode::Right | KeyCode::Char(' ' | 'l') => {
                    *selected = (*selected + 1) % options.len();
                    field.error = None;
                    self.changed();
                }
                KeyCode::Enter => {
                    self.step(true);
                }
                _ => {}
            },
            Kind::Text(buffer) | Kind::Secret(buffer) => {
                if key.code == KeyCode::Enter {
                    field.validate();
                    self.step(true);
                } else if buffer.key(key, false) {
                    field.error = None;
                    self.error = None;
                    self.changed();
                }
            }
        }
        Flow::Stay
    }

    fn paste(&mut self, text: &str) {
        if let Some(field) = self.fields.get_mut(self.focus)
            && let Kind::Text(buffer) | Kind::Secret(buffer) = &mut field.kind
        {
            if buffer.paste(text, false) {
                field.error = None;
                self.changed();
            } else {
                field.error = Some(super::modal::ONE_LINE.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn a_form_checks_its_fields_and_skips_hidden_ones() {
        let fields = vec![
            Field::text("Alias", "").check(|v| {
                anyhow::ensure!(!v.is_empty(), "name the host");
                Ok(())
            }),
            Field::choice("Type", &["Ed25519", "RSA"], 0),
            Field::text("Bits", "x").check(|v| v.parse::<u16>().map(drop).map_err(Into::into)),
            Field::pick("Key", "none"),
        ];
        let mut form = Form::new("New", fields).on_change(|f| f[2].hidden = f[1].value() != "RSA");
        // Bits is hidden (Ed25519), so only the alias is wrong.
        assert!(!form.validate());
        assert_eq!(form.focus, 0);
        assert!(form.fields[0].error.is_some() && form.fields[2].error.is_none());
        form.key(key(KeyCode::Char('w')));
        assert!(form.validate());
        // Tab skips the hidden field; ←→ change a choice; Enter opens a menu.
        form.key(key(KeyCode::Tab));
        assert_eq!(form.focus, 1);
        form.key(key(KeyCode::Tab));
        assert_eq!(form.focus, 3);
        assert!(matches!(
            form.key(key(KeyCode::Enter)),
            Flow::Done(Out::Pick(3))
        ));
        form.focus = 1;
        form.key(key(KeyCode::Right));
        assert_eq!(form.value(1), "RSA");
        assert!(!form.fields[2].hidden);
        assert!(!form.validate());
        let save = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert!(matches!(form.key(save), Flow::Done(Out::Save)));
        assert!(matches!(
            form.key(key(KeyCode::Esc)),
            Flow::Done(Out::Cancel)
        ));
    }
}
