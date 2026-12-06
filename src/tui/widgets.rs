//! Drawing helpers shared by the tabs and the dialogs.
use super::theme;
use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    symbols::border,
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
};

/// A path for people: ~ for the home directory.
pub fn tilde(path: &std::path::Path) -> String {
    match crate::home() {
        Ok(home) => match path.strip_prefix(&home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        },
        Err(_) => path.display().to_string(),
    }
}

/// The display width of `text`.
pub fn width(text: &str) -> usize {
    Span::raw(text).width()
}

/// `text` cut to `max` columns, with … when it was longer.
pub fn fit(text: &str, max: usize) -> String {
    if width(text) <= max {
        return text.to_owned();
    }
    if max == 0 {
        return String::new();
    }
    let mut out = String::new();
    for ch in text.chars() {
        if width(&out) + width(ch.encode_utf8(&mut [0; 4])) + 1 > max {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

/// `text` cut or padded to exactly `columns`.
pub fn cell(text: &str, columns: usize) -> String {
    let text = fit(text, columns);
    let pad = columns.saturating_sub(width(&text));
    format!("{text}{}", " ".repeat(pad))
}

/// Wraps `text` to lines of at most `max` columns, at spaces where it can;
/// a word longer than a line is broken. Line breaks in `text` stay. Never
/// drops anything.
pub fn wrap(text: &str, max: usize) -> Vec<String> {
    let max = max.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let indent: String = paragraph.chars().take_while(|c| *c == ' ').collect();
        let mut line = String::new();
        for word in paragraph.split(' ').filter(|w| !w.is_empty()) {
            let needed = if line.is_empty() {
                width(&indent) + width(word)
            } else {
                width(&line) + 1 + width(word)
            };
            if needed <= max {
                if line.is_empty() {
                    line.push_str(&indent);
                } else {
                    line.push(' ');
                }
                line.push_str(word);
                continue;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            // A word longer than a line: break it.
            let mut rest = word;
            loop {
                let mut piece = String::new();
                let mut taken = 0;
                for ch in rest.chars() {
                    if width(&piece) + width(ch.encode_utf8(&mut [0; 4])) > max {
                        break;
                    }
                    piece.push(ch);
                    taken += ch.len_utf8();
                }
                if taken == 0 {
                    // Not even one character fits: take it anyway.
                    let ch = rest.chars().next().unwrap();
                    piece.push(ch);
                    taken = ch.len_utf8();
                }
                if taken < rest.len() {
                    taken = break_at(&piece, word);
                    piece.truncate(taken);
                }
                rest = &rest[taken..];
                if rest.is_empty() {
                    line = piece;
                    break;
                }
                lines.push(piece);
            }
        }
        lines.push(line);
    }
    lines
}

/// Where to break a word that does not fit on a line, given the part that
/// fits: after its last `/`, `-`, `.` (and the like) in its second half, so
/// that a path or URL breaks between its parts; else where the room ends.
/// A `/` counts only in a word that is a path or URL (not in base64, as in
/// a fingerprint).
fn break_at(piece: &str, word: &str) -> usize {
    let path = word.contains("://")
        || ["/", "~/", "(/", "(~/"]
            .iter()
            .any(|start| word.starts_with(start));
    let half = piece.len() / 2;
    piece
        .char_indices()
        .rev()
        .find(|(i, c)| *i >= half && ("-_.:,;=@".contains(*c) || path && *c == '/'))
        .map_or(piece.len(), |(i, c)| i + c.len_utf8())
}

/// Marks a pane whose text goes on above or below what it shows, on its
/// bottom border (`area` is the whole pane).
pub fn more_mark(f: &mut Frame, area: Rect, above: bool, below: bool) {
    let text = match (above, below) {
        (true, true) => " ↑↓ more ",
        (false, true) => " ↓ more ",
        (true, false) => " ↑ more ",
        (false, false) => return,
    };
    let len = text.chars().count() as u16;
    if area.width < len + 4 || area.height < 2 {
        return;
    }
    let rect = Rect::new(
        area.x + area.width - len - 2,
        area.y + area.height - 1,
        len,
        1,
    );
    f.render_widget(Paragraph::new(Span::styled(text, theme::dim())), rect);
}

/// Wrapped lines of `text` in one style.
pub fn wrapped(text: &str, max: usize, style: Style) -> Vec<Line<'static>> {
    wrap(text, max)
        .into_iter()
        .map(|l| Line::styled(l, style))
        .collect()
}

/// Wraps a styled line to `max` columns at spaces (breaking words longer
/// than a line), keeping each piece's style; continuation lines start with
/// `indent` spaces.
pub fn wrap_line(line: &Line<'static>, max: usize, indent: usize) -> Vec<Line<'static>> {
    if line.width() <= max || max <= indent + 1 {
        return vec![line.clone()];
    }
    // Words (in parts when their styles change) and the spaces between
    // them: a word that runs on into the next span stays one word.
    enum Piece {
        Space(Style),
        Word(Vec<(String, Style)>),
    }
    let mut pieces: Vec<Piece> = Vec::new();
    for span in &line.spans {
        for (i, part) in span.content.split(' ').enumerate() {
            if i > 0 {
                pieces.push(Piece::Space(span.style));
            }
            if part.is_empty() {
                continue;
            }
            match pieces.last_mut() {
                Some(Piece::Word(parts)) => parts.push((part.to_owned(), span.style)),
                _ => pieces.push(Piece::Word(vec![(part.to_owned(), span.style)])),
            }
        }
    }
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut used = 0;
    let newline = |lines: &mut Vec<Line<'static>>, spans: &mut Vec<Span<'static>>| {
        // No trailing spaces at a break.
        while spans.last().is_some_and(|s| s.content.trim().is_empty()) {
            spans.pop();
        }
        lines.push(Line::from(std::mem::take(spans)));
        spans.push(Span::raw(" ".repeat(indent)));
    };
    for piece in pieces {
        let parts = match piece {
            Piece::Space(style) => {
                // No space at the start of a continuation line.
                if used == indent && !lines.is_empty() {
                    continue;
                }
                if used < max {
                    spans.push(Span::styled(" ", style));
                    used += 1;
                } else {
                    newline(&mut lines, &mut spans);
                    used = indent;
                }
                continue;
            }
            Piece::Word(parts) => parts,
        };
        let w: usize = parts.iter().map(|(text, _)| width(text)).sum();
        let word: String = parts.iter().map(|(text, _)| text.as_str()).collect();
        // A word that fits on a line of its own moves there; a longer one
        // is broken where it is.
        if used + w > max
            && w <= max.saturating_sub(indent)
            && (used > indent || (lines.is_empty() && used > 0))
        {
            newline(&mut lines, &mut spans);
            used = indent;
        }
        for (text, style) in parts {
            let mut rest = text.as_str();
            while !rest.is_empty() {
                if used >= max {
                    newline(&mut lines, &mut spans);
                    used = indent;
                }
                let mut piece = String::new();
                for ch in rest.chars() {
                    if used + width(&piece) + width(ch.encode_utf8(&mut [0; 4])) > max {
                        break;
                    }
                    piece.push(ch);
                }
                if piece.is_empty() {
                    if used > indent {
                        newline(&mut lines, &mut spans);
                        used = indent;
                        continue;
                    }
                    piece.push(rest.chars().next().unwrap());
                }
                let broken = piece.len() < rest.len();
                if broken {
                    piece.truncate(break_at(&piece, &word));
                }
                rest = &rest[piece.len()..];
                used += width(&piece);
                spans.push(Span::styled(piece, style));
                if broken {
                    newline(&mut lines, &mut spans);
                    used = indent;
                }
            }
        }
    }
    if spans.iter().any(|s| !s.content.trim().is_empty()) {
        lines.push(Line::from(spans));
    }
    lines
}

/// A key bar: "key label" pairs, keys in the accent colour.
pub fn keybar(keys: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (i, (key, label)) in keys.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ", theme::dim()));
        }
        spans.push(Span::styled((*key).to_owned(), theme::keycap()));
        spans.push(Span::styled(format!(" {label}"), theme::plain()));
    }
    Line::from(spans)
}

/// A key bar cut to `max` columns: whole items only, "? more" at the end
/// when some do not fit.
pub fn keybar_fit(keys: &[(&str, &str)], max: usize) -> Line<'static> {
    let full = keybar(keys);
    if full.width() <= max {
        return full;
    }
    let more = [("?", "more")];
    for n in (0..keys.len()).rev() {
        let mut items: Vec<(&str, &str)> = keys[..n].to_vec();
        items.extend(more);
        let line = keybar(&items);
        if line.width() <= max {
            return line;
        }
    }
    keybar(&more)
}

/// A rectangle of `width` by `height` in the middle of `area`.
pub fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

/// A dialog's frame: cleared, rounded, with its title on top and its keys
/// at the bottom. Returns the inside.
pub fn dialog(f: &mut Frame, area: Rect, title: &str, style: Style, keys: &[(&str, &str)]) -> Rect {
    f.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(border::ROUNDED)
        .border_style(style)
        .title(Line::from(Span::styled(
            format!(" {title} "),
            style.add_modifier(ratatui::style::Modifier::BOLD),
        )));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if !keys.is_empty() && inner.height > 0 {
        let bar = keybar_fit(keys, inner.width.saturating_sub(1) as usize);
        let row = Rect::new(inner.x + 1, area.bottom() - 1, inner.width - 1, 1);
        // Keys sit on the bottom border, between its corners.
        let line = Line::from(
            std::iter::once(Span::styled(" ", style))
                .chain(bar.spans)
                .chain(std::iter::once(Span::styled(" ", style)))
                .collect::<Vec<_>>(),
        );
        f.render_widget(Paragraph::new(line), row);
    }
    inner
}

/// The size a dialog needs for `lines` of text at most `max` wide (inside),
/// plus its border, on a screen of `area`.
pub fn dialog_size(area: Rect, content_width: usize, content_height: usize) -> (u16, u16) {
    let width = (content_width + 4).clamp(36, area.width.saturating_sub(4).max(20) as usize);
    let height = (content_height + 2).min(area.height.saturating_sub(2).max(5) as usize);
    (width as u16, height as u16)
}

/// The screen as text, one line per row, without trailing spaces.
#[cfg(any(debug_assertions, test))]
pub(super) fn screen_text(cells: &ratatui::buffer::Buffer) -> String {
    let area = cells.area;
    let mut text = String::new();
    for y in area.top()..area.bottom() {
        let mut row = String::new();
        let mut skip = 0;
        for x in area.left()..area.right() {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let symbol = cells[(x, y)].symbol();
            row.push_str(symbol);
            skip = Span::raw(symbol).width().saturating_sub(1);
        }
        text.push_str(row.trim_end());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_keeps_every_character() {
        let text = "error: the vault's configuration changed while the editor was open; nothing \
                    was saved — averyveryveryverylongwordwithoutspaces";
        for max in [1, 5, 12, 30, 200] {
            let lines = wrap(text, max);
            assert!(
                lines.iter().all(|l| width(l) <= max.max(1)),
                "{max}: {lines:?}"
            );
            let joined: String = lines.concat().chars().filter(|c| *c != ' ').collect();
            let expected: String = text.chars().filter(|c| *c != ' ').collect();
            assert_eq!(joined, expected, "{max}");
        }
        assert_eq!(wrap("a\nb", 10), ["a", "b"]);
        // A URL longer than the line breaks after a slash; base64 does not.
        assert_eq!(
            wrap(
                "v5 on GitHub (https://github.com/tester/vault), the version",
                33
            ),
            [
                "v5 on GitHub",
                "(https://github.com/tester/",
                "vault), the version"
            ]
        );
        assert_eq!(
            wrap("SHA256:E42VNnBufOqAPS0w8RI/YPKQW59cluAW01WGmUJ88zE", 36),
            ["SHA256:E42VNnBufOqAPS0w8RI/YPKQW59cl", "uAW01WGmUJ88zE"]
        );
        assert_eq!(
            wrap("  indented line here", 10),
            ["  indented", "line here"]
        );
    }

    #[test]
    fn a_styled_line_wraps_at_spaces_and_keeps_words_across_spans_whole() {
        let bold = Style::default().add_modifier(ratatui::style::Modifier::BOLD);
        let line = Line::from(vec![
            Span::raw("Remote:  v5 on GitHub "),
            Span::styled("(https://github.com/tester/vault)", bold),
            Span::raw(", the version this machine last synced"),
        ]);
        let text = |l: &Line| {
            l.spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
        };
        for max in [8, 20, 37, 44, 200] {
            let lines = wrap_line(&line, max, 4);
            let shown: Vec<String> = lines.iter().map(text).collect();
            assert!(lines.iter().all(|l| l.width() <= max), "{max}: {shown:?}");
            // No line starts with the comma that follows the URL.
            assert!(
                shown.iter().all(|l| !l.trim_start().starts_with(',')),
                "{max}: {shown:?}"
            );
            let joined: String = shown.concat().chars().filter(|c| *c != ' ').collect();
            let expected: String = text(&line).chars().filter(|c| *c != ' ').collect();
            assert_eq!(joined, expected, "{max}");
            assert!(
                shown.iter().skip(1).all(|l| l.starts_with("    ")),
                "{shown:?}"
            );
        }
        assert_eq!(
            wrap_line(&line, 44, 9).iter().map(text).collect::<Vec<_>>(),
            [
                "Remote:  v5 on GitHub",
                "         (https://github.com/tester/vault),",
                "         the version this machine last",
                "         synced"
            ]
        );
        // The URL keeps its style.
        let wrapped = wrap_line(&line, 44, 9);
        assert!(
            wrapped[1]
                .spans
                .iter()
                .any(|s| s.style == bold && s.content.contains("https"))
        );
    }

    #[test]
    fn fitting_cuts_with_an_ellipsis() {
        assert_eq!(fit("bastion", 10), "bastion");
        assert_eq!(fit("bastion.example.com", 8), "bastion…");
        assert_eq!(cell("vps", 5), "vps  ");
        assert_eq!(fit("東京東京", 5), "東京…");
    }
}
