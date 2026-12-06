//! The editor's colours. Every colour means something, and only the 16
//! basic terminal colours are used, so the terminal's own palette applies.
use ratatui::style::{Color, Modifier, Style};

/// Focus, the active tab, keys in the key bar: what you act on.
pub const ACCENT: Color = Color::Cyan;
/// Labels, hints, separators: what you read past.
pub const DIM: Color = Color::DarkGray;
/// Done, unlocked, in the agent, synced.
pub const GOOD: Color = Color::Green;
/// Needs attention: locked, unpushed, changed, a warning.
pub const WARN: Color = Color::Yellow;
/// Failed, removed, refused, dangerous.
pub const BAD: Color = Color::Red;
/// SSH keys.
pub const KEY: Color = Color::Magenta;
/// OpenPGP keys.
pub const GPG: Color = Color::Blue;

pub fn plain() -> Style {
    Style::new()
}

pub fn dim() -> Style {
    Style::new().fg(DIM)
}

pub fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

pub fn accent() -> Style {
    Style::new().fg(ACCENT)
}

pub fn good() -> Style {
    Style::new().fg(GOOD)
}

pub fn warn() -> Style {
    Style::new().fg(WARN)
}

pub fn bad() -> Style {
    Style::new().fg(BAD)
}

pub fn key() -> Style {
    Style::new().fg(KEY)
}

pub fn gpg() -> Style {
    Style::new().fg(GPG).add_modifier(Modifier::BOLD)
}

/// A key name in the key bar and in help.
pub fn keycap() -> Style {
    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
}

/// The border and title of the focused pane.
pub fn focused() -> Style {
    Style::new().fg(ACCENT)
}

/// The border of a pane without focus.
pub fn unfocused() -> Style {
    Style::new().fg(DIM)
}

/// The selected row of the focused list: reversed, so that it shows in any
/// palette.
pub fn selected() -> Style {
    Style::new()
        .fg(Color::Black)
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}

/// The selected row of a list without focus.
pub fn selected_unfocused() -> Style {
    Style::new().add_modifier(Modifier::REVERSED)
}

/// A field being edited.
pub fn input() -> Style {
    Style::new().add_modifier(Modifier::UNDERLINED)
}

/// The tab being shown.
pub fn tab_active() -> Style {
    Style::new()
        .fg(Color::Black)
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}

pub fn tab() -> Style {
    Style::new().fg(Color::Gray)
}
