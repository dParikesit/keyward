//! The Git tab: `kw git status`, `kw git setup` and `kw git reset`.
use super::{
    Screen,
    app::{App, Level, choose},
    forms::{Field, Form, Out},
    modal::{Choose, Confirm},
    theme, widgets,
};
use crate::{Paths, cli::git as cli, gpg, ui::Choice};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::Paragraph,
};

pub const BAR: &[(&str, &str)] = &[("s", "set up signing"), ("r", "reset"), ("F5", "refresh")];

pub const HELP: &[(&str, &str)] = &[
    ("s", "set up git signing and the GitHub key (kw git setup)"),
    (
        "r",
        "remove what setup set, restoring earlier values (kw git reset)",
    ),
    ("F5", "check again (kw git status)"),
];

impl App {
    pub(crate) fn git_key(&mut self, key: KeyEvent, screen: &Screen) -> bool {
        match key.code {
            KeyCode::Char('s') => self.git_setup(screen, None),
            KeyCode::Char('r') => self.git_reset(screen),
            _ => return false,
        }
        true
    }

    /// `kw git status`, read again.
    pub(crate) fn read_git(&mut self, screen: &Screen) {
        let p = self.p.clone();
        let mut status = None;
        self.act(screen, "Checking git and GitHub", false, |_, _| {
            status = Some(cli::report(&p));
            Ok(())
        });
        self.git = match status {
            Some(Ok(report)) => {
                self.git_managed = report.managed();
                Some(Ok(report.lines()))
            }
            Some(Err(e)) => Some(Err(format!("{e:#}"))),
            None => None,
        };
    }

    pub(crate) fn draw_git(&mut self, f: &mut Frame, area: Rect) {
        let title = vec![
            Span::styled("Git signing", theme::bold()),
            Span::styled(" · kw git status", theme::dim()),
        ];
        let inner = self.pane(f, area, title, true);
        let width = inner.width.saturating_sub(2) as usize;
        let mut lines = Vec::new();
        match &self.git {
            None => lines.push(Line::styled("Not checked yet: F5 checks.", theme::dim())),
            Some(Err(e)) => lines.extend(widgets::wrapped(&format!("✗ {e}"), width, theme::bad())),
            Some(Ok(report)) => {
                for line in report {
                    lines.extend(style_status(line, width));
                }
            }
        }
        lines.push(Line::raw(""));
        let hint = if self.git_managed {
            "s sets up git signing again; r removes what setup set, restoring the earlier values."
        } else {
            "s sets up git signing: git then signs commits with a vault key by running kw, and \
             pushes to GitHub with an SSH key from the vault."
        };
        lines.extend(widgets::wrapped(hint, width, theme::dim()));
        f.render_widget(
            Paragraph::new(lines),
            Rect::new(
                inner.x + 1,
                inner.y,
                inner.width.saturating_sub(1),
                inner.height,
            ),
        );
    }

    /// s: the questions of `kw git setup`, the plan it shows, the uploads
    /// it offers, then Apply. `sign`: a preselected key ("gpg:LABEL").
    pub(crate) fn git_setup(&mut self, screen: &Screen, sign: Option<String>) {
        let Some(data) = &self.data else { return };
        let gpg_keys: Vec<gpg::Info> = data.gpg.iter().map(|g| g.info.clone()).collect();
        let ssh_keys = data.infos();
        let scopes = cli::scopes();
        let (scope_choices, mut scope_values): (Vec<Choice>, Vec<cli::Scope>) =
            scopes.into_iter().unzip();
        let signs = cli::sign_choices(&gpg_keys, &ssh_keys);
        let mut sign_index = sign
            .as_deref()
            .and_then(|s| signs.iter().position(|c| c.value == s))
            .unwrap_or(0);
        let linked = cli::github_linked(&ssh_keys);
        let mut auths: Vec<Choice> = ssh_keys
            .iter()
            .map(|k| {
                let now = if linked.iter().any(|l| l.label == k.label) {
                    ", linked now"
                } else {
                    ""
                };
                Choice::new(
                    format!("key:{}", k.label),
                    format!("SSH key {} (host github.com{now})", k.label),
                )
            })
            .collect();
        auths.push(Choice::new("new", "Create a new key"));
        auths.push(Choice::new("keep", "Leave as is"));
        let mut auth_index = auths.len() - 1;
        let scope_labels: Vec<String> = scope_choices.iter().map(|c| c.detail.clone()).collect();
        let scope_refs: Vec<&str> = scope_labels.iter().map(String::as_str).collect();
        let fields = vec![
            Field::choice("Apply to", &scope_refs, 0),
            Field::pick("Sign commits with", &describe(&signs[sign_index])),
            Field::choice("Sign tags too", &["yes", "no"], 0),
            Field::pick("GitHub SSH key", &describe(&auths[auth_index])).hint("for push and pull"),
            Field::text(
                "New key label",
                cli::github_label(&ssh_keys).unwrap_or("github"),
            ),
        ];
        let mut form = Form::new("Set up git signing (kw git setup)", fields)
            .note(vec![Line::styled(
                "Not in a git repository: settings apply to all repositories unless you choose \
                 this repository."
                    .to_owned(),
                theme::dim(),
            )])
            .save_label("plan")
            .on_change(|_| {});
        if scope_values.len() == 1 {
            form.note = vec![Line::styled(
                "Not in a git repository: the settings apply to all repositories.",
                theme::dim(),
            )];
        } else {
            form.note.clear();
        }
        form.fields[4].hidden = true;
        loop {
            match screen.ask(&mut form) {
                Ok(Out::Cancel) => return,
                Ok(Out::Pick(1)) => {
                    let modal =
                        Choose::new("Sign commits with", signs.clone()).selected(sign_index);
                    if let Ok(Some(i)) = choose(screen, modal) {
                        sign_index = i;
                        form.set_pick(1, &describe(&signs[i]));
                    }
                }
                Ok(Out::Pick(_)) => {
                    let modal =
                        Choose::new("Push/pull GitHub with", auths.clone()).selected(auth_index);
                    if let Ok(Some(i)) = choose(screen, modal) {
                        auth_index = i;
                        form.set_pick(3, &describe(&auths[i]));
                        form.fields[4].hidden = auths[i].value != "new";
                    }
                }
                Ok(Out::Save) => break,
                Err(e) => return self.error(&e),
            }
        }
        let scope = scope_values.swap_remove(form.choice(0));
        let tags = form.choice(2) == 0;
        let auth_value = auths[auth_index].value.clone();
        let new_label = form.value(4).to_owned();
        let sign_spec = signs[sign_index].value.clone();
        drop(form);
        // Work out the plan (no change yet): what setup shows before asking.
        let p = self.p.clone();
        let mut planned = None;
        let ok = self.act(screen, "Working out the git settings", false, |_, _| {
            let sign = cli::find_sign(&sign_spec, &gpg_keys, &ssh_keys)?;
            let auth = match auth_value.as_str() {
                "keep" => cli::Auth::Keep,
                "new" => cli::new_github_key(&ssh_keys, &new_label)?,
                key => cli::github_key(&ssh_keys, key.trim_start_matches("key:"))?,
            };
            planned = Some(cli::plan_setup(&p, scope, sign, tags, auth, &ssh_keys)?);
            Ok(())
        });
        let Some(plan) = planned.filter(|_| ok) else {
            return;
        };
        // Uploads: what GitHub lacks, each offered as setup offers it.
        let mut notes = Vec::new();
        let mut wanted = Vec::new();
        if !plan.uploads.is_empty() && cli::gh_available() {
            let on_github = match cli::github_keys() {
                Ok(keys) => Some(keys),
                Err(e) => {
                    notes.push(format!(
                        "Note: could not read your GitHub keys with gh ({e:#})."
                    ));
                    None
                }
            };
            self.collect(screen);
            for (index, item) in plan.uploads.iter().enumerate() {
                if on_github.as_ref().is_some_and(|keys| keys.has(item)) {
                    notes.push(format!("GitHub already has the {}.", item.describe()));
                    continue;
                }
                let modal = Confirm::new(
                    "Add to GitHub",
                    vec![Line::raw(format!(
                        "Add the {} to GitHub with gh?",
                        item.describe()
                    ))],
                );
                match self.confirm(screen, modal) {
                    Ok(true) => wanted.push(index),
                    Ok(false) => {}
                    Err(_) => return,
                }
            }
        }
        let mut body: Vec<Line<'static>> = plan
            .describe()
            .into_iter()
            .enumerate()
            .map(|(i, line)| {
                if i == 0 {
                    Line::styled(line, theme::bold())
                } else {
                    Line::styled(line, theme::accent())
                }
            })
            .collect();
        for warning in plan.warnings() {
            body.push(Line::styled(warning, theme::warn()));
        }
        for note in &notes {
            body.push(Line::styled(note.clone(), theme::dim()));
        }
        for index in &wanted {
            body.push(Line::styled(
                format!(
                    "Then adds the {} to GitHub.",
                    plan.uploads[*index].describe()
                ),
                theme::dim(),
            ));
        }
        body.push(Line::raw(""));
        body.push(Line::styled("Apply?", theme::bold()));
        let modal = Confirm::new("kw git setup", body).labels("apply", "cancel");
        if !self.confirm(screen, modal).unwrap_or(false) {
            self.say(Level::Info, "Cancelled; nothing was changed.");
            return;
        }
        let p = self.p.clone();
        let mut outcome = None;
        let applied = self.act(screen, "Applying git settings", false, |_, screen| {
            let mut said = Vec::new();
            let mut offered = |e: &anyhow::Error| -> anyhow::Result<bool> {
                if crate::error::code(e) != crate::error::Code::Locked {
                    return Ok(false);
                }
                Ok(app_offer(screen, &p, &format!("{e:#}")))
            };
            let setup =
                cli::apply_setup(&p, plan, &wanted, &mut |note| said.push(note), &mut offered)?;
            outcome = Some((setup, said));
            Ok(())
        });
        // Keys given to GitHub: undoing the steps that made them would
        // delete them from the vault only.
        if applied && !wanted.is_empty() {
            self.undo.clear();
        }
        if let Some((setup, said)) = outcome {
            let failed = setup
                .test_signature
                .as_ref()
                .is_some_and(|c| !c.ok && !c.skipped);
            let mut text = setup.lines().join("\n");
            for line in said {
                if line.starts_with("Warning") || line.starts_with("warning") {
                    self.warnings.push(line);
                } else {
                    text.push('\n');
                    text.push_str(&line);
                }
            }
            self.say(if failed { Level::Error } else { Level::Good }, text);
            // An unlock during the test changed the agent.
            self.act(screen, "Reading the agent", false, |_, _| Ok(()));
        }
        self.read_git(screen);
    }

    /// r: `kw git reset`.
    fn git_reset(&mut self, screen: &Screen) {
        let (choices, mut scopes): (Vec<_>, Vec<_>) = cli::scopes().into_iter().unzip();
        let index = if scopes.len() > 1 {
            match choose(screen, Choose::new("Reset", choices)) {
                Ok(Some(i)) => i,
                _ => return,
            }
        } else {
            0
        };
        let scope = scopes.swap_remove(index);
        let mut result = None;
        let mut confirmed = true;
        let ok = self.act(screen, "Resetting git settings", false, |_, screen| {
            let reset = cli::reset_in(&scope, |action| {
                let modal = Confirm::new(
                    "kw git reset",
                    vec![Line::raw(format!("{}?", super::app::capitalize(action)))],
                )
                .danger()
                .labels("reset", "keep");
                let mut modal = modal;
                if screen.ask(&mut modal)? {
                    Ok(())
                } else {
                    confirmed = false;
                    Err(crate::error::Exit::failed("cancelled; nothing was changed").into())
                }
            })?;
            result = Some(reset);
            Ok(())
        });
        if let (true, Some(reset)) = (ok, result) {
            let lines = reset.lines();
            let text = if lines.is_empty() {
                "Nothing to reset.".to_owned()
            } else {
                lines.join("\n")
            };
            self.say(Level::Good, text);
        }
        let _ = confirmed;
        self.read_git(screen);
    }
}

/// The unlock offer during setup's test signature (inside its action, so
/// the age key asked for there is reused).
fn app_offer(screen: &Screen, p: &Paths, why: &str) -> bool {
    let mut modal = Confirm::new(
        "The agent cannot sign yet",
        vec![
            Line::raw(why.to_owned()),
            Line::raw(""),
            Line::styled("Unlock it now for the test signature?", theme::bold()),
        ],
    )
    .labels("unlock", "skip test");
    if !screen.ask(&mut modal).unwrap_or(false) {
        return false;
    }
    let started = match crate::agent::status(p) {
        Ok(status) if status.running => true,
        Ok(_) => crate::agent::start(p, crate::agent::CLI_PREFIX, None).is_ok(),
        Err(_) => false,
    };
    started && crate::agent::unlock(p).is_ok()
}

fn describe(choice: &Choice) -> String {
    choice.detail.clone()
}

/// Colours a status line: what works green, what does not red.
fn style_status(line: &str, width: usize) -> Vec<Line<'static>> {
    let style = if line.contains("NOT") || line.contains("FAILED") {
        theme::warn()
    } else if line.starts_with("Agent:") && line.contains("unlocked") {
        theme::good()
    } else if line.contains("does not sign") || line.contains("no vault SSH key") {
        theme::dim()
    } else {
        theme::plain()
    };
    let (label, rest) = match line.find(':') {
        Some(i) if i < 13 && !line.starts_with(' ') => line.split_at(i + 1),
        _ => ("", line),
    };
    let mut lines = Vec::new();
    for (i, part) in widgets::wrap(rest.trim_start(), width.saturating_sub(13).max(10))
        .into_iter()
        .enumerate()
    {
        let label = if i == 0 { label } else { "" };
        lines.push(Line::from(vec![
            Span::styled(format!("{label:<13}"), theme::dim()),
            Span::styled(part, style),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::raw(""));
    }
    lines
}
