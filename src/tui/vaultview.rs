//! The Vault tab: `kw vault status`, `push` and `pull` (with the merge
//! conflict choice), and backups (`export`, `import`).
use super::{
    Screen,
    app::{App, Level, choose},
    modal::{Ask, Choose, Confirm, Editor},
    theme, widgets,
};
use crate::{
    cli::vault as cli,
    error::Exit,
    merge::{self, Conflict, Resolution},
    sync,
    ui::Choice,
    vault,
};
use anyhow::{Context, Result};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};
use std::{io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf};

pub const BAR: &[(&str, &str)] = &[
    ("P", "push"),
    ("p", "pull"),
    ("f", "check GitHub"),
    ("e", "export"),
    ("i", "import"),
];

pub const HELP: &[(&str, &str)] = &[
    (
        "P",
        "publish this version as the remote's only commit (kw vault push)",
    ),
    (
        "p",
        "bring in the remote's version, merging your changes (kw vault pull)",
    ),
    ("f", "check the remote's version now (kw vault status)"),
    ("e", "write an encrypted backup file (kw vault export FILE)"),
    (
        "x",
        "write the vault decrypted, private keys hidden (kw vault export --plaintext)",
    ),
    (
        "i",
        "replace the vault with an encrypted backup (kw vault import)",
    ),
];

impl App {
    pub(crate) fn vault_key(&mut self, key: KeyEvent, screen: &Screen) -> bool {
        match key.code {
            KeyCode::Char('P') => self.push(screen),
            KeyCode::Char('p') => self.pull(screen),
            KeyCode::Char('f') => self.fetch(screen),
            KeyCode::Char('e') => self.export(screen),
            KeyCode::Char('x') => self.export_plaintext(screen),
            KeyCode::Char('i') => self.import(screen),
            _ => return false,
        }
        true
    }

    /// f: `kw vault status`, contacting the remote.
    pub(crate) fn fetch(&mut self, screen: &Screen) {
        self.remote_checked = true;
        self.act(screen, "Checking the remote", false, |app, _| {
            app.reload(true);
            Ok(())
        });
        if let Some(remote) = self
            .data
            .as_ref()
            .and_then(|d| d.sync.as_ref())
            .and_then(|s| s.remote.as_ref())
            && let Some(error) = &remote.error
        {
            self.say(
                Level::Error,
                format!("The remote could not be checked: {error}"),
            );
        }
    }

    pub(crate) fn draw_vault(&mut self, f: &mut Frame, area: Rect) {
        let Some(data) = &self.data else { return };
        let single = self.single();
        let (left, right) = if single {
            (area, None)
        } else {
            let [left, right] =
                Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)])
                    .areas(area);
            (left, Some(right))
        };
        let checked = if data.online {
            Span::styled(" · remote checked", theme::dim())
        } else {
            Span::styled(" · f checks the remote", theme::dim())
        };
        let title = vec![
            Span::styled("Vault", theme::bold()),
            Span::styled(" · kw vault status", theme::dim()),
            checked,
        ];
        let inner = self.pane(f, left, title, true);
        let width = inner.width.saturating_sub(2) as usize;
        let mut lines = Vec::new();
        match &data.sync {
            Some(status) => {
                let mut text = Vec::new();
                let _ = cli::show_status(&mut text, status);
                for line in String::from_utf8_lossy(&text).lines() {
                    if line.starts_with("Changes not") {
                        // The list follows here, or fills the right pane.
                        let n = status.unpushed.len();
                        let text = if single {
                            format!("Changes: {n} not pushed yet")
                        } else {
                            format!("Changes: {n} not pushed yet, listed on the right")
                        };
                        lines.extend(status_line(&text, width));
                    } else if !line.starts_with("  ") {
                        lines.extend(status_line(line, width));
                    } else if single {
                        let line = change_line(&format!("{:9}{}", "", line.trim_start()));
                        lines.extend(widgets::wrap_line(&line, width, 11));
                    }
                }
            }
            None => {
                lines.push(Line::from(vec![
                    Span::styled(format!("{:<9}", "Vault:"), theme::dim()),
                    Span::raw(format!("v{} in {}", data.revision, self.p.repo.display())),
                ]));
                if let Some(error) = &data.sync_error {
                    lines.extend(widgets::wrapped(
                        &format!("Sync status unavailable: {error}"),
                        width,
                        theme::warn(),
                    ));
                }
            }
        }
        lines.push(Line::raw(""));
        lines.extend(widgets::wrapped(
            "P publishes this version (the remote keeps only the latest). p brings in the \
             remote's version and merges your changes. Both show what changes and ask first.",
            width,
            theme::dim(),
        ));
        f.render_widget(
            Paragraph::new(lines),
            Rect::new(
                inner.x + 1,
                inner.y,
                inner.width.saturating_sub(1),
                inner.height,
            ),
        );
        if let Some(right) = right {
            let unpushed = data
                .sync
                .as_ref()
                .map(|s| s.unpushed.clone())
                .unwrap_or_default();
            let title = vec![
                Span::styled("Not pushed yet", theme::bold()),
                Span::styled(format!(" {}", unpushed.len()), theme::dim()),
            ];
            let inner = self.pane(f, right, title, false);
            let mut lines = Vec::new();
            if unpushed.is_empty() {
                lines.push(Line::styled(
                    "Nothing: the remote has every change.",
                    theme::dim(),
                ));
            }
            for change in &unpushed {
                lines.push(change_line(&format!("  {change}")));
            }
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
    }

    /// P: `kw vault push`: what it changes, then Push?
    fn push(&mut self, screen: &Screen) {
        let p = self.p.clone();
        let mut pushed = None;
        self.act(screen, "Pushing", false, |app, screen| {
            let result = sync::push(&p, |plan| {
                let name = sync::remote_name(&plan.url);
                let mut body: Vec<Line<'static>> = Vec::new();
                for warning in cli::push_warnings(plan) {
                    body.push(Line::styled(warning, theme::warn()));
                }
                for (i, line) in cli::push_summary(plan).lines().enumerate() {
                    body.push(if i == 0 {
                        Line::styled(line.to_owned(), theme::bold())
                    } else {
                        change_line(line)
                    });
                }
                if plan.foreign {
                    let mut modal = Confirm::new("Push", body)
                        .danger()
                        .labels("replace", "cancel");
                    modal.body.push(Line::raw(""));
                    modal.body.push(Line::styled(
                        format!("{}?", super::app::capitalize(&cli::foreign_action(name))),
                        theme::bad(),
                    ));
                    return confirmed(screen, modal);
                }
                body.push(Line::raw(""));
                body.push(Line::styled("Push?", theme::bold()));
                confirmed(
                    screen,
                    Confirm::new(&format!("Push to {name}"), body).labels("push", "cancel"),
                )
            })?;
            if let crate::agent::Refreshed::Failed(_) = &result.agent {
                app.agent_said(&result.agent, None);
            }
            pushed = Some(result);
            app.reload(true);
            Ok(())
        });
        if let Some(pushed) = pushed {
            let url = sync::origin(&self.p).ok().flatten().unwrap_or_default();
            let text = cli::pushed_lines(&pushed, sync::remote_name(&url), true);
            self.say(Level::Good, text);
            // The vault was resealed or published: undo steps no longer apply.
            self.undo.clear();
        }
    }

    /// p: `kw vault pull`; a conflict asks Yours, Theirs or Edit.
    fn pull(&mut self, screen: &Screen) {
        let p = self.p.clone();
        let mut pulled = None;
        self.act(screen, "Pulling", false, |app, screen| {
            let mut resolve = |conflict: &Conflict| -> Result<Option<Resolution>> {
                Ok(Some(resolve(screen, conflict)?))
            };
            let result = sync::pull(&p, &mut resolve)?;
            pulled = Some(result);
            app.reload(true);
            Ok(())
        });
        if let Some(pulled) = pulled {
            let url = sync::origin(&self.p).ok().flatten().unwrap_or_default();
            let text = cli::pulled_lines(&pulled, sync::remote_name(&url));
            self.say(Level::Good, text);
            if matches!(pulled.result, "merged" | "updated") {
                self.agent_said(&pulled.agent, None);
                self.undo.clear();
            }
        }
    }

    /// e: `kw vault export FILE`.
    fn export(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let default = crate::home()
            .map(|home| {
                home.join(format!("keyward-backup-v{}.toml", data.revision))
                    .display()
                    .to_string()
            })
            .unwrap_or_default();
        let mut ask = Ask::new(
            "Export an encrypted backup",
            vec![
                Line::raw("A new file for the encrypted vault (kw vault import restores it):"),
                Line::styled(
                    "Keep the age key file and its passphrase too: the backup needs them.",
                    theme::dim(),
                ),
            ],
            &default,
        );
        let Ok(Some(path)) = screen.ask(&mut ask) else {
            return;
        };
        let file = match crate::ui::expand_home(&path) {
            Ok(file) => file,
            Err(e) => return self.error(&e),
        };
        let p = self.p.clone();
        self.act(screen, "Exporting", false, |app, _| {
            vault::export(&p, &file)?;
            app.say(
                Level::Good,
                format!("✓ Exported the encrypted vault to {}", file.display()),
            );
            Ok(())
        });
    }

    /// x: `kw vault export --plaintext FILE` (private keys hidden).
    fn export_plaintext(&mut self, screen: &Screen) {
        let default = crate::home()
            .map(|home| home.join("keyward-plaintext.toml").display().to_string())
            .unwrap_or_default();
        let p = self.p.clone();
        let check_p = p.clone();
        let mut ask = Ask::new(
            "Export decrypted (readable)",
            vec![Line::raw(
                "A new file outside the vault's repository, created with mode 0600:",
            )],
            &default,
        )
        .check(move |path| {
            cli::plaintext_target(&check_p, &crate::ui::expand_home(path)?).map(drop)
        });
        let Ok(Some(path)) = screen.ask(&mut ask) else {
            return;
        };
        let target = match crate::ui::expand_home(&path).and_then(|f| cli::plaintext_target(&p, &f))
        {
            Ok(target) => target,
            Err(e) => return self.error(&e),
        };
        let modal = Confirm::new(
            "Write the vault decrypted?",
            vec![
                Line::styled(
                    format!(
                        "⚠ Writes your vault decrypted to {}. Private keys stay hidden.",
                        target.display()
                    ),
                    theme::warn(),
                ),
                Line::raw(format!(
                    "Write the decrypted vault to {}?",
                    target.display()
                )),
            ],
        )
        .danger()
        .labels("write", "cancel");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        self.act(screen, "Exporting", false, |app, _| {
            write_plaintext(&p, &target)?;
            app.say(
                Level::Good,
                format!(
                    "✓ Wrote the decrypted vault to {} (mode 0600)",
                    target.display()
                ),
            );
            Ok(())
        });
    }

    /// i: `kw vault import FILE`: what changes, then confirm.
    fn import(&mut self, screen: &Screen) {
        let mut ask = Ask::new(
            "Import a backup",
            vec![Line::raw(
                "An encrypted vault file (from kw vault export) to replace the working vault:",
            )],
            "",
        )
        .check(|path| {
            let path = crate::ui::expand_home(path)?;
            anyhow::ensure!(
                path.is_file(),
                Exit::not_found(format!("{} does not exist", path.display()))
            );
            Ok(())
        });
        let Ok(Some(path)) = screen.ask(&mut ask) else {
            return;
        };
        let file: PathBuf = match crate::ui::expand_home(&path) {
            Ok(file) => file,
            Err(e) => return self.error(&e),
        };
        let p = self.p.clone();
        let imported = self.act(screen, "Importing", false, |app, screen| {
            let imported = vault::import(&p, &file, |info| {
                let mut body: Vec<Line<'static>> = Vec::new();
                for (i, line) in cli::import_summary(info).lines().enumerate() {
                    body.push(if i == 0 {
                        Line::raw(line.to_owned())
                    } else {
                        change_line(line)
                    });
                }
                body.push(Line::raw(""));
                body.push(Line::styled(
                    format!("{}?", super::app::capitalize(cli::IMPORT_ACTION)),
                    theme::bold(),
                ));
                confirmed(
                    screen,
                    Confirm::new("Import", body)
                        .danger()
                        .labels("replace", "cancel"),
                )
            })?;
            app.say(
                Level::Good,
                format!(
                    "✓ Installed {} (v{}) as the working vault",
                    file.display(),
                    imported.revision
                ),
            );
            app.agent_said(&imported.agent, None);
            Ok(())
        });
        // Undo steps would put back what the import replaced.
        if imported {
            self.undo.clear();
        }
    }
}

/// The merge question of `kw vault pull`: keep yours, theirs, or edit both.
fn resolve(screen: &Screen, conflict: &Conflict) -> Result<Resolution> {
    let mut items = vec![
        Choice::new("Yours", "keep this machine's version"),
        Choice::new("Theirs", "keep the remote's version"),
    ];
    if conflict.editable {
        items.push(Choice::new("Edit", "edit both versions here"));
    }
    let mut body = vec![Line::styled(conflict.to_string(), theme::warn())];
    let side = |label: &str, text: &Option<String>, style: Style| {
        let mut lines = vec![Line::styled(label.to_owned(), theme::dim())];
        match text {
            Some(text) => lines.extend(
                text.trim_end()
                    .lines()
                    .take(6)
                    .map(|l| Line::styled(format!("  {}", super::input::visible(l)), style)),
            ),
            None => lines.push(Line::styled("  (removed)", theme::dim())),
        }
        lines
    };
    if conflict.editable {
        body.extend(side("Yours:", &conflict.mine, theme::accent()));
        body.extend(side("Theirs:", &conflict.theirs, theme::plain()));
    }
    loop {
        let modal =
            Choose::new("Merge conflict: keep which version?", items.clone()).body(body.clone());
        let Some(choice) = choose(screen, modal)? else {
            anyhow::bail!(Exit::failed("cancelled; the pull changed nothing"));
        };
        match choice {
            0 => return Ok(Resolution::Mine),
            1 => return Ok(Resolution::Theirs),
            _ => {
                let mut editor = Editor::new(
                    &format!("Edit the conflict: {}", conflict.name),
                    "Keep the lines you want and delete the three marker lines; leave nothing to \
                     remove the entry. Ctrl-S uses it, Esc goes back to the choice.",
                    &merge::edit_template(conflict),
                );
                loop {
                    let Some(text) = screen.ask(&mut editor)? else {
                        break;
                    };
                    match merge::check_edit(conflict, &text) {
                        Ok(()) => return Ok(Resolution::Edited(text)),
                        Err(e) => editor.error = Some(format!("{e:#}")),
                    }
                }
            }
        }
    }
}

fn confirmed(screen: &Screen, modal: Confirm) -> Result<()> {
    let mut modal = modal;
    if screen.ask(&mut modal)? {
        Ok(())
    } else {
        Err(Exit::failed("cancelled; nothing was changed").into())
    }
}

/// `kw vault export --plaintext FILE`: a new file, mode 0600.
fn write_plaintext(p: &crate::Paths, target: &std::path::Path) -> Result<()> {
    let text = crate::export::plaintext(p, false)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)
        .with_context(|| format!("create {}", target.display()))?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    Ok(())
}

/// A change line ("  + host vps"), coloured by what changed.
fn change_line(line: &str) -> Line<'static> {
    let trimmed = line.trim_start();
    let style = if trimmed.starts_with('+') {
        theme::good()
    } else if trimmed.starts_with('-') {
        theme::bad()
    } else if trimmed.starts_with('~') {
        theme::warn()
    } else {
        theme::dim()
    };
    Line::styled(line.to_owned(), style)
}

/// A line of `kw vault status`, its label dim and its state coloured;
/// paths in the home directory start with ~.
fn status_line(line: &str, width: usize) -> Vec<Line<'static>> {
    let home = crate::home()
        .map(|h| h.display().to_string())
        .unwrap_or_default();
    let line = if home.len() > 1 {
        line.replace(&format!("{home}/"), "~/")
    } else {
        line.to_owned()
    };
    // The editor's key where the command names a command.
    let line = line.replace("run `kw vault pull`", "p pulls it");
    let line = line.as_str();
    let (label, rest) = match line.find(':') {
        Some(i) if i < 9 && !line.starts_with(' ') => line.split_at(i + 1),
        _ => ("", line),
    };
    let style = if rest.contains("OLDER") || rest.contains("WITHOUT") {
        theme::bad()
    } else if rest.contains("newer")
        || rest.contains("could not")
        || rest.contains("not pushed yet")
    {
        theme::warn()
    } else if rest.contains("the version this machine last synced")
        || rest.contains("none to push")
        || rest.contains("unlocked")
    {
        theme::good()
    } else {
        theme::plain()
    };
    widgets::wrap(rest.trim_start(), width.saturating_sub(9).max(10))
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            Line::from(vec![
                Span::styled(
                    format!("{:<9}", if i == 0 { label } else { "" }),
                    theme::dim(),
                ),
                Span::styled(part, style),
            ])
        })
        .collect()
}
