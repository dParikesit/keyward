//! The Hosts tab: the entries of the SSH configuration, with what `kw host`
//! does to them (add, edit, raw edit, remove, link a key), reordering and
//! a selected export.
use super::{
    Screen,
    app::{App, Focus, Level, Moving, choose, detail},
    data::{Data, Entry},
    forms::{Field, Form, Out},
    modal::{Ask, Choose, Confirm, Editor, Info, Passphrase},
    theme, widgets,
};
use crate::{
    cli::{
        host::{self as cli, KeyPlan, Pick},
        pubkey,
    },
    config::{self, hosts},
    error::Exit,
    ui::Choice,
    vault::{self, KeyInfo, KeyKind, Known},
};
use anyhow::{Context, Result, bail};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::Paragraph,
};

pub const BAR: &[(&str, &str)] = &[
    ("n", "new"),
    ("⏎", "edit"),
    ("r", "raw"),
    ("k", "key"),
    ("d", "delete"),
    ("/", "filter"),
];

pub const HELP: &[(&str, &str)] = &[
    (
        "n",
        "new host: alias, settings, jump host and key (kw host add)",
    ),
    (
        "⏎ e",
        "edit the host's settings, alias or key (kw host edit)",
    ),
    ("r", "edit the entry's text (kw host edit --raw)"),
    ("R", "edit the whole configuration as text"),
    ("k", "choose the host's key: new, existing or from a file"),
    ("d", "remove the host and its key links (kw host rm)"),
    ("J / K", "move the entry down / up (⏎ saves the order)"),
    ("space", "select the entry for a selected export"),
    (
        "p",
        "preview and install the selected export (kw host export)",
    ),
];

impl App {
    pub(crate) fn hosts_key(&mut self, key: KeyEvent, screen: &Screen) -> bool {
        if self.focus == Focus::Details && !matches!(key.code, KeyCode::Char('n' | 'R')) {
            return false;
        }
        match key.code {
            KeyCode::Char('n') => self.new_host(screen),
            KeyCode::Enter | KeyCode::Char('e') => self.edit_entry(screen),
            KeyCode::Char('r') => self.raw_entry(screen),
            KeyCode::Char('R') => self.raw_config(screen),
            KeyCode::Char('d') | KeyCode::Delete => self.delete_entry(screen),
            KeyCode::Char('k') => {
                if self.selected_entry().is_some_and(|e| e.alias().is_some()) {
                    self.pick_host_key(screen)
                } else {
                    self.say(
                        Level::Info,
                        "k chooses the key of a host; this entry applies to several hosts.",
                    );
                }
            }
            KeyCode::Char('J') => self.start_moving(1),
            KeyCode::Char('K') => self.start_moving(-1),
            KeyCode::Char(' ') => {
                let name = self
                    .selected_entry()
                    .map(|e| e.view.index)
                    .and_then(|i| self.data.as_ref()?.entry_name(i));
                if let Some(name) = name
                    && !self.export.remove(&name)
                {
                    self.export.insert(name);
                }
            }
            KeyCode::Char('p') => self.export_preview(screen),
            _ => return false,
        }
        true
    }

    pub(crate) fn selected_entry(&self) -> Option<&Entry> {
        let data = self.data.as_ref()?;
        if self.tab != super::app::Tab::Hosts {
            return None;
        }
        data.entries.get(self.current()?)
    }

    // -----------------------------------------------------------------------
    // Drawing

    pub(crate) fn draw_hosts(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(data) = &self.data else { return };
        // While moving, the list shows the new order.
        let moved;
        let entries: &[Entry] = match &self.moving {
            Some(moving) => {
                moved = moved_entries(data, &moving.config);
                &moved
            }
            None => &data.entries,
        };
        let rows: Vec<usize> = if self.moving.is_some() {
            (0..entries.len()).collect()
        } else {
            self.rows()
        };
        // Selected for export: by name, in the order shown.
        let entry_names = match &self.moving {
            Some(moving) => crate::merge::entry_names(&moving.config),
            None => data.names.clone(),
        };
        let picked: Vec<bool> = entries
            .iter()
            .map(|e| {
                entry_names.get(e.view.index).is_some_and(|(kind, name)| {
                    self.export.contains(&((*kind).to_owned(), name.clone()))
                })
            })
            .collect();
        let mut title = vec![Span::styled("Hosts", theme::bold())];
        title.push(Span::styled(format!(" {}", rows.len()), theme::dim()));
        if !self.places[0].filter.is_empty() {
            title.push(Span::styled(
                format!(" · filter “{}”", self.places[0].filter),
                theme::accent(),
            ));
        }
        let selected = picked.iter().filter(|p| **p).count();
        if selected > 0 {
            title.push(Span::styled(
                format!(" · {selected} selected"),
                theme::accent(),
            ));
        }
        let removed = data
            .removed
            .iter()
            .filter(|c| matches!(c.kind, "host" | "match" | "global"))
            .count();
        if removed > 0 {
            title.push(Span::styled(
                format!(" · {removed} removed since sync"),
                theme::warn(),
            ));
        }
        let inner = self.pane(f, area, title, focused);
        let width = inner.width as usize;
        let names: Vec<String> = rows.iter().map(|&i| entries[i].name()).collect();
        let keys_text: Vec<String> = rows.iter().map(|&i| entries[i].keys.join(",")).collect();
        let key_w = keys_text
            .iter()
            .map(|k| widgets::width(k))
            .max()
            .unwrap_or(0)
            .clamp(3, 14)
            .min(width / 4);
        let name_w = names
            .iter()
            .map(|n| widgets::width(n))
            .max()
            .unwrap_or(0)
            .clamp(4, 24)
            .min(width * 2 / 5);
        let target_w = width.saturating_sub(2 + name_w + 1 + key_w + 2);
        let header = Line::from(vec![
            Span::raw("  "),
            Span::styled(widgets::cell("NAME", name_w), theme::dim()),
            Span::raw(" "),
            Span::styled(widgets::cell("TARGET", target_w), theme::dim()),
            Span::raw(" "),
            Span::styled(widgets::cell("KEY", key_w), theme::dim()),
        ]);
        let mut lines = Vec::new();
        for (row, &i) in rows.iter().enumerate() {
            let entry = &entries[i];
            let selected = picked[i];
            let mark = match entry.change {
                Some("+") => Span::styled("+", theme::good()),
                Some(_) => Span::styled("~", theme::warn()),
                None => Span::raw(" "),
            };
            let pick = if selected {
                Span::styled("●", theme::accent())
            } else {
                Span::raw(" ")
            };
            let host = entry.view.host.as_ref();
            let (name_style, target, target_style) = match (entry.view.kind, host) {
                (_, Some(host)) => (theme::bold(), host.destination(), theme::plain()),
                ("global", _) => (
                    theme::dim(),
                    match entry.view.options.len() {
                        0 => "comments only".to_owned(),
                        1 => "1 setting for every host".to_owned(),
                        n => format!("{n} settings for every host"),
                    },
                    theme::dim(),
                ),
                ("match", _) => (
                    theme::dim(),
                    "when the condition matches".into(),
                    theme::dim(),
                ),
                _ => (
                    theme::dim(),
                    if entry.view.patterns.iter().any(|p| p == "*") {
                        "every host".to_owned()
                    } else {
                        format!("shared · {} patterns", entry.view.patterns.len())
                    },
                    theme::dim(),
                ),
            };
            let key = if entry.keys.is_empty() {
                Span::styled(widgets::cell("—", key_w), theme::dim())
            } else {
                Span::styled(widgets::cell(&keys_text[row], key_w), theme::key())
            };
            let moving = self
                .moving
                .as_ref()
                .is_some_and(|m| m.index == entry.view.index);
            let name_style = if moving { theme::warn() } else { name_style };
            lines.push(Line::from(vec![
                pick,
                mark,
                Span::styled(widgets::cell(&names[row], name_w), name_style),
                Span::raw(" "),
                Span::styled(widgets::cell(&target, target_w), target_style),
                Span::raw(" "),
                key,
                Span::raw(" "),
            ]));
        }
        if let Some(moving) = &self.moving {
            // The moved entry's row (a preamble of only comments has none).
            self.places[0].selected = entries
                .iter()
                .position(|e| e.view.index == moving.index)
                .unwrap_or(0);
        }
        self.table(
            f,
            inner,
            header,
            lines,
            focused,
            "No hosts yet. Press n to add one.",
        );
    }

    pub(crate) fn draw_host_details(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(data) = &self.data else { return };
        // While an entry moves, it is the one shown.
        let moved;
        let entry = match &self.moving {
            Some(moving) => {
                moved = moved_entries(data, &moving.config);
                moved.iter().find(|e| e.view.index == moving.index)
            }
            None => self.current().and_then(|i| data.entries.get(i)),
        };
        let Some(entry) = entry else {
            let inner = self.pane(
                f,
                area,
                vec![Span::styled("Details", theme::bold())],
                focused,
            );
            f.render_widget(
                Paragraph::new(Span::styled("Nothing selected.", theme::dim())),
                inner,
            );
            return;
        };
        let title = vec![Span::styled(entry.name(), theme::bold())];
        let inner = self.pane(f, area, title, focused);
        let width = inner.width.saturating_sub(1) as usize;
        let lines = super::app::wrap_details(entry_details(data, entry, width), width);
        let room = inner.height as usize;
        self.detail_scroll = self
            .detail_scroll
            .min(lines.len().saturating_sub(room) as u16);
        let (above, below) = (
            self.detail_scroll > 0,
            lines.len() > room + self.detail_scroll as usize,
        );
        f.render_widget(
            Paragraph::new(lines).scroll((self.detail_scroll, 0)),
            Rect::new(
                inner.x + 1,
                inner.y,
                inner.width.saturating_sub(1),
                inner.height,
            ),
        );
        widgets::more_mark(f, area, above, below);
    }

    // -----------------------------------------------------------------------
    // Actions

    /// `n`: the questions of `kw host add`, as one form.
    fn new_host(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let infos = data.infos();
        let user = std::env::var("USER").unwrap_or_default();
        let fields = vec![
            Field::text("Alias", "").check(|a| cli::check_alias(data, a)),
            Field::text("HostName", "")
                .check(|h| hosts::check_value("HostName", h, true))
                .hint("address or name to connect to"),
            Field::text("User", &user).check(|u| {
                if u.is_empty() {
                    Ok(())
                } else {
                    hosts::check_value("User", u, true)
                }
            }),
            Field::text("Port", "22").check(|p| {
                if p.is_empty() {
                    Ok(())
                } else {
                    cli::check_port(p)
                }
            }),
            Field::pick("Jump", "none").hint("connect directly, or through a host"),
            Field::pick("Key", "New Ed25519 key (recommended)"),
        ];
        let config = data.config.clone();
        let mut key = Pick::New(KeyKind::Ed25519);
        let mut from_file: Option<(KeyPlan, Option<String>)> = None;
        let mut jump: Option<String> = None;
        // The key as `kw host add` names it before saving.
        let key_line = std::cell::RefCell::new(String::new());
        let jump_now = std::cell::RefCell::new(None::<String>);
        let mut form = Form::new("New host", fields).preview(|form| {
            let alias = form.value(0);
            if alias.is_empty() {
                return Vec::new();
            }
            let ops = form_ops(form, jump_now.borrow().clone());
            let mut lines = vec![Line::styled("Saves:", theme::dim())];
            for line in hosts::new_block(&config, alias, &ops).lines() {
                lines.push(Line::styled(
                    format!("  {}", widgets::fit(line, 76)),
                    theme::accent(),
                ));
            }
            let key = key_line.borrow();
            let key = if key.is_empty() {
                pick_text(data, alias, &Pick::New(KeyKind::Ed25519)).to_lowercase()
            } else {
                key.clone()
            };
            lines.push(Line::from(vec![
                Span::styled("  Key: ", theme::dim()),
                Span::styled(key, theme::key()),
            ]));
            lines
        });
        set_key_label(&mut form, data, &key, "");
        loop {
            let out = match screen.ask(&mut form) {
                Ok(out) => out,
                Err(e) => {
                    drop(form);
                    return self.error(&e);
                }
            };
            match out {
                Out::Cancel => return,
                Out::Pick(4) => {
                    let alias = form.value(0).to_owned();
                    match pick_jump(screen, data, &alias, jump.as_deref()) {
                        Ok(Some(picked)) => {
                            form.set_pick(4, picked.as_deref().unwrap_or("none"));
                            jump_now.borrow_mut().clone_from(&picked);
                            jump = picked;
                        }
                        Ok(None) => {}
                        Err(e) => form.error = Some(format!("{e:#}")),
                    }
                }
                Out::Pick(_) => {
                    let alias = form.value(0).to_owned();
                    let alias = if alias.is_empty() {
                        "host".into()
                    } else {
                        alias
                    };
                    match pick_key(screen, data, &infos, &alias, None) {
                        Ok(Some((pick, file))) => {
                            key = pick;
                            from_file = file;
                            let note = from_file.as_ref().and_then(|(plan, _)| match plan {
                                KeyPlan::New { what, .. } => Some(what.clone()),
                                KeyPlan::Existing(label) => Some(format!("existing key {label}")),
                                _ => None,
                            });
                            *key_line.borrow_mut() = match &note {
                                Some(note) => note.clone(),
                                None => pick_text(data, &alias, &key).to_lowercase(),
                            };
                            set_key_label(&mut form, data, &key, note.as_deref().unwrap_or(""));
                        }
                        Ok(None) => {}
                        Err(e) => form.error = Some(format!("{e:#}")),
                    }
                }
                Out::Save => {
                    if !form.validate() {
                        continue;
                    }
                    if let Some(jump) = &jump
                        && let Err(e) = cli::check_jump(data, form.value(0), jump)
                    {
                        form.fields[4].error = Some(format!("{e:#}"));
                        form.focus = 4;
                        continue;
                    }
                    break;
                }
            }
        }
        let alias = form.value(0).to_owned();
        let ops = form_ops(&form, jump.clone());
        drop(form);
        let p = self.p.clone();
        let mut created = None;
        self.act(screen, &format!("adding host {alias}"), true, |app, _| {
            // As `kw host add`: checked against the vault as it is now.
            let vault = vault::load(&p)?;
            cli::check_alias(&vault, &alias)?;
            if let Some(jump) = &jump {
                cli::check_jump(&vault, &alias, jump)?;
            }
            let plan = match (key, from_file) {
                (Pick::File, Some((plan, _))) => plan,
                (pick, _) => plan_for(&vault, &alias, pick)?,
            };
            drop(vault);
            let saved = cli::save_add(&p, &alias, &ops, plan)?;
            let key_line = saved.key.as_ref().map(|(key, created)| {
                format!(
                    " · key {} {} ({})",
                    key.label,
                    if *created {
                        "created and linked"
                    } else {
                        "linked"
                    },
                    key.fingerprint
                )
            });
            app.say(
                Level::Good,
                format!(
                    "✓ Host {} added{}",
                    saved.host.name,
                    key_line.unwrap_or_default()
                ),
            );
            let subject = format!(
                "{}, so `ssh {}` works now",
                if saved.key.is_some() {
                    "the key"
                } else {
                    "the host"
                },
                saved.host.name
            );
            app.agent_said(&saved.refreshed, Some(&subject));
            created = Some(saved);
            Ok(())
        });
        if let Some(saved) = created {
            self.select_alias(&saved.host.name);
            if let Some((key, _)) = &saved.key {
                self.key_panel(screen, &saved.host, key, &saved.refreshed);
            }
        }
    }

    /// ⏎: the questions of `kw host edit` for a host, or the raw editor for
    /// another entry.
    fn edit_entry(&mut self, screen: &Screen) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        if entry.alias().is_none() {
            return self.raw_entry(screen);
        }
        let Some(data) = &self.data else { return };
        let host = entry.view.host.clone().expect("a host");
        let alias = host.name.clone();
        let infos = data.infos();
        let linked: Vec<KeyInfo> = infos
            .iter()
            .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&alias)))
            .cloned()
            .collect();
        let keep = if linked.is_empty() {
            "Keep: no key".to_owned()
        } else {
            format!(
                "Keep: {}",
                linked
                    .iter()
                    .map(|k| k.label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let alias_check = alias.clone();
        let fields = vec![
            Field::text("Alias", &alias).check(move |a| {
                if a.eq_ignore_ascii_case(&alias_check) {
                    vault::check_hosts(&[a.to_owned()])
                } else {
                    cli::check_alias(data, a)
                }
            }),
            Field::text("HostName", host.hostname.as_deref().unwrap_or("")).check(|v| {
                if v.is_empty() {
                    Ok(())
                } else {
                    hosts::check_value("HostName", v, true)
                }
            }),
            Field::text("User", host.user.as_deref().unwrap_or("")).check(|v| {
                if v.is_empty() {
                    Ok(())
                } else {
                    hosts::check_value("User", v, true)
                }
            }),
            Field::text(
                "Port",
                &host.port.map(|p| p.to_string()).unwrap_or_default(),
            )
            .check(|v| {
                if v.is_empty() {
                    Ok(())
                } else {
                    cli::check_port(v)
                }
            })
            .hint("22"),
            Field::pick("Jump", host.jump.as_deref().unwrap_or("none")),
            Field::pick("Key", &keep),
        ];
        let original = host.clone();
        let config = data.config.clone();
        let mut form = Form::new(&format!("Edit host {alias}"), fields)
            .note(vec![Line::styled(
                "An empty field removes the setting. Other settings and comments stay as they are.",
                theme::dim(),
            )])
            .preview(move |form| {
                let changes = changes(&original, form);
                if changes.is_empty() {
                    return vec![Line::styled("No changes yet.", theme::dim())];
                }
                let mut lines = vec![Line::styled(
                    format!("Changes to {}", original.name),
                    theme::dim(),
                )];
                for (what, from, to) in changes {
                    let from = if from.is_empty() {
                        "(none)".into()
                    } else {
                        from
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {what:<9} "), theme::dim()),
                        Span::raw(from),
                        Span::styled(" → ", theme::dim()),
                        Span::styled(to, theme::accent()),
                    ]));
                }
                let _ = &config;
                lines
            });
        let mut key = Pick::Keep;
        let mut from_file: Option<(KeyPlan, Option<String>)> = None;
        let mut jump = host.jump.clone();
        loop {
            let out = match screen.ask(&mut form) {
                Ok(out) => out,
                Err(e) => {
                    drop(form);
                    return self.error(&e);
                }
            };
            match out {
                Out::Cancel => return,
                Out::Pick(4) => match pick_jump(screen, data, &alias, jump.as_deref()) {
                    Ok(Some(picked)) => {
                        form.set_pick(4, picked.as_deref().unwrap_or("none"));
                        jump = picked;
                    }
                    Ok(None) => {}
                    Err(e) => form.error = Some(format!("{e:#}")),
                },
                Out::Pick(_) => {
                    let name = form.value(0).to_owned();
                    match pick_key(screen, data, &infos, &name, Some(&linked)) {
                        Ok(Some((pick, file))) => {
                            key = pick;
                            from_file = file;
                            let label = match (&key, &from_file) {
                                (Pick::Keep, _) => keep.clone(),
                                (_, Some((plan, _))) => plan.describe(),
                                (pick, _) => pick_text(data, &name, pick),
                            };
                            form.set_pick(5, &label);
                        }
                        Ok(None) => {}
                        Err(e) => form.error = Some(format!("{e:#}")),
                    }
                }
                Out::Save => {
                    if !form.validate() {
                        continue;
                    }
                    break;
                }
            }
        }
        let new_alias = form.value(0).to_owned();
        let rename = (new_alias != alias).then_some(new_alias);
        let mut ops = Vec::new();
        for (index, key_name, now) in [
            (1, "HostName", host.hostname.clone()),
            (2, "User", host.user.clone()),
        ] {
            let value = form.value(index);
            match (value.is_empty(), now) {
                (true, Some(_)) => ops.push(hosts::Op::Unset(key_name.into())),
                (false, now) if now.as_deref() != Some(value) => {
                    ops.push(hosts::Op::Set(key_name.into(), value.to_owned()))
                }
                _ => {}
            }
        }
        let port = form.value(3).to_owned();
        let port_now = host.port.map(|p| p.to_string()).unwrap_or_default();
        if port != port_now {
            ops.push(if port.is_empty() {
                hosts::Op::Unset("Port".into())
            } else {
                hosts::Op::Set("Port".into(), port)
            });
        }
        if jump != host.jump {
            ops.push(match &jump {
                Some(jump) => hosts::Op::Set("ProxyJump".into(), jump.clone()),
                None => hosts::Op::Unset("ProxyJump".into()),
            });
        }
        drop(form);
        if ops.is_empty() && rename.is_none() && matches!(key, Pick::Keep) {
            self.say(Level::Info, "No changes.");
            return;
        }
        let p = self.p.clone();
        let mut done = None;
        let what = format!("changing host {alias}");
        self.act(screen, &what, true, |app, _| {
            let vault = vault::load(&p)?;
            let current = cli::existing(&vault.config, &vault.keys(), &alias)?;
            if let Some(new) = &rename
                && !new.eq_ignore_ascii_case(&alias)
            {
                cli::check_alias(&vault, new)?;
            }
            if let Some(jump) = &jump
                && current.jump.as_deref() != Some(jump.as_str())
            {
                cli::check_jump(&vault, &alias, jump)?;
            }
            let name = rename.as_deref().unwrap_or(&alias);
            let plan = match (key, from_file) {
                (Pick::File, Some((plan, _))) => plan,
                (pick, _) => plan_for(&vault, name, pick)?,
            };
            drop(vault);
            let saved = cli::save_edit(&p, &alias, &ops, rename.as_deref(), plan)?;
            app.report_edit(&alias, rename.as_deref(), &saved);
            done = Some(saved);
            Ok(())
        });
        if let Some(saved) = done {
            self.select_alias(&saved.host.name);
            if let Some((key, true)) = &saved.key {
                self.key_panel(screen, &saved.host, key, &saved.refreshed);
            }
        }
    }

    /// What `kw host edit` says when it is done.
    fn report_edit(&mut self, alias: &str, rename: Option<&str>, saved: &cli::Saved) {
        let mut text = match rename {
            Some(_) => format!("✓ Host {alias} renamed to {}", saved.host.name),
            None => format!("✓ Host {} changed", saved.host.name),
        };
        if !saved.jumps.is_empty() {
            text.push_str(&format!(
                "\n  ProxyJump follows in: {}",
                saved.jumps.join(", ")
            ));
        }
        if let Some((key, created)) = &saved.key {
            text.push_str(&format!(
                "\n  key {} {} ({})",
                key.label,
                if *created {
                    "created and linked"
                } else {
                    "linked"
                },
                key.fingerprint
            ));
        }
        self.say(Level::Good, text);
        self.agent_said(&saved.refreshed, None);
    }

    /// k: the key menu of `kw host edit` for the selected host; the chosen
    /// key becomes its only linked key.
    fn pick_host_key(&mut self, screen: &Screen) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        let Some(alias) = entry.alias().map(str::to_owned) else {
            return;
        };
        let Some(data) = &self.data else { return };
        let infos = data.infos();
        let linked: Vec<KeyInfo> = infos
            .iter()
            .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&alias)))
            .cloned()
            .collect();
        let (pick, file) = match pick_key(screen, data, &infos, &alias, Some(&linked)) {
            Ok(Some(chosen)) => chosen,
            Ok(None) => return,
            Err(e) => return self.error(&e),
        };
        if matches!(pick, Pick::Keep) {
            return;
        }
        let p = self.p.clone();
        let mut done = None;
        self.act(
            screen,
            &format!("changing the key of {alias}"),
            true,
            |app, _| {
                let vault = vault::load(&p)?;
                cli::existing(&vault.config, &vault.keys(), &alias)?;
                let plan = match (pick, file) {
                    (Pick::File, Some((plan, _))) => plan,
                    (pick, _) => plan_for(&vault, &alias, pick)?,
                };
                drop(vault);
                let saved = cli::save_edit(&p, &alias, &[], None, plan)?;
                app.report_edit(&alias, None, &saved);
                done = Some(saved);
                Ok(())
            },
        );
        if let Some(saved) = done
            && let Some((key, true)) = &saved.key
        {
            self.key_panel(screen, &saved.host, key, &saved.refreshed);
        }
    }

    /// r: the entry's text in the editor. A host is saved as
    /// `kw host edit --raw` saves it; other entries keep their kind.
    fn raw_entry(&mut self, screen: &Screen) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        let Some(data) = &self.data else { return };
        let original = data.config.clone();
        let index = entry.view.index;
        let alias = entry.alias().map(str::to_owned);
        let text = entry.view.raw.clone();
        let name = entry.name();
        let note = match &alias {
            Some(_) => {
                "Ctrl-S saves to the vault. Keep one Host line; naming one new alias on it \
                 renames the host (its key links and ProxyJump lines follow)."
            }
            None if entry.view.kind == "global" => {
                "Ctrl-S saves to the vault. These settings apply to every host; Host and Match \
                 lines cannot be added here."
            }
            None => "Ctrl-S saves to the vault. Keep exactly one Host or Match entry.",
        };
        let mut editor = Editor::new(&format!("Edit {name}"), note, &text);
        let (config, renamed, edited) = loop {
            let edited = match screen.ask(&mut editor) {
                Ok(Some(edited)) => edited,
                Ok(None) => return,
                Err(e) => return self.error(&e),
            };
            if edited == text {
                self.say(Level::Info, "No changes.");
                return;
            }
            let checked = match &alias {
                Some(alias) => cli::raw_checked(&original, index, alias, &edited),
                None => {
                    let mut config = original.clone();
                    hosts::replace_entry(&mut config, index, &edited).map(|()| (config, None))
                }
            };
            match checked {
                Ok((config, renamed)) => break (config, renamed, edited),
                Err(e) => editor.error = Some(format!("{e:#}")),
            }
        };
        drop(editor);
        // Warned about once it is saved, as the command does.
        let warnings: Vec<String> = hosts::unknown_options(&edited)
            .iter()
            .map(|option| cli::unknown_option(option))
            .collect();
        let p = self.p.clone();
        let saved = self.act(screen, &format!("editing {name}"), true, |app, _| {
            match &alias {
                Some(alias) => {
                    let (host, jumps, refreshed) =
                        cli::save_raw(&p, alias, &original, config, renamed.as_deref())?;
                    let mut text = match &renamed {
                        Some(new) => format!("✓ Host {alias} renamed to {new}"),
                        None => format!(
                            "✓ Host {} changed",
                            host.as_ref().map_or(alias.as_str(), |h| h.name.as_str())
                        ),
                    };
                    if !jumps.is_empty() {
                        text.push_str(&format!("\n  ProxyJump follows in: {}", jumps.join(", ")));
                    }
                    app.say(Level::Good, text);
                    app.agent_said(&refreshed, None);
                }
                None => {
                    let (dropped, refreshed) = save_config(&p, &original, config)?;
                    app.say(Level::Good, format!("✓ {name} changed"));
                    if !dropped.is_empty() {
                        app.say(
                            Level::Good,
                            format!(
                                "✓ {name} changed; key links that named removed aliases went: {}",
                                dropped.join(", ")
                            ),
                        );
                    }
                    app.agent_said(&refreshed, None);
                }
            }
            Ok(())
        });
        if saved {
            self.warn_once(warnings);
        }
    }

    /// Adds warnings not shown yet.
    fn warn_once(&mut self, warnings: Vec<String>) {
        for warning in warnings {
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
    }

    /// R: the whole configuration in the editor.
    fn raw_config(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let original = data.config.clone();
        let mut editor = Editor::new(
            "Edit the whole SSH configuration",
            "Ctrl-S saves to the vault. Key links of aliases no Host line names any more go.",
            &original,
        );
        let edited = match screen.ask(&mut editor) {
            Ok(Some(edited)) if edited != original => edited,
            Ok(Some(_)) => return self.say(Level::Info, "No changes."),
            Ok(None) => return,
            Err(e) => return self.error(&e),
        };
        drop(editor);
        let warnings: Vec<String> = hosts::unknown_options(&edited)
            .iter()
            .map(|option| cli::unknown_option(option))
            .collect();
        let p = self.p.clone();
        let saved = self.act(screen, "editing the SSH configuration", true, |app, _| {
            let (dropped, refreshed) = save_config(&p, &original, edited)?;
            let mut text = "✓ SSH configuration saved".to_owned();
            if !dropped.is_empty() {
                text.push_str(&format!(
                    "; key links that named removed aliases went: {}",
                    dropped.join(", ")
                ));
            }
            app.say(Level::Good, text);
            app.agent_said(&refreshed, None);
            Ok(())
        });
        if saved {
            self.warn_once(warnings);
        }
    }

    /// d: `kw host rm` for a host (asking about keys no other host uses);
    /// removing the entry for others.
    fn delete_entry(&mut self, screen: &Screen) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        let Some(data) = &self.data else { return };
        let Some(alias) = entry.alias().map(str::to_owned) else {
            return self.delete_other(screen);
        };
        let removal = match cli::removal(&data.config, &data.infos(), &alias) {
            Ok(removal) => removal,
            Err(e) => return self.error(&e),
        };
        let mut body = vec![Line::raw(removal.line.clone())];
        if !removal.jumps.is_empty() {
            body.push(Line::styled(
                format!("Still jumps through {alias}: {}", removal.jumps.join(", ")),
                theme::warn(),
            ));
        }
        body.push(Line::raw(""));
        body.push(Line::styled(
            "u undoes it afterwards.".to_owned(),
            theme::dim(),
        ));
        let modal = Confirm::new(&format!("Remove host {alias}?"), body)
            .danger()
            .labels("remove", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        // The question `kw host rm` asks about each key no other host uses.
        let mut delete = Vec::new();
        for key in &removal.unused {
            let (question, choices) = cli::unused_question(key);
            let modal = Choose::new(&question, choices.to_vec()).body(vec![Line::styled(
                format!("{} {}", key.label, key.summary()),
                theme::dim(),
            )]);
            match choose(screen, modal) {
                Ok(Some(1)) => delete.push(key.label.clone()),
                Ok(_) => {}
                Err(e) => return self.error(&e),
            }
        }
        let p = self.p.clone();
        self.act(screen, &format!("removing host {alias}"), true, |app, _| {
            let (_, deleted, refreshed) = cli::save_rm(&p, &alias, &delete)?;
            let mut text = format!("✓ Host {alias} removed");
            for key in &deleted {
                text.push_str(&format!(
                    "\n✓ Key {} deleted ({})",
                    key.label, key.fingerprint
                ));
            }
            for key in removal
                .unused
                .iter()
                .filter(|k| !deleted.iter().any(|d| d.label == k.label))
            {
                text.push_str(&format!(
                    "\n  key {} stays in the vault, linked to no host",
                    key.label
                ));
            }
            if !removal.shared.is_empty() {
                text.push_str(&format!(
                    "\n  still named on: {}",
                    removal.shared.join("; ")
                ));
            }
            if !removal.jumps.is_empty() {
                text.push_str(&format!(
                    "\n  still jump through {alias}: {}",
                    removal.jumps.join(", ")
                ));
            }
            text.push_str("\n  u undoes it");
            app.say(Level::Good, text);
            app.agent_said(&refreshed, None);
            Ok(())
        });
    }

    /// d on an entry that is not a host of its own: removes it.
    fn delete_other(&mut self, screen: &Screen) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        let Some(data) = &self.data else { return };
        let name = entry.name();
        let index = entry.view.index;
        let original = data.config.clone();
        let mut body = vec![Line::styled(
            "It may apply to several hosts. Comment lines that describe the next entry stay.",
            theme::dim(),
        )];
        if !entry.keys.is_empty() {
            body.push(Line::styled(
                format!("Links of its aliases go: {}", entry.keys.join(", ")),
                theme::warn(),
            ));
        }
        body.push(Line::styled("u undoes it afterwards.", theme::dim()));
        let modal = Confirm::new(&format!("Remove {name}?"), body)
            .danger()
            .labels("remove", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        self.act(screen, &format!("removing {name}"), true, |app, _| {
            let mut config = original.clone();
            hosts::remove_entry(&mut config, index)?;
            let (_, refreshed) = save_config(&p, &original, config)?;
            app.say(Level::Good, format!("✓ {name} removed\n  u undoes it"));
            app.agent_said(&refreshed, None);
            Ok(())
        });
    }

    fn start_moving(&mut self, delta: isize) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        let Some(data) = &self.data else { return };
        if entry.view.kind == "global" {
            self.say(
                Level::Info,
                "The global settings stay first: OpenSSH reads them before any entry.",
            );
            return;
        }
        // Rows and entries match only without a filter.
        if !self.places[0].filter.is_empty() {
            self.say(Level::Info, "Clear the filter (esc) to reorder entries.");
            return;
        }
        let index = entry.view.index;
        let name = entry.name();
        self.moving = Some(Moving {
            config: data.config.clone(),
            index,
            name,
            note: None,
        });
        self.move_by(delta);
    }

    fn move_by(&mut self, delta: isize) {
        let Some(moving) = &mut self.moving else {
            return;
        };
        let target = moving.index as isize + delta;
        let moved = usize::try_from(target).ok().and_then(|target| {
            Some((
                config::move_block(&moving.config, moving.index, target)?,
                target,
            ))
        });
        match moved {
            Some((moved, target)) => {
                moving.config = moved;
                moving.index = target;
                moving.note = None;
            }
            // Said where the move is shown.
            None => moving.note = Some("it cannot go past the global settings or the end"),
        }
    }

    pub(crate) fn moving_key(&mut self, key: KeyEvent, screen: &Screen) {
        match key.code {
            KeyCode::Char('J') | KeyCode::Down => self.move_by(1),
            KeyCode::Char('K') | KeyCode::Up => self.move_by(-1),
            KeyCode::Esc => {
                self.moving = None;
                self.say(Level::Info, "Order unchanged.");
            }
            KeyCode::Enter => {
                let Some(moving) = self.moving.take() else {
                    return;
                };
                let Some(data) = &self.data else { return };
                if moving.config == data.config {
                    self.say(Level::Info, "Order unchanged.");
                    return;
                }
                let original = data.config.clone();
                let p = self.p.clone();
                let name = moving.name.clone();
                let index = moving.index;
                self.act(screen, &format!("moving {name}"), true, |app, _| {
                    let (_, refreshed) = save_config(&p, &original, moving.config)?;
                    app.say(
                        Level::Good,
                        format!(
                            "✓ Moved {name} to entry {}; OpenSSH reads entries in this order",
                            index + 1
                        ),
                    );
                    app.agent_said(&refreshed, None);
                    Ok(())
                });
                if let Some(row) = self
                    .data
                    .as_ref()
                    .and_then(|d| d.entries.iter().position(|e| e.view.index == index))
                {
                    self.places[0].selected = row;
                }
            }
            _ => {}
        }
    }

    /// p: `kw host export --entry …`, then its install.
    fn export_preview(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let mut chosen: std::collections::BTreeSet<usize> = data
            .entries
            .iter()
            .filter(|e| {
                data.entry_name(e.view.index)
                    .is_some_and(|name| self.export.contains(&name))
            })
            .map(|e| e.view.index + 1)
            .collect();
        if chosen.is_empty()
            && let Some(entry) = self.selected_entry()
        {
            chosen.insert(entry.view.index + 1);
        }
        let selection = match config::Selection::new(&data.config, &chosen) {
            Ok(selection) => selection,
            Err(e) => return self.error(&e),
        };
        let numbers: Vec<String> = chosen.iter().map(|n| n.to_string()).collect();
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Entries ", theme::dim()),
                Span::raw(numbers.join(", ")),
                Span::styled("  →  ", theme::dim()),
                Span::raw(selection.file.display().to_string()),
            ]),
            Line::from(vec![
                Span::styled("Include ", theme::dim()),
                Span::raw(selection.include_line.trim_end().to_owned()),
            ]),
            Line::raw(""),
        ];
        for line in selection.text.lines() {
            lines.push(Line::styled(super::input::visible(line), theme::accent()));
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "A persistent plaintext copy: it stays on disk when the agent locks.",
            theme::warn(),
        ));
        for warning in &selection.warnings {
            lines.push(Line::styled(format!("⚠ {warning}"), theme::warn()));
        }
        let mut info = Info::new("Selected export (preview)", lines)
            .wide()
            .action('i', "install")
            .action('I', "install + Include");
        let include = match screen.ask(&mut info) {
            Ok(Some('i')) => false,
            Ok(Some('I')) => true,
            Ok(_) => return,
            Err(e) => return self.error(&e),
        };
        let question = if include {
            "Write persistent plaintext AND add its Include to ~/.ssh/config?"
        } else {
            "Write persistent plaintext at the previewed location?"
        };
        let modal = Confirm::new("Install the export", vec![Line::raw(question)]).danger();
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        match selection.install(include) {
            Ok(message) => self.say(Level::Good, format!("✓ {message}")),
            Err(e) => self.error(&e),
        }
    }

    fn select_alias(&mut self, alias: &str) {
        let Some(data) = &self.data else { return };
        if let Some(i) = data
            .entries
            .iter()
            .position(|e| e.alias().is_some_and(|a| a.eq_ignore_ascii_case(alias)))
        {
            self.places[0].filter.clear();
            self.select(i);
        }
    }

    /// The panel after a key was created: its public key, and what to do
    /// with it (copy it, install it with ssh-copy-id, add it to GitHub).
    pub(crate) fn key_panel(
        &mut self,
        screen: &Screen,
        host: &hosts::Host,
        key: &KeyInfo,
        refreshed: &crate::agent::Refreshed,
    ) {
        let steps = pubkey::steps(
            pubkey::ssh_copy_id(host, refreshed),
            pubkey::is_github(host),
        );
        let title = format!("Key {} for {}", key.label, host.name);
        let intro = self.last_message_lines();
        self.public_key_panel(screen, &title, key, steps, intro);
    }

    /// A panel with a public key and the steps for it.
    pub(crate) fn public_key_panel(
        &mut self,
        screen: &Screen,
        title: &str,
        key: &KeyInfo,
        mut steps: Vec<(Choice, pubkey::Step)>,
        intro: Vec<Line<'static>>,
    ) {
        let mut notes: Vec<Line<'static>> = Vec::new();
        loop {
            let mut lines = intro.clone();
            lines.push(Line::from(vec![
                Span::styled("Fingerprint  ", theme::dim()),
                Span::raw(format!("{} {}", key.type_text(), key.fingerprint)),
            ]));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "Public key (for the server's authorized_keys):",
                theme::dim(),
            ));
            lines.push(Line::styled(key.public_line(), theme::key()));
            if !notes.is_empty() {
                lines.push(Line::raw(""));
                lines.extend(notes.iter().cloned());
            }
            let mut info = Info::new(title, lines).style(theme::good());
            for (choice, step) in &steps {
                let (letter, label) = match step {
                    pubkey::Step::Copy(..) => ('c', "copy"),
                    pubkey::Step::CopyId(_) => ('i', "ssh-copy-id"),
                    pubkey::Step::GitHub(_) => ('g', "add to GitHub"),
                };
                let _ = choice;
                info = info.action(letter, label);
            }
            let pressed = match screen.ask(&mut info) {
                Ok(Some(c)) => c,
                _ => return,
            };
            let Some(position) = steps.iter().position(|(_, step)| {
                matches!(
                    (step, pressed),
                    (pubkey::Step::Copy(..), 'c')
                        | (pubkey::Step::CopyId(_), 'i')
                        | (pubkey::Step::GitHub(_), 'g')
                )
            }) else {
                continue;
            };
            let (choice, step) = steps.remove(position);
            let result = if step.needs_terminal() {
                screen
                    .suspend(&choice.value, || pubkey::run(&step, key, true))
                    .and_then(|r| r)
            } else {
                pubkey::run(&step, key, false)
            };
            self.collect(screen);
            match result {
                Ok(()) => {
                    notes.push(Line::styled(format!("✓ {}", step.done()), theme::good()));
                    self.say(Level::Good, format!("✓ {}", step.done()));
                    if !matches!(step, pubkey::Step::Copy(..)) {
                        self.published(std::slice::from_ref(&key.fingerprint));
                    }
                }
                Err(e) => {
                    notes.push(Line::styled(
                        format!("✗ {}: {e:#}", choice.value),
                        theme::bad(),
                    ));
                    self.warnings.push(format!("{}: {e:#}", choice.value));
                    // Failed steps may be tried again.
                    steps.insert(position, (choice, step));
                }
            }
        }
    }
}

/// The settings a host form gives, as `kw host add` writes them.
fn form_ops(form: &Form, jump: Option<String>) -> Vec<hosts::Op> {
    let text = |i: usize| -> Option<String> {
        let value = form.value(i);
        (!value.is_empty()).then(|| value.to_owned())
    };
    let port = text(3).and_then(|p| p.parse::<u16>().ok());
    cli::add_ops(text(1).unwrap_or_default(), text(2), port, jump)
}

/// What an edit form changes, as `kw host edit` lists it.
fn changes(host: &hosts::Host, form: &Form) -> Vec<(&'static str, String, String)> {
    let mut changes = Vec::new();
    if form.value(0) != host.name {
        changes.push(("Alias", host.name.clone(), form.value(0).to_owned()));
    }
    for (index, what, now) in [(1, "HostName", &host.hostname), (2, "User", &host.user)] {
        let value = form.value(index);
        if now.as_deref().unwrap_or("") != value {
            let to = if value.is_empty() {
                "(removed)".to_owned()
            } else {
                value.to_owned()
            };
            changes.push((what, now.clone().unwrap_or_default(), to));
        }
    }
    let port_now = host.port.map(|p| p.to_string()).unwrap_or_default();
    if form.value(3) != port_now {
        let to = if form.value(3).is_empty() {
            "(removed: 22)".to_owned()
        } else {
            form.value(3).to_owned()
        };
        changes.push(("Port", port_now, to));
    }
    if form.value(4) != host.jump.as_deref().unwrap_or("none") {
        changes.push((
            "ProxyJump",
            host.jump.clone().unwrap_or("none".into()),
            form.value(4).to_owned(),
        ));
    }
    if !form.value(5).starts_with("Keep:") {
        changes.push(("Key", String::new(), form.value(5).to_owned()));
    }
    changes
}

/// The key menu of `kw host add/edit`; for "Import from file…" also the
/// file, its passphrase and a label. None when cancelled.
#[allow(clippy::type_complexity)]
fn pick_key(
    screen: &Screen,
    data: &Data,
    infos: &[KeyInfo],
    alias: &str,
    current: Option<&[KeyInfo]>,
) -> Result<Option<(Pick, Option<(KeyPlan, Option<String>)>)>> {
    let (choices, mut picks): (Vec<_>, Vec<_>) = cli::key_menu(data, infos, alias, current)
        .into_iter()
        .unzip();
    let modal = Choose::new(&format!("Key for {alias}"), choices);
    let Some(index) = choose(screen, modal)? else {
        return Ok(None);
    };
    let pick = picks.swap_remove(index);
    if !matches!(pick, Pick::File) {
        return Ok(Some((pick, None)));
    }
    // "Import from file…": a private key file, its passphrase and a label.
    let default = cli::default_key_file()?
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let mut ask = Ask::new(
        "Import from file",
        vec![Line::raw("OpenSSH private key file (Ed25519 or RSA):")],
        &default,
    )
    .check(|path| {
        let path = crate::ui::expand_home(path)?;
        vault::read_key_file(&path).map(drop)
    });
    let Some(path) = screen.ask(&mut ask)? else {
        return Ok(None);
    };
    let file = crate::ui::expand_home(&path)?;
    let bytes = vault::read_key_file(&file)?;
    let key = vault::decode_private(&bytes, None, || {
        let mut modal =
            Passphrase::new(&format!("SSH key passphrase for {}", file.display()), None);
        screen
            .ask(&mut modal)?
            .ok_or_else(|| Exit::failed("cancelled; nothing was changed").into())
    })?;
    let plan = cli::file_plan(data, &file, key, || {
        let suggestion = cli::file_label(data, &file, alias).unwrap_or_default();
        let mut ask = Ask::new(
            "Label for the key",
            vec![Line::raw(format!(
                "A label for the key from {}:",
                file.display()
            ))],
            &suggestion,
        )
        .check(|label| cli::check_new_label(data, label));
        screen
            .ask(&mut ask)?
            .ok_or_else(|| Exit::failed("cancelled; nothing was changed").into())
    })?;
    Ok(Some((Pick::File, Some(plan))))
}

/// The key plan of a menu choice, against the vault as it is now.
fn plan_for(vault: &impl Known, alias: &str, pick: Pick) -> Result<KeyPlan> {
    Ok(match pick {
        Pick::Keep => KeyPlan::Keep,
        Pick::Nothing => KeyPlan::Nothing,
        Pick::Existing(label) => KeyPlan::Existing(label),
        Pick::New(kind) => cli::new_key(vault, alias, kind, None)?,
        Pick::File => bail!("no key file was chosen"),
    })
}

fn pick_text(data: &Data, alias: &str, pick: &Pick) -> String {
    let label = cli::label_for(data, alias);
    match pick {
        Pick::Keep => "unchanged".into(),
        Pick::Nothing => "No key".into(),
        Pick::Existing(label) => format!("Use existing: {label}"),
        Pick::New(KeyKind::Ed25519) => format!("New Ed25519 key \"{label}\" (recommended)"),
        Pick::New(KeyKind::Rsa) => {
            format!("New RSA {} key \"{label}\"", vault::DEFAULT_RSA_BITS)
        }
        Pick::File => "Import from file…".into(),
    }
}

fn set_key_label(form: &mut Form, data: &Data, pick: &Pick, file: &str) {
    let label = match (file.is_empty(), pick) {
        (false, _) => file.to_owned(),
        (true, Pick::New(KeyKind::Ed25519)) => {
            "New Ed25519 key, named after the host (recommended)".to_owned()
        }
        (true, Pick::New(KeyKind::Rsa)) => format!(
            "New RSA {} key, named after the host",
            vault::DEFAULT_RSA_BITS
        ),
        (true, pick) => pick_text(data, form.value(0), pick),
    };
    form.set_pick(5, &label);
}

/// The jump menu of `kw host add/edit`; Some(None) for "none".
fn pick_jump(
    screen: &Screen,
    data: &Data,
    alias: &str,
    current: Option<&str>,
) -> Result<Option<Option<String>>> {
    let others = cli::jump_options(&data.config, alias, current);
    let mut items = vec![Choice::new("none", "connect directly")];
    for (other, detail) in &others {
        items.push(Choice::new(other.clone(), detail.clone()));
    }
    let selected = current
        .and_then(|c| others.iter().position(|(o, _)| o.eq_ignore_ascii_case(c)))
        .map_or(0, |i| i + 1);
    let modal = Choose::new("Jump through", items).selected(selected);
    Ok(choose(screen, modal)?.map(|i| (i > 0).then(|| others[i - 1].0.clone())))
}

/// Saves `config` in place of `original` (which the vault must still
/// hold); key links of aliases it no longer names go, as after any edit of
/// the configuration's text.
fn save_config(
    p: &crate::Paths,
    original: &str,
    config: String,
) -> Result<(Vec<String>, crate::agent::Refreshed)> {
    vault::change(p, |v| {
        anyhow::ensure!(
            v.config == original,
            "the vault's configuration changed meanwhile; nothing was saved (F5 reads it again)"
        );
        v.config = config;
        Ok(v.drop_removed_links(original))
    })
    .context("save the SSH configuration")
}

/// The entries of a configuration being reordered.
fn moved_entries(data: &Data, config: &str) -> Vec<Entry> {
    let infos = data.infos();
    hosts::views(config, &infos)
        .into_iter()
        .filter(|v| !(v.kind == "global" && v.options.is_empty() && v.text.trim().is_empty()))
        .map(|view| {
            let before = data
                .entries
                .iter()
                .find(|e| e.view.header == view.header && e.view.kind == view.kind);
            Entry {
                keys: before.map(|e| e.keys.clone()).unwrap_or_default(),
                change: before.and_then(|e| e.change),
                used_by: Vec::new(),
                view,
            }
        })
        .collect()
}

/// The details of an entry.
fn entry_details(data: &Data, entry: &Entry, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let none = || vec![Span::styled("—", theme::dim())];
    let value = |text: &Option<String>| match text {
        Some(text) => vec![Span::raw(text.clone())],
        None => none(),
    };
    if let Some(host) = &entry.view.host {
        lines.push(detail("HostName", value(&host.hostname)));
        lines.push(detail("User", value(&host.user)));
        lines.push(detail(
            "Port",
            match host.port {
                Some(port) => vec![Span::raw(port.to_string())],
                None => vec![Span::styled("22", theme::dim())],
            },
        ));
        lines.push(detail("Jump", value(&host.jump)));
    } else {
        let what = match entry.view.kind {
            "global" if entry.view.options.is_empty() => {
                "Comments at the top of the file; no settings.".to_owned()
            }
            "global" => "Settings for every host, read before any entry.".to_owned(),
            "match" => format!("Applies when {} matches.", entry.view.header),
            _ => format!(
                "Applies to every host matching {}.",
                entry.view.patterns.join(" ")
            ),
        };
        lines.extend(widgets::wrapped(
            &what,
            width.saturating_sub(2),
            theme::dim(),
        ));
    }
    // Keys, with what the agent holds.
    if entry.keys.is_empty() {
        if entry.view.host.is_some() {
            lines.push(detail(
                "Key",
                vec![Span::styled("none (k links one)", theme::dim())],
            ));
        }
    } else {
        for (i, label) in entry.keys.iter().enumerate() {
            let key = data.key(label);
            let mut spans = vec![Span::styled(
                label.clone(),
                theme::key().add_modifier(ratatui::style::Modifier::BOLD),
            )];
            if let Some(key) = key {
                spans.push(Span::styled(
                    format!("  {}", key.info.type_text()),
                    theme::dim(),
                ));
                spans.push(match key.loaded {
                    Some(true) => Span::styled("  ● in agent", theme::good()),
                    Some(false) => Span::styled("  ○ not in agent", theme::warn()),
                    None => Span::styled(format!("  ○ {}", data.agent_absent()), theme::dim()),
                });
            }
            lines.push(detail(if i == 0 { "Key" } else { "" }, spans));
            if let Some(key) = key {
                lines.push(Line::styled(
                    format!(" {}", key.info.fingerprint),
                    theme::dim(),
                ));
            }
        }
    }
    let also: Vec<&(String, String)> = entry
        .view
        .options
        .iter()
        .filter(|(name, _)| {
            entry.view.host.is_none()
                || !["hostname", "user", "port", "proxyjump"]
                    .contains(&name.to_lowercase().as_str())
        })
        .collect();
    for (i, (name, value)) in also.iter().enumerate() {
        let label = if entry.view.host.is_some() {
            "Also"
        } else {
            "Settings"
        };
        lines.push(detail(
            if i == 0 { label } else { "" },
            vec![
                Span::styled(format!("{name} "), theme::plain()),
                Span::styled(value.clone(), theme::accent()),
            ],
        ));
    }
    if !entry.used_by.is_empty() {
        for (i, user) in entry.used_by.iter().enumerate() {
            lines.push(detail(
                if i == 0 { "Used by" } else { "" },
                vec![
                    Span::raw(user.trim_end_matches("[shared]").trim_end().to_owned()),
                    Span::styled(" (ProxyJump)", theme::dim()),
                ],
            ));
        }
    }
    for (i, comment) in entry.view.comment.iter().enumerate() {
        lines.push(detail(
            if i == 0 { "Comment" } else { "" },
            vec![Span::styled(comment.clone(), theme::dim())],
        ));
    }
    match entry.change {
        Some("+") => lines.push(detail(
            "Sync",
            vec![Span::styled("+ added since the last push", theme::good())],
        )),
        Some(_) => lines.push(detail(
            "Sync",
            vec![Span::styled("~ changed since the last push", theme::warn())],
        )),
        None => {}
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        format!("Source · entry {}", entry.view.index + 1),
        theme::dim(),
    ));
    for line in entry.view.text.lines() {
        lines.push(Line::styled(
            format!("  {}", super::input::visible(line.trim_end_matches('\r'))),
            theme::dim(),
        ));
    }
    lines
}
