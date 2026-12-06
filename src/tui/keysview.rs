//! The Keys tab (SSH keys: `kw key`) and the GPG tab (OpenPGP keys:
//! `kw gpg`).
use super::{
    Screen,
    app::{App, Focus, Level, Tab, choices, choose, detail},
    data::{Data, Gpg, Key},
    forms::{Field, Form, Out},
    modal::{Ask, Choose, Confirm, Info},
    theme, widgets,
};
use crate::{
    agent,
    cli::{gpg as cli_gpg, key as cli, pubkey},
    gpg::{self, Algorithm, Expiry, KeyType},
    vault::{self, KeyInfo, KeyKind, Known, Storage},
};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::Rect,
    style::Modifier,
    text::{Line, Span},
    widgets::Paragraph,
};
use zeroize::Zeroizing;

pub const BAR: &[(&str, &str)] = &[
    ("n", "new"),
    ("c", "copy"),
    ("g", "GitHub"),
    ("r", "rotate"),
    ("d", "delete"),
    ("i", "import"),
    ("/", "filter"),
];

pub const HELP: &[(&str, &str)] = &[
    (
        "n",
        "new key, made in memory and stored encrypted (kw key new)",
    ),
    ("c", "copy the public key to the clipboard"),
    (
        "g",
        "add the public key to your GitHub account (gh ssh-key add)",
    ),
    (
        "r",
        "rotate: a new key for the same hosts; the old one stays (kw key rotate)",
    ),
    (
        "f",
        "finish a rotation: retire the old key (kw key rotate --finish)",
    ),
    (
        "d",
        "remove the key; a linked key asks, naming its hosts (kw key rm)",
    ),
    ("i", "import an OpenSSH private key file (kw key import)"),
];

pub const GPG_BAR: &[(&str, &str)] = &[
    ("n", "new"),
    ("a", "add subkey"),
    ("*", "★ subkey"),
    ("s", "default"),
    ("r", "revoke"),
    ("d", "delete"),
    ("g", "GitHub"),
];

pub const GPG_DETAIL_BAR: &[(&str, &str)] = &[
    ("↑↓", "subkey"),
    ("*", "make ★"),
    ("r", "revoke subkey"),
    ("←", "list"),
];

pub const GPG_HELP: &[(&str, &str)] = &[
    (
        "n",
        "new key: name, email, label, expiry, passphrase (kw gpg new)",
    ),
    (
        "a",
        "add a signing subkey; it becomes ★ (kw gpg subkey new)",
    ),
    (
        "*",
        "make a subkey ★: it signs from now on (kw gpg subkey use)",
    ),
    (
        "r",
        "list: revoke the whole key; details: revoke the subkey",
    ),
    (
        "s",
        "make it this machine's default key, or clear that (kw gpg use)",
    ),
    ("d", "remove the key from the vault (kw gpg rm)"),
    ("g", "add the public key to GitHub (gh gpg-key add)"),
    ("→", "the details: ↑↓ chooses a subkey"),
];

impl App {
    fn selected_key(&self) -> Option<&Key> {
        if self.tab != Tab::Keys {
            return None;
        }
        self.data.as_ref()?.keys.get(self.current()?)
    }

    fn selected_gpg(&self) -> Option<&Gpg> {
        if self.tab != Tab::Gpg {
            return None;
        }
        self.data.as_ref()?.gpg.get(self.current()?)
    }

    pub(crate) fn keys_key(&mut self, key: KeyEvent, screen: &Screen) -> bool {
        match key.code {
            KeyCode::Char('n') => self.new_key(screen),
            KeyCode::Char('c') => self.key_step(screen, 'c'),
            KeyCode::Char('g') => self.key_step(screen, 'g'),
            KeyCode::Char('r') => self.rotate(screen),
            KeyCode::Char('f') => self.finish(screen),
            KeyCode::Char('d') | KeyCode::Delete => self.delete_key(screen),
            KeyCode::Char('i') => self.import_key(screen),
            KeyCode::Enter if self.focus == Focus::List => self.focus = Focus::Details,
            _ => return false,
        }
        true
    }

    pub(crate) fn gpg_key(&mut self, key: KeyEvent, screen: &Screen) -> bool {
        let details = self.focus == Focus::Details;
        match key.code {
            KeyCode::Down if details => {
                let n = self
                    .selected_gpg()
                    .and_then(|g| g.info.subkeys.as_ref())
                    .map_or(0, Vec::len);
                self.subkey = (self.subkey + 1).min(n.saturating_sub(1));
            }
            KeyCode::Up if details => {
                self.subkey = self.subkey.saturating_sub(1);
            }
            KeyCode::Char('n') => self.new_gpg(screen),
            KeyCode::Char('a') => self.add_subkey(screen),
            KeyCode::Char('*') => self.star(screen),
            KeyCode::Char('s') => self.set_default(screen),
            KeyCode::Char('r') if details => self.revoke_subkey(screen),
            KeyCode::Char('r') => self.revoke_gpg(screen),
            KeyCode::Char('d') | KeyCode::Delete => self.delete_gpg(screen),
            KeyCode::Char('g') => self.upload_gpg(screen),
            KeyCode::Enter if !details => {
                self.focus = Focus::Details;
                self.subkey = 0;
            }
            _ => return false,
        }
        true
    }

    // -----------------------------------------------------------------------
    // Drawing

    pub(crate) fn draw_keys(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(data) = &self.data else { return };
        let rows = self.rows();
        let mut title = vec![
            Span::styled("SSH keys", theme::bold()),
            Span::styled(format!(" {}", rows.len()), theme::dim()),
        ];
        if !self.places[1].filter.is_empty() {
            title.push(Span::styled(
                format!(" · filter “{}”", self.places[1].filter),
                theme::accent(),
            ));
        }
        let inner = self.pane(f, area, title, focused);
        let width = inner.width as usize;
        let label_w = rows
            .iter()
            .map(|&i| widgets::width(&data.keys[i].info.label))
            .max()
            .unwrap_or(0)
            .clamp(5, 18)
            .min(width / 3);
        let type_w = 8;
        // The fingerprint only where there is room (the details show it).
        let fp_w = match width {
            76.. => 18,
            56.. => 10,
            _ => 0,
        };
        let fp_gap = usize::from(fp_w > 0);
        let hosts_w = width.saturating_sub(2 + label_w + 1 + type_w + 1 + fp_w + fp_gap + 7);
        let header = Line::from(vec![
            Span::raw("  "),
            Span::styled(widgets::cell("LABEL", label_w), theme::dim()),
            Span::raw(" "),
            Span::styled(widgets::cell("TYPE", type_w), theme::dim()),
            Span::raw(" "),
            Span::styled(widgets::cell("SHA256", fp_w), theme::dim()),
            Span::raw(" ".repeat(fp_gap)),
            Span::styled(widgets::cell("HOSTS", hosts_w), theme::dim()),
            Span::styled(" AGENT", theme::dim()),
        ]);
        let mut lines = Vec::new();
        for &i in &rows {
            let key = &data.keys[i];
            let mark = change_mark(key.change);
            let hosts = if key.info.hosts.is_empty() {
                Span::styled(widgets::cell("—", hosts_w), theme::dim())
            } else {
                Span::raw(widgets::cell(&key.info.hosts.join(", "), hosts_w))
            };
            let label_style = if key.info.replaces.is_some() {
                theme::key().add_modifier(Modifier::ITALIC)
            } else {
                theme::key().add_modifier(Modifier::BOLD)
            };
            lines.push(Line::from(vec![
                Span::raw(" "),
                mark,
                Span::styled(widgets::cell(&key.info.label, label_w), label_style),
                Span::raw(" "),
                Span::styled(widgets::cell(&key.info.type_text(), type_w), theme::dim()),
                Span::raw(" "),
                Span::styled(
                    widgets::cell(&short_fp(&key.info.fingerprint, fp_w), fp_w),
                    theme::dim(),
                ),
                Span::raw(" ".repeat(fp_gap)),
                hosts,
                agent_dot(key.loaded),
            ]));
        }
        self.table(
            f,
            inner,
            header,
            lines,
            focused,
            "No SSH keys yet. Press n to make one, or i to import a key file.",
        );
    }

    pub(crate) fn draw_key_details(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(key) = self.selected_key() else {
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
        let info = key.info.clone();
        let loaded = key.loaded;
        let change = key.change;
        let absent = self.data.as_ref().map_or("agent off", Data::agent_absent);
        let pending = self
            .data
            .as_ref()
            .and_then(|d| {
                d.keys
                    .iter()
                    .find(|k| k.info.replaces.as_deref() == Some(&info.label))
            })
            .map(|k| k.info.label.clone());
        let title = vec![Span::styled(
            info.label.clone(),
            theme::key().add_modifier(Modifier::BOLD),
        )];
        let inner = self.pane(f, area, title, focused);
        let width = inner.width.saturating_sub(1) as usize;
        let mut lines = vec![
            detail("Type", vec![Span::raw(info.type_text())]),
            detail("Fingerprint", vec![]),
            Line::styled(format!(" {}", info.fingerprint), theme::plain()),
            detail("Storage", vec![Span::raw(info.storage_text())]),
            detail(
                "Hosts",
                if info.hosts.is_empty() {
                    vec![Span::styled("none", theme::dim())]
                } else {
                    vec![Span::raw(info.hosts.join(", "))]
                },
            ),
            detail(
                "Agent",
                vec![match loaded {
                    Some(true) => Span::styled("● holds it", theme::good()),
                    Some(false) => Span::styled("○ does not hold it", theme::warn()),
                    None => Span::styled(format!("○ {absent}"), theme::dim()),
                }],
            ),
        ];
        if let Some(comment) = &info.comment {
            lines.push(detail("Comment", vec![Span::raw(comment.clone())]));
        }
        if let Some(old) = &info.replaces {
            lines.push(detail(
                "Rotation",
                vec![Span::styled(
                    format!("replaces {old}; f retires {old}"),
                    theme::warn(),
                )],
            ));
        }
        if let Some(new) = &pending {
            lines.push(detail(
                "Rotation",
                vec![Span::styled(
                    format!("{new} replaces it; f retires this key"),
                    theme::warn(),
                )],
            ));
        }
        match change {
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
        lines.push(Line::styled("Public key (c copies it)", theme::dim()));
        lines.push(Line::styled(info.public_line(), theme::key()));
        let lines = super::app::wrap_details(lines, width);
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

    pub(crate) fn draw_gpg(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(data) = &self.data else { return };
        let rows = self.rows();
        let mut title = vec![
            Span::styled("OpenPGP keys", theme::bold()),
            Span::styled(format!(" {}", rows.len()), theme::dim()),
        ];
        if !self.places[2].filter.is_empty() {
            title.push(Span::styled(
                format!(" · filter “{}”", self.places[2].filter),
                theme::accent(),
            ));
        }
        let inner = self.pane(f, area, title, focused);
        let width = inner.width as usize;
        let label_w = rows
            .iter()
            .map(|&i| widgets::width(&data.gpg[i].info.label))
            .max()
            .unwrap_or(0)
            .clamp(5, 16)
            .min(width / 3);
        // The ★ subkey's long ID, its last 8 digits where room is short,
        // and the state only where it fits.
        let exp_w = 10;
        let rest = width.saturating_sub(2 + label_w + 1 + exp_w + 1);
        let star_w = if rest >= 18 { 18 } else { 10 };
        let state_w = rest.saturating_sub(star_w + 1);
        let state_w = if state_w >= 8 { state_w } else { 0 };
        let header = Line::from(vec![
            Span::raw("  "),
            Span::styled(widgets::cell("LABEL", label_w), theme::dim()),
            Span::raw(" "),
            Span::styled(
                widgets::cell(
                    if star_w < 18 {
                        "★ SUBKEY"
                    } else {
                        "★ SIGNS WITH"
                    },
                    star_w,
                ),
                theme::dim(),
            ),
            Span::raw(" "),
            Span::styled(widgets::cell("EXPIRES", exp_w), theme::dim()),
            Span::raw(" "),
            Span::styled(widgets::cell("STATE", state_w), theme::dim()),
        ]);
        let mut lines = Vec::new();
        for &i in &rows {
            let key = &data.gpg[i];
            let info = &key.info;
            let star = info
                .signing_key
                .as_deref()
                .map(|fp| {
                    let id = long_id(fp);
                    let id = if star_w < 18 {
                        &id[id.len().saturating_sub(8)..]
                    } else {
                        &id
                    };
                    format!("★ {id}")
                })
                .unwrap_or_else(|| "—".into());
            let expires = info
                .expires
                .as_deref()
                .map(|e| e.get(..10).unwrap_or(e).to_owned())
                .unwrap_or_else(|| "never".into());
            let (state, style) = gpg_state(key);
            lines.push(Line::from(vec![
                Span::raw(" "),
                change_mark(key.change),
                Span::styled(widgets::cell(&info.label, label_w), theme::gpg()),
                Span::raw(" "),
                Span::styled(widgets::cell(&star, star_w), theme::plain()),
                Span::raw(" "),
                Span::styled(widgets::cell(&expires, exp_w), theme::dim()),
                Span::raw(" "),
                Span::styled(widgets::cell(&state, state_w), style),
            ]));
        }
        self.table(
            f,
            inner,
            header,
            lines,
            focused,
            "No OpenPGP keys yet. Press n to make one for signing commits.",
        );
    }

    pub(crate) fn draw_gpg_details(&mut self, f: &mut Frame, area: Rect, focused: bool) {
        let Some(key) = self.selected_gpg() else {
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
        let info = key.info.clone();
        let loaded = key.loaded;
        let absent = self.data.as_ref().map_or("agent off", Data::agent_absent);
        let title = vec![Span::styled(info.label.clone(), theme::gpg())];
        let inner = self.pane(f, area, title, focused);
        let mut lines = vec![
            detail(
                "Primary",
                vec![Span::styled("certifies only; subkeys sign", theme::dim())],
            ),
            Line::styled(format!(" {}", info.fingerprint), theme::plain()),
        ];
        for (i, uid) in info.user_ids.iter().enumerate() {
            lines.push(detail(
                if i == 0 { "User ID" } else { "" },
                vec![Span::raw(super::input::visible(uid))],
            ));
        }
        lines.push(detail("Storage", vec![Span::raw(info.storage_text())]));
        let usage = info.usage_text();
        lines.push(detail(
            "Status",
            vec![Span::styled(
                usage.clone(),
                if info.problem.is_some() {
                    theme::bad()
                } else if info.signing_capable {
                    theme::good()
                } else {
                    theme::warn()
                },
            )],
        ));
        lines.push(detail("Expiry", vec![Span::raw(info.expiry_text())]));
        lines.push(detail(
            "Default",
            vec![if info.default {
                Span::styled("yes: signs when a program names no key", theme::good())
            } else {
                Span::styled("no (s makes it the default)", theme::dim())
            }],
        ));
        lines.push(detail(
            "Agent",
            vec![match loaded {
                Some(true) => Span::styled("● holds its signing key", theme::good()),
                Some(false) => Span::styled("○ not loaded (kw agent unlock)", theme::warn()),
                None => Span::styled(format!("○ {absent}"), theme::dim()),
            }],
        ));
        if info.revocation_certificate {
            lines.push(detail(
                "Revocation",
                vec![Span::styled("certificate kept in the vault", theme::dim())],
            ));
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled("Subkeys (★ signs for the key)", theme::dim()));
        let mut lines = super::app::wrap_details(lines, inner.width.saturating_sub(1) as usize);
        let subkeys = info.subkeys.clone().unwrap_or_default();
        self.subkey = self.subkey.min(subkeys.len().saturating_sub(1));
        // The rows of the selected subkey, to keep in view.
        let mut selected = 0..0;
        for (i, sub) in subkeys.iter().enumerate() {
            let mut notes = vec![if sub.signing { "signing" } else { "other use" }];
            if sub.revoked {
                notes.push("revoked");
            } else if !sub.valid {
                notes.push("not valid now");
            }
            let until = sub
                .expires
                .as_deref()
                .map(|e| e.get(..10).unwrap_or(e).to_owned())
                .unwrap_or_else(|| "no expiry".into());
            let star = if sub.star { "★" } else { " " };
            let text = format!(
                "{star} {}  {}, {} → {until}",
                long_id(&sub.fingerprint),
                notes.join(", "),
                sub.created.get(..10).unwrap_or(&sub.created)
            );
            let style = if focused && i == self.subkey {
                theme::selected()
            } else if sub.revoked || !sub.valid {
                theme::dim()
            } else if sub.star {
                theme::good()
            } else {
                theme::plain()
            };
            let start = lines.len();
            for line in widgets::wrap(&text, inner.width.saturating_sub(2) as usize) {
                lines.push(Line::styled(format!(" {line}"), style));
            }
            if i == self.subkey {
                selected = start..lines.len();
            }
        }
        let room = inner.height as usize;
        let scroll = if focused {
            // The selected subkey in view, as low as it needs to be.
            selected.end.saturating_sub(room).min(selected.start)
        } else {
            0
        };
        let (above, below) = (scroll > 0, lines.len() > room + scroll);
        f.render_widget(
            Paragraph::new(lines).scroll((scroll as u16, 0)),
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
    // SSH keys

    /// n: `kw key new` as a form.
    fn new_key(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let fields = vec![
            Field::text("Label", "").check(|l| {
                vault::check_label(l, "key")?;
                anyhow::ensure!(
                    !data.has_key(l),
                    crate::error::Exit::input(format!("key label {l} already exists"))
                );
                Ok(())
            }),
            Field::choice("Type", &["Ed25519", "RSA"], 0).hint("Ed25519 is recommended"),
            Field::text("RSA bits", "4096").check(|b| {
                b.parse::<usize>()
                    .map(drop)
                    .map_err(|_| anyhow::anyhow!("enter a number of bits, e.g. 4096"))
            }),
            Field::text("Hosts", "")
                .check(|h| {
                    let hosts = host_list(h);
                    if hosts.is_empty() {
                        return Ok(());
                    }
                    vault::check_hosts(&hosts)?;
                    data.check_defined(&hosts)
                })
                .hint("aliases to link, comma separated (optional)"),
            Field::text("Comment", "")
                .check(|c| {
                    if c.is_empty() {
                        Ok(())
                    } else {
                        vault::check_comment(c)
                    }
                })
                .hint("ends the public key line, e.g. you@laptop"),
        ];
        let mut form = Form::new("New SSH key", fields)
            .note(vec![Line::styled(
                "Made in memory and stored encrypted in the vault; the private key is never \
                 written to disk.",
                theme::dim(),
            )])
            .on_change(|fields| fields[2].hidden = fields[1].value() != "RSA");
        loop {
            match screen.ask(&mut form) {
                Ok(Out::Save) if form.validate() => break,
                Ok(Out::Cancel) => return,
                Err(e) => {
                    drop(form);
                    return self.error(&e);
                }
                _ => {}
            }
        }
        let label = form.value(0).to_owned();
        let kind = if form.choice(1) == 1 {
            KeyKind::Rsa
        } else {
            KeyKind::Ed25519
        };
        let bits = (kind == KeyKind::Rsa).then(|| form.value(2).parse().unwrap_or(4096));
        let hosts = host_list(form.value(3));
        let comment = Some(form.value(4).to_owned()).filter(|c| !c.is_empty());
        drop(form);
        let p = self.p.clone();
        let mut made = None;
        self.act(screen, &format!("making key {label}"), true, |app, _| {
            let vault = vault::load(&p)?;
            cli::check_new(&vault, &label, kind, bits, &hosts, comment.as_deref())?;
            drop(vault);
            let (info, refreshed) = cli::save_new(&p, &label, kind, bits, &hosts, comment)?;
            let mut text = format!("✓ Key {} created ({})", info.label, info.summary());
            if !info.hosts.is_empty() {
                text.push_str(&format!(" and linked to {}", info.hosts.join(", ")));
            }
            app.say(Level::Good, text);
            let subject = (!info.hosts.is_empty()).then_some("the key");
            app.agent_said(&refreshed, subject);
            made = Some(info);
            Ok(())
        });
        if let Some(info) = made {
            if let Some(i) = self
                .data
                .as_ref()
                .and_then(|d| d.keys.iter().position(|k| k.info.label == info.label))
            {
                self.select(i);
            }
            let steps = pubkey::steps(None, true);
            let intro = self.last_message_lines();
            self.public_key_panel(screen, &format!("Key {}", info.label), &info, steps, intro);
        }
    }

    /// c / g: copy the public key, or add it to GitHub.
    fn key_step(&mut self, screen: &Screen, which: char) {
        let Some(key) = self.selected_key() else {
            return;
        };
        let info = key.info.clone();
        let step = pubkey::steps(None, true).into_iter().find(|(_, step)| {
            matches!(
                (step, which),
                (pubkey::Step::Copy(..), 'c') | (pubkey::Step::GitHub(_), 'g')
            )
        });
        let Some((choice, step)) = step else {
            let missing = if which == 'c' {
                "No clipboard program (pbcopy, wl-copy or xclip) was found."
            } else {
                "The GitHub CLI (gh) is not installed."
            };
            self.say(Level::Error, format!("error: {missing}"));
            return;
        };
        if which == 'g' {
            let modal = Confirm::new(
                "Add to GitHub",
                vec![Line::raw(format!(
                    "Add SSH key {} to your GitHub account with gh ssh-key add?",
                    info.label
                ))],
            );
            if !self.confirm(screen, modal).unwrap_or(false) {
                return;
            }
        }
        let result = pubkey::run(&step, &info, false);
        self.collect(screen);
        match result {
            Ok(()) => {
                self.say(Level::Good, format!("✓ {} ({})", step.done(), info.label));
                if which == 'g' {
                    self.published(std::slice::from_ref(&info.fingerprint));
                }
            }
            Err(e) => self.say(Level::Error, format!("error: {}: {e:#}", choice.value)),
        }
    }

    /// r: `kw key rotate`: a new key for the same hosts, then the panel to
    /// install it, test it and retire the old one.
    fn rotate(&mut self, screen: &Screen) {
        let Some(key) = self.selected_key() else {
            return;
        };
        let Some(data) = &self.data else { return };
        let plan = match cli::rotation(data, &data.infos(), &key.info.label, None, None) {
            Ok(plan) => plan,
            Err(e) => return self.error(&e),
        };
        let mut body = vec![Line::raw(format!(
            "A new {} key {} is made for the hosts of {}. Both are offered while you install \
             the new public key; the old one stays until you finish.",
            match plan.kind {
                KeyKind::Ed25519 => "Ed25519".to_owned(),
                KeyKind::Rsa => format!("RSA {}", plan.bits.unwrap_or(4096)),
            },
            plan.label,
            plan.old.label
        ))];
        if plan.hosts.is_empty() {
            body.push(Line::styled(
                format!("{} is linked to no host.", plan.old.label),
                theme::dim(),
            ));
        } else {
            for host in &plan.hosts {
                body.push(Line::styled(
                    format!("  {}  {}", host.name, host.destination()),
                    theme::dim(),
                ));
            }
        }
        let modal = Confirm::new(&format!("Rotate key {}?", plan.old.label), body)
            .labels("rotate", "cancel");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        let mut made = None;
        self.act(
            screen,
            &format!("rotating key {}", plan.old.label),
            true,
            |app, _| {
                let vault = vault::load(&p)?;
                // As `kw key rotate`: checked against the vault as it is now.
                let plan = cli::rotation(&vault, &vault.keys(), &plan.old.label, None, None)?;
                drop(vault);
                let (old, new, key, refreshed) = cli::save_rotation(&p, &plan)?;
                app.say(
                    Level::Good,
                    format!(
                        "✓ Key {} created ({}) to replace {}",
                        new.label,
                        new.summary(),
                        old.label
                    ),
                );
                app.agent_said(&refreshed, Some("both keys"));
                made = Some((old, new, key, refreshed, plan.hosts));
                Ok(())
            },
        );
        let Some((old, new, key, refreshed, hosts)) = made else {
            return;
        };
        self.rotation_panel(screen, old, new, key, refreshed, hosts);
    }

    /// After `rotate`: install the new key, test a login with only it,
    /// retire the old one.
    fn rotation_panel(
        &mut self,
        screen: &Screen,
        old: KeyInfo,
        new: KeyInfo,
        key: ssh_key::PrivateKey,
        mut refreshed: agent::Refreshed,
        hosts: Vec<crate::config::hosts::Host>,
    ) {
        let mut steps = pubkey::steps(
            hosts
                .first()
                .and_then(|h| pubkey::ssh_copy_id(h, &refreshed)),
            hosts.iter().any(pubkey::is_github),
        );
        let mut notes: Vec<Line<'static>> = Vec::new();
        let mut tested: Option<bool> = None;
        loop {
            let mut lines = vec![Line::raw(format!(
                "{} replaces {}. Both keys are offered for {} until you finish.",
                new.label,
                old.label,
                if new.hosts.is_empty() {
                    "no host".to_owned()
                } else {
                    new.hosts.join(", ")
                }
            ))];
            if !hosts.is_empty() {
                lines.push(Line::styled("Install the new public key on:", theme::dim()));
                for host in &hosts {
                    lines.push(Line::raw(format!(
                        "  {}  {}",
                        host.name,
                        host.destination()
                    )));
                }
            }
            lines.push(Line::raw(""));
            lines.push(Line::styled(new.public_line(), theme::key()));
            if !notes.is_empty() {
                lines.push(Line::raw(""));
                lines.extend(notes.iter().cloned());
            }
            let mut info =
                Info::new(&format!("Rotating {}", old.label), lines).style(theme::warn());
            for (_, step) in &steps {
                info = match step {
                    pubkey::Step::Copy(..) => info.action('c', "copy"),
                    pubkey::Step::CopyId(_) => info.action('i', "ssh-copy-id"),
                    pubkey::Step::GitHub(_) => info.action('g', "GitHub"),
                };
            }
            if !hosts.is_empty() {
                info = info.action('t', "test login");
            }
            info = info.action('f', "retire old key");
            let pressed = match screen.ask(&mut info) {
                Ok(Some(c)) => c,
                _ => break,
            };
            match pressed {
                't' => {
                    if !matches!(refreshed, agent::Refreshed::Updated(_)) {
                        if !self.offer_unlock(
                            screen,
                            Some("The agent is not unlocked, so ssh cannot reach the host."),
                        ) {
                            continue;
                        }
                        refreshed = agent::Refreshed::Updated(0);
                    }
                    let first = hosts[0].name.clone();
                    let result = screen.suspend(
                        &format!("Testing: ssh {first} with only the new key"),
                        || cli::test_login(&first, &key, &new),
                    );
                    self.collect(screen);
                    match result.and_then(|r| r) {
                        Ok((ok, message)) => {
                            tested = Some(ok);
                            let style = if ok { theme::good() } else { theme::bad() };
                            notes.push(Line::styled(message, style));
                        }
                        Err(e) => notes.push(Line::styled(format!("✗ {e:#}"), theme::bad())),
                    }
                }
                'f' => {
                    let (body, default) = match tested {
                        Some(true) => (vec![Line::raw("Retire the old key?")], true),
                        Some(false) => (
                            vec![
                                Line::styled(
                                    format!(
                                        "The new key did not log in to {}; retiring the old key \
                                         now could lock you out.",
                                        hosts[0].name
                                    ),
                                    theme::bad(),
                                ),
                                Line::raw("Retire the old key anyway?"),
                            ],
                            false,
                        ),
                        None if !hosts.is_empty() => (
                            vec![
                                Line::styled(
                                    "The new key was not tested; retire the old key once it works.",
                                    theme::warn(),
                                ),
                                Line::raw("Retire the old key?"),
                            ],
                            false,
                        ),
                        None => (vec![Line::raw("Retire the old key?")], true),
                    };
                    let modal = Confirm::new(&format!("Retire {}?", old.label), body)
                        .default(default)
                        .labels("retire", "keep");
                    if self.confirm(screen, modal).unwrap_or(false) {
                        self.finish_rotation(screen, &old.label);
                        return;
                    }
                }
                letter => {
                    let Some(position) = steps.iter().position(|(_, step)| {
                        matches!(
                            (step, letter),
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
                            .suspend(&choice.value, || pubkey::run(&step, &new, true))
                            .and_then(|r| r)
                    } else {
                        pubkey::run(&step, &new, false)
                    };
                    self.collect(screen);
                    match result {
                        Ok(()) => {
                            notes.push(Line::styled(format!("✓ {}", step.done()), theme::good()));
                            if !matches!(step, pubkey::Step::Copy(..)) {
                                self.published(std::slice::from_ref(&new.fingerprint));
                            }
                        }
                        Err(e) => {
                            notes.push(Line::styled(
                                format!("✗ {}: {e:#}", choice.value),
                                theme::bad(),
                            ));
                            steps.insert(position, (choice, step));
                        }
                    }
                }
            }
        }
        drop(key);
        self.say(
            Level::Info,
            format!(
                "The old key stays. Later: f on {} or {} (kw key rotate {} --finish)",
                old.label, new.label, old.label
            ),
        );
    }

    /// f: `kw key rotate KEY --finish` for the selected key's rotation.
    fn finish(&mut self, screen: &Screen) {
        let Some(key) = self.selected_key() else {
            return;
        };
        let Some(data) = &self.data else { return };
        let old = match &key.info.replaces {
            Some(old) => old.clone(),
            None if data
                .keys
                .iter()
                .any(|k| k.info.replaces.as_deref() == Some(&key.info.label)) =>
            {
                key.info.label.clone()
            }
            None => {
                self.say(
                    Level::Info,
                    format!(
                        "No rotation of {} is in progress; r starts one.",
                        key.info.label
                    ),
                );
                return;
            }
        };
        let modal = Confirm::new(
            &format!("Retire {old}?"),
            vec![Line::raw(format!(
                "{old} is removed and its replacement takes the label {old}."
            ))],
        )
        .danger()
        .labels("retire", "keep");
        if self.confirm(screen, modal).unwrap_or(false) {
            self.finish_rotation(screen, &old);
        }
    }

    fn finish_rotation(&mut self, screen: &Screen, old: &str) {
        let p = self.p.clone();
        let old = old.to_owned();
        self.act(screen, &format!("retiring key {old}"), true, |app, _| {
            let (removed, key, refreshed) = cli::save_finish(&p, &old)?;
            app.say(Level::Good, cli::finished_line(removed.as_ref(), &key));
            app.agent_said(&refreshed, None);
            Ok(())
        });
    }

    /// d: `kw key rm`; a linked key names its hosts first.
    fn delete_key(&mut self, screen: &Screen) {
        let Some(key) = self.selected_key() else {
            return;
        };
        let info = key.info.clone();
        let action = cli::removal_action(&info);
        let mut body = vec![Line::styled(
            format!("{}?", super::app::capitalize(&action)),
            theme::bold(),
        )];
        if !info.hosts.is_empty() {
            body.push(Line::styled(
                format!(
                    "It is linked to {}: those links go too, and ssh stops offering it there.",
                    info.hosts.join(", ")
                ),
                theme::warn(),
            ));
        }
        body.push(Line::styled(
            "The key's source file or fnox item is not touched. u undoes it.",
            theme::dim(),
        ));
        let modal = Confirm::new(&format!("Remove key {}?", info.label), body)
            .danger()
            .labels("remove", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        self.act(
            screen,
            &format!("removing key {}", info.label),
            true,
            |app, _| {
                let (removed, refreshed) = vault::remove_key(&p, &info.label, |now| {
                    // What was confirmed: the same key, linked to the same hosts.
                    anyhow::ensure!(
                        now.fingerprint == info.fingerprint && now.hosts == info.hosts,
                        "key {} changed meanwhile; nothing was removed",
                        info.label
                    );
                    Ok(())
                })?;
                app.say(
                    Level::Good,
                    format!("✓ Removed key {}\n  u undoes it", removed.label),
                );
                app.agent_said(&refreshed, None);
                Ok(())
            },
        );
    }

    /// i: `kw key import LABEL FILE`.
    fn import_key(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let default = crate::cli::host::default_key_file()
            .ok()
            .flatten()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let mut ask = Ask::new(
            "Import a key file",
            vec![Line::raw("OpenSSH private key file (Ed25519 or RSA):")],
            &default,
        )
        .check(|path| {
            let path = crate::ui::expand_home(path)?;
            vault::read_key_file(&path).map(drop)
        });
        let file = match screen.ask(&mut ask) {
            Ok(Some(path)) => match crate::ui::expand_home(&path) {
                Ok(file) => file,
                Err(e) => return self.error(&e),
            },
            Ok(None) => return,
            Err(e) => return self.error(&e),
        };
        let key = vault::read_key_file(&file).and_then(|bytes| {
            vault::decode_private(&bytes, None, || {
                let mut modal = super::modal::Passphrase::new(
                    &format!("SSH key passphrase for {}", file.display()),
                    None,
                );
                screen.ask(&mut modal)?.ok_or_else(|| {
                    crate::error::Exit::failed("cancelled; nothing was changed").into()
                })
            })
        });
        let key = match key {
            Ok(key) => key,
            Err(e) => return self.error(&e),
        };
        let suggestion = file
            .file_name()
            .and_then(|n| vault::suggest_label(&n.to_string_lossy()))
            .map(|base| vault::free_label(data, &base, &[]))
            .unwrap_or_default();
        let mut ask = Ask::new(
            "Label for the key",
            vec![Line::raw(format!("A label for {}:", file.display()))],
            &suggestion,
        )
        .check(|label| crate::cli::host::check_new_label(data, label));
        let answer = screen.ask(&mut ask);
        drop(ask);
        let label = match answer {
            Ok(Some(label)) => label,
            Ok(None) => return,
            Err(e) => return self.error(&e),
        };
        let p = self.p.clone();
        self.act(screen, &format!("importing key {label}"), true, |app, _| {
            let (info, refreshed) = vault::add_key(&p, &label, &key, Storage::Age)?;
            app.say(
                Level::Good,
                format!(
                    "Imported key {} ({}, {})",
                    info.label,
                    info.fingerprint,
                    info.storage_text()
                ),
            );
            app.agent_said(&refreshed, None);
            Ok(())
        });
    }

    // -----------------------------------------------------------------------
    // OpenPGP keys

    /// n: `kw gpg new` as a form: the same questions and defaults.
    fn new_gpg(&mut self, screen: &Screen) {
        let Some(data) = &self.data else { return };
        let name = cli_gpg::git_config("user.name").unwrap_or_default();
        let email = cli_gpg::git_config("user.email").unwrap_or_default();
        let taken: Vec<String> = data.gpg.iter().map(|g| g.info.label.clone()).collect();
        let label = cli_gpg::label_from(&email, &taken).unwrap_or_default();
        let taken_check = taken.clone();
        let fields = vec![
            Field::text("Name", &name),
            Field::text("Email", &email).hint("GitHub shows Verified only for this email"),
            Field::text("Label", &label).check(move |l| {
                vault::check_label(l, "GPG")?;
                anyhow::ensure!(
                    !taken_check.iter().any(|t| t == l),
                    crate::error::Exit::input(format!("GPG label {l} already exists"))
                );
                Ok(())
            }),
            Field::choice("Expires", &["1y", "2y", "5y", "never"], 1),
            Field::choice("Type", &["Ed25519", "RSA"], 0),
            Field::choice("RSA bits", &["4096", "3072", "2048"], 0),
            Field::choice("Passphrase", &["none", "set one"], 0).hint("asked at each unlock"),
            Field::secret("New passphrase"),
            Field::secret("Repeat it"),
        ];
        let mut form = Form::new("New OpenPGP key", fields)
            .note(vec![Line::styled(
                "A certify-only primary key and a ★ signing subkey; a revocation certificate is \
                 kept in the vault.",
                theme::dim(),
            )])
            .on_change(|fields| {
                fields[5].hidden = fields[4].value() != "RSA";
                let set = fields[6].value() == "set one";
                fields[7].hidden = !set;
                fields[8].hidden = !set;
            });
        loop {
            match screen.ask(&mut form) {
                Ok(Out::Save) => {
                    if !form.validate() {
                        continue;
                    }
                    if let Err(e) = gpg::user_id(form.value(0), form.value(1)) {
                        form.error = Some(format!("{e:#}"));
                        continue;
                    }
                    // Compared where they are: no copy of a passphrase.
                    if form.choice(6) == 1 {
                        if form.fields[7].value().is_empty() {
                            form.error =
                                Some("The passphrase is empty; enter one, or choose None.".into());
                            continue;
                        }
                        if form.fields[7].value() != form.fields[8].value() {
                            form.error = Some("The passphrases differ; try again.".into());
                            continue;
                        }
                    }
                    break;
                }
                Ok(Out::Cancel) => return,
                Ok(Out::Pick(_)) => {}
                Err(e) => {
                    drop(form);
                    return self.error(&e);
                }
            }
        }
        let name = form.value(0).to_owned();
        let email = form.value(1).to_owned();
        let label = form.value(2).to_owned();
        let expiry = [Expiry::Year1, Expiry::Years2, Expiry::Years5, Expiry::Never][form.choice(3)];
        let kind = if form.choice(4) == 1 {
            KeyType::Rsa
        } else {
            KeyType::Ed25519
        };
        let bits = (kind == KeyType::Rsa).then(|| [4096, 3072, 2048][form.choice(5)]);
        let passphrase: Option<Zeroizing<String>> =
            (form.choice(6) == 1).then(|| form.take_secret(7));
        drop(form);
        let p = self.p.clone();
        let mut made = None;
        self.act(
            screen,
            &format!("making OpenPGP key {label}"),
            true,
            |app, _| {
                let info = gpg::generate(
                    &p,
                    &gpg::NewKey {
                        label: &label,
                        name: &name,
                        email: &email,
                        expiry,
                        algorithm: Algorithm::new(kind, bits)?,
                        passphrase: passphrase.as_deref().map(String::as_str),
                    },
                )?;
                app.say(Level::Good, cli_gpg::created(&info));
                made = Some(info);
                Ok(())
            },
        );
        let Some(info) = made else { return };
        if let Some(i) = self
            .data
            .as_ref()
            .and_then(|d| d.gpg.iter().position(|g| g.info.label == info.label))
        {
            self.select(i);
        }
        // The next steps `kw gpg new` offers.
        loop {
            let modal = Choose::new(
                "Next step",
                choices(&[
                    ("Set up git signing", "kw git setup with this key"),
                    ("Add the public key to GitHub", "gh gpg-key add"),
                    ("Done", ""),
                ]),
            )
            .body(vec![Line::styled(
                format!("Created OpenPGP key {} ({}).", info.label, info.fingerprint),
                theme::good(),
            )])
            .selected(2);
            match choose(screen, modal) {
                Ok(Some(0)) => {
                    self.tab = Tab::Git;
                    self.git_setup(screen, Some(format!("gpg:{}", info.label)));
                    return;
                }
                Ok(Some(1)) => self.upload_gpg_label(screen, &info.label),
                _ => return,
            }
        }
    }

    /// a: `kw gpg subkey new`.
    fn add_subkey(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let label = key.info.label.clone();
        let fields = vec![
            Field::choice("Type", &["Ed25519", "RSA"], 0),
            Field::choice("RSA bits", &["4096", "3072", "2048"], 0),
            Field::choice("Expires", &["1y", "2y", "5y", "never"], 1)
                .hint("never beyond the primary key"),
            Field::choice("Make it ★", &["yes: it signs from now on", "no: keep ★"], 0),
        ];
        let mut form = Form::new(&format!("New signing subkey for {label}"), fields)
            .on_change(|fields| fields[1].hidden = fields[0].value() != "RSA")
            .save_label("add");
        loop {
            match screen.ask(&mut form) {
                Ok(Out::Save) => break,
                Ok(Out::Cancel) => return,
                Ok(Out::Pick(_)) => {}
                Err(e) => {
                    drop(form);
                    return self.error(&e);
                }
            }
        }
        let kind = if form.choice(0) == 1 {
            KeyType::Rsa
        } else {
            KeyType::Ed25519
        };
        let bits = (kind == KeyType::Rsa).then(|| [4096, 3072, 2048][form.choice(1)]);
        let expiry = [Expiry::Year1, Expiry::Years2, Expiry::Years5, Expiry::Never][form.choice(2)];
        let keep_star = form.choice(3) == 1;
        drop(form);
        let p = self.p.clone();
        self.act(
            screen,
            &format!("adding a subkey to {label}"),
            true,
            |app, _| {
                let mut ask = primary_passphrase();
                let added = gpg::subkey_new(
                    &p,
                    &label,
                    Algorithm::new(kind, bits)?,
                    expiry,
                    keep_star,
                    &mut ask,
                )?;
                let star = if keep_star {
                    ""
                } else {
                    "; it is ★ and signs now"
                };
                app.say(
                    Level::Good,
                    format!(
                        "✓ Added signing subkey {} to {label}{star}",
                        added.fingerprint
                    ),
                );
                Ok(())
            },
        );
    }

    /// *: `kw gpg subkey use`: the subkey selected in the details, else a
    /// choice of the key's signing subkeys.
    fn star(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let label = key.info.label.clone();
        let subkeys = key.info.subkeys.clone().unwrap_or_default();
        let fingerprint = if self.focus == Focus::Details {
            match subkeys.get(self.subkey) {
                Some(sub) => sub.fingerprint.clone(),
                None => return,
            }
        } else {
            let usable: Vec<_> = subkeys.iter().filter(|s| s.valid && s.signing).collect();
            if usable.is_empty() {
                self.say(
                    Level::Error,
                    format!("error: OpenPGP key {label} has no subkey that can sign now"),
                );
                return;
            }
            let items = usable
                .iter()
                .map(|s| {
                    crate::ui::Choice::new(
                        format!(
                            "{}{}",
                            if s.star { "★ " } else { "" },
                            long_id(&s.fingerprint)
                        ),
                        format!(
                            "created {}, {}",
                            s.created.get(..10).unwrap_or(&s.created),
                            s.expires
                                .as_deref()
                                .map(|e| format!("expires {}", e.get(..10).unwrap_or(e)))
                                .unwrap_or_else(|| "no expiry".into())
                        ),
                    )
                })
                .collect();
            match choose(screen, Choose::new(&format!("★ subkey of {label}"), items)) {
                Ok(Some(i)) => usable[i].fingerprint.clone(),
                _ => return,
            }
        };
        let p = self.p.clone();
        self.act(screen, &format!("moving ★ of {label}"), true, |app, _| {
            let info = gpg::subkey_use(&p, &label, &fingerprint)?;
            let star = info.signing_key.as_deref().unwrap_or_default();
            app.say(
                Level::Good,
                format!("✓ ★ is now {star}: it signs for {label}"),
            );
            Ok(())
        });
    }

    /// s: `kw gpg use` (or `--clear` for the default key).
    fn set_default(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let label = key.info.label.clone();
        let clear = key.info.default;
        let p = self.p.clone();
        self.act(screen, "setting the default key", false, |app, _| {
            if clear {
                gpg::set_default(&p, None)?;
                app.say(Level::Good, "✓ No default signing key on this machine");
            } else {
                let info = gpg::set_default(&p, Some(&label))?.expect("a key");
                app.say(
                    Level::Good,
                    format!(
                        "✓ {} ({}) now signs when a program names no key",
                        info.label, info.fingerprint
                    ),
                );
            }
            Ok(())
        });
    }

    /// r in the details: `kw gpg subkey revoke`.
    fn revoke_subkey(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let label = key.info.label.clone();
        let Some(sub) = key.info.subkeys.as_ref().and_then(|s| s.get(self.subkey)) else {
            return;
        };
        if sub.revoked {
            self.say(Level::Info, "That subkey is revoked already.");
            return;
        }
        let fingerprint = sub.fingerprint.clone();
        let modal = Choose::new(
            &format!("Revoke subkey {}", long_id(&fingerprint)),
            choices(&[
                (
                    "Retire it",
                    "it stops signing; git still accepts what it signed",
                ),
                (
                    "Compromised",
                    "its secret leaked: none of its signatures count",
                ),
            ]),
        );
        let compromised = match choose(screen, modal) {
            Ok(Some(i)) => i == 1,
            _ => return,
        };
        let action = cli_gpg::subkey_revoke_action(&label, &fingerprint, compromised);
        let modal = Confirm::new(
            "Revoke subkey",
            vec![Line::raw(format!("{}?", super::app::capitalize(&action)))],
        )
        .danger()
        .labels("revoke", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        self.act(
            screen,
            &format!("revoking a subkey of {label}"),
            true,
            |app, _| {
                let mut ask = primary_passphrase();
                gpg::subkey_revoke(&p, &label, &fingerprint, compromised, &mut ask, |_| Ok(()))?;
                app.say(
                    Level::Good,
                    format!("✓ Revoked subkey {fingerprint} of {label}"),
                );
                Ok(())
            },
        );
    }

    /// r in the list: `kw gpg revoke`, then the updated certificate.
    fn revoke_gpg(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let info = key.info.clone();
        let modal = Confirm::new(
            &format!("Revoke OpenPGP key {}?", info.label),
            vec![
                Line::styled(
                    format!(
                        "{}?",
                        super::app::capitalize(&cli_gpg::revoke_action(&info))
                    ),
                    theme::bad(),
                ),
                Line::raw(
                    "Afterwards, publish the updated certificate where the key is known (on \
                     GitHub: delete the key, then add the new certificate).",
                ),
            ],
        )
        .danger()
        .labels("revoke", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        let label = info.label.clone();
        let mut certificate = None;
        self.act(screen, &format!("revoking {label}"), false, |app, _| {
            let mut ask = primary_passphrase();
            let revoked = gpg::revoke(&p, &label, &mut ask, |_| Ok(()))?;
            app.say(Level::Good, format!("✓ Revoked OpenPGP key {label}"));
            certificate = Some(revoked.certificate);
            Ok(())
        });
        if let Some(certificate) = certificate {
            let mut lines = vec![
                Line::raw("Publish this updated certificate where the key is known:"),
                Line::raw(""),
            ];
            lines.extend(
                certificate
                    .lines()
                    .map(|l| Line::styled(l.to_owned(), theme::dim())),
            );
            let mut info = Info::new(&format!("Revoked {label}"), lines).wide();
            let _ = screen.ask(&mut info);
        }
    }

    /// d: `kw gpg rm`.
    fn delete_gpg(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let info = key.info.clone();
        let modal = Confirm::new(
            &format!("Remove OpenPGP key {}?", info.label),
            vec![
                Line::raw(format!(
                    "Remove OpenPGP key {} ({}) from the vault?",
                    info.label, info.fingerprint
                )),
                Line::styled(
                    "fnox items and older encrypted Git history keep it. u undoes it.",
                    theme::dim(),
                ),
            ],
        )
        .danger()
        .labels("remove", "keep");
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        let label = info.label.clone();
        self.act(
            screen,
            &format!("removing OpenPGP key {label}"),
            true,
            |app, _| {
                let removed = gpg::remove(&p, &label, |now| {
                    anyhow::ensure!(
                        now.fingerprint == info.fingerprint,
                        "OpenPGP key {label} changed meanwhile; nothing was removed"
                    );
                    Ok(())
                })?;
                app.say(
                    Level::Good,
                    format!("✓ Removed OpenPGP key {}\n  u undoes it", removed.label),
                );
                Ok(())
            },
        );
    }

    /// g: `gh gpg-key add` with the public certificate.
    fn upload_gpg(&mut self, screen: &Screen) {
        let Some(key) = self.selected_gpg() else {
            return;
        };
        let label = key.info.label.clone();
        self.upload_gpg_label(screen, &label);
    }

    fn upload_gpg_label(&mut self, screen: &Screen, label: &str) {
        let modal = Confirm::new(
            "Add to GitHub",
            vec![Line::raw(format!(
                "Add the public key of {label} to your GitHub account with gh gpg-key add?"
            ))],
        );
        if !self.confirm(screen, modal).unwrap_or(false) {
            return;
        }
        let p = self.p.clone();
        let label = label.to_owned();
        let uploaded = self.act(screen, "adding the key to GitHub", false, |app, _| {
            let public = gpg::public(&p, &label)?;
            let message = crate::cli::git::upload_gpg(&label, &public)?;
            app.say(Level::Good, format!("✓ {message}"));
            Ok(())
        });
        if uploaded {
            let prints = self
                .data
                .as_ref()
                .map(|d| d.gpg_prints(&label))
                .unwrap_or_default();
            self.published(&prints);
        }
    }
}

/// The passphrase of an OpenPGP primary key, asked in the editor (a few
/// attempts, as in a terminal).
fn primary_passphrase() -> impl FnMut(usize) -> Result<Option<Zeroizing<String>>> {
    move |_attempt| {
        let ui = crate::ui::Ui::new(false, false);
        Ok(Some(ui.hidden("OpenPGP primary key passphrase: ", "")?))
    }
}

fn host_list(text: &str) -> Vec<String> {
    text.split([' ', ','])
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn change_mark(change: Option<&'static str>) -> Span<'static> {
    match change {
        Some("+") => Span::styled("+", theme::good()),
        Some(_) => Span::styled("~", theme::warn()),
        None => Span::raw(" "),
    }
}

fn agent_dot(loaded: Option<bool>) -> Span<'static> {
    match loaded {
        Some(true) => Span::styled(" ● yes", theme::good()),
        Some(false) => Span::styled(" ○ no", theme::warn()),
        None => Span::styled(" · ", theme::dim()),
    }
}

/// The start of a fingerprint (without "SHA256:"), in `width` columns.
fn short_fp(fingerprint: &str, width: usize) -> String {
    widgets::fit(fingerprint.trim_start_matches("SHA256:"), width)
}

/// The long key ID (the last 16 hex digits) of a fingerprint.
fn long_id(fingerprint: &str) -> String {
    fingerprint
        .get(fingerprint.len().saturating_sub(16)..)
        .unwrap_or(fingerprint)
        .to_owned()
}

fn gpg_state(key: &Gpg) -> (String, ratatui::style::Style) {
    let info = &key.info;
    if let Some(problem) = &info.problem {
        return (problem.clone(), theme::bad());
    }
    let mut parts = vec![info.storage_text().to_owned()];
    if info.default {
        parts.push("default".to_owned());
    }
    match key.loaded {
        Some(true) => parts.push("● in agent".to_owned()),
        Some(false) if info.storage != "public" => parts.push("○ not loaded".to_owned()),
        _ => {}
    }
    if !info.signing_capable {
        parts.push("no signing key".to_owned());
    }
    let style = if info.signing_capable {
        theme::plain()
    } else {
        theme::warn()
    };
    (parts.join(" · "), style)
}
