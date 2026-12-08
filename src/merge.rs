//! Entry-level comparison and three-way merge of two versions of a vault.
//!
//! The entries are the blocks of the SSH configuration (the global
//! preamble, and each Host or Match block by its header), and labelled
//! records: SSH keys, OpenPGP keys and legacy provider settings. Records
//! are compared by digest, so private keys never leave zeroized memory.
use crate::error::Exit;
use anyhow::{Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Write},
};
use zeroize::Zeroize;

/// One entry that differs between two versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    /// `+` added, `-` removed, `~` changed.
    pub change: &'static str,
    /// global, host, match, key, gpg, provider, order (of the SSH config
    /// entries) or recipient (re-encrypted to another age key).
    pub kind: &'static str,
    /// The Host or Match arguments, or the label.
    pub name: String,
    /// What changed inside a changed entry, e.g. "Port" or "hosts".
    pub fields: Vec<String>,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.change, entry_name(self.kind, &self.name))?;
        if !self.fields.is_empty() {
            write!(f, " ({})", self.fields.join(", "))?;
        }
        Ok(())
    }
}

fn entry_name(kind: &str, name: &str) -> String {
    match kind {
        "global" => "global settings".into(),
        "order" => "order of the SSH config entries".into(),
        "recipient" => format!("age key: encrypted to {}", crate::age_key::short(name)),
        _ => format!("{kind} {name}"),
    }
}

/// An entry both versions changed differently.
#[derive(Clone, Debug)]
pub struct Conflict {
    pub kind: &'static str,
    pub name: String,
    /// What identifies the entry: the kind and the normalized header of a
    /// configuration block, or the label of a record.
    pub key: String,
    /// What differs, e.g. "Port 2222 (yours) vs 2223 (theirs)".
    pub detail: String,
    /// The entry's text on each side, when it can be edited (configuration
    /// blocks); none where that side removed it.
    pub mine: Option<String>,
    pub theirs: Option<String>,
    pub editable: bool,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "conflict: {}  {}",
            entry_name(self.kind, &self.name),
            self.detail
        )
    }
}

/// How to settle a conflict.
pub enum Resolution {
    Mine,
    Theirs,
    /// New text for a configuration entry; empty removes it.
    Edited(String),
}

/// Settles a conflict; `None` leaves it open.
pub type Resolver<'a> = &'a mut dyn FnMut(&Conflict) -> Result<Option<Resolution>>;

/// Fails with exit code 4, listing every conflict left open.
pub(crate) fn unresolved(open: &[Conflict]) -> Result<()> {
    if open.is_empty() {
        return Ok(());
    }
    let list: Vec<_> = open.iter().map(|c| format!("  {c}")).collect();
    bail!(Exit::conflict(format!(
        "your vault and the remote changed the same entries:\n{}\nRun `kw vault pull` in a \
         terminal to choose, or pass --prefer mine or --prefer theirs",
        list.join("\n")
    )))
}

// ---------------------------------------------------------------------------
// The SSH configuration as entries

struct Block<'a> {
    kind: &'static str,
    /// The header's arguments as written (for display).
    name: String,
    /// The identity: kind and normalized arguments, numbered when repeated.
    key: String,
    /// The kind and normalized arguments, without the number.
    header: String,
    text: &'a str,
}

/// The kind and normalized arguments of a Host or Match line.
fn header_key(kind: &str, line: &str) -> String {
    format!("{kind} {}", visible(&arguments(line)).to_ascii_lowercase())
}

fn separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The arguments after a line's keyword, without an equals sign or a
/// trailing comment, with runs of whitespace collapsed.
fn arguments(line: &str) -> String {
    let content = line.trim_start_matches(separator);
    let mut quoted = false;
    let mut end = content.len();
    for (i, c) in content.char_indices() {
        if c == '"' {
            quoted = !quoted;
        } else if !quoted && (separator(c) || c == '=') {
            end = i;
            break;
        }
    }
    let rest = content[end..].trim_start_matches(separator);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    let mut words = Vec::new();
    for word in rest.split_ascii_whitespace() {
        if word.starts_with('#') {
            break;
        }
        words.push(word);
    }
    words.join(" ")
}

fn block_kind(line: &str) -> Option<&'static str> {
    let keyword = crate::config::keyword(line);
    if keyword.eq_ignore_ascii_case("Host") {
        Some("host")
    } else if keyword.eq_ignore_ascii_case("Match") {
        Some("match")
    } else {
        None
    }
}

/// The entries of a configuration in source order; their texts concatenate
/// to `config`. Only Host and Match lines start an entry, as in OpenSSH.
fn blocks(config: &str) -> Vec<Block<'_>> {
    let mut found: Vec<(&'static str, usize)> = Vec::new();
    let mut pos = 0;
    for line in config.split_inclusive('\n') {
        if let Some(kind) = block_kind(line) {
            found.push((kind, pos));
        }
        pos += line.len();
    }
    let mut blocks = Vec::new();
    let first = found.first().map_or(config.len(), |(_, start)| *start);
    if first > 0 {
        blocks.push(Block {
            kind: "global",
            name: "preamble".into(),
            key: "global".into(),
            header: "global".into(),
            text: &config[..first],
        });
    }
    let mut seen = BTreeMap::<String, usize>::new();
    for (i, (kind, start)) in found.iter().enumerate() {
        let end = found.get(i + 1).map_or(config.len(), |(_, next)| *next);
        let text = &config[*start..end];
        let name = visible(&arguments(first_line(text)));
        let header = header_key(kind, first_line(text));
        let count = seen.entry(header.clone()).or_insert(0);
        *count += 1;
        let (key, name) = if *count == 1 {
            (header.clone(), name)
        } else {
            (format!("{header}#{count}"), format!("{name} ({count})"))
        };
        blocks.push(Block {
            kind,
            name,
            key,
            header,
            text,
        });
    }
    blocks
}

/// The kind and name of each entry of a configuration in source order, as
/// change lists name them: the global preamble ("global"), then each Host
/// and Match block. The editor matches unpushed changes to its rows by them.
pub(crate) fn entry_names(config: &str) -> Vec<(&'static str, String)> {
    blocks(config)
        .into_iter()
        .map(|block| (block.kind, block.name))
        .collect()
}

fn first_line(text: &str) -> &str {
    text.split_inclusive('\n').next().unwrap_or("")
}

/// Text without its final line ending: a block that moves gains one.
/// A block's text without the whitespace and blank lines at its end: they
/// separate it from the next entry (kw host add puts a blank line before
/// the block it adds), which is layout, not a change of this entry.
fn trimmed(text: &str) -> &str {
    text.trim_end_matches([' ', '\t', '\r', '\n'])
}

fn same(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => trimmed(a) == trimmed(b),
        (None, None) => true,
        _ => false,
    }
}

/// The directives of a block, grouped by keyword (in order of first use):
/// keyword as first written, and every value. Skips the header line of a
/// Host or Match block, comments and blank lines.
fn directives(text: &str, header: bool) -> Vec<(String, Vec<String>)> {
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.split_inclusive('\n').skip(usize::from(header)) {
        let keyword = crate::config::keyword(line);
        if keyword.is_empty() || keyword.starts_with('#') {
            continue;
        }
        let value = visible(&arguments(line));
        match grouped
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&keyword))
        {
            Some((_, values)) => values.push(value),
            None => grouped.push((visible(&keyword), vec![value])),
        }
    }
    grouped
}

/// The directives whose values differ, as (keyword, old values, new values).
fn directive_changes(old: &str, new: &str, header: bool) -> Vec<(String, String, String)> {
    let (a, b) = (directives(old, header), directives(new, header));
    let mut names: Vec<&String> = b.iter().map(|(name, _)| name).collect();
    for (name, _) in &a {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name);
        }
    }
    let values = |list: &[(String, Vec<String>)], name: &str| {
        list.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or_else(|| "none".to_owned(), |(_, v)| short(&v.join(", ")))
    };
    let mut changes = Vec::new();
    if header && arguments(first_line(old)) != arguments(first_line(new)) {
        let keyword = visible(&crate::config::keyword(first_line(new)));
        changes.push((
            keyword,
            short(&visible(&arguments(first_line(old)))),
            short(&visible(&arguments(first_line(new)))),
        ));
    }
    for name in names {
        let (before, after) = (values(&a, name), values(&b, name));
        if before != after {
            changes.push((name.clone(), before, after));
        }
    }
    changes
}

fn fields(old: &str, new: &str, header: bool) -> Vec<String> {
    let mut fields: Vec<String> = directive_changes(old, new, header)
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    if fields.is_empty() && trimmed(old) != trimmed(new) {
        fields.push("comments or layout".into());
    }
    fields
}

/// Every configuration entry added, removed or changed from `old` to `new`.
pub(crate) fn config_changes(old: &str, new: &str) -> Vec<Change> {
    if old == new {
        return Vec::new();
    }
    let (a, b) = (blocks(old), blocks(new));
    let mut changes = Vec::new();
    for block in &b {
        match a.iter().find(|o| o.key == block.key) {
            None => changes.push(Change {
                change: "+",
                kind: block.kind,
                name: block.name.clone(),
                fields: Vec::new(),
            }),
            Some(o) if trimmed(o.text) != trimmed(block.text) => changes.push(Change {
                change: "~",
                kind: block.kind,
                name: block.name.clone(),
                fields: fields(o.text, block.text, block.kind != "global"),
            }),
            Some(_) => {}
        }
    }
    for block in &a {
        if !b.iter().any(|n| n.key == block.key) {
            changes.push(Change {
                change: "-",
                kind: block.kind,
                name: block.name.clone(),
                fields: Vec::new(),
            });
        }
    }
    let order = |list: &[Block]| -> Vec<String> {
        list.iter()
            .filter(|x| a.iter().any(|o| o.key == x.key) && b.iter().any(|n| n.key == x.key))
            .map(|x| x.key.clone())
            .collect()
    };
    if order(&a) != order(&b) {
        changes.push(Change {
            change: "~",
            kind: "order",
            name: String::new(),
            fields: Vec::new(),
        });
    }
    changes
}

/// Why two versions of a configuration entry conflict.
fn block_detail(
    base: Option<&str>,
    mine: Option<&str>,
    theirs: Option<&str>,
    header: bool,
) -> String {
    let changed = |side: Option<&str>| {
        let fields = match (base, side) {
            (Some(base), Some(side)) => fields(base, side, header),
            _ => Vec::new(),
        };
        if fields.is_empty() {
            "changed".to_owned()
        } else {
            format!("changed {}", fields.join(", "))
        }
    };
    match (mine, theirs) {
        (None, _) => format!("removed (yours) vs {} (theirs)", changed(theirs)),
        (_, None) => format!("{} (yours) vs removed (theirs)", changed(mine)),
        (Some(mine), Some(theirs)) => {
            let differences: Vec<String> = directive_changes(theirs, mine, header)
                .into_iter()
                .map(|(name, theirs, mine)| format!("{name} {mine} (yours) vs {theirs} (theirs)"))
                .collect();
            if differences.is_empty() {
                "comments or layout differ (yours) vs (theirs)".into()
            } else {
                differences.join(", ")
            }
        }
    }
}

/// Checks the text of an edited configuration entry before it is used: it
/// is empty (the entry goes), or the same single entry.
pub(crate) fn check_edit(conflict: &Conflict, text: &str) -> Result<()> {
    for line in text.lines() {
        ensure!(
            !["<<<<<<<", "=======", ">>>>>>>"]
                .iter()
                .any(|marker| line.starts_with(marker)),
            Exit::input("the edited entry still contains conflict markers")
        );
    }
    if text.trim().is_empty() {
        return Ok(());
    }
    let headers: Vec<&str> = text
        .split_inclusive('\n')
        .filter(|line| block_kind(line).is_some())
        .collect();
    if conflict.kind == "global" {
        ensure!(
            headers.is_empty(),
            Exit::input("the global settings cannot contain Host or Match lines")
        );
        return Ok(());
    }
    let first = text.split_inclusive('\n').find(|line| {
        let keyword = crate::config::keyword(line);
        !keyword.is_empty() && !keyword.starts_with('#')
    });
    ensure!(
        first.is_some_and(|line| block_kind(line).is_some()),
        Exit::input(
            "an edited entry must start with its Host or Match line; settings before it would \
             apply to the entry above"
        )
    );
    let same = match headers.as_slice() {
        [line] => block_kind(line).is_some_and(|kind| header_key(kind, line) == conflict.key),
        _ => false,
    };
    ensure!(
        same,
        Exit::input(format!(
            "keep exactly one block with the header of {}; to rename, add or split entries, \
             edit the configuration after the pull",
            entry_name(conflict.kind, &conflict.name)
        ))
    );
    Ok(())
}

/// The text a person edits to settle a configuration conflict.
pub(crate) fn edit_template(conflict: &Conflict) -> String {
    let side = |text: &Option<String>| {
        let mut text = text.clone().unwrap_or_default();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text
    };
    format!(
        "<<<<<<< yours (keep the lines you want, then delete the three marker lines; \
         leave nothing to remove the entry)\n{}=======\n{}>>>>>>> theirs\n",
        side(&conflict.mine),
        side(&conflict.theirs)
    )
}

/// Merges three versions of the SSH configuration entry by entry.
pub(crate) fn merge_config(
    base: &str,
    mine: &str,
    theirs: &str,
    resolve: Resolver,
    open: &mut Vec<Conflict>,
) -> Result<String> {
    if mine == theirs || theirs == base {
        return Ok(mine.to_owned());
    }
    if mine == base {
        return Ok(theirs.to_owned());
    }
    let (b, m, t) = (blocks(base), blocks(mine), blocks(theirs));
    fn text<'a>(list: &[Block<'a>], key: &str) -> Option<&'a str> {
        list.iter().find(|x| x.key == key).map(|x| x.text)
    }
    let mut keys: Vec<&Block> = Vec::new();
    for block in b.iter().chain(&m).chain(&t) {
        if !keys.iter().any(|k| k.key == block.key) {
            keys.push(block);
        }
    }
    let mut chosen = BTreeMap::<String, Option<String>>::new();
    for block in keys {
        let key = block.key.as_str();
        let (tb, tm, tt) = (text(&b, key), text(&m, key), text(&t, key));
        let pick = if same(tm, tt) {
            // Prefer the side with a final line ending.
            if tm.is_some_and(|x| x.ends_with('\n')) {
                tm
            } else {
                tt
            }
        } else if same(tm, tb) {
            tt
        } else if same(tt, tb) {
            tm
        } else {
            let conflict = Conflict {
                kind: block.kind,
                name: block.name.clone(),
                key: block.header.clone(),
                detail: block_detail(tb, tm, tt, block.kind != "global"),
                mine: tm.map(str::to_owned),
                theirs: tt.map(str::to_owned),
                editable: true,
            };
            match resolve(&conflict)? {
                Some(Resolution::Mine) => tm,
                Some(Resolution::Theirs) => tt,
                Some(Resolution::Edited(edited)) => {
                    check_edit(&conflict, &edited)?;
                    let edited = (!edited.trim().is_empty()).then_some(edited);
                    chosen.insert(key.to_owned(), edited);
                    continue;
                }
                None => {
                    open.push(conflict);
                    tm
                }
            }
        };
        chosen.insert(key.to_owned(), pick.map(str::to_owned));
    }

    let keys_of = |list: &[Block<'_>]| list.iter().map(|x| x.key.clone()).collect::<Vec<_>>();
    let (bo, mo, to) = (keys_of(&b), keys_of(&m), keys_of(&t));
    let mine_moved = reordered(&bo, &mo);
    let theirs_moved = reordered(&bo, &to);
    let mut mine_first = mine_moved && !theirs_moved;
    if mine_moved && theirs_moved && reordered(&mo, &to) {
        let conflict = Conflict {
            kind: "order",
            name: String::new(),
            key: String::new(),
            detail: "reordered (yours) vs reordered differently (theirs)".into(),
            mine: None,
            theirs: None,
            editable: false,
        };
        match resolve(&conflict)? {
            Some(Resolution::Mine) => mine_first = true,
            Some(Resolution::Theirs) => mine_first = false,
            Some(Resolution::Edited(_)) => bail!(Exit::input("the order cannot be edited")),
            None => open.push(conflict),
        }
    }
    let (skeleton, other) = if mine_first { (&mo, &to) } else { (&to, &mo) };
    let kept = |key: &String| chosen.get(key).is_some_and(Option::is_some);
    let mut order: Vec<String> = skeleton.iter().filter(|k| kept(k)).cloned().collect();
    for (i, key) in other.iter().enumerate() {
        if kept(key) && !order.contains(key) {
            // After the entry it follows; after the skeleton's own new
            // entries there too (theirs first, then yours, like a rebase).
            let mut at = other[..i]
                .iter()
                .rev()
                .find_map(|before| order.iter().position(|o| o == before))
                .map_or(0, |p| p + 1);
            while order
                .get(at)
                .is_some_and(|next| !bo.contains(next) && !other.contains(next))
            {
                at += 1;
            }
            order.insert(at, key.clone());
        }
    }
    // An entry only base had, kept by an edit, follows its old neighbor.
    for (i, key) in bo.iter().enumerate() {
        if kept(key) && !order.contains(key) {
            let at = bo[..i]
                .iter()
                .rev()
                .find_map(|before| order.iter().position(|o| o == before))
                .map_or(0, |p| p + 1);
            order.insert(at, key.clone());
        }
    }
    if let Some(at) = order.iter().position(|k| k == "global") {
        let global = order.remove(at);
        order.insert(0, global);
    }
    let eol = if mine.contains("\r\n") || theirs.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut merged = String::with_capacity(mine.len().max(theirs.len()));
    for key in order {
        let Some(Some(text)) = chosen.get(&key) else {
            continue;
        };
        if !merged.is_empty() && !merged.ends_with('\n') {
            merged.push_str(eol);
        }
        merged.push_str(text);
    }
    Ok(merged)
}

/// Whether `side` changed the relative order of the entries it shares
/// with `base`.
fn reordered(base: &[String], side: &[String]) -> bool {
    let a = base.iter().filter(|k| side.contains(k));
    let b = side.iter().filter(|k| base.contains(k));
    !a.eq(b)
}

// ---------------------------------------------------------------------------
// Labelled records

/// Streams serialized JSON into a digest; no copy of a secret is kept.
struct Hasher(Sha256);

impl Write for Hasher {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn digest<T: Serialize + ?Sized>(value: &T) -> [u8; 32] {
    let mut hasher = Hasher(Sha256::new());
    // A record that cannot be encoded could not have been decrypted either.
    let _ = serde_json::to_writer(&mut hasher, value);
    hasher.0.finalize().into()
}

/// Zeroizes every string of a JSON value made from a record with secrets.
pub(crate) fn scrub(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => map.values_mut().for_each(scrub),
        _ => {}
    }
}

/// A record's top-level fields: name, digest, and a value that is safe to
/// show (labels, fingerprints, storage type), if any.
struct Field {
    name: String,
    digest: [u8; 32],
    shown: Option<String>,
}

fn record_fields<T: Serialize>(record: &T) -> Vec<Field> {
    let Ok(mut value) = serde_json::to_value(record) else {
        return Vec::new();
    };
    let fields = match &value {
        Value::Object(map) => map
            .iter()
            .map(|(name, field)| Field {
                name: name.clone(),
                digest: digest(field),
                shown: match (name.as_str(), field) {
                    ("hosts", Value::Array(hosts)) => Some(if hosts.is_empty() {
                        "none".into()
                    } else {
                        short(
                            &hosts
                                .iter()
                                .filter_map(Value::as_str)
                                .map(visible)
                                .collect::<Vec<_>>()
                                .join(","),
                        )
                    }),
                    ("fingerprint" | "star", Value::String(fp)) => Some(short(&visible(fp))),
                    ("source", Value::Object(source)) => {
                        source.get("type").and_then(Value::as_str).map(visible)
                    }
                    // An SSH key's comment, and the label of the key a
                    // rotation in progress replaces (never a secret).
                    ("comment", Value::String(comment)) => Some(short(&visible(comment))),
                    ("replaces", Value::Object(replaced)) => {
                        replaced.get("label").and_then(Value::as_str).map(visible)
                    }
                    _ => None,
                },
            })
            .collect(),
        _ => Vec::new(),
    };
    scrub(&mut value);
    fields
}

/// What changed in a record, in words.
fn record_hints(kind: &str, old: &[Field], new: &[Field]) -> Vec<String> {
    let find = |list: &[Field], name: &str| list.iter().position(|f| f.name == name);
    let mut names: Vec<&str> = new.iter().map(|f| f.name.as_str()).collect();
    names.extend(
        old.iter()
            .map(|f| f.name.as_str())
            .filter(|n| find(new, n).is_none()),
    );
    let changed: Vec<&str> = names
        .into_iter()
        .filter(|name| {
            find(old, name).map(|i| old[i].digest) != find(new, name).map(|i| new[i].digest)
        })
        .collect();
    if kind != "provider" && changed.contains(&"fingerprint") {
        return vec!["replaced by another key".into()];
    }
    let shown = |list: &[Field], name: &str| find(list, name).and_then(|i| list[i].shown.clone());
    changed
        .into_iter()
        .map(|name| match (kind, name) {
            ("key", "public") => "public key".into(),
            ("gpg", "public") => "certificate".into(),
            ("gpg", "star") => "★ subkey".into(),
            ("gpg", "revocation") => "revocation certificate".into(),
            ("key", "replaces") => match (shown(old, name), shown(new, name)) {
                (_, Some(label)) => format!("rotation of {label}"),
                (Some(_), None) => "rotation ended".into(),
                (None, None) => "rotation".into(),
            },
            (_, "source") => {
                if shown(old, "source") == shown(new, "source") {
                    "secret".into()
                } else {
                    "storage".into()
                }
            }
            (_, name) => name.to_owned(),
        })
        .collect()
}

/// What an added record is, when that is worth saying: the new key of a
/// rotation in progress.
fn added_hints(kind: &str, new: &[Field]) -> Vec<String> {
    match kind {
        "key" => new
            .iter()
            .find(|f| f.name == "replaces")
            .and_then(|f| f.shown.clone())
            .map(|label| vec![format!("rotation of {label}")])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Every record added, removed or changed from `old` to `new`.
pub(crate) fn record_changes<T: Serialize>(
    kind: &'static str,
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
) -> Vec<Change> {
    let mut changes = Vec::new();
    for (label, record) in new {
        match old.get(label) {
            None => changes.push(Change {
                change: "+",
                kind,
                name: visible(label),
                fields: added_hints(kind, &record_fields(record)),
            }),
            Some(previous) if digest(previous) != digest(record) => changes.push(Change {
                change: "~",
                kind,
                name: visible(label),
                fields: record_hints(kind, &record_fields(previous), &record_fields(record)),
            }),
            Some(_) => {}
        }
    }
    for label in old.keys().filter(|label| !new.contains_key(*label)) {
        changes.push(Change {
            change: "-",
            kind,
            name: visible(label),
            fields: Vec::new(),
        });
    }
    changes
}

fn record_detail<T: Serialize>(
    kind: &str,
    base: Option<&T>,
    mine: Option<&T>,
    theirs: Option<&T>,
) -> String {
    let changed = |side: Option<&T>| {
        let hints = match (base, side) {
            (Some(base), Some(side)) => {
                record_hints(kind, &record_fields(base), &record_fields(side))
            }
            _ => Vec::new(),
        };
        if hints.is_empty() {
            "changed".to_owned()
        } else {
            format!("changed {}", hints.join(", "))
        }
    };
    let (Some(m), Some(t)) = (mine, theirs) else {
        return if mine.is_none() {
            format!("removed (yours) vs {} (theirs)", changed(theirs))
        } else {
            format!("{} (yours) vs removed (theirs)", changed(mine))
        };
    };
    let (mf, tf) = (record_fields(m), record_fields(t));
    let mut differences = Vec::new();
    for field in &mf {
        let other = tf.iter().find(|f| f.name == field.name);
        if other.map(|o| o.digest) == Some(field.digest) {
            continue;
        }
        let name = match (kind, field.name.as_str()) {
            (_, "source") => "storage",
            ("gpg", "public") => "certificate",
            ("gpg", "star") => "★ subkey",
            ("gpg", "revocation") => "revocation certificate",
            ("key", "public") => "public key",
            ("key", "replaces") => "rotation of",
            (_, name) => name,
        };
        match (&field.shown, other.and_then(|o| o.shown.as_ref())) {
            (Some(a), Some(b)) if a != b => {
                differences.push(format!("{name} {a} (yours) vs {b} (theirs)"));
            }
            _ if field.name == "source" => differences.push("secret differs".into()),
            _ => differences.push(format!("{name} differs")),
        }
    }
    if differences.is_empty() {
        "the records differ".into()
    } else {
        differences.join(", ")
    }
}

/// Merges three versions of a set of labelled records.
pub(crate) fn merge_records<T: Serialize + Clone>(
    kind: &'static str,
    base: &BTreeMap<String, T>,
    mine: &BTreeMap<String, T>,
    theirs: &BTreeMap<String, T>,
    resolve: Resolver,
    open: &mut Vec<Conflict>,
) -> Result<BTreeMap<String, T>> {
    let labels: BTreeSet<&String> = base
        .keys()
        .chain(mine.keys())
        .chain(theirs.keys())
        .collect();
    let mut merged = BTreeMap::new();
    for label in labels {
        let (b, m, t) = (base.get(label), mine.get(label), theirs.get(label));
        let (db, dm, dt) = (b.map(digest), m.map(digest), t.map(digest));
        let pick = if dm == dt || dt == db {
            m
        } else if dm == db {
            t
        } else {
            let mut detail = record_detail(kind, b, m, t);
            if kind == "gpg" && m.is_some() && t.is_some() {
                // A record is kept whole: its certificate and secret key.
                detail.push_str("; the version not kept loses its subkeys and other changes");
            }
            let conflict = Conflict {
                kind,
                name: visible(label),
                key: label.clone(),
                detail,
                mine: None,
                theirs: None,
                editable: false,
            };
            match resolve(&conflict)? {
                Some(Resolution::Mine) => m,
                Some(Resolution::Theirs) => t,
                Some(Resolution::Edited(_)) => {
                    bail!(Exit::input(format!("a {kind} entry cannot be edited")))
                }
                None => {
                    open.push(conflict);
                    m
                }
            }
        };
        if let Some(record) = pick {
            merged.insert(label.clone(), record.clone());
        }
    }
    Ok(merged)
}

// ---------------------------------------------------------------------------

/// Replaces control characters before vault text reaches a terminal.
fn visible(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '�' } else { c })
        .collect()
}

fn short(text: &str) -> String {
    const MAX: usize = 60;
    if text.chars().count() <= MAX {
        text.to_owned()
    } else {
        let mut cut: String = text.chars().take(MAX - 1).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keep(side: &'static str) -> impl FnMut(&Conflict) -> Result<Option<Resolution>> {
        move |_| {
            Ok(Some(match side {
                "mine" => Resolution::Mine,
                _ => Resolution::Theirs,
            }))
        }
    }

    fn merge(base: &str, mine: &str, theirs: &str) -> (String, Vec<Conflict>) {
        let mut open = Vec::new();
        let mut leave = |_: &Conflict| Ok(None);
        let merged = merge_config(base, mine, theirs, &mut leave, &mut open).unwrap();
        (merged, open)
    }

    const BASE: &str = "User me\nHost bastion\n    Port 22\nHost web\n    HostName web.example\n";

    #[test]
    fn separate_changes_merge_and_keep_their_places() {
        let mine = format!("{BASE}Host vps\n    HostName vps.example\n");
        let theirs = BASE.replace("Port 22", "Port 2223");
        let (merged, open) = merge(BASE, &mine, &theirs);
        assert!(open.is_empty());
        assert_eq!(
            merged,
            "User me\nHost bastion\n    Port 2223\nHost web\n    HostName web.example\n\
             Host vps\n    HostName vps.example\n"
        );
        // A block added in the middle keeps its neighbor; a removal applies.
        let mine = BASE.replace("Host web", "Host db\n    Port 5\nHost web");
        let theirs = BASE.replace("Host bastion\n    Port 22\n", "");
        let (merged, open) = merge(BASE, &mine, &theirs);
        assert!(open.is_empty());
        assert_eq!(
            merged,
            "User me\nHost db\n    Port 5\nHost web\n    HostName web.example\n"
        );
    }

    #[test]
    fn additions_at_the_same_place_put_theirs_first() {
        let mine = format!("{BASE}Host vps\n");
        let theirs = format!("{BASE}Host db\n");
        assert_eq!(
            merge(BASE, &mine, &theirs).0,
            format!("{BASE}Host db\nHost vps\n")
        );
        assert_eq!(merge("", "Host b\n", "Host a\n").0, "Host a\nHost b\n");
    }

    #[test]
    fn conflicts_name_the_directive_and_follow_the_choice() {
        let mine = BASE.replace("Port 22", "Port 2222");
        let theirs = BASE.replace("Port 22", "Port 2223");
        let (merged, open) = merge(BASE, &mine, &theirs);
        assert_eq!(merged, mine);
        assert_eq!(open.len(), 1);
        assert_eq!(
            open[0].to_string(),
            "conflict: host bastion  Port 2222 (yours) vs 2223 (theirs)"
        );
        let mut open = Vec::new();
        let merged = merge_config(BASE, &mine, &theirs, &mut keep("theirs"), &mut open).unwrap();
        assert_eq!(merged, theirs);
        assert!(open.is_empty());
        // An edit replaces the entry; markers are refused.
        let mut edit = |_: &Conflict| {
            Ok(Some(Resolution::Edited(
                "Host bastion\n    Port 2224\n".into(),
            )))
        };
        let merged = merge_config(BASE, &mine, &theirs, &mut edit, &mut open).unwrap();
        assert_eq!(merged, BASE.replace("Port 22", "Port 2224"));
        let mut marked =
            |_: &Conflict| Ok(Some(Resolution::Edited("<<<<<<< yours\nHost x\n".into())));
        assert!(merge_config(BASE, &mine, &theirs, &mut marked, &mut open).is_err());
        let mut preamble =
            |_: &Conflict| Ok(Some(Resolution::Edited("User root\nHost bastion\n".into())));
        assert!(merge_config(BASE, &mine, &theirs, &mut preamble, &mut open).is_err());
        // The same single entry: no renames or extra blocks; empty removes it.
        for edited in ["Host other\n    Port 1\n", "Host bastion\nHost extra\n"] {
            let mut edit = |_: &Conflict| Ok(Some(Resolution::Edited(edited.into())));
            assert!(merge_config(BASE, &mine, &theirs, &mut edit, &mut open).is_err());
        }
        let mut remove = |_: &Conflict| Ok(Some(Resolution::Edited(String::new())));
        let merged = merge_config(BASE, &mine, &theirs, &mut remove, &mut open).unwrap();
        assert_eq!(merged, "User me\nHost web\n    HostName web.example\n");
        // Removing on one side and changing on the other conflicts too.
        let removed = BASE.replace("Host web\n    HostName web.example\n", "");
        let changed = BASE.replace("web.example", "web2.example");
        let (_, open) = merge(BASE, &removed, &changed);
        assert_eq!(
            open[0].to_string(),
            "conflict: host web  removed (yours) vs changed HostName (theirs)"
        );
    }

    #[test]
    fn identical_edits_and_trailing_newlines_do_not_conflict() {
        let both = BASE.replace("Port 22", "Port 2222");
        assert_eq!(merge(BASE, &both, &both).0, both);
        let base = "Host a\n    Port 1";
        let mine = "Host a\n    Port 1\nHost b\n";
        let theirs = "Host c\nHost a\n    Port 1";
        let (merged, open) = merge(base, mine, theirs);
        assert!(open.is_empty());
        assert_eq!(merged, "Host c\nHost a\n    Port 1\nHost b\n");
    }

    #[test]
    fn changes_list_entries_with_their_fields() {
        let new = format!("{}Host vps\n", BASE.replace("Port 22", "Port 2222"));
        let changes: Vec<String> = config_changes(BASE, &new)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(changes, ["~ host bastion (Port)", "+ host vps"]);
        let changes: Vec<String> = config_changes(&new, "User you\n")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            changes,
            [
                "~ global settings (User)",
                "- host bastion",
                "- host web",
                "- host vps"
            ]
        );
        assert!(config_changes(BASE, BASE).is_empty());
    }

    #[test]
    fn records_merge_by_label_and_hide_secrets() {
        #[derive(Clone, Serialize)]
        struct Key {
            fingerprint: &'static str,
            hosts: Vec<&'static str>,
            secret: &'static str,
        }
        let key = |hosts: Vec<&'static str>, secret| Key {
            fingerprint: "SHA256:x",
            hosts,
            secret,
        };
        let base = BTreeMap::from([("work".to_owned(), key(vec!["a"], "s1"))]);
        let mut mine = base.clone();
        mine.insert("new".into(), key(vec![], "s2"));
        let theirs = BTreeMap::from([("work".to_owned(), key(vec!["a", "b"], "s1"))]);
        let mut open = Vec::new();
        let mut leave = |_: &Conflict| Ok(None);
        let merged = merge_records("key", &base, &mine, &theirs, &mut leave, &mut open).unwrap();
        assert!(open.is_empty());
        assert_eq!(merged["work"].hosts, ["a", "b"]);
        assert!(merged.contains_key("new"));
        let changes = record_changes("key", &base, &merged);
        assert_eq!(changes[0].to_string(), "+ key new");
        assert_eq!(changes[1].to_string(), "~ key work (hosts)");

        let mine = BTreeMap::from([("work".to_owned(), key(vec!["c"], "s9"))]);
        merge_records("key", &base, &mine, &theirs, &mut leave, &mut open).unwrap();
        let shown = open[0].to_string();
        assert_eq!(
            shown,
            "conflict: key work  hosts c (yours) vs a,b (theirs), secret differs"
        );
        assert!(!shown.contains("s9") && !shown.contains("s1"));
    }

    #[test]
    fn changes_name_comments_rotations_the_star_and_revocations() {
        // The shapes of vault::Key and gpg::Record, with the fields that
        // hosts-keys and gpg-git added.
        #[derive(Clone, Serialize)]
        struct Replaced {
            label: &'static str,
            fingerprint: &'static str,
        }
        #[derive(Clone, Serialize)]
        struct Key {
            fingerprint: &'static str,
            hosts: Vec<&'static str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            comment: Option<&'static str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            replaces: Option<Replaced>,
        }
        #[derive(Clone, Serialize)]
        struct Gpg {
            fingerprint: &'static str,
            public: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            star: Option<&'static str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            revocation: Option<&'static str>,
        }
        let web = Key {
            fingerprint: "SHA256:old",
            hosts: vec!["web"],
            comment: None,
            replaces: None,
        };
        let base = BTreeMap::from([("web".to_owned(), web.clone())]);
        let mut after = base.clone();
        after.get_mut("web").unwrap().comment = Some("me@laptop");
        after.insert(
            "web.new".into(),
            Key {
                fingerprint: "SHA256:new",
                hosts: vec!["web"],
                comment: None,
                replaces: Some(Replaced {
                    label: "web",
                    fingerprint: "SHA256:old",
                }),
            },
        );
        let shown: Vec<String> = record_changes("key", &base, &after)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            shown,
            ["~ key web (comment)", "+ key web.new (rotation of web)"]
        );
        let mut finished = after.clone();
        finished.get_mut("web.new").unwrap().replaces = None;
        assert_eq!(
            record_changes("key", &after, &finished)[0].to_string(),
            "~ key web.new (rotation ended)"
        );

        let release = Gpg {
            fingerprint: "AAAA",
            public: "cert 1",
            star: None,
            revocation: Some("REVOCATION SECRET"),
        };
        let base = BTreeMap::from([("release".to_owned(), release.clone())]);
        let grown = |star| {
            BTreeMap::from([(
                "release".to_owned(),
                Gpg {
                    public: "cert 2",
                    star: Some(star),
                    ..release.clone()
                },
            )])
        };
        assert_eq!(
            record_changes("gpg", &base, &grown("1111"))[0].to_string(),
            "~ gpg release (certificate, ★ subkey)"
        );
        let mut open = Vec::new();
        let mut leave = |_: &Conflict| Ok(None);
        merge_records(
            "gpg",
            &base,
            &grown("1111"),
            &grown("2222"),
            &mut leave,
            &mut open,
        )
        .unwrap();
        let conflict = open[0].to_string();
        assert_eq!(
            conflict,
            "conflict: gpg release  ★ subkey 1111 (yours) vs 2222 (theirs); the version not \
             kept loses its subkeys and other changes"
        );
        assert!(!conflict.contains("REVOCATION"));
    }

    #[test]
    fn a_host_added_after_one_edited_elsewhere_is_no_conflict() {
        // kw host add separates the new block with a blank line, which ends
        // up at the end of the block before it: layout, not a change.
        let base = "Host vps\n    User a\n";
        let added = "Host vps\n    User a\n\nHost db\n    HostName db.example\n";
        let edited = "Host vps\n    User b\n";
        let changes: Vec<String> = config_changes(base, added)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(changes, ["+ host db"]);
        for (mine, theirs) in [(edited, added), (added, edited)] {
            let (merged, open) = merge(base, mine, theirs);
            assert!(open.is_empty(), "{open:?}");
            assert!(
                merged.contains("User b") && merged.contains("Host db"),
                "{merged}"
            );
        }
    }

    #[test]
    fn both_reordering_differently_is_a_conflict() {
        let base = "Host a\nHost b\nHost c\n";
        let (_, open) = merge(base, "Host b\nHost a\nHost c\n", "Host a\nHost c\nHost b\n");
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, "order");
    }

    #[test]
    fn entry_names_follow_the_entries_of_host_list() {
        let config = "User me\nHost a\nHost a\nMatch all\nHost b c\n";
        let names = entry_names(config);
        let entries = crate::config::entries(config, &[]);
        assert_eq!(names.len(), entries.len());
        assert_eq!(
            names,
            [
                ("global", "preamble".to_owned()),
                ("host", "a".to_owned()),
                ("host", "a (2)".to_owned()),
                ("match", "all".to_owned()),
                ("host", "b c".to_owned())
            ]
        );
        // A change list names a changed entry the same way.
        let changes = config_changes(
            config,
            &config.replace("Host b c\n", "Host b c\n  Port 2\n"),
        );
        assert_eq!(changes[0].kind, "host");
        assert_eq!(changes[0].name, "b c");
    }
}
