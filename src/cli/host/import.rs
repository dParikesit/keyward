//! `kw host import`: merges an OpenSSH config file into the vault, turns the
//! keys its IdentityFile lines name into vault keys linked to their hosts,
//! and can take the imported entries out of ~/.ssh/config.
use crate::{
    Paths, agent,
    cli::{Yes, pubkey},
    config::{
        self,
        hosts::{self, Incoming, Status},
    },
    error::Exit,
    integration,
    ui::{PassphraseArgs, Ui},
    vault::{self, KeyInfo, Storage},
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use ssh_key::PrivateKey;
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Read, Write},
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const ABOUT: &str = "\
Merge the entries of an OpenSSH config file (default ~/.ssh/config) into the vault. Each \
entry is new, changed (it then replaces the vault's entry with the same Host patterns) or \
the same as in the vault. New hosts go above Match and wildcard entries, like `host add` \
puts them. keyward's own Include lines are left out.

With --with-keys (a terminal asks instead), each Ed25519 or RSA key that an IdentityFile \
line of a Host entry names becomes a vault key, named after its file, linked to that \
entry's aliases; the IdentityFile line goes. Entries with wildcards keep their lines. A \
passphrase-protected key is asked for its passphrase in a terminal and skipped without one.

--remove-imported then takes the imported entries out of ~/.ssh/config, keeping a copy as \
~/.ssh/config.before-keyward and putting keyward's Include at the top; everything that was \
not imported stays. --delete-key-files then deletes the imported private key files (and \
their .pub files) in ~/.ssh that nothing left names. A terminal offers both. Without a \
terminal, updating changed entries, --remove-imported and --delete-key-files need --yes.

--replace replaces the whole configuration with the file instead of merging (asking \
first, or with --yes, when that changes a non-empty configuration).";

#[derive(Args)]
pub struct ImportArgs {
    /// OpenSSH config file, or - for stdin [default: ~/.ssh/config]
    file: Option<PathBuf>,
    /// Also store the keys that IdentityFile lines name, linked to their hosts
    #[arg(long)]
    with_keys: bool,
    /// Replace the whole configuration with the file instead of merging
    #[arg(long, conflicts_with_all = ["with_keys", "remove_imported", "delete_key_files"])]
    replace: bool,
    /// Then remove the imported entries from ~/.ssh/config (a copy is kept)
    #[arg(long)]
    remove_imported: bool,
    /// Then delete the imported private key files in ~/.ssh
    #[arg(long, requires = "with_keys")]
    delete_key_files: bool,
    #[command(flatten)]
    yes: Yes,
}

/// A key that IdentityFile lines name, and the entries it came from.
struct KeyFile {
    paths: Vec<PathBuf>,
    fingerprint: String,
    kind: String,
    encrypted: bool,
    bytes: Zeroizing<Vec<u8>>,
    aliases: Vec<String>,
    /// The label the vault already has it under.
    existing: Option<String>,
    label: String,
    /// IdentityFile lines (entry index, range in its text) that go.
    lines: Vec<(usize, Range<usize>)>,
    key: Option<PrivateKey>,
}

#[derive(Serialize)]
struct Skipped {
    file: String,
    reason: String,
}

#[derive(Serialize)]
struct Imported {
    /// Entries in the vault's configuration now.
    entries: usize,
    new: Vec<String>,
    changed: Vec<String>,
    same: Vec<String>,
    /// Keys stored or linked.
    keys: Vec<KeyInfo>,
    skipped: Vec<Skipped>,
    /// The file the imported entries were removed from, and its copy.
    removed_from: Option<PathBuf>,
    backup: Option<PathBuf>,
    /// Private and public key files deleted.
    deleted: Vec<PathBuf>,
    agent: &'static str,
}

/// "~/.ssh/x" for a path in the home directory.
fn tilde(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

fn read(file: &Path) -> Result<Vec<u8>> {
    if file == Path::new("-") {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .read_to_end(&mut bytes)
            .context("read SSH config from stdin")?;
        return Ok(bytes);
    }
    match fs::read(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => bail!(Exit::not_found(format!(
            "{} does not exist",
            file.display()
        ))),
        bytes => bytes.with_context(|| format!("read SSH config from {}", file.display())),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

pub(super) fn run(p: &Paths, ui: &Ui, args: ImportArgs) -> Result<()> {
    let home = crate::home()?;
    let user_config = home.join(".ssh/config");
    let file = args.file.clone().unwrap_or_else(|| user_config.clone());
    let from_user_config = file != Path::new("-") && same_file(&file, &user_config);
    ensure!(
        !args.remove_imported || from_user_config,
        Exit::input("--remove-imported applies only when importing ~/.ssh/config")
    );
    if (args.remove_imported || args.delete_key_files) && !args.yes.yes && !ui.interactive() {
        bail!(Exit::input(
            "refusing to change ~/.ssh without confirmation; pass --yes"
        ));
    }
    vault::require(p)?;
    let bytes = read(&file)?;
    let text = crate::source::from_bytes(&bytes);
    if args.replace {
        return replace(p, ui, &file, text, args.yes.yes);
    }
    let vault = vault::load(p)?;
    let include = integration::include_line(&p.managed_config())?;
    let selected = integration::include_line(&home.join(".ssh").join(config::SELECTED_FILE))?;
    let own = [include.clone(), selected.clone()];
    // keyward's own Includes never enter the vault (managed.conf would
    // include itself), wherever they are.
    let mut entries = hosts::incoming(&text);
    for entry in &mut entries {
        entry.remove_lines_where(|line| own.iter().any(|o| o.trim_end() == line));
    }
    let mut skipped = Vec::new();
    let mut keys = if args.with_keys || ui.interactive() {
        key_files(&entries, &home, &vault, &mut skipped)
    } else {
        Vec::new()
    };
    if !ui.interactive() {
        keys.retain(|key| {
            if key.encrypted {
                skipped.push(Skipped {
                    file: tilde(&key.paths[0], &home),
                    reason: "passphrase-protected: import it with `kw key import LABEL FILE \
                             --passphrase-fd N`, then `kw host link`"
                        .into(),
                });
            }
            !key.encrypted
        });
    }
    let planned = classified(&vault.config, &entries, &keys);
    let changing: Vec<&Incoming> = planned
        .iter()
        .filter(|e| e.status != Status::Same && e.has_options())
        .collect();
    let what = if changing.iter().all(|e| e.kind == "host") {
        plural(changing.len(), "host", "hosts")
    } else {
        plural(changing.len(), "entry", "entries")
    };
    let changing = changing.len();
    if ui.interactive() && !ui.json() {
        show(&planned, &keys, &skipped, &home, &file);
    }
    for skip in &skipped {
        eprintln!("warning: {}: {}", skip.file, skip.reason);
    }
    if ui.interactive() {
        if changing > 0 || !keys.is_empty() {
            let question = if keys.is_empty() {
                format!("Import {changing} {what}?")
            } else {
                format!(
                    "Import {changing} {what} and {} {} and link them?",
                    keys.len(),
                    plural(keys.len(), "key", "keys")
                )
            };
            if !ui.yes_no(&question, true)? {
                bail!(Exit::failed("cancelled; nothing was changed"));
            }
        } else {
            eprintln!("Nothing new to import: the vault has every entry.");
        }
    } else {
        let changed: Vec<_> = planned
            .iter()
            .filter(|e| e.status == Status::Changed)
            .map(|e| e.label.as_str())
            .collect();
        if !changed.is_empty() {
            ui.confirm(
                args.yes.yes,
                &format!(
                    "update {} changed {} ({})",
                    changed.len(),
                    plural(changed.len(), "entry", "entries"),
                    changed.join(", ")
                ),
            )?;
        }
    }
    // Keys: decrypt protected ones (a terminal asks); one that fails stays a file.
    keys.retain_mut(|key| match unlock(ui, key, &home) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "warning: {}: {e:#}; its IdentityFile line stays",
                tilde(&key.paths[0], &home)
            );
            skipped.push(Skipped {
                file: tilde(&key.paths[0], &home),
                reason: format!("{e:#}"),
            });
            false
        }
    });
    let planned = classified(&vault.config, &entries, &keys);
    let changing = planned
        .iter()
        .filter(|e| e.status != Status::Same && e.has_options())
        .count();
    let (count, stored, merged, refreshed) = if changing == 0 && keys.is_empty() {
        // Nothing to save: the vault stays as it is, byte for byte.
        let count = config::entries(&vault.config, &[]).len();
        (count, Vec::new(), vault.config.clone(), None)
    } else {
        drop(vault);
        let ((count, stored, merged), snapshot) = vault::change(p, |v| {
            let mut check = planned.clone();
            hosts::classify(&v.config, &mut check);
            ensure!(
                check
                    .iter()
                    .zip(&planned)
                    .all(|(a, b)| a.status == b.status),
                "the vault changed during the import; nothing was saved; run kw host import \
                 again"
            );
            hosts::merge(&mut v.config, &text, &planned);
            let mut stored = Vec::new();
            for key in &keys {
                let info = match v.key_by_fingerprint(&key.fingerprint) {
                    Some(existing) => v.link(&existing.label, &key.aliases, true)?,
                    None => v.insert_key(
                        &key.label,
                        key.key.as_ref().expect("unlocked"),
                        Storage::Age,
                        None,
                        &key.aliases,
                    )?,
                };
                stored.push(info);
            }
            Ok((
                config::entries(&v.config, &[]).len(),
                stored,
                v.config.clone(),
            ))
        })?;
        let refreshed = agent::refresh(p, &snapshot);
        drop(snapshot);
        (count, stored, merged, Some(refreshed))
    };
    // The user's configuration without the imported entries, written or not:
    // key files it still names stay.
    let remaining = hosts::without_imported(&text, &hosts::incoming(&text), &own, &include);
    let removable = planned.iter().filter(|e| e.has_options()).count();
    let remove = from_user_config
        && removable > 0
        && (args.remove_imported
            || (ui.interactive()
                && ui.yes_no(
                    &format!(
                        "Remove the {removable} imported {} from ~/.ssh/config?",
                        plural(removable, "entry", "entries")
                    ),
                    true,
                )?));
    let backup = if remove {
        Some(remove_imported(&user_config, &bytes, &remaining)?)
    } else {
        None
    };
    let deletable = deletable(
        &keys,
        &home,
        &remaining,
        &merged,
        from_user_config,
        &user_config,
    );
    let delete = !deletable.is_empty()
        && (args.delete_key_files
            || (ui.interactive()
                && ui.yes_no(
                    &format!(
                        "Also delete the {} private key {} from ~/.ssh?",
                        deletable.len(),
                        plural(deletable.len(), "file", "files")
                    ),
                    false,
                )?));
    let mut deleted = Vec::new();
    if delete {
        for (private, public) in &deletable {
            fs::remove_file(private)
                .with_context(|| format!("could not delete {}", private.display()))?;
            deleted.push(private.clone());
            if let Some(public) = public
                && fs::remove_file(public).is_ok()
            {
                deleted.push(public.clone());
            }
        }
    }
    let labels = |status: Status| -> Vec<String> {
        planned
            .iter()
            .filter(|e| e.status == status && e.has_options())
            .map(|e| e.label.clone())
            .collect()
    };
    let report = Imported {
        entries: count,
        new: labels(Status::New),
        changed: labels(Status::Changed),
        same: labels(Status::Same),
        keys: stored,
        skipped,
        removed_from: backup.as_ref().map(|_| user_config.clone()),
        backup,
        deleted,
        agent: refreshed
            .as_ref()
            .map_or("unchanged", agent::Refreshed::name),
    };
    ui.emit(&report, |out| {
        let imported = report.new.len() + report.changed.len();
        writeln!(
            out,
            "✓ Imported {imported} {} from {}: {} new, {} changed, {} already in the vault",
            plural(imported, "entry", "entries"),
            tilde(&file, &home),
            report.new.len(),
            report.changed.len(),
            report.same.len()
        )?;
        for key in &report.keys {
            writeln!(
                out,
                "✓ Key {} ({}) linked to {}",
                key.label,
                key.fingerprint,
                key.hosts.join(", ")
            )?;
        }
        if let Some(backup) = &report.backup {
            writeln!(
                out,
                "✓ Removed the imported entries from ~/.ssh/config (copy: {})",
                tilde(backup, &home)
            )?;
        }
        for file in &report.deleted {
            writeln!(out, "✓ Deleted {}", tilde(file, &home))?;
        }
        match &refreshed {
            Some(refreshed) => pubkey::report_agent(ui, out, refreshed, None),
            None => Ok(()),
        }
    })
}

fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 { one } else { many }
}

/// The keys IdentityFile lines of literal Host entries name, one per key.
fn key_files(
    entries: &[Incoming],
    home: &Path,
    vault: &vault::Vault,
    skipped: &mut Vec<Skipped>,
) -> Vec<KeyFile> {
    let mut keys: Vec<KeyFile> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let aliases = entry.aliases();
        if aliases.is_empty() {
            continue;
        }
        for (value, range) in entry.identity_files() {
            let Some(path) = hosts::identity_path(&value, home) else {
                skipped.push(Skipped {
                    file: value.clone(),
                    reason: "kw cannot expand this IdentityFile path; the line stays".into(),
                });
                continue;
            };
            let peeked = vault::read_key_file(&path).and_then(|bytes| {
                let (fingerprint, kind, encrypted) = vault::peek_key(&bytes)?;
                Ok((bytes, fingerprint, kind, encrypted))
            });
            let (bytes, fingerprint, kind, encrypted) = match peeked {
                Ok(peeked) => peeked,
                Err(e) => {
                    if !seen.contains(&path) {
                        skipped.push(Skipped {
                            file: tilde(&path, home),
                            reason: format!("{e:#}; the line stays"),
                        });
                        seen.push(path);
                    }
                    continue;
                }
            };
            if let Some(key) = keys.iter_mut().find(|k| k.fingerprint == fingerprint) {
                if !key.paths.contains(&path) {
                    key.paths.push(path);
                }
                for alias in &aliases {
                    if !key.aliases.iter().any(|a| a.eq_ignore_ascii_case(alias)) {
                        key.aliases.push(alias.clone());
                    }
                }
                key.lines.push((index, range));
                continue;
            }
            let existing = vault.key_by_fingerprint(&fingerprint).map(|k| k.label);
            let taken: Vec<String> = keys.iter().map(|k| k.label.clone()).collect();
            let label = existing.clone().unwrap_or_else(|| {
                let base = path
                    .file_name()
                    .and_then(|n| vault::suggest_label(&n.to_string_lossy()))
                    .or_else(|| vault::suggest_label(&aliases[0]))
                    .unwrap_or_else(|| "key".into());
                vault::free_label(vault, &base, &taken)
            });
            keys.push(KeyFile {
                paths: vec![path],
                fingerprint,
                kind,
                encrypted,
                bytes,
                aliases: aliases.clone(),
                existing,
                label,
                lines: vec![(index, range)],
                key: None,
            });
        }
    }
    keys
}

/// The entries with the IdentityFile lines of `keys` gone, classified
/// against the vault's configuration.
fn classified(config: &str, entries: &[Incoming], keys: &[KeyFile]) -> Vec<Incoming> {
    let mut entries = entries.to_vec();
    for (index, entry) in entries.iter_mut().enumerate() {
        let ranges: Vec<_> = keys
            .iter()
            .flat_map(|k| &k.lines)
            .filter(|(i, _)| *i == index)
            .map(|(_, r)| r.clone())
            .collect();
        entry.remove_lines(&ranges);
    }
    hosts::classify(config, &mut entries);
    entries
}

fn show(entries: &[Incoming], keys: &[KeyFile], skipped: &[Skipped], home: &Path, file: &Path) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "Entries in {}:", tilde(file, home));
    for entry in entries.iter().filter(|e| e.has_options()) {
        let status = match entry.status {
            Status::New => "new",
            Status::Changed => "changed",
            Status::Same => "same",
        };
        let _ = writeln!(err, "  {status:<8} {}", entry.label);
    }
    if !keys.is_empty() {
        let _ = writeln!(err, "Keys:");
        for key in keys {
            let files: Vec<_> = key.paths.iter().map(|p| tilde(p, home)).collect();
            let what = match &key.existing {
                Some(label) => format!("already in the vault as {label}"),
                None => format!("new key {}", key.label),
            };
            let protected = if key.encrypted {
                ", passphrase-protected"
            } else {
                ""
            };
            let _ = writeln!(
                err,
                "  {} → {what} ({} {}{protected}) for {}",
                files.join(", "),
                key.kind,
                key.fingerprint,
                key.aliases.join(", ")
            );
        }
    }
    if !skipped.is_empty() {
        let _ = writeln!(err, "Not imported:");
        for skip in skipped {
            let _ = writeln!(err, "  {}: {}", skip.file, skip.reason);
        }
    }
}

/// Decodes a key file; a protected one asks for its passphrase (three tries).
fn unlock(ui: &Ui, key: &mut KeyFile, home: &Path) -> Result<()> {
    if !key.encrypted {
        key.key = Some(vault::decode_private(&key.bytes, None, || {
            bail!("unexpected passphrase prompt")
        })?);
        return Ok(());
    }
    let prompt = format!("Passphrase for {}: ", tilde(&key.paths[0], home));
    let mut last = None;
    for _ in 0..3 {
        let passphrase = ui.hidden(&prompt, PassphraseArgs::FLAGS)?;
        match vault::decode_private(&key.bytes, Some(passphrase), || {
            bail!("unexpected passphrase prompt")
        }) {
            Ok(decoded) => {
                key.key = Some(decoded);
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e:#}");
                last = Some(e);
            }
        }
    }
    Err(last.expect("three tries"))
}

/// Takes the imported entries out of ~/.ssh/config: `updated` replaces
/// `original` (checked unchanged, under keyward's config lock), after a copy
/// of `original` is saved as config.before-keyward. Returns the copy's path.
fn remove_imported(path: &Path, original: &[u8], updated: &str) -> Result<PathBuf> {
    let dir = path.parent().context("~/.ssh/config has no directory")?;
    let meta = fs::symlink_metadata(dir).context("inspect ~/.ssh")?;
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_dir() && meta.uid() == euid && meta.mode() & 0o022 == 0,
        "unsafe ~/.ssh ownership or permissions; remove the entries yourself"
    );
    let _lock = crate::lock_file(&dir.join(".keyward-config.lock"))?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("open ~/.ssh/config; for a symlink, remove the entries yourself")?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.uid() == euid && m.mode() & 0o022 == 0,
        "unsafe ~/.ssh/config; remove the entries yourself"
    );
    let mut current = Vec::new();
    file.read_to_end(&mut current)?;
    ensure!(
        current == original,
        "~/.ssh/config changed during the import; nothing was removed from it"
    );
    let backup = (1..)
        .map(|n| match n {
            1 => dir.join("config.before-keyward"),
            n => dir.join(format!("config.before-keyward.{n}")),
        })
        .find(|candidate| fs::symlink_metadata(candidate).is_err())
        .expect("a free name");
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&backup)
        .with_context(|| format!("create {}", backup.display()))?;
    copy.write_all(original)?;
    copy.sync_all()?;
    let mut next = tempfile::NamedTempFile::new_in(dir)?;
    next.as_file()
        .set_permissions(Permissions::from_mode(m.mode() & 0o7777))?;
    next.write_all(&crate::source::to_bytes(updated))?;
    next.as_file().sync_all()?;
    next.persist(path)?;
    let _ = fs::File::open(dir).and_then(|dir| dir.sync_all());
    Ok(backup)
}

/// The imported key files that may go: in ~/.ssh, and named by no
/// IdentityFile line left in the user's configuration (or the file without
/// the imported entries) or in the vault's. With the matching .pub file.
fn deletable(
    keys: &[KeyFile],
    home: &Path,
    remaining: &str,
    vault_config: &str,
    from_user_config: bool,
    user_config: &Path,
) -> Vec<(PathBuf, Option<PathBuf>)> {
    let mut named: Vec<String> = hosts::identity_files(remaining);
    named.extend(hosts::identity_files(vault_config));
    if !from_user_config && let Ok(bytes) = fs::read(user_config) {
        named.extend(hosts::identity_files(&crate::source::from_bytes(&bytes)));
    }
    let named: Vec<PathBuf> = named
        .iter()
        .filter_map(|value| hosts::identity_path(value, home))
        .collect();
    let ssh = home.join(".ssh");
    let mut out = Vec::new();
    for key in keys {
        for path in &key.paths {
            if !path.starts_with(&ssh) || named.iter().any(|n| same_file(n, path)) {
                continue;
            }
            if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let mut public = path.clone().into_os_string();
            public.push(".pub");
            let public = PathBuf::from(public);
            let matches = fs::read_to_string(&public).ok().is_some_and(|text| {
                ssh_key::PublicKey::from_openssh(text.trim()).is_ok_and(|k| {
                    k.fingerprint(ssh_key::HashAlg::Sha256).to_string() == key.fingerprint
                })
            });
            out.push((path.clone(), matches.then_some(public)));
        }
    }
    out
}

/// `host import --replace`: the whole configuration becomes the file.
fn replace(p: &Paths, ui: &Ui, file: &Path, text: String, yes: bool) -> Result<()> {
    let count = config::entries(&text, &[]).len();
    let (unlinked, snapshot) = vault::change(p, |v| {
        if !v.config.is_empty() && v.config != text {
            ui.confirm(
                yes,
                &format!(
                    "replace the vault's SSH configuration ({} entries) with {} ({count} entries)",
                    config::entries(&v.config, &[]).len(),
                    file.display()
                ),
            )?;
        }
        v.config = text;
        Ok(v.drop_undefined_links())
    })?;
    let refreshed = agent::refresh(p, &snapshot);
    drop(snapshot);
    #[derive(Serialize)]
    struct Replaced {
        entries: usize,
        unlinked: Vec<String>,
        agent: &'static str,
    }
    let report = Replaced {
        entries: count,
        unlinked,
        agent: refreshed.name(),
    };
    ui.emit(&report, |out| {
        writeln!(out, "Imported {count} entries from {}", file.display())?;
        for link in &report.unlinked {
            writeln!(out, "  unlinked {link} (no Host line names it now)")?;
        }
        pubkey::report_agent(ui, out, &refreshed, None)
    })
}
