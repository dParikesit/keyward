//! `kw host import`: merges an OpenSSH config file into the vault, turns the
//! keys its IdentityFile lines name into vault keys linked to their hosts,
//! and can take the imported entries out of ~/.ssh/config.
use crate::{
    Paths,
    agent::Refreshed,
    cli::{Yes, pubkey},
    config::{
        self,
        hosts::{self, Incoming, Status},
    },
    error::Exit,
    integration,
    ui::{PassphraseArgs, Ui, Waiting},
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
entry is new, changed (it then replaces the vault's entry with the same Host patterns or \
Match condition) or the same as in the vault. A changed preamble adds its missing option \
lines to the vault's. New entries keep their order and their place next to the entries \
around them in the file: after the vault's own hosts there and before its wildcard and Match \
entries; the comment lines just above a new entry go with it. Include lines of the preamble \
stay out of the vault (they stay in ~/.ssh/config), and so does keyward's own Include.

With --with-keys (a terminal asks instead), each Ed25519 or RSA key that an IdentityFile \
line of a Host entry names becomes a vault key, named after its file, linked to that \
entry's aliases; the IdentityFile line goes. Entries with wildcards keep their lines. A \
passphrase-protected key is asked for its passphrase in a terminal and skipped without one.

--remove-imported then takes the imported entries out of ~/.ssh/config, keeping a copy as \
~/.ssh/config.before-keyward and putting keyward's Include at the top; everything that was \
not imported stays. --delete-key-files then deletes the imported private key files (and \
their .pub files) in ~/.ssh that nothing names any more: no IdentityFile line left in \
~/.ssh/config, the files it includes or the vault; files ssh uses by default (id_ed25519, \
id_rsa, ...) always stay. A terminal offers both. Without a terminal, updating changed \
entries, --remove-imported and --delete-key-files need --yes.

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
    /// Then delete the imported private key files in ~/.ssh that nothing names any more
    #[arg(long, requires = "with_keys")]
    delete_key_files: bool,
    #[command(flatten)]
    yes: Yes,
}

/// Private key files ssh uses for any host that names none.
const DEFAULT_KEYS: &[&str] = &[
    "id_rsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "id_xmss",
    "id_dsa",
    "identity",
];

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
    /// Key files not stored, and why.
    skipped: Vec<Skipped>,
    /// The file the imported entries were removed from, and its copy.
    removed_from: Option<PathBuf>,
    backup: Option<PathBuf>,
    /// Private and public key files deleted.
    deleted: Vec<PathBuf>,
    /// Imported key files that stay, and why.
    kept: Vec<Skipped>,
    /// About the order of entries or preamble lines.
    warnings: Vec<String>,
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
        Waiting(io::stdin().lock())
            .read_to_end(&mut bytes)
            .context("read SSH config from stdin")?;
        return Ok(bytes);
    }
    // The path may name a pipe (`<(…)`, /dev/fd/N).
    let read = fs::File::open(file).and_then(|file| {
        let mut bytes = Vec::new();
        Waiting(file).read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    match read {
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

fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 { one } else { many }
}

pub(super) fn run(p: &Paths, ui: &Ui, args: ImportArgs) -> Result<()> {
    import(p, ui, args, false).map(drop)
}

/// For `kw vault init` in a terminal: the guided import of ~/.ssh/config,
/// where declining is no failure. True if the vault changed.
pub(crate) fn offer_user_config(p: &Paths, ui: &Ui) -> Result<bool> {
    let args = ImportArgs {
        file: None,
        with_keys: false,
        replace: false,
        remove_imported: false,
        delete_key_files: false,
        yes: Yes::default(),
    };
    import(p, ui, args, true)
}

/// `offered`: the user did not ask for the import, so declining it is no
/// failure. Returns whether the vault changed.
fn import(p: &Paths, ui: &Ui, args: ImportArgs, offered: bool) -> Result<bool> {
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
        return replace(p, ui, &file, text, args.yes.yes).map(|()| true);
    }
    // ~/.ssh/config must be safe to rewrite before anything is saved.
    if args.remove_imported {
        check_user_config(&user_config)?;
    }
    let vault = vault::load(p)?;
    let managed = p.managed_config();
    let selected = home.join(".ssh").join(config::SELECTED_FILE);
    let include = integration::include_line(&managed)?;
    // keyward's own Includes never enter the vault (managed.conf would
    // include itself); an Include that also names other files keeps those.
    // The preamble's Includes stay on this machine.
    let own = |path: &Path| hosts::same_path(path, &managed) || hosts::same_path(path, &selected);
    let mut entries = hosts::incoming(&text);
    for entry in &mut entries {
        let global = entry.kind == "global";
        entry.rewrite_lines(|line| {
            if global && config::keyword(line).eq_ignore_ascii_case("Include") {
                None
            } else {
                hosts::without_include_paths(line, &home, own)
            }
        });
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
                if offered {
                    eprintln!("Nothing was imported.");
                    return Ok(false);
                }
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
    let (count, stored, merged, warnings, refreshed) = if changing == 0 && keys.is_empty() {
        // Nothing to save: the vault stays as it is, byte for byte.
        let count = config::entries(&vault.config, &[]).len();
        (count, Vec::new(), vault.config.clone(), Vec::new(), None)
    } else {
        drop(vault);
        let ((count, stored, merged, warnings), refreshed) = vault::change(p, |v| {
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
            let warnings = hosts::merge(&mut v.config, &text, &planned);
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
            let count = config::entries(&v.config, &[]).len();
            Ok((count, stored, v.config.clone(), warnings))
        })?;
        (count, stored, merged, warnings, Some(refreshed))
    };
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    // Taking the imported entries out of ~/.ssh/config.
    let removable = planned.iter().filter(|e| e.has_options()).count();
    let remove = from_user_config
        && removable > 0
        && (args.remove_imported
            || (ui.interactive()
                && match check_user_config(&user_config) {
                    Ok(()) => ui.yes_no(
                        &format!(
                            "Remove the {removable} imported {} from ~/.ssh/config?",
                            plural(removable, "entry", "entries")
                        ),
                        true,
                    )?,
                    Err(e) => {
                        eprintln!("Cannot take the entries out of ~/.ssh/config: {e:#}");
                        false
                    }
                }));
    let backup = if remove {
        // keyward's runtime Include moves to the top; the rest stays.
        let updated = hosts::without_imported(
            &text,
            &planned,
            |line| {
                hosts::without_include_paths(line, &home, |path| hosts::same_path(path, &managed))
            },
            &include,
        );
        Some(
            remove_imported(&user_config, &bytes, &updated)
                .context("the vault has the imported entries, but ~/.ssh/config was not changed")?,
        )
    } else {
        None
    };
    // Deleting the imported key files nothing names any more.
    let mut kept = Vec::new();
    let deletable = deletable(&keys, &home, &user_config, &merged, &mut kept);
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
        for (private, public, fingerprint) in &deletable {
            // The file must still hold the key that went into the vault.
            let unchanged = vault::read_key_file(private)
                .and_then(|bytes| vault::peek_key(&bytes))
                .is_ok_and(|(now, _, _)| now == *fingerprint);
            if !unchanged {
                kept.push(Skipped {
                    file: tilde(private, &home),
                    reason: "changed since it was imported".into(),
                });
                continue;
            }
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
    if delete || args.delete_key_files {
        for keep in &kept {
            eprintln!("Kept {}: {}", keep.file, keep.reason);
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
        kept,
        warnings,
        agent: refreshed.as_ref().map_or("unchanged", Refreshed::name),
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
    })?;
    Ok(refreshed.is_some())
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

/// Fails unless keyward may rewrite ~/.ssh/config: a regular file (not a
/// symlink) and a directory, both owned by this user and not writable by
/// others.
fn check_user_config(path: &Path) -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    let dir = path.parent().context("~/.ssh/config has no directory")?;
    let meta = fs::symlink_metadata(dir).context("inspect ~/.ssh")?;
    ensure!(
        meta.is_dir() && meta.uid() == euid && meta.mode() & 0o022 == 0,
        "unsafe ~/.ssh ownership or permissions; remove the entries yourself"
    );
    let meta = fs::symlink_metadata(path).context("inspect ~/.ssh/config")?;
    ensure!(
        !meta.file_type().is_symlink(),
        "~/.ssh/config is a symlink; remove the entries yourself"
    );
    ensure!(
        meta.is_file() && meta.uid() == euid && meta.mode() & 0o022 == 0,
        "unsafe ~/.ssh/config; remove the entries yourself"
    );
    Ok(())
}

/// Takes the imported entries out of ~/.ssh/config: `updated` replaces
/// `original` (checked unchanged, under keyward's config lock), after a copy
/// of `original` is saved as config.before-keyward. Returns the copy's path.
fn remove_imported(path: &Path, original: &[u8], updated: &str) -> Result<PathBuf> {
    check_user_config(path)?;
    let dir = path.parent().context("~/.ssh/config has no directory")?;
    let euid = unsafe { libc::geteuid() };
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

/// The imported key files that may go, with their matching .pub file and
/// fingerprint: in ~/.ssh (resolved), not a file ssh uses by default, and
/// named by no IdentityFile line of ~/.ssh/config as it is now, the files it
/// includes, or the vault's configuration (and what that includes). The
/// others go to `kept`, with the reason.
fn deletable(
    keys: &[KeyFile],
    home: &Path,
    user_config: &Path,
    vault_config: &str,
    kept: &mut Vec<Skipped>,
) -> Vec<(PathBuf, Option<PathBuf>, String)> {
    let keep = |kept: &mut Vec<Skipped>, path: &Path, reason: &str| {
        kept.push(Skipped {
            file: tilde(path, home),
            reason: reason.into(),
        })
    };
    let user_text = match fs::read(user_config) {
        Ok(bytes) => Some(crate::source::from_bytes(&bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
    };
    let named = user_text.and_then(|user| {
        let mut named = hosts::named_identity_files(&user, home)?;
        named.extend(hosts::named_identity_files(vault_config, home)?);
        Some(named)
    });
    let Some(named) = named else {
        for path in keys.iter().flat_map(|k| &k.paths) {
            keep(
                kept,
                path,
                "an Include kw cannot follow (or read) may name it",
            );
        }
        return Vec::new();
    };
    // Inside ~/.ssh for real: resolved, so ~/.ssh/../x or a symlinked
    // directory does not count. A symlink itself is never deleted.
    let Ok(ssh) = fs::canonicalize(home.join(".ssh")) else {
        return Vec::new();
    };
    let inside = |path: &Path| {
        path.parent()
            .and_then(|dir| fs::canonicalize(dir).ok())
            .is_some_and(|dir| dir.starts_with(&ssh))
            && path.file_name().is_some_and(|n| n != ".." && n != ".")
    };
    let mut out = Vec::new();
    for key in keys {
        for path in &key.paths {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !inside(path) {
                keep(kept, path, "not in ~/.ssh");
            } else if DEFAULT_KEYS.contains(&name.as_str()) {
                keep(kept, path, "ssh uses it by default for other hosts");
            } else if named.iter().any(|pattern| hosts::names(pattern, path)) {
                keep(kept, path, "an IdentityFile line still names it");
            } else if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
                keep(kept, path, "not a regular file");
            } else {
                let mut public = path.clone().into_os_string();
                public.push(".pub");
                let public = PathBuf::from(public);
                let matches = fs::read_to_string(&public).ok().is_some_and(|text| {
                    ssh_key::PublicKey::from_openssh(text.trim()).is_ok_and(|k| {
                        k.fingerprint(ssh_key::HashAlg::Sha256).to_string() == key.fingerprint
                    })
                });
                out.push((
                    path.clone(),
                    matches.then_some(public),
                    key.fingerprint.clone(),
                ));
            }
        }
    }
    out
}

/// `host import --replace`: the whole configuration becomes the file.
fn replace(p: &Paths, ui: &Ui, file: &Path, text: String, yes: bool) -> Result<()> {
    let count = config::entries(&text, &[]).len();
    let (unlinked, refreshed) = vault::change(p, |v| {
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
        let before = std::mem::replace(&mut v.config, text);
        Ok(v.drop_removed_links(&before))
    })?;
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
