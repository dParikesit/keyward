//! `kw migrate`: a one-time move of this machine's sshp setup to keyward.
//!
//! sshp is keyward's former name. This module, the command and its README
//! section are temporary: they go away in a later release.
//!
//! The migration moves the vault repository, settings.toml and fnox.toml from
//! sshp's default locations to keyward's, points ~/.ssh/config Includes of
//! sshp's files at keyward's, moves ~/.ssh/sshp-selected.conf, and removes
//! sshp's lock files and agent runtime directories. Before the first change
//! it copies everything it changes into a private backup directory and checks
//! the copies byte for byte. It never decrypts the vault and never touches age
//! identities or any other file. A migration that stops part way finishes when
//! run again: what already moved is no longer found.
use crate::{Paths, agent::AGENT_SOCKET, cli::visible, config, error::Exit, settings, ui::Ui};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    env,
    ffi::CString,
    fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions, TryLockError},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The former name, as it appears in sshp's paths.
const FORMER: &str = "sshp";
const FORMER_SELECTED: &str = "sshp-selected.conf";
const FORMER_HEADER: &str = "# sshp-managed selected SSH config; replace through sshp.\n";
/// sshp's environment variables and the keyward names that replace them.
const FORMER_VARIABLES: [(&str, &str); 5] = [
    ("SSHP_REPO", "KEYWARD_REPO"),
    ("SSHP_RUNTIME_DIR", "KEYWARD_RUNTIME_DIR"),
    ("SSHP_FNOX_CONFIG", "KEYWARD_FNOX_CONFIG"),
    ("SSHP_FNOX_BIN", "KEYWARD_FNOX_BIN"),
    ("SSHP_NO_INPUT", "KEYWARD_NO_INPUT"),
];
/// What a stopped sshp agent leaves in its runtime directory.
const DAEMON_LOCK: &str = "daemon.lock";
/// Parts of the paths of sshp's files in any environment.
const FORMER_MARKERS: [&str; 4] = [
    "/sshp/managed.conf",
    "/sshp/agent.sock",
    "/.sshp/run/",
    FORMER_SELECTED,
];

/// One change, as the plan shows it and `--json` reports it.
#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    /// Renames a file or directory; never replaces an existing one.
    Move {
        what: &'static str,
        from: PathBuf,
        to: PathBuf,
        /// The selected export's first line becomes keyward's header.
        #[serde(skip)]
        header: bool,
    },
    /// Changes one Include line of ~/.ssh/config; `to` is null when the line
    /// goes because keyward's Include comes earlier.
    Edit {
        what: &'static str,
        file: PathBuf,
        line: usize,
        from: String,
        to: Option<String>,
    },
    /// Removes a lock file, an sshp agent runtime directory, a directory the
    /// migration leaves empty, or sshp's copy of an already moved file.
    Remove { what: &'static str, path: PathBuf },
}

/// What `kw migrate --json` prints.
#[derive(Serialize)]
struct Report<'a> {
    /// The actions ran (false for a dry run, or when nothing was found).
    applied: bool,
    /// Where the copies of everything changed are.
    backup: Option<&'a Path>,
    actions: &'a [Action],
    /// Files in sshp's directories that stay where they are.
    kept: &'a [PathBuf],
    warnings: &'a [String],
}

/// ~/.ssh/config as read, and what it becomes.
struct Rewrite {
    path: PathBuf,
    before: Vec<u8>,
    after: Vec<u8>,
    mode: u32,
}

/// Everything a migration changes. Holds sshp's lock files until dropped, so
/// that no sshp command or agent runs meanwhile.
#[derive(Default)]
struct Plan {
    actions: Vec<Action>,
    /// Copied into the backup before the first change.
    backup: Vec<PathBuf>,
    /// Where the backup directory is created.
    backup_parent: PathBuf,
    rewrite: Option<Rewrite>,
    kept: Vec<PathBuf>,
    warnings: Vec<String>,
    locks: Vec<File>,
}

/// Runs `kw migrate`. Without `yes`, it asks in a terminal and is a dry run
/// otherwise.
pub fn run(p: &Paths, ui: &Ui, dry_run: bool, yes: bool) -> Result<()> {
    let mut plan = Plan::new(p)?;
    if plan.actions.is_empty() {
        return ui.emit(&plan.report(false, None), |out| {
            writeln!(
                out,
                "Nothing to migrate: no sshp files are left at sshp's default locations."
            )?;
            plan.write_warnings(out)
        });
    }
    let apply = !dry_run && (yes || ui.interactive());
    if !apply {
        return ui.emit(&plan.report(false, None), |out| {
            plan.write(out)?;
            writeln!(
                out,
                "Dry run: nothing was changed. Run `kw migrate --yes` to migrate."
            )
        });
    }
    if !yes {
        // stdout stays a single JSON document with --json.
        if ui.json() {
            plan.write(&mut io::stderr().lock())?;
        } else {
            plan.write(&mut io::stdout().lock())?;
        }
        ui.confirm(false, "migrate now")?;
        // Plan again with sshp's locks taken afresh: the question may have
        // been open for a while.
        let shown = serde_json::to_value(&plan.actions)?;
        drop(plan);
        plan = Plan::new(p)?;
        ensure!(
            serde_json::to_value(&plan.actions)? == shown,
            Exit::failed(
                "the sshp setup changed while you were asked, so nothing was changed; run \
                 kw migrate again"
            )
        );
    }
    let backup = plan.apply()?;
    ui.emit(&plan.report(true, Some(&backup)), |out| {
        if yes {
            plan.write(out)?;
        }
        writeln!(
            out,
            "Migrated. The original files are backed up in {}.\n\
             Next: kw agent start, then kw agent unlock.",
            backup.display()
        )
    })
}

impl Plan {
    fn new(p: &Paths) -> Result<Self> {
        let home = crate::home()?;
        let ssh = home.join(".ssh");
        let data = crate::data_home()?;
        ensure!(data.is_absolute(), "XDG_DATA_HOME must be absolute");
        let config_home = settings::config_home()?;
        let former_data = data.join(FORMER);
        let former_config = config_home.join(FORMER);
        let mut plan = Self {
            backup_parent: data.join("keyward"),
            ..Self::default()
        };
        for (old, new) in FORMER_VARIABLES {
            if env::var_os(old).is_some() {
                plan.warnings.push(format!(
                    "{old} is set, but keyward reads {new}: rename it where you set it"
                ));
            }
        }
        if env::var_os("SSHP_REPO").is_some() {
            plan.warnings.push(format!(
                "kw migrate only moves a vault at sshp's default location, {}",
                former_data.join("vault").display()
            ));
        }

        // A running agent holds the daemon lock in its runtime directory,
        // wherever it started; a running command holds one of the others.
        let runtimes = runtimes(p, &home);
        if cfg!(target_os = "macos")
            && !env::var_os("TMPDIR").is_some_and(|dir| crate::private_parent(Path::new(&dir)))
        {
            plan.warnings.push(
                "TMPDIR is not your private temporary directory here, so kw migrate cannot look \
                 for an sshp agent or runtime directory in it: run kw migrate in your usual \
                 terminal"
                    .into(),
            );
        }
        for (runtime, _) in &runtimes {
            let lock = runtime.join(DAEMON_LOCK);
            plan.hold(&lock, || {
                format!(
                    "an sshp agent is running (it holds {}); stop it with `sshp agent stop`, \
                     and keep services from starting it again, then run kw migrate again",
                    lock.display()
                )
            })?;
        }
        let mut stale = Vec::new();
        for lock in [
            former_data.join(format!("vault.{FORMER}.lock")),
            former_config.join(".settings.lock"),
            ssh.join(format!(".{FORMER}-config.lock")),
            ssh.join(format!(".{FORMER}-selected.lock")),
        ] {
            let busy = || {
                format!(
                    "an sshp command is running (it holds {}); let it finish, then run \
                     kw migrate again",
                    lock.display()
                )
            };
            if plan.hold(&lock, busy)? {
                stale.push(lock);
            }
        }
        if let Some(socket) = env::var_os("SSH_AUTH_SOCK").map(PathBuf::from) {
            let named = runtimes
                .iter()
                .find(|(old, _)| socket == old.join(AGENT_SOCKET));
            if let Some((_, new)) = named {
                plan.warnings.push(format!(
                    "SSH_AUTH_SOCK is sshp's agent socket, {}: point it at keyward's, {}, where \
                     you set it",
                    socket.display(),
                    new.join(AGENT_SOCKET).display()
                ));
            } else if socket != p.runtime.join(AGENT_SOCKET)
                && FORMER_MARKERS
                    .iter()
                    .any(|marker| contains(socket.as_os_str().as_bytes(), marker.as_bytes()))
            {
                plan.warnings.push(format!(
                    "SSH_AUTH_SOCK looks like an sshp agent socket, {}: point it at keyward's \
                     where you set it",
                    socket.display()
                ));
            }
        }

        // The vault repository moves as a whole, with its Git history.
        let vault = former_data.join("vault");
        match fs::symlink_metadata(&vault) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspect {}", vault.display())),
            Ok(meta) if !meta.is_dir() => bail!(Exit::failed(format!(
                "{} is not a directory (sshp only used a real one); move it by hand",
                vault.display()
            ))),
            Ok(_) if vault == p.repo => {}
            Ok(_) => {
                absent(&p.repo, "vault")?;
                if !fs::symlink_metadata(vault.join("vault.toml")).is_ok_and(|m| m.is_file()) {
                    plan.warnings
                        .push(format!("{} has no vault.toml", vault.display()));
                }
                copyable(&vault)?;
                plan.moves(&vault, &p.repo, "vault repository", false)?;
            }
        }

        // Settings keep their content, including the age-key-file path.
        for (name, what, to) in [
            ("settings.toml", "settings", settings::path()?),
            (
                "fnox.toml",
                "fnox config",
                config_home.join("keyward/fnox.toml"),
            ),
        ] {
            let from = former_config.join(name);
            match fs::symlink_metadata(&from) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("inspect {}", from.display())),
                Ok(meta) if !(meta.is_file() || meta.is_symlink()) => bail!(Exit::failed(format!(
                    "{} is not a file; move it by hand",
                    from.display()
                ))),
                Ok(_) => {}
            }
            absent(&to, what)?;
            if name == "fnox.toml" && env::var_os("KEYWARD_FNOX_CONFIG").is_some() {
                plan.warnings.push(format!(
                    "KEYWARD_FNOX_CONFIG is set, so keyward reads that file, not {}",
                    to.display()
                ));
            }
            plan.moves(&from, &to, what, false)?;
        }

        let selected = ssh.join(FORMER_SELECTED);
        let new_selected = ssh.join(config::SELECTED_FILE);
        match fs::symlink_metadata(&selected) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspect {}", selected.display())),
            Ok(meta) if !meta.is_file() => bail!(Exit::failed(format!(
                "{} is not a regular file; move it by hand",
                selected.display()
            ))),
            Ok(_) if moved_before(&selected, &new_selected)? => {
                // An earlier run stopped after it wrote keyward's copy.
                plan.removes(selected.clone(), "selected export, already moved");
            }
            Ok(_) => {
                absent(&new_selected, "selected export")?;
                let header = starts_with(&selected, FORMER_HEADER.as_bytes())?;
                if !header {
                    plan.warnings.push(format!(
                        "{} does not start with sshp's header; it moves as it is, and kw host \
                         export --install will not replace it",
                        selected.display()
                    ));
                }
                plan.moves(&selected, &new_selected, "selected export", header)?;
            }
        }

        let mut targets: Vec<_> = runtimes
            .iter()
            .map(|(old, new)| (old.join("managed.conf"), new.join("managed.conf")))
            .collect();
        targets.push((selected, new_selected));
        plan.includes(&ssh.join("config"), &home, &targets, &p.managed_config())?;

        for lock in stale {
            plan.removes(lock, "lock file");
        }
        for (runtime, _) in &runtimes {
            // Never keyward's own, whatever the environment says.
            if *runtime != p.runtime && !runtimes.iter().any(|(_, new)| new == runtime) {
                plan.runtime(runtime)?;
            }
        }
        plan.empty(&former_data)?;
        plan.empty(&former_config)?;
        plan.empty(&home.join(format!(".{FORMER}")))?;
        Ok(plan)
    }

    /// Holds an existing lock file; fails if an sshp process holds it.
    fn hold(&mut self, path: &Path, busy: impl FnOnce() -> String) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("inspect {}", path.display())),
            Ok(meta) if !meta.is_file() => bail!(Exit::failed(format!(
                "{} is not a regular file; remove it by hand",
                path.display()
            ))),
            Ok(_) => {}
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {
                self.locks.push(file);
                Ok(true)
            }
            Err(TryLockError::WouldBlock) => bail!(Exit::failed(busy())),
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("lock {}", path.display()))
            }
        }
    }

    /// Plans a rename, which must stay on one file system and land in a
    /// directory.
    fn moves(&mut self, from: &Path, to: &Path, what: &'static str, header: bool) -> Result<()> {
        let parent = to.parent().context("destination has no parent directory")?;
        let (dir, meta) = existing_ancestor(parent)?;
        ensure!(
            meta.is_dir(),
            Exit::failed(format!(
                "{} is not a directory, so {} cannot move to {}",
                dir.display(),
                from.display(),
                to.display()
            ))
        );
        ensure!(
            header || meta.dev() == fs::symlink_metadata(from)?.dev(),
            Exit::failed(format!(
                "{} and {} are on different file systems, and kw migrate only renames: move it \
                 yourself{}",
                from.display(),
                to.display(),
                if what == "vault repository" {
                    " (or set KEYWARD_REPO to where it is)"
                } else {
                    ""
                }
            ))
        );
        self.backup.push(from.to_owned());
        self.actions.push(Action::Move {
            what,
            from: from.to_owned(),
            to: to.to_owned(),
            header,
        });
        Ok(())
    }

    fn removes(&mut self, path: PathBuf, what: &'static str) {
        self.backup.push(path.clone());
        self.actions.push(Action::Remove { what, path });
    }

    /// Points Includes of sshp's files at keyward's, in place: every other
    /// byte of the file stays.
    /// `own` is keyward's runtime config, which a line may name already.
    fn includes(
        &mut self,
        file: &Path,
        home: &Path,
        targets: &[(PathBuf, PathBuf)],
        own: &Path,
    ) -> Result<()> {
        // Per file, the ways a line can name it, each with keyward's file
        // spelled the same way.
        let groups: Vec<_> = targets
            .iter()
            .map(|(old, new)| spellings(old, new, home))
            .filter(|group| !group.is_empty())
            .collect();
        // Also sshp's files as another environment would have named them
        // (such as a different runtime directory): worth a warning.
        let mentions = |text: &[u8]| {
            groups
                .iter()
                .flatten()
                .map(|(old, _)| old.as_str())
                .chain(FORMER_MARKERS)
                .any(|old| contains(text, old.as_bytes()))
        };
        let meta = match fs::symlink_metadata(file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            meta => meta.with_context(|| format!("inspect {}", file.display()))?,
        };
        if !meta.is_file() {
            // A symlink or anything else: never replace it with a file. Read
            // it only if it leads to a regular file (not a FIFO, say).
            let text = if fs::metadata(file).is_ok_and(|m| m.is_file()) {
                fs::read(file).unwrap_or_default()
            } else {
                Vec::new()
            };
            if mentions(&text) {
                self.warnings.push(format!(
                    "{} is not a regular file, so kw migrate leaves it; change its Includes by \
                     hand: {}",
                    file.display(),
                    describe(&groups)
                ));
            }
            return Ok(());
        }
        let before = read_nofollow(file)?;
        let lines: Vec<&[u8]> = before.split_inclusive(|b| *b == b'\n').collect();
        // Lines before the first Host or Match apply to every host.
        let global = lines
            .iter()
            .position(|line| {
                let keyword = String::from_utf8_lossy(line);
                let keyword = config::keyword(&keyword);
                keyword.eq_ignore_ascii_case("host") || keyword.eq_ignore_ascii_case("match")
            })
            .unwrap_or(lines.len());
        let includes_new = |index: usize, group: &[(String, String)]| {
            let line = lines[index];
            include_path(line).is_some_and(|r| {
                group
                    .iter()
                    .any(|(_, new)| line[r.clone()] == *new.as_bytes())
            })
        };
        let shown =
            |bytes: &[u8]| visible(String::from_utf8_lossy(bytes).trim_end_matches(['\r', '\n']));
        let mut after = Vec::with_capacity(before.len());
        let mut edits = Vec::new();
        // The line each file's Include was first written to in this pass.
        let mut written = vec![None; groups.len()];
        for (index, line) in lines.iter().enumerate() {
            let found = include_path(line).and_then(|range| {
                groups.iter().enumerate().find_map(|(at, group)| {
                    group
                        .iter()
                        .find(|(old, _)| line[range.clone()] == *old.as_bytes())
                        .map(|(_, new)| (range.clone(), new, at))
                })
            });
            let Some((range, new, at)) = found else {
                let keywards =
                    include_path(line).is_some_and(|r| line[r] == *own.as_os_str().as_bytes());
                if mentions(line) && !keywards {
                    self.warnings.push(format!(
                        "{} line {} mentions an sshp file but is not an Include kw migrate \
                         changes; check it yourself: {}",
                        file.display(),
                        index + 1,
                        shown(line)
                    ));
                }
                after.extend_from_slice(line);
                continue;
            };
            let group = &groups[at];
            // keyward's Include, earlier and for every host, already does
            // what this line would: drop it. Anywhere else, removing this
            // line could change which value OpenSSH uses first.
            if (0..index.min(global)).any(|i| includes_new(i, group)) {
                edits.push(Action::Edit {
                    what: "Include",
                    file: file.to_owned(),
                    line: index + 1,
                    from: shown(line),
                    to: None,
                });
                continue;
            }
            if !literal(new) {
                self.warnings.push(format!(
                    "{} line {}: OpenSSH would expand {new} in an Include, so kw migrate leaves \
                     the line; change it by hand",
                    file.display(),
                    index + 1
                ));
                after.extend_from_slice(line);
                continue;
            }
            // keyward's file included elsewhere already, or by another line
            // this pass rewrites.
            let other = (0..lines.len())
                .find(|&i| i != index && includes_new(i, group))
                .or(written[at]);
            if let Some(other) = other {
                self.warnings.push(format!(
                    "{} includes {new} at line {} too; OpenSSH reads it twice, so keep one",
                    file.display(),
                    other + 1
                ));
            }
            written[at].get_or_insert(index);
            let quoted = range.start > 0 && line[range.start - 1] == b'"';
            let mut next = line[..range.start].to_vec();
            if !quoted && new.contains([' ', '\t']) {
                next.push(b'"');
                next.extend_from_slice(new.as_bytes());
                next.push(b'"');
            } else {
                next.extend_from_slice(new.as_bytes());
            }
            next.extend_from_slice(&line[range.end..]);
            after.extend_from_slice(&next);
            edits.push(Action::Edit {
                what: "Include",
                file: file.to_owned(),
                line: index + 1,
                from: shown(line),
                to: Some(shown(&next)),
            });
        }
        if edits.is_empty() {
            return Ok(());
        }
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            self.warnings.push(format!(
                "{} is not yours alone, so kw migrate leaves it; change its Includes by hand: {}",
                file.display(),
                describe(&groups)
            ));
            return Ok(());
        }
        self.backup.push(file.to_owned());
        self.actions.extend(edits);
        self.rewrite = Some(Rewrite {
            path: file.to_owned(),
            before,
            after,
            mode: meta.mode() & 0o7777,
        });
        Ok(())
    }

    /// An sshp agent runtime directory goes if it holds only the lock a
    /// stopped agent leaves behind.
    fn runtime(&mut self, dir: &Path) -> Result<()> {
        let entries = match entries(dir)? {
            None => return Ok(()),
            Some(entries) => entries,
        };
        if entries.iter().all(|name| name == DAEMON_LOCK) {
            self.removes(dir.to_owned(), "sshp agent runtime directory");
        } else {
            self.warnings.push(format!(
                "{} still has files of an sshp agent that did not stop cleanly; with sshp \
                 installed, `sshp agent status` removes them, or remove the directory yourself",
                dir.display()
            ));
        }
        Ok(())
    }

    /// Removes one of sshp's directories once nothing is left in it; anything
    /// that stays (such as an age identity) is reported as kept.
    fn empty(&mut self, dir: &Path) -> Result<()> {
        let Some(entries) = entries(dir)? else {
            return Ok(());
        };
        let leaving: Vec<&Path> = self
            .actions
            .iter()
            .filter_map(|action| match action {
                Action::Move { from, .. } => Some(from.as_path()),
                Action::Remove { path, .. } => Some(path.as_path()),
                Action::Edit { .. } => None,
            })
            .collect();
        let kept: Vec<_> = entries
            .iter()
            .map(|name| dir.join(name))
            .filter(|path| !leaving.contains(&path.as_path()))
            .collect();
        if kept.is_empty() {
            self.actions.push(Action::Remove {
                what: "empty directory",
                path: dir.to_owned(),
            });
        } else if leaving.iter().any(|path| path.starts_with(dir)) {
            self.kept.extend(kept);
        }
        Ok(())
    }

    fn report<'a>(&'a self, applied: bool, backup: Option<&'a Path>) -> Report<'a> {
        Report {
            applied,
            backup,
            actions: &self.actions,
            kept: &self.kept,
            warnings: &self.warnings,
        }
    }

    fn write(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "Migration of this machine's sshp setup to keyward:")?;
        for action in &self.actions {
            match action {
                Action::Move { what, from, to, .. } => writeln!(
                    out,
                    "  move   {} -> {} ({what})",
                    from.display(),
                    to.display()
                )?,
                Action::Edit {
                    file,
                    line,
                    from,
                    to: Some(to),
                    ..
                } => writeln!(
                    out,
                    "  edit   {} line {line}: {from} -> {to}",
                    file.display()
                )?,
                Action::Edit {
                    file, line, from, ..
                } => writeln!(
                    out,
                    "  edit   {} line {line}: remove {from} (keyward's Include comes earlier)",
                    file.display()
                )?,
                Action::Remove { what, path } => {
                    writeln!(out, "  remove {} ({what})", path.display())?
                }
            }
        }
        writeln!(
            out,
            "Before changing anything, kw migrate copies all of it into {}.",
            self.backup_parent
                .join("migration-backup-<UTC time>")
                .display()
        )?;
        for path in &self.kept {
            writeln!(out, "Stays where it is: {}", path.display())?;
        }
        self.write_warnings(out)
    }

    fn write_warnings(&self, out: &mut dyn Write) -> io::Result<()> {
        for warning in &self.warnings {
            writeln!(out, "warning: {warning}")?;
        }
        Ok(())
    }

    /// Backs everything up, then changes it in plan order. Returns the backup.
    fn apply(&self) -> Result<PathBuf> {
        let backup = backup_dir(&self.backup_parent)?;
        for path in &self.backup {
            copy(path, &mirror(&backup, path)?)
                .with_context(|| format!("back up {}", path.display()))?;
        }
        for path in &self.backup {
            same(path, &mirror(&backup, path)?).with_context(|| {
                format!(
                    "the backup of {} in {} differs from the original; nothing was changed",
                    path.display(),
                    backup.display()
                )
            })?;
        }
        let stopped = |action: &Action| {
            let path = match action {
                Action::Move { from, .. } => from,
                Action::Edit { file, .. } => file,
                Action::Remove { path, .. } => path,
            };
            format!(
                "the migration stopped at {}; the original files are backed up in {}; fix the \
                 cause and run kw migrate again to finish",
                path.display(),
                backup.display()
            )
        };
        let mut rewritten = false;
        for action in &self.actions {
            match action {
                Action::Move {
                    from, to, header, ..
                } => move_to(from, to, *header),
                Action::Edit { .. } if rewritten => Ok(()),
                Action::Edit { .. } => {
                    rewritten = true;
                    self.rewrite.as_ref().map_or(Ok(()), rewrite)
                }
                Action::Remove { path, .. } => remove(path),
            }
            .with_context(|| stopped(action))?;
        }
        Ok(backup)
    }
}

/// Each place sshp's agent kept its runtime directory in this environment,
/// with the one keyward's agent uses instead: in the same private runtime
/// parent, ~/.keyward/run for ~/.sshp/run, and keyward's own for
/// `SSHP_RUNTIME_DIR` or when `KEYWARD_RUNTIME_DIR` is set.
fn runtimes(p: &Paths, home: &Path) -> Vec<(PathBuf, PathBuf)> {
    let custom = env::var_os("KEYWARD_RUNTIME_DIR").is_some();
    let keyward = |default: PathBuf| if custom { p.runtime.clone() } else { default };
    let mut pairs: Vec<_> = crate::runtime_parents()
        .into_iter()
        .map(|base| (base.join(FORMER), keyward(base.join("keyward"))))
        .collect();
    pairs.push((
        home.join(format!(".{FORMER}/run")),
        keyward(home.join(".keyward/run")),
    ));
    if let Some(dir) = env::var_os("SSHP_RUNTIME_DIR").map(PathBuf::from)
        && dir.is_absolute()
    {
        pairs.push((dir, p.runtime.clone()));
    }
    // keyward's own runtime directory is never sshp's, whatever it is called.
    let mut unique: Vec<(PathBuf, PathBuf)> = Vec::new();
    for pair in pairs {
        if pair.0 != p.runtime && !unique.iter().any(|(old, _)| *old == pair.0) {
            unique.push(pair);
        }
    }
    unique
}

/// Fails unless nothing exists at a destination: no clobbering.
fn absent(path: &Path, what: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspect {}", path.display())),
        Ok(_) => bail!(Exit::failed(format!(
            "{} already exists; kw migrate never replaces keyward's {what}. Move one of them \
             away, then run kw migrate again",
            path.display()
        ))),
    }
}

/// The nearest existing path at or above `path`, following symlinks.
fn existing_ancestor(path: &Path) -> Result<(PathBuf, Metadata)> {
    let mut dir = path;
    loop {
        match fs::metadata(dir) {
            Ok(meta) => return Ok((dir.to_owned(), meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                dir = dir
                    .parent()
                    .with_context(|| format!("nothing of {} exists", path.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("inspect {}", dir.display())),
        }
    }
}

/// Whether keyward's selected export is sshp's, written by an earlier run
/// that stopped before it removed sshp's.
fn moved_before(old: &Path, new: &Path) -> Result<bool> {
    if !fs::symlink_metadata(new).is_ok_and(|m| m.is_file()) {
        return Ok(false);
    }
    let old = read_nofollow(old)?;
    let Some(body) = old.strip_prefix(FORMER_HEADER.as_bytes()) else {
        return Ok(false);
    };
    Ok(read_nofollow(new)? == [config::MANAGED_HEADER.as_bytes(), body].concat())
}

/// The names in a real directory; None if there is none.
fn entries(dir: &Path) -> Result<Option<Vec<String>>> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspect {}", dir.display())),
        Ok(meta) if !meta.is_dir() => return Ok(None),
        Ok(_) => {}
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(Some(names))
}

/// Fails if a tree has anything but directories, files and symlinks.
fn copyable(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            copyable(&entry?.path())?;
        }
    } else if !(meta.is_file() || meta.is_symlink()) {
        bail!(Exit::failed(format!(
            "{} is not a file, directory or symlink; move it by hand",
            path.display()
        )));
    }
    Ok(())
}

fn starts_with(path: &Path, prefix: &[u8]) -> Result<bool> {
    let mut start = vec![0; prefix.len()];
    let mut file = File::open(path).with_context(|| format!("read {}", path.display()))?;
    Ok(file.read_exact(&mut start).is_ok() && start == prefix)
}

fn read_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("read {}", path.display()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Ways an Include can name `old` (absolute, from ~, or relative to ~/.ssh,
/// as OpenSSH resolves user Includes), each with the same spelling of `new`.
fn spellings(old: &Path, new: &Path, home: &Path) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let text = |path: &Path| path.to_str().map(str::to_owned);
    if let (Some(old), Some(new)) = (text(old), text(new)) {
        pairs.push((old, new));
    }
    if let (Ok(old), Ok(new)) = (old.strip_prefix(home), new.strip_prefix(home))
        && let (Some(old), Some(new)) = (text(old), text(new))
    {
        pairs.push((format!("~/{old}"), format!("~/{new}")));
        if let (Some(old), Some(new)) = (old.strip_prefix(".ssh/"), new.strip_prefix(".ssh/")) {
            pairs.push((old.to_owned(), new.to_owned()));
        }
    }
    pairs.retain(|(old, new)| old != new);
    pairs
}

/// Whether OpenSSH reads `path` in an Include as written: no expansion, glob
/// or quote characters (as `kw settings include` requires), apart from a
/// leading ~/.
fn literal(path: &str) -> bool {
    let rest = path.strip_prefix("~/").unwrap_or(path);
    !rest.is_empty()
        && !rest
            .chars()
            .any(|c| c.is_control() || "\"'\\*?[]${}%`".contains(c))
}

fn describe(groups: &[Vec<(String, String)>]) -> String {
    groups
        .iter()
        .filter_map(|group| group.first())
        .map(|(old, new)| format!("Include \"{old}\" becomes Include \"{new}\""))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The byte range of the path in an `Include` line with exactly one argument
/// (OpenSSH syntax: any case, whitespace or `=` before it, optionally quoted).
fn include_path(line: &[u8]) -> Option<std::ops::Range<usize>> {
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let end = line.len()
        - line
            .iter()
            .rev()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
    let mut i = line.iter().take_while(|b| blank(b)).count();
    if !line.get(i..i + 7)?.eq_ignore_ascii_case(b"include") {
        return None;
    }
    i += 7;
    let after_keyword = i;
    while i < end && blank(&line[i]) {
        i += 1;
    }
    if i < end && line[i] == b'=' {
        i += 1;
        while i < end && blank(&line[i]) {
            i += 1;
        }
    }
    if i == after_keyword || i >= end {
        return None;
    }
    let argument = &line[i..end];
    if let Some(inner) = argument
        .strip_prefix(b"\"")
        .and_then(|rest| rest.strip_suffix(b"\""))
    {
        return (!inner.is_empty() && !inner.contains(&b'"')).then_some(i + 1..end - 1);
    }
    (!argument
        .iter()
        .any(|b| matches!(b, b' ' | b'\t' | b'"' | b'\'')))
    .then_some(i..end)
}

/// A new private directory in `parent`, named after the time.
fn backup_dir(parent: &Path) -> Result<PathBuf> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("create {}", parent.display()))?;
    let stamp = utc_stamp(SystemTime::now());
    for attempt in 1.. {
        let name = match attempt {
            1 => format!("migration-backup-{stamp}"),
            n => format!("migration-backup-{stamp}-{n}"),
        };
        let dir = parent.join(name);
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("create {}", dir.display())),
        }
    }
    unreachable!()
}

/// Where the backup keeps a copy of `path`: the same absolute path inside it.
fn mirror(backup: &Path, path: &Path) -> Result<PathBuf> {
    Ok(backup.join(
        path.strip_prefix("/")
            .context("backup paths are absolute")?,
    ))
}

/// Copies a file, symlink or directory tree with its permission bits.
fn copy(from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let meta = fs::symlink_metadata(from)?;
    let mode = Permissions::from_mode(meta.mode() & 0o777);
    if meta.is_symlink() {
        symlink(fs::read_link(from)?, to)?;
    } else if meta.is_dir() {
        DirBuilder::new().mode(0o700).create(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy(&entry.path(), &to.join(entry.file_name()))?;
        }
        fs::set_permissions(to, mode)?;
    } else if meta.is_file() {
        let mut source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(from)?;
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)?;
        io::copy(&mut source, &mut target)?;
        target.set_permissions(mode)?;
        target.sync_all()?;
    } else {
        bail!("{} is not a file, directory or symlink", from.display());
    }
    Ok(())
}

/// Fails unless `copy` holds the same tree as `original`, byte for byte.
fn same(original: &Path, copy: &Path) -> Result<()> {
    let (a, b) = (fs::symlink_metadata(original)?, fs::symlink_metadata(copy)?);
    if a.is_symlink() {
        ensure!(
            b.is_symlink() && fs::read_link(original)? == fs::read_link(copy)?,
            "{} differs",
            copy.display()
        );
    } else if a.is_dir() {
        ensure!(b.is_dir(), "{} differs", copy.display());
        let (mut names, mut copied) = (Vec::new(), Vec::new());
        for entry in fs::read_dir(original)? {
            names.push(entry?.file_name());
        }
        for entry in fs::read_dir(copy)? {
            copied.push(entry?.file_name());
        }
        names.sort();
        copied.sort();
        ensure!(names == copied, "{} differs", copy.display());
        for name in names {
            same(&original.join(&name), &copy.join(&name))?;
        }
    } else {
        ensure!(
            b.is_file() && read_nofollow(original)? == read_nofollow(copy)?,
            "{} differs",
            copy.display()
        );
    }
    Ok(())
}

/// rename(2) that fails rather than replace an existing destination.
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let (old, new) = (
        CString::new(from.as_os_str().as_bytes())?,
        CString::new(to.as_os_str().as_bytes())?,
    );
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(old.as_ptr(), new.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = -1;
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // No exclusive rename here (a file system, kernel or sandbox without
    // it): check, then rename.
    if cfg!(not(any(target_os = "macos", target_os = "linux")))
        || matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
        )
    {
        if fs::symlink_metadata(to).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        return fs::rename(from, to);
    }
    Err(error)
}

fn move_to(from: &Path, to: &Path, header: bool) -> Result<()> {
    let parent = to.parent().context("destination has no parent directory")?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("create {}", parent.display()))?;
    if !header {
        return rename_noreplace(from, to)
            .with_context(|| format!("move {} to {}", from.display(), to.display()));
    }
    // The selected export: keyward's header, the same content after it.
    let meta = fs::symlink_metadata(from)?;
    let old = read_nofollow(from)?;
    let body = old
        .strip_prefix(FORMER_HEADER.as_bytes())
        .context("the selected export changed during the migration")?;
    let mut next = tempfile::NamedTempFile::new_in(parent)?;
    next.write_all(config::MANAGED_HEADER.as_bytes())?;
    next.write_all(body)?;
    next.as_file()
        .set_permissions(Permissions::from_mode(meta.mode() & 0o7777))?;
    next.as_file().sync_all()?;
    next.persist_noclobber(to)
        .map_err(|e| e.error)
        .with_context(|| format!("create {}", to.display()))?;
    fs::remove_file(from).with_context(|| format!("remove {}", from.display()))
}

fn rewrite(rewrite: &Rewrite) -> Result<()> {
    let dir = rewrite.path.parent().context("invalid config path")?;
    // The lock `kw settings include --apply` takes for the same file.
    let _lock = crate::lock_file(&dir.join(".keyward-config.lock"))?;
    let mut next = tempfile::NamedTempFile::new_in(dir)?;
    next.write_all(&rewrite.after)?;
    next.as_file()
        .set_permissions(Permissions::from_mode(rewrite.mode))?;
    next.as_file().sync_all()?;
    ensure!(
        read_nofollow(&rewrite.path)? == rewrite.before,
        "{} changed during the migration",
        rewrite.path.display()
    );
    next.persist(&rewrite.path)
        .map_err(|e| e.error)
        .with_context(|| format!("replace {}", rewrite.path.display()))?;
    let _ = File::open(dir).and_then(|d| d.sync_all());
    Ok(())
}

fn remove(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        meta => meta?,
    };
    if meta.is_dir() {
        // An sshp runtime directory holds only its daemon lock; an emptied
        // directory holds nothing.
        let lock = path.join(DAEMON_LOCK);
        if fs::symlink_metadata(&lock).is_ok_and(|m| m.is_file()) {
            fs::remove_file(&lock).with_context(|| format!("remove {}", lock.display()))?;
        }
        fs::remove_dir(path).with_context(|| format!("remove {}", path.display()))
    } else {
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))
    }
}

/// `YYYYMMDDTHHMMSSZ` for `time` in UTC.
fn utc_stamp(time: SystemTime) -> String {
    let seconds = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn utc_stamps() {
        let at = |s| utc_stamp(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "19700101T000000Z");
        assert_eq!(at(951_782_400), "20000229T000000Z");
        assert_eq!(at(1_700_000_000), "20231114T221320Z");
        assert_eq!(at(4_102_444_799), "20991231T235959Z");
    }

    #[test]
    fn include_lines() {
        let path = |line: &str| include_path(line.as_bytes()).map(|r| line[r].to_owned());
        assert_eq!(path("Include \"/a b/c\"\n").as_deref(), Some("/a b/c"));
        assert_eq!(path("  include=/a/c\r\n").as_deref(), Some("/a/c"));
        assert_eq!(path("\tINCLUDE = ~/x \t").as_deref(), Some("~/x"));
        for other in [
            "Include /a /b\n",
            "Include\n",
            "Includes /a\n",
            "# Include /a\n",
            "Include \"/a\n",
            "Host include\n",
            "Include \"\"\n",
        ] {
            assert_eq!(path(other), None, "{other:?}");
        }
    }

    #[test]
    fn literal_include_paths() {
        for path in [
            "/a b/keyward/managed.conf",
            "~/.ssh/keyward-selected.conf",
            "x.conf",
        ] {
            assert!(literal(path), "{path}");
        }
        for path in [
            "/run/%u/x",
            "/a/$HOME",
            "/a/*.conf",
            "/a\"b",
            "~/",
            "/a/~/\n",
        ] {
            assert!(!literal(path), "{path:?}");
        }
    }

    #[test]
    fn spellings_follow_openssh_include_resolution() {
        let home = Path::new("/h");
        assert_eq!(
            spellings(
                Path::new("/h/.ssh/sshp-selected.conf"),
                Path::new("/h/.ssh/keyward-selected.conf"),
                home
            ),
            [
                (
                    "/h/.ssh/sshp-selected.conf".into(),
                    "/h/.ssh/keyward-selected.conf".into()
                ),
                (
                    "~/.ssh/sshp-selected.conf".into(),
                    "~/.ssh/keyward-selected.conf".into()
                ),
                ("sshp-selected.conf".into(), "keyward-selected.conf".into()),
            ]
        );
        assert_eq!(
            spellings(
                Path::new("/t/sshp/managed.conf"),
                Path::new("/t/keyward/managed.conf"),
                home
            ),
            [(
                "/t/sshp/managed.conf".to_owned(),
                "/t/keyward/managed.conf".to_owned()
            )]
        );
    }
}
