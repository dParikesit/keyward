//! What the agent holds for OpenPGP: at unlock, the current signing keys of
//! every vault key, unlocked by this client (fnox and passphrases never reach
//! the agent); after a command changes keys, the changed ones.
use super::{Record, Source, cache, tsk_bytes, unlock_signers};
use crate::{Paths, agent, ui::Ui};
use anyhow::Result;
use sequoia_openpgp::Cert;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// One key for the agent: its pinned certificate with the unlocked signing
/// keys, and why some or all of them are missing.
pub(crate) struct AgentEntry {
    pub(crate) label: String,
    pub(crate) cert: Zeroizing<Vec<u8>>,
    pub(crate) note: String,
}

/// The OpenPGP part of an unlock: the vault revision it came from, and one
/// entry per key that can sign (public certificates stay out of the agent).
pub(crate) struct Snapshot {
    pub(crate) revision: [u8; 32],
    pub(crate) entries: Vec<AgentEntry>,
}

/// A change for an unlocked agent.
pub(crate) enum Update {
    /// The key left the vault, or can no longer sign.
    Remove(String),
    /// A new certificate for the key: the signing keys it carries are added,
    /// and loaded ones that can still sign under it stay.
    Merge(AgentEntry),
}

/// A key a command added or changed, with its secret key, unlocked, if the
/// command has it.
pub(crate) struct Changed {
    label: String,
    unlocked: Option<Cert>,
}

impl Changed {
    pub(crate) fn new(label: &str, unlocked: Option<Cert>) -> Self {
        Self {
            label: label.to_owned(),
            unlocked,
        }
    }
}

fn entry(
    label: &str,
    record: &Record,
    source: Option<Cert>,
    ui: Option<&Ui>,
) -> Result<AgentEntry> {
    let pinned = record.public()?;
    let source = match source {
        Some(source) => Ok(Some(source)),
        None => record.secret(),
    };
    let prompt = format!("Passphrase for OpenPGP key {label} (Enter skips it): ");
    let mut ask = |_attempt: usize| -> Result<Option<Zeroizing<String>>> {
        let Some(ui) = ui.filter(|ui| ui.interactive()) else {
            return Ok(None);
        };
        let answer = ui.hidden(&prompt, "")?;
        Ok((!answer.is_empty()).then_some(answer))
    };
    let unlocked = match source {
        Ok(Some(source)) => unlock_signers(source, &pinned, &mut ask),
        Ok(None) => Err(anyhow::anyhow!("{label} is a public certificate")),
        Err(e) => Err(e),
    };
    Ok(match unlocked {
        Ok(unlocked) => AgentEntry {
            label: label.to_owned(),
            cert: unlocked.cert,
            note: match (unlocked.loaded.is_empty(), unlocked.note) {
                (_, Some(note)) => note,
                (true, None) => "no signing key".into(),
                (false, None) => String::new(),
            },
        },
        Err(e) => AgentEntry {
            label: label.to_owned(),
            cert: tsk_bytes(&pinned)?,
            note: format!("could not read its secret key ({e:#})"),
        },
    })
}

/// Every key's signing keys for `kw agent unlock`. In a terminal, a key with
/// a passphrase asks for it (Enter skips it); otherwise it is skipped with a
/// notice. Takes no lock: prompts never hold up other commands.
pub(crate) fn unlock_snapshot(
    records: &BTreeMap<String, Record>,
    revision: [u8; 32],
    ui: &Ui,
) -> Result<Snapshot> {
    let mut entries = Vec::new();
    for (label, record) in records.iter().filter(|(_, r)| r.can_sign()) {
        let entry = entry(label, record, None, Some(ui))?;
        if !entry.note.is_empty() {
            eprintln!("OpenPGP key {label}: {}", entry.note);
        }
        entries.push(entry);
    }
    Ok(Snapshot { revision, entries })
}

/// Caches the certificates of an unlock, holding the order lock: only if the
/// vault is still the `revision` they were decrypted from (a key change in
/// the meantime cached newer ones). Problems are warnings: SSH unlocks
/// regardless.
pub(crate) fn cache_unlocked(p: &Paths, records: &BTreeMap<String, Record>, revision: &[u8; 32]) {
    let result = (|| -> Result<()> {
        if crate::vault::revision(p)? != *revision {
            eprintln!(
                "The vault changed while unlocking: the agent may lack those OpenPGP changes \
                 (kw agent unlock again loads them)."
            );
            return Ok(());
        }
        cache::write(records, revision)
    })();
    if let Err(e) = result {
        eprintln!("warning: the OpenPGP certificate cache was not updated ({e:#})");
    }
}

/// After a command changed the vault's OpenPGP keys: caches the public
/// certificates of `records` and gives an unlocked agent the `changed` keys,
/// without asking for anything. Problems are warnings: the vault changed.
pub(crate) fn after_change(
    p: &Paths,
    records: &BTreeMap<String, Record>,
    changed: Vec<Changed>,
    before: Option<[u8; 32]>,
) {
    let revision = match crate::vault::revision(p) {
        Ok(revision) => revision,
        Err(e) => {
            eprintln!(
                "warning: the vault changed, but could not be read again ({e:#}); run kw agent \
                 unlock"
            );
            return;
        }
    };
    if let Err(e) = cache::write(records, &revision) {
        eprintln!(
            "warning: the vault changed, but the OpenPGP certificate cache was not updated \
             ({e:#}); run kw agent unlock"
        );
    }
    let result = (|| -> Result<()> {
        let mut updates = Vec::new();
        for Changed { label, unlocked } in changed {
            let Some(record) = records.get(&label).filter(|r| r.can_sign()) else {
                updates.push(Update::Remove(label));
                continue;
            };
            // Resolve only what needs no prompt: a secret the command
            // already has, or one the vault itself holds.
            let mut entry = match (unlocked, &record.source) {
                (Some(source), _) => entry(&label, record, Some(source), None)?,
                (None, Source::Vault { .. }) => entry(&label, record, None, None)?,
                _ => AgentEntry {
                    label: label.clone(),
                    cert: tsk_bytes(&record.public()?)?,
                    note: "its secret key is read from fnox at kw agent unlock".into(),
                },
            };
            if entry.note.starts_with("could not read") {
                entry.note = "run kw agent unlock to load it".into();
            }
            updates.push(Update::Merge(entry));
        }
        agent::gpg_update(p, &before.unwrap_or(revision), &revision, &updates)?;
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!(
            "warning: the vault changed, but the agent was not updated ({e:#}); run kw agent \
             unlock"
        );
    }
}
