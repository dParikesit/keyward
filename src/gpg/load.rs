//! What the agent holds for OpenPGP: one entry per vault key that can sign,
//! with the signing keys this client unlocked (fnox and passphrases never
//! reach the agent). `kw agent unlock` sends every key, asking for
//! passphrases in a terminal; after any vault change the agent gets the same
//! full list again in a refresh, without prompts, and keeps the signing keys
//! it already holds that can still sign.
use super::{Record, Source, cache, tsk_bytes, unlock_signers};
use crate::ui::Ui;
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

/// The OpenPGP part of an unlock or refresh: the digest of the vault
/// ciphertext it came from (the agent marks keys stale once the vault file
/// differs), and one entry per key that can sign (public certificates stay
/// out of the agent).
#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) digest: [u8; 32],
    pub(crate) entries: Vec<AgentEntry>,
}

/// A key a command added or changed, with its secret key, unlocked, if the
/// command has it (a new key or subkey, or one just asked a passphrase for).
pub(crate) struct Changed {
    pub(crate) label: String,
    pub(crate) unlocked: Option<Cert>,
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
    digest: [u8; 32],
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
    Ok(Snapshot { digest, entries })
}

/// Every key's entry for a refresh after the vault changed, without asking
/// anything: the secret keys `provided` carries (keys a command just made or
/// unlocked), those the vault holds without a passphrase, else the public
/// certificate, under which the agent keeps the signing keys it holds.
pub(crate) fn refresh_snapshot(
    records: &BTreeMap<String, Record>,
    digest: [u8; 32],
    provided: Vec<Changed>,
) -> Result<Snapshot> {
    let mut provided: BTreeMap<String, Cert> = provided
        .into_iter()
        .filter_map(|c| Some((c.label, c.unlocked?)))
        .collect();
    let mut entries = Vec::new();
    for (label, record) in records.iter().filter(|(_, r)| r.can_sign()) {
        let mut entry = match (provided.remove(label), &record.source) {
            (Some(source), _) => entry(label, record, Some(source), None)?,
            (None, Source::Vault { .. }) => entry(label, record, None, None)?,
            _ => AgentEntry {
                label: label.clone(),
                cert: tsk_bytes(&record.public()?)?,
                note: "its secret key is read from fnox at kw agent unlock".into(),
            },
        };
        if entry.note.starts_with("could not read") {
            entry.note = "run kw agent unlock to load it".into();
        }
        entries.push(entry);
    }
    Ok(Snapshot { digest, entries })
}

/// Replaces this machine's certificate cache with the public certificates of
/// `records`, from the vault ciphertext with `digest`. The caller holds the
/// vault lock, so caches land in the order the vault changed. Problems are
/// warnings: SSH works regardless, and the next unlock writes it again.
pub(crate) fn write_cache(records: &BTreeMap<String, Record>, digest: &[u8; 32]) {
    if let Err(e) = cache::write(records, digest) {
        eprintln!(
            "warning: the OpenPGP certificate cache was not updated ({e:#}); kw agent unlock \
             writes it again"
        );
    }
}

/// Whether the cache needs writing after a change from `before` to `after`:
/// the OpenPGP records differ (or the cache does not exist yet).
pub(crate) fn cache_differs(
    before: Option<&BTreeMap<String, Record>>,
    after: &BTreeMap<String, Record>,
) -> bool {
    let unchanged = before.is_some_and(|before| {
        before.len() == after.len()
            && before
                .iter()
                .zip(after)
                .all(|((la, a), (lb, b))| la == lb && a.same(b))
    });
    !unchanged || (!after.is_empty() && cache::path().is_ok_and(|path| !path.exists()))
}
