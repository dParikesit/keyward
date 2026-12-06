//! What the editor shows: the public parts of the vault (the SSH
//! configuration, keys without their secrets, OpenPGP certificates), what
//! changed since the last sync, and the agent. The decrypted vault itself
//! is dropped as soon as this is read from it.
use crate::{
    Paths, agent,
    config::hosts::{self, View},
    gpg, merge, sync,
    vault::{self, KeyInfo, Known},
};
use anyhow::Result;
use std::collections::BTreeSet;

/// The vault as the editor shows it; nothing secret.
pub(crate) struct Data {
    pub config: String,
    pub entries: Vec<Entry>,
    pub keys: Vec<Key>,
    pub gpg: Vec<Gpg>,
    pub revision: u64,
    /// `kw vault status` (without contacting the remote unless `online`).
    pub sync: Option<sync::Status>,
    /// Why there is no sync status (no Git repository, say).
    pub sync_error: Option<String>,
    /// The last status contacted the remote.
    pub online: bool,
    pub agent: agent::Status,
    /// Changes since the last sync that removed an entry (no row shows them).
    pub removed: Vec<merge::Change>,
    /// Each entry's name in change lists, by its index in `config`.
    pub names: Vec<(&'static str, String)>,
}

/// One entry of the SSH configuration.
pub(crate) struct Entry {
    pub view: View,
    /// `+` added or `~` changed since the last sync.
    pub change: Option<&'static str>,
    /// Labels of the keys linked to one of its patterns.
    pub keys: Vec<String>,
    /// Entries whose ProxyJump goes through it.
    pub used_by: Vec<String>,
}

impl Entry {
    /// The host it defines: a Host line with one literal alias.
    pub fn alias(&self) -> Option<&str> {
        self.view.host.as_ref().map(|h| h.name.as_str())
    }

    /// Its name in the list.
    pub fn name(&self) -> String {
        match self.view.kind {
            "global" => "Global settings".into(),
            "match" => format!("Match {}", self.view.header),
            _ => self.view.header.clone(),
        }
    }
}

pub(crate) struct Key {
    pub info: KeyInfo,
    /// The unlocked agent holds it; None while it is locked or stopped.
    pub loaded: Option<bool>,
    pub change: Option<&'static str>,
}

pub(crate) struct Gpg {
    pub info: gpg::Info,
    /// The unlocked agent holds its signing key (loaded at unlock); None
    /// while it is locked or stopped.
    pub loaded: Option<bool>,
    pub change: Option<&'static str>,
}

impl Known for Data {
    fn config_text(&self) -> &str {
        &self.config
    }

    fn has_key(&self, label: &str) -> bool {
        self.keys.iter().any(|k| k.info.label == label)
    }

    fn key_labelled(&self, fingerprint: &str) -> Option<String> {
        self.keys
            .iter()
            .find(|k| k.info.fingerprint == fingerprint)
            .map(|k| k.info.label.clone())
    }
}

impl Data {
    /// Why the agent's keys are not known: it is stopped, or locked.
    pub fn agent_absent(&self) -> &'static str {
        if self.agent.running {
            "agent locked"
        } else {
            "agent off"
        }
    }

    /// Reads the vault (one decryption, which a protected age key asks a
    /// passphrase for), its sync status (`online`: contacting the remote)
    /// and the agent's state.
    pub fn load(p: &Paths, online: bool) -> Result<Self> {
        let vault = vault::load(p)?;
        let infos = vault.keys();
        let gpg_infos = gpg::all(&vault)?;
        let config = vault.config.clone();
        let revision = vault.revision();
        drop(vault);
        let (sync, sync_error) = match sync::status(p, !online) {
            Ok(status) => (Some(status), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        vault::forget();
        let agent = agent::status(p)?;
        let identities = if agent.running && !agent.locked {
            crate::cli::compat::agent_identities(&agent::socket(p))
                .ok()
                .flatten()
        } else {
            None
        };
        let unpushed: &[merge::Change] = sync.as_ref().map_or(&[], |s| &s.unpushed);
        let changed = |kind: &str, name: &str| {
            unpushed
                .iter()
                .find(|c| c.kind == kind && c.name == name && c.change != "-")
                .map(|c| c.change)
        };
        let names = merge::entry_names(&config);
        let mut entries = Vec::new();
        for view in hosts::views(&config, &infos) {
            // A preamble of only comments describes the first entry.
            if view.kind == "global" && view.options.is_empty() && view.text.trim().is_empty() {
                continue;
            }
            let change = names
                .get(view.index)
                .and_then(|(kind, name)| changed(kind, name));
            let keys = infos
                .iter()
                .filter(|k| {
                    k.hosts
                        .iter()
                        .any(|h| view.patterns.iter().any(|p| p.eq_ignore_ascii_case(h)))
                })
                .map(|k| k.label.clone())
                .collect();
            let used_by = match &view.host {
                Some(host) => hosts::jumps_through(&config, &host.name)
                    .into_iter()
                    .filter(|label| *label != format!("Host {}", host.name))
                    .collect(),
                None => Vec::new(),
            };
            entries.push(Entry {
                view,
                change,
                keys,
                used_by,
            });
        }
        let keys = infos
            .into_iter()
            .map(|info| {
                let loaded = identities.as_ref().map(|ids| {
                    ssh_key::PublicKey::from_openssh(&info.public_key)
                        .ok()
                        .and_then(|k| k.to_bytes().ok())
                        .is_some_and(|blob| ids.contains(&blob))
                });
                let change = changed("key", &info.label);
                Key {
                    info,
                    loaded,
                    change,
                }
            })
            .collect();
        let unlocked = agent.running && !agent.locked;
        let gpg = gpg_infos
            .into_iter()
            .map(|info| {
                let loaded = unlocked.then(|| agent.signers.iter().any(|s| s.label == info.label));
                let change = changed("gpg", &info.label);
                Gpg {
                    info,
                    loaded,
                    change,
                }
            })
            .collect();
        let removed = unpushed
            .iter()
            .filter(|c| c.change == "-")
            .cloned()
            .collect();
        Ok(Self {
            config,
            entries,
            keys,
            gpg,
            revision,
            sync,
            sync_error,
            online,
            agent,
            removed,
            names,
        })
    }

    /// The SSH keys' public parts.
    pub fn infos(&self) -> Vec<KeyInfo> {
        self.keys.iter().map(|k| k.info.clone()).collect()
    }

    pub fn key(&self, label: &str) -> Option<&Key> {
        self.keys.iter().find(|k| k.info.label == label)
    }

    /// Changes since the last sync, for the top bar.
    pub fn unpushed(&self) -> usize {
        self.sync.as_ref().map_or(0, |s| s.unpushed.len())
    }

    /// An entry's name as change lists give it (its kind and name; a
    /// repeated name has a number), which stays when other entries change.
    pub fn entry_name(&self, index: usize) -> Option<(String, String)> {
        self.names
            .get(index)
            .map(|(kind, name)| ((*kind).to_owned(), name.clone()))
    }

    /// The fingerprints of every key: SSH keys, OpenPGP keys, subkeys.
    pub fn fingerprints(&self) -> BTreeSet<String> {
        let mut all: BTreeSet<String> = self
            .keys
            .iter()
            .map(|k| k.info.fingerprint.clone())
            .collect();
        for key in &self.gpg {
            all.insert(key.info.fingerprint.clone());
            all.extend(
                key.info
                    .subkeys
                    .iter()
                    .flatten()
                    .map(|s| s.fingerprint.clone()),
            );
        }
        all
    }

    /// The keys that are not in `before`: their fingerprints, and what to
    /// call them (a new OpenPGP key's subkeys go with it).
    pub fn new_keys(&self, before: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
        let (mut prints, mut names) = (Vec::new(), Vec::new());
        for key in &self.keys {
            if !before.contains(&key.info.fingerprint) {
                prints.push(key.info.fingerprint.clone());
                names.push(format!(
                    "SSH key {} ({})",
                    key.info.label, key.info.fingerprint
                ));
            }
        }
        for key in &self.gpg {
            let new = !before.contains(&key.info.fingerprint);
            if new {
                prints.push(key.info.fingerprint.clone());
                names.push(format!(
                    "OpenPGP key {} ({})",
                    key.info.label, key.info.fingerprint
                ));
            }
            for sub in key.info.subkeys.iter().flatten() {
                if before.contains(&sub.fingerprint) {
                    continue;
                }
                prints.push(sub.fingerprint.clone());
                if !new {
                    let id = &sub.fingerprint[sub.fingerprint.len().saturating_sub(16)..];
                    names.push(format!("subkey {id} of OpenPGP key {}", key.info.label));
                }
            }
        }
        (prints, names)
    }

    /// The fingerprints of an OpenPGP key and of its subkeys.
    pub fn gpg_prints(&self, label: &str) -> Vec<String> {
        self.gpg
            .iter()
            .filter(|g| g.info.label == label)
            .flat_map(|g| {
                std::iter::once(g.info.fingerprint.clone()).chain(
                    g.info
                        .subkeys
                        .iter()
                        .flatten()
                        .map(|s| s.fingerprint.clone()),
                )
            })
            .collect()
    }
}
