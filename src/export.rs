//! `vault export --plaintext`: the decrypted vault as readable TOML, with
//! secrets (private keys, the sync keys, OpenPGP revocation certificates)
//! hidden unless asked for. Read only: there is no plaintext import.
use crate::{
    Paths, gpg,
    vault::{self, PrivateView, Secret},
};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use zeroize::Zeroizing;

pub const HIDDEN: &str = "(hidden; add --reveal-secrets)";

const HEADER: &str = "\
# A decrypted copy of a keyward vault, for reading. keyward cannot import it:
# restore from an encrypted copy (kw vault export FILE, kw vault import FILE).
";

#[derive(Serialize)]
struct Plain {
    revision: u64,
    recipient: String,
    /// Proves a version belongs to this vault (see sync): a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_key: Option<Secret>,
    /// The sync key before the last rekey: a secret too.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_sync_key: Option<Secret>,
    ssh_config: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    keys: Vec<Key>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    gpg: Vec<Gpg>,
}

#[derive(Serialize)]
struct Key {
    label: String,
    #[serde(rename = "type")]
    kind: String,
    fingerprint: String,
    hosts: Vec<String>,
    storage: &'static str,
    public: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
    /// While `key rotate` is in progress: the label of the key it replaces.
    #[serde(skip_serializing_if = "Option::is_none")]
    replaces: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    private: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fnox_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_reference: Option<Secret>,
}

#[derive(Serialize)]
struct Gpg {
    label: String,
    fingerprint: String,
    storage: &'static str,
    user_ids: Vec<String>,
    signing_capable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    /// The subkey that signs when none is named: ★, else the newest.
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fnox_secret: Option<String>,
    /// The stored revocation certificate: a secret (it revokes the key).
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_certificate: Option<Secret>,
    subkeys: Vec<Subkey>,
}

#[derive(Serialize)]
struct Subkey {
    fingerprint: String,
    valid: bool,
    signing: bool,
    revoked: bool,
    created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    /// ★: signs for its key unless a program names another subkey.
    star: bool,
}

fn secret(text: &str) -> Secret {
    Secret(Zeroizing::new(text.to_owned()))
}

/// The armored form of a stored OpenPGP secret key (kept as imported:
/// armored or binary).
fn armored(bytes: &[u8]) -> Result<Secret> {
    if bytes.trim_ascii_start().starts_with(b"-----BEGIN PGP") {
        let text = std::str::from_utf8(bytes).context("invalid armored OpenPGP key")?;
        return Ok(secret(text));
    }
    use sequoia_openpgp::serialize::Serialize as _;
    let cert = gpg::parse(bytes)?;
    let mut out = Zeroizing::new(Vec::new());
    cert.as_tsk().armored().serialize(&mut *out)?;
    Ok(secret(
        std::str::from_utf8(&out).context("invalid armored OpenPGP key")?,
    ))
}

/// The secret (hidden unless `reveal`) or fnox secret name of a GPG record.
fn gpg_source(record: &gpg::Record, reveal: bool) -> Result<(Option<Secret>, Option<String>)> {
    let mut value = serde_json::to_value(record).context("encode OpenPGP record")?;
    let source = &value["source"];
    let result = match source["type"].as_str() {
        Some("vault") if reveal => {
            let data = Zeroizing::new(
                STANDARD
                    .decode(source["data"].as_str().unwrap_or_default())
                    .context("invalid stored OpenPGP key")?,
            );
            (Some(armored(&data)?), None)
        }
        Some("vault") => (Some(secret(HIDDEN)), None),
        Some("fnox") => (None, source["secret"].as_str().map(str::to_owned)),
        _ => (None, None),
    };
    crate::merge::scrub(&mut value);
    Ok(result)
}

/// The working vault, decrypted, as TOML.
pub fn plaintext(p: &Paths, reveal: bool) -> Result<Zeroizing<String>> {
    let vault = vault::load(p)?;
    let keys = vault
        .keys()
        .into_iter()
        .map(|info| {
            let mut key = Key {
                kind: info.type_text(),
                label: info.label,
                fingerprint: info.fingerprint,
                hosts: info.hosts,
                storage: info.storage,
                public: info.public_key,
                comment: info.comment,
                replaces: info.replaces,
                private: None,
                fnox_secret: None,
                legacy_provider: None,
                legacy_reference: None,
            };
            match vault.private_view(&key.label) {
                Some(PrivateView::Age(pem)) => {
                    key.private = Some(secret(if reveal { pem } else { HIDDEN }));
                }
                Some(PrivateView::Fnox(name)) => key.fnox_secret = Some(name.to_owned()),
                Some(PrivateView::Legacy {
                    provider,
                    reference,
                }) => {
                    key.legacy_provider = Some(provider.to_owned());
                    key.legacy_reference = Some(secret(if reveal { reference } else { HIDDEN }));
                }
                None => {}
            }
            key
        })
        .collect();
    let mut records = Vec::new();
    for (label, record) in &vault.gpg {
        // From the same ciphertext: no second decryption.
        let info = gpg::show(p, label)?;
        let (stored, fnox_secret) = gpg_source(record, reveal)?;
        records.push(Gpg {
            label: info.label,
            fingerprint: info.fingerprint,
            storage: info.storage,
            user_ids: info.user_ids,
            signing_capable: info.signing_capable,
            problem: info.problem,
            expires: info.expires,
            signing_key: info.signing_key,
            secret: stored,
            fnox_secret,
            revocation_certificate: record
                .revocation()
                .map(|text| secret(if reveal { text } else { HIDDEN })),
            subkeys: info
                .subkeys
                .unwrap_or_default()
                .into_iter()
                .map(|s| Subkey {
                    fingerprint: s.fingerprint,
                    valid: s.valid,
                    signing: s.signing,
                    revoked: s.revoked,
                    created: s.created,
                    expires: s.expires,
                    star: s.star,
                })
                .collect(),
        });
    }
    vault::forget();
    let (sync_key, previous_sync_key) = vault.sync_keys();
    let hidden = |key: &str| secret(if reveal { key } else { HIDDEN });
    let plain = Plain {
        revision: vault.revision(),
        recipient: vault.recipient().to_owned(),
        sync_key: sync_key.map(hidden),
        previous_sync_key: previous_sync_key.map(hidden),
        ssh_config: String::from_utf8_lossy(&crate::source::to_bytes(&vault.config)).into_owned(),
        keys,
        gpg: records,
    };
    let body = Zeroizing::new(toml::to_string(&plain).context("encode the plaintext export")?);
    let mut text = Zeroizing::new(String::with_capacity(HEADER.len() + body.len()));
    text.push_str(HEADER);
    text.push_str(&body);
    Ok(text)
}
