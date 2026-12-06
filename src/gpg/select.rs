//! Which key signs when a program asks `kw` to sign:
//!
//! 1. The key the program names (`-u`): a kw label, a primary or subkey
//!    fingerprint, a long key ID, or an email address or user ID. A
//!    fingerprint (or key ID) ending in `!` means exactly that key.
//! 2. If it names none: this machine's default (`kw gpg use`), else the only
//!    signing key there is.
//! 3. Inside the chosen key: the ★ subkey, else the newest valid signing
//!    subkey; the certify-only primary key of a kw-created key never signs.
//! 4. More than one match: refuse and list the candidates, never guess.
use super::{Known, current_signers, default_signer};
use crate::error::Exit;
use anyhow::Result;
use sequoia_openpgp::{Cert, Fingerprint};

/// The signing key chosen for a request.
#[derive(Clone, Debug)]
pub struct Chosen {
    pub label: String,
    /// The key's public certificate, as cached at unlock.
    pub cert: Cert,
    /// The key (normally a subkey) that signs.
    pub signer: Fingerprint,
}

fn listing<'a>(keys: impl IntoIterator<Item = &'a Known>) -> String {
    let keys: Vec<_> = keys.into_iter().collect();
    let width = keys.iter().map(|k| k.label.len()).max().unwrap_or(0);
    keys.iter()
        .map(|key| {
            let uid = key
                .cert
                .userids()
                .next()
                .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
                .unwrap_or_default();
            format!(
                "  {:width$}  {}  {}",
                key.label,
                key.cert.fingerprint(),
                crate::cli::visible(&uid)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A hex fingerprint or long key ID, optionally `0x`-prefixed, spaced or
/// ending in `!`: the hex in upper case and whether it ended in `!`.
fn hex_spec(spec: &str) -> Option<(String, bool)> {
    let (body, exact) = match spec.strip_suffix('!') {
        Some(body) => (body, true),
        None => (spec, false),
    };
    let body = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    let hex: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    (matches!(hex.len(), 16 | 40 | 64) && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| (hex.to_ascii_uppercase(), exact))
}

/// The email address in `spec`: `addr`, `<addr>` or `Name <addr>`.
fn email_spec(spec: &str) -> Option<String> {
    let inner = match spec.rfind('<') {
        Some(at) if spec.ends_with('>') => &spec[at + 1..spec.len() - 1],
        Some(_) => return None,
        None => spec,
    };
    (inner.contains('@') && !inner.contains(char::is_whitespace)).then(|| inner.to_lowercase())
}

/// The keys `spec` names, each with the exact key a `!` selected.
fn find<'a>(keys: &'a [Known], spec: &str) -> Vec<(&'a Known, Option<Fingerprint>)> {
    let by_label = keys.iter().find(|k| k.label == spec);
    if let Some((hex, exact)) = hex_spec(spec) {
        let mut found: Vec<_> = keys
            .iter()
            .filter_map(|known| {
                let key = known.cert.keys().find(|ka| {
                    ka.key().fingerprint().to_hex() == hex || ka.key().keyid().to_hex() == hex
                })?;
                Some((known, exact.then(|| key.key().fingerprint())))
            })
            .collect();
        // A label that looks like hex names its key too: if it is not the
        // key with that fingerprint, both are candidates.
        if let Some(key) = by_label
            && !found.iter().any(|(k, _)| k.label == key.label)
        {
            found.push((key, None));
        }
        return found;
    }
    if let Some(key) = by_label {
        return vec![(key, None)];
    }
    let email = email_spec(spec);
    keys.iter()
        .filter(|known| {
            known.cert.userids().any(|ua| {
                let uid = ua.userid();
                String::from_utf8_lossy(uid.value()) == spec
                    || email.as_ref().is_some_and(|email| {
                        uid.email()
                            .ok()
                            .flatten()
                            .is_some_and(|e| e.to_lowercase() == *email)
                    })
            })
        })
        .map(|known| (known, None))
        .collect()
}

/// The key that signs inside `key`: `exact` if it can sign now, else the
/// ★ subkey or the newest current signing subkey.
fn signer(key: &Known, exact: Option<Fingerprint>) -> Result<Chosen> {
    let signer = match exact {
        Some(fp) => {
            if !current_signers(&key.cert).iter().any(|(s, ..)| *s == fp) {
                return Err(Exit::not_found(format!(
                    "{fp}! of OpenPGP key {} cannot sign now: it is revoked, expired, or not a \
                     signing key (the primary key of a key made by kw gpg new only certifies)",
                    key.label
                ))
                .into());
            }
            fp
        }
        None => default_signer(&key.cert, key.star.as_deref()).ok_or_else(|| {
            Exit::not_found(format!(
                "OpenPGP key {} has no current signing key (expired or revoked); add one with \
                 kw gpg subkey new {}",
                key.label, key.label
            ))
        })?,
    };
    Ok(Chosen {
        label: key.label.clone(),
        cert: key.cert.clone(),
        signer,
    })
}

/// Chooses the signing key for `spec`, or for no spec this machine's
/// `default` label, among the keys cached at unlock.
pub(crate) fn choose(
    keys: Vec<Known>,
    spec: Option<&str>,
    default: Option<&str>,
) -> Result<Chosen> {
    let own = || keys.iter().filter(|k| k.secret);
    if own().next().is_none() {
        return Err(Exit::not_found(
            "no OpenPGP signing keys are known on this machine: run kw agent unlock (the \
             certificates are cached at unlock), or create a key with kw gpg new",
        )
        .into());
    }
    let spec = spec.map(str::trim).filter(|s| !s.is_empty());
    let Some(named) = spec.or(default) else {
        let all: Vec<_> = own().collect();
        return match all.as_slice() {
            [one] => signer(one, None),
            many => Err(Exit::input(format!(
                "no OpenPGP key was named and this machine has no default; name one (-u, \
                 --key), or choose a default with kw gpg use LABEL:\n{}",
                listing(many.iter().copied())
            ))
            .into()),
        };
    };
    let found = find(&keys, named);
    let signing: Vec<_> = found.iter().filter(|(k, _)| k.secret).collect();
    match signing.as_slice() {
        [(key, exact)] => signer(key, exact.clone()),
        [] if !found.is_empty() => Err(Exit::input(format!(
            "{named:?} names a public certificate, which cannot sign:\n{}",
            listing(found.iter().map(|(k, _)| *k))
        ))
        .into()),
        [] if spec.is_none() => Err(Exit::not_found(format!(
            "the default OpenPGP key {named} (kw gpg use) is not in the vault as of the last \
             unlock; run kw agent unlock, or choose another default with kw gpg use"
        ))
        .into()),
        [] => Err(Exit::not_found(format!(
            "no OpenPGP signing key matches {named:?}; name a label, fingerprint, long key ID \
             or email of one of these (kw git setup sets user.signingkey):\n{}",
            listing(own())
        ))
        .into()),
        many => Err(Exit::input(format!(
            "{named:?} matches more than one OpenPGP key; name one by its fingerprint or \
             label:\n{}",
            listing(many.iter().map(|(k, _)| *k))
        ))
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Code, code};
    use sequoia_openpgp::{cert::prelude::*, policy::StandardPolicy, types::KeyFlags};
    use std::time::{Duration, SystemTime};

    fn key(label: &str, uid: &str, secret: bool) -> Known {
        let (cert, _) = CertBuilder::new()
            .set_creation_time(SystemTime::now() - Duration::from_secs(7200))
            .add_userid(uid)
            .add_signing_subkey()
            .generate()
            .unwrap();
        Known {
            label: label.into(),
            secret,
            star: None,
            cert: cert.strip_secret_key_material(),
        }
    }

    /// Oldest first.
    fn subkeys(known: &Known) -> Vec<Fingerprint> {
        let mut keys: Vec<_> = known
            .cert
            .keys()
            .subkeys()
            .map(|k| (k.key().creation_time(), k.key().fingerprint()))
            .collect();
        keys.sort();
        keys.into_iter().map(|(_, fp)| fp).collect()
    }

    /// A second signing subkey, newer than the first.
    fn with_second_subkey(mut known: Known) -> Known {
        let policy = StandardPolicy::new();
        let (secret, _) = CertBuilder::new()
            .set_creation_time(SystemTime::now() - Duration::from_secs(7200))
            .add_userid("Twice <twice@example.invalid>")
            .add_signing_subkey()
            .generate()
            .unwrap();
        let cert = KeyBuilder::new(KeyFlags::signing())
            .subkey(secret.with_policy(&policy, None).unwrap())
            .unwrap()
            .attach_cert()
            .unwrap();
        known.cert = cert.strip_secret_key_material();
        known
    }

    fn fails(result: Result<Chosen>, expected: Code, needle: &str) {
        let err = result.unwrap_err();
        assert_eq!(code(&err), expected, "{err:#}");
        assert!(format!("{err:#}").contains(needle), "{needle:?} in {err:#}");
    }

    #[test]
    fn a_label_fingerprint_key_id_or_email_names_the_key() {
        let keys = vec![
            key("release", "Release <release@example.invalid>", true),
            key("work", "Work Name <Work@Example.invalid>", true),
        ];
        let work = &keys[1];
        let signing = subkeys(work)[0].clone();
        let primary = work.cert.fingerprint();
        let named = |spec: &str| choose(keys.clone(), Some(spec), None).unwrap();
        for spec in [
            "work".to_owned(),
            primary.to_hex(),
            primary.to_hex().to_lowercase(),
            format!("0x{}", primary.to_hex()),
            primary.to_spaced_hex(),
            signing.to_hex(),
            work.cert.keyid().to_hex(),
            format!("0x{}", sequoia_openpgp::KeyID::from(&signing).to_hex()),
            "work@example.invalid".into(),
            "<WORK@example.invalid>".into(),
            "Somebody Else <work@example.invalid>".into(),
            "Work Name <Work@Example.invalid>".into(),
        ] {
            let chosen = named(&spec);
            assert_eq!(chosen.label, "work", "{spec}");
            assert_eq!(chosen.signer, signing, "{spec}: the signing subkey signs");
        }
    }

    #[test]
    fn a_fingerprint_with_an_exclamation_mark_means_exactly_that_key() {
        let keys = vec![with_second_subkey(key("x", "X <x@example.invalid>", true))];
        let [first, second] = subkeys(&keys[0]).try_into().unwrap();
        // The newest subkey signs unless another is named or marked ★.
        assert_eq!(
            choose(keys.clone(), Some("x"), None).unwrap().signer,
            second
        );
        let exact = format!("{}!", first.to_hex());
        assert_eq!(
            choose(keys.clone(), Some(&exact), None).unwrap().signer,
            first
        );
        // Without the '!' a subkey fingerprint only selects the key.
        assert_eq!(
            choose(keys.clone(), Some(&first.to_hex()), None)
                .unwrap()
                .signer,
            second
        );
        let mut starred = keys.clone();
        starred[0].star = Some(first.to_hex());
        assert_eq!(choose(starred, Some("x"), None).unwrap().signer, first);
        // The certify-only primary key never signs, even when named exactly.
        let primary = format!("{}!", keys[0].cert.fingerprint().to_hex());
        fails(
            choose(keys, Some(&primary), None),
            Code::NotFound,
            "only certifies",
        );
    }

    #[test]
    fn without_a_name_the_default_or_the_only_key_signs() {
        let one = vec![key("solo", "Solo <solo@example.invalid>", true)];
        assert_eq!(choose(one.clone(), None, None).unwrap().label, "solo");
        assert_eq!(choose(one, Some("  "), None).unwrap().label, "solo");
        let keys = vec![
            key("a", "A <a@example.invalid>", true),
            key("b", "B <b@example.invalid>", true),
            key("vendor", "V <v@example.invalid>", false),
        ];
        assert_eq!(choose(keys.clone(), None, Some("b")).unwrap().label, "b");
        // A named key wins over the default.
        assert_eq!(
            choose(keys.clone(), Some("a"), Some("b")).unwrap().label,
            "a"
        );
        fails(choose(keys.clone(), None, None), Code::Input, "kw gpg use");
        fails(
            choose(keys.clone(), None, Some("gone")),
            Code::NotFound,
            "default OpenPGP key gone",
        );
    }

    #[test]
    fn a_label_that_looks_like_another_keys_id_is_ambiguous() {
        let other = key("other", "Other <other@example.invalid>", true);
        let id = other.cert.keyid().to_hex();
        let hexlike = key(&id.to_lowercase(), "Hex <hex@example.invalid>", true);
        let keys = vec![other, hexlike];
        fails(
            choose(keys.clone(), Some(&id.to_lowercase()), None),
            Code::Input,
            "more than one",
        );
        // Its own fingerprint is still one key.
        let own = keys[1].cert.fingerprint().to_hex();
        assert_eq!(
            choose(keys, Some(&own), None).unwrap().label,
            id.to_lowercase()
        );
    }

    #[test]
    fn more_than_one_match_is_refused_with_the_candidates() {
        let keys = vec![
            key("old", "Me <me@example.invalid>", true),
            key("new", "Me Again <me@example.invalid>", true),
        ];
        let err = choose(keys, Some("me@example.invalid"), None).unwrap_err();
        assert_eq!(code(&err), Code::Input);
        let text = format!("{err:#}");
        assert!(text.contains("more than one") && text.contains("old") && text.contains("new"));
    }

    #[test]
    fn unknown_names_and_public_certificates_cannot_sign() {
        let keys = vec![
            key("mine", "Mine <mine@example.invalid>", true),
            key("vendor", "Vendor <vendor@example.invalid>", false),
        ];
        fails(
            choose(keys.clone(), Some("vendor"), None),
            Code::Input,
            "public certificate",
        );
        fails(
            choose(keys.clone(), Some("nobody@example.invalid"), None),
            Code::NotFound,
            "mine",
        );
        fails(
            choose(keys.clone(), Some("0123456789ABCDEF"), None),
            Code::NotFound,
            "no OpenPGP",
        );
        fails(
            choose(Vec::new(), Some("mine"), None),
            Code::NotFound,
            "kw agent unlock",
        );
        fails(
            choose(vec![keys[1].clone()], None, None),
            Code::NotFound,
            "kw gpg new",
        );
    }
}
