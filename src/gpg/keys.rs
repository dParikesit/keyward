//! Making and changing OpenPGP keys in the vault: `kw gpg new`, signing
//! subkeys, the ★ mark and revocation. The secret keys never leave the vault
//! (and the agent), so there is no export of them.
use super::{
    Info, Passphrase, Record, Source, armor_signature, current_signers, decrypt, default_label,
    edit, load::Changed, public_armor, record, revocation_signature, tsk_bytes, unknown,
    usable_secret,
};
use crate::{
    Paths,
    error::Exit,
    vault::{self, Secret},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use sequoia_openpgp::{
    Cert, Fingerprint, Packet,
    cert::prelude::*,
    crypto::{KeyPair, Password},
    policy::StandardPolicy,
    types::{KeyFlags, ReasonForRevocation},
};
use std::time::Duration;
use zeroize::Zeroizing;

const YEAR: u64 = 365 * 24 * 60 * 60;

/// How long a new key or subkey is valid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Expiry {
    /// One year
    #[value(name = "1y")]
    Year1,
    /// Two years (default)
    #[default]
    #[value(name = "2y")]
    Years2,
    /// Five years
    #[value(name = "5y")]
    Years5,
    /// Never expires
    Never,
}

impl Expiry {
    fn duration(self) -> Option<Duration> {
        match self {
            Self::Year1 => Some(Duration::from_secs(YEAR)),
            Self::Years2 => Some(Duration::from_secs(2 * YEAR)),
            Self::Years5 => Some(Duration::from_secs(5 * YEAR)),
            Self::Never => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Year1 => "1y",
            Self::Years2 => "2y",
            Self::Years5 => "5y",
            Self::Never => "never",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Year1 => "1 year",
            Self::Years2 => "2 years",
            Self::Years5 => "5 years",
            Self::Never => "never expires",
        }
    }
}

/// The type of a new OpenPGP key or subkey (`--type`, like `kw key new`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyType {
    /// Ed25519 (recommended)
    #[default]
    Ed25519,
    /// RSA, with --bits 2048, 3072 or 4096
    Rsa,
}

/// RSA size of a new OpenPGP key or subkey when none is given.
pub const DEFAULT_RSA_BITS: usize = 4096;

/// The checked algorithm of a new key or subkey: `--type` and, for RSA,
/// `--bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm(CipherSuite);

impl Default for Algorithm {
    fn default() -> Self {
        Self(CipherSuite::Cv25519)
    }
}

impl Algorithm {
    /// Fails with exit code 2 for `--bits` without RSA, or an RSA size the
    /// OpenPGP keys kw makes cannot have: 2048 (the least the standard
    /// policy accepts), 3072 or 4096.
    pub fn new(kind: KeyType, bits: Option<usize>) -> Result<Self> {
        Ok(Self(match (kind, bits) {
            (KeyType::Ed25519, None) => CipherSuite::Cv25519,
            (KeyType::Ed25519, Some(_)) => {
                bail!(Exit::input("--bits applies only to RSA keys"))
            }
            (KeyType::Rsa, None | Some(DEFAULT_RSA_BITS)) => CipherSuite::RSA4k,
            (KeyType::Rsa, Some(3072)) => CipherSuite::RSA3k,
            (KeyType::Rsa, Some(2048)) => CipherSuite::RSA2k,
            (KeyType::Rsa, Some(_)) => bail!(Exit::input(
                "OpenPGP RSA keys need --bits 2048, 3072 or 4096"
            )),
        }))
    }
}

/// What `kw gpg new` makes.
pub struct NewKey<'a> {
    pub label: &'a str,
    pub name: &'a str,
    pub email: &'a str,
    pub expiry: Expiry,
    pub algorithm: Algorithm,
    /// An extra passphrase on the secret keys (in addition to the vault).
    pub passphrase: Option<&'a str>,
}

/// "Name <email>", checked.
pub fn user_id(name: &str, email: &str) -> Result<String> {
    let (name, email) = (name.trim(), email.trim());
    ensure!(
        !name.is_empty() && !name.contains(['<', '>']) && !name.chars().any(char::is_control),
        Exit::input(format!("invalid name {name:?} for an OpenPGP user ID"))
    );
    let valid_email = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
    }) && !email
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>'));
    ensure!(
        valid_email,
        Exit::input(format!("invalid email address {email:?}"))
    );
    Ok(format!("{name} <{email}>"))
}

/// `cert` with every protected secret key unlocked by `password`, for the
/// agent (never stored).
fn unlocked(cert: &Cert, password: Option<&Password>) -> Result<Cert> {
    let Some(password) = password else {
        return Ok(cert.clone());
    };
    let mut packets: Vec<Packet> = Vec::new();
    for ka in cert.keys().secret() {
        let key = ka.key();
        if !key.secret().is_encrypted() || !usable_secret(key) {
            continue;
        }
        let open = decrypt(&key.clone().role_into_unspecified(), ka.primary(), password)?;
        packets.push(if ka.primary() {
            open.role_into_primary().into()
        } else {
            open.role_into_subordinate().into()
        });
    }
    Ok(cert.clone().insert_packets(packets)?.0)
}

fn vault_source(cert: &Cert) -> Result<Source> {
    Ok(Source::Vault {
        data: Secret(Zeroizing::new(STANDARD.encode(&*tsk_bytes(cert)?))),
    })
}

/// Creates a key: a certify-only primary key and one signing subkey (★),
/// with a revocation certificate kept in the vault.
pub fn generate(p: &Paths, new: &NewKey) -> Result<Info> {
    vault::check_label(new.label, "GPG")?;
    let userid = user_id(new.name, new.email)?;
    let password: Option<Password> = new.passphrase.map(Into::into);
    let (cert, revocation) = CertBuilder::new()
        .set_cipher_suite(new.algorithm.0)
        .set_primary_key_flags(KeyFlags::empty().set_certification())
        .set_validity_period(new.expiry.duration())
        .add_userid(userid)
        .add_subkey(KeyFlags::empty().set_signing(), None, None)
        .set_password(password.clone())
        .generate()
        .context("could not generate the OpenPGP key")?;
    let star = cert
        .keys()
        .subkeys()
        .next()
        .context("the new key has no subkey")?
        .key()
        .fingerprint();
    let record = Record {
        fingerprint: cert.fingerprint().to_hex(),
        public: public_armor(&cert)?,
        source: vault_source(&cert)?,
        star: Some(star.to_hex()),
        revocation: Some(armor_signature(&revocation)?),
    };
    record.validate()?;
    let open = unlocked(&cert, password.as_ref())?;
    let label = new.label;
    let default = default_label().as_deref() == Some(label);
    edit(p, |gpg| {
        ensure!(
            !gpg.contains_key(label),
            Exit::input(format!("GPG label {label} already exists"))
        );
        let info = record.info(label, true, default)?;
        gpg.insert(label.to_owned(), record);
        Ok((info, vec![Changed::new(label, Some(open))]))
    })
}

/// The primary key's signer, unlocked with `passphrase` if it has one (a
/// few attempts), and the password that worked.
fn primary_signer(
    cert: &Cert,
    label: &str,
    passphrase: Passphrase,
) -> Result<(KeyPair, Option<Password>)> {
    let key = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .map_err(|_| no_primary(label))?;
    ensure!(usable_secret(&key), no_primary(label));
    if !key.secret().is_encrypted() {
        return Ok((key.into_keypair()?, None));
    }
    let key = key.role_into_unspecified();
    let mut attempt = 1;
    loop {
        let Some(answer) = passphrase(attempt)? else {
            bail!(Exit::input(format!(
                "OpenPGP key {label} has a passphrase; it is needed to change the key"
            )));
        };
        let password: Password = answer.as_str().into();
        match decrypt(&key, true, &password) {
            Ok(open) => return Ok((open.role_into_primary().into_keypair()?, Some(password))),
            Err(_) if attempt < super::PASSPHRASE_ATTEMPTS => {
                eprintln!("That passphrase did not unlock the OpenPGP primary key; try again.");
                attempt += 1;
            }
            Err(e) => return Err(e.context("could not unlock the OpenPGP primary key")),
        }
    }
}

fn no_primary(label: &str) -> Exit {
    Exit::input(format!(
        "the vault does not hold the primary secret key of {label} (an export of subkeys \
         only): change its subkeys where the primary key is, then kw gpg import {label} FILE \
         --refresh"
    ))
}

/// A subkey of `cert` named by fingerprint or long key ID.
fn find_subkey(cert: &Cert, label: &str, spec: &str) -> Result<Fingerprint> {
    let hex: String = spec
        .trim()
        .trim_end_matches('!')
        .trim_start_matches("0x")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    cert.keys()
        .subkeys()
        .map(|k| k.key().fingerprint())
        .find(|fp| {
            !hex.is_empty()
                && (fp.to_hex() == hex || sequoia_openpgp::KeyID::from(fp).to_hex() == hex)
        })
        .ok_or_else(|| {
            Exit::not_found(format!(
                "OpenPGP key {label} has no subkey {spec}; see kw gpg subkey list {label}"
            ))
            .into()
        })
}

/// What `kw gpg subkey new` did.
pub struct NewSubkey {
    pub info: Info,
    pub fingerprint: String,
}

/// Adds a signing subkey, protected like the primary key; it becomes the ★
/// subkey unless `keep_star`.
pub fn subkey_new(
    p: &Paths,
    label: &str,
    algorithm: Algorithm,
    expiry: Expiry,
    keep_star: bool,
    passphrase: Passphrase,
) -> Result<NewSubkey> {
    let default = default_label().as_deref() == Some(label);
    // Ask for the passphrase without holding the vault's lock.
    let read = record(p, label)?;
    let tsk = read.vault_secret(label)?;
    let (signer, password) = primary_signer(&tsk, label, passphrase)?;
    let policy = StandardPolicy::new();
    let packets = KeyBuilder::new(KeyFlags::empty().set_signing())
        .set_cipher_suite(algorithm.0)
        .set_password(password.clone())
        .subkey(tsk.with_policy(&policy, None).map_err(|e| {
            Exit::input(format!("OpenPGP key {label} cannot get new subkeys: {e}"))
        })?)?
        .set_key_validity_period(expiry.duration())?
        .set_primary_key_signer(signer)
        .attach()?;
    let fingerprint = packets
        .iter()
        .find_map(|p| match p {
            Packet::SecretSubkey(k) => Some(k.fingerprint()),
            _ => None,
        })
        .context("no new subkey")?;
    let tsk = tsk.insert_packets(packets)?.0;
    ensure!(
        current_signers(&tsk)
            .iter()
            .any(|(fp, ..)| *fp == fingerprint),
        "the new subkey cannot sign"
    );
    let mut updated = read.clone();
    updated.public = public_armor(&tsk)?;
    updated.source = vault_source(&tsk)?;
    if !keep_star {
        updated.star = Some(fingerprint.to_hex());
    }
    updated.validate()?;
    let open = unlocked(&tsk, password.as_ref())?;
    let info = updated.info(label, true, default)?;
    replace(p, label, &read, updated, Some(open))?;
    Ok(NewSubkey {
        info,
        fingerprint: fingerprint.to_hex(),
    })
}

/// Puts `updated` in place of `label`'s record, if that is still `read`:
/// prompts and confirmations ran without the vault's lock.
fn replace(
    p: &Paths,
    label: &str,
    read: &Record,
    updated: Record,
    unlocked: Option<Cert>,
) -> Result<()> {
    edit(p, |gpg| {
        let current = gpg.get_mut(label).ok_or_else(|| unknown(label))?;
        ensure!(
            current.same(read),
            "OpenPGP key {label} changed meanwhile; nothing was changed, try again"
        );
        *current = updated;
        Ok(((), vec![Changed::new(label, unlocked)]))
    })
}

/// Marks a current signing subkey ★: it signs for the key from now on.
pub fn subkey_use(p: &Paths, label: &str, subkey: &str) -> Result<Info> {
    let default = default_label().as_deref() == Some(label);
    edit(p, |gpg| {
        let rec = gpg.get_mut(label).ok_or_else(|| unknown(label))?;
        ensure!(
            rec.can_sign(),
            Exit::input(format!("OpenPGP key {label} is a public certificate"))
        );
        let cert = rec.public()?;
        let fp = find_subkey(&cert, label, subkey)?;
        ensure!(
            current_signers(&cert)
                .iter()
                .any(|(s, primary, _)| *s == fp && !primary),
            Exit::input(format!(
                "subkey {fp} of {label} cannot sign now (revoked, expired or not a signing \
                 key)"
            ))
        );
        rec.star = Some(fp.to_hex());
        Ok((
            rec.info(label, true, default)?,
            vec![Changed::new(label, None)],
        ))
    })
}

/// Revokes one subkey: retired (its earlier signatures stay good for git),
/// or `compromised` (a hard revocation: none of its signatures are good).
/// `confirm` sees the subkey's fingerprint first.
pub fn subkey_revoke(
    p: &Paths,
    label: &str,
    subkey: &str,
    compromised: bool,
    passphrase: Passphrase,
    confirm: impl FnOnce(&str) -> Result<()>,
) -> Result<Info> {
    let default = default_label().as_deref() == Some(label);
    let read = record(p, label)?;
    let tsk = read.vault_secret(label)?;
    let fp = find_subkey(&tsk, label, subkey)?;
    confirm(&fp.to_hex())?;
    let (mut signer, _) = primary_signer(&tsk, label, passphrase)?;
    let key = tsk
        .keys()
        .subkeys()
        .find(|k| k.key().fingerprint() == fp)
        .context("subkey vanished")?
        .key()
        .clone();
    let (reason, text): (_, &[u8]) = if compromised {
        (ReasonForRevocation::KeyCompromised, b"compromised")
    } else {
        (ReasonForRevocation::KeyRetired, b"retired by kw")
    };
    let revocation = SubkeyRevocationBuilder::new()
        .set_reason_for_revocation(reason, text)?
        .build(&mut signer, &tsk, &key, None)?;
    let tsk = tsk.insert_packets(revocation)?.0;
    let mut updated = read.clone();
    updated.public = public_armor(&tsk)?;
    updated.source = vault_source(&tsk)?;
    if updated.star.as_deref() == Some(fp.to_hex().as_str()) {
        updated.star = None;
    }
    updated.validate()?;
    let info = updated.info(label, true, default)?;
    replace(p, label, &read, updated, None)?;
    Ok(info)
}

/// What `kw gpg revoke` did: the key, and its updated public certificate.
pub struct Revoked {
    pub info: Info,
    pub certificate: String,
}

/// Revokes the whole key with the revocation certificate kept in the vault
/// (or, without one, a new one from the vault's primary key). `confirm` runs
/// first.
pub fn revoke(
    p: &Paths,
    label: &str,
    passphrase: Passphrase,
    confirm: impl FnOnce(&Info) -> Result<()>,
) -> Result<Revoked> {
    let default = default_label().as_deref() == Some(label);
    let read = record(p, label)?;
    confirm(&read.info(label, false, default)?)?;
    let public = read.public()?;
    let mut updated = read.clone();
    let revocation = match &read.revocation {
        Some(stored) => revocation_signature(&public, stored)?,
        None => {
            ensure!(
                matches!(read.source, Source::Vault { .. }),
                Exit::input(format!(
                    "the vault has no revocation certificate for {label} and not its primary \
                     key: revoke it where the primary key is, then kw gpg import {label} FILE \
                     --refresh"
                ))
            );
            let tsk = read.vault_secret(label)?;
            let (mut signer, _) = primary_signer(&tsk, label, passphrase)?;
            let sig = CertRevocationBuilder::new()
                .set_reason_for_revocation(ReasonForRevocation::Unspecified, b"revoked by kw")?
                .build(&mut signer, &tsk, None)?;
            updated.revocation = Some(armor_signature(&sig)?);
            sig
        }
    };
    let revoked = public.insert_packets(revocation.clone())?.0;
    updated.public = public_armor(&revoked)?;
    if matches!(read.source, Source::Vault { .. }) {
        let tsk = read.vault_secret(label)?.insert_packets(revocation)?.0;
        updated.source = vault_source(&tsk)?;
    }
    updated.validate()?;
    let result = Revoked {
        info: updated.info(label, true, default)?,
        certificate: updated.public.clone(),
    };
    replace(p, label, &read, updated, None)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ids_are_checked() {
        assert_eq!(
            user_id(" Ada Lovelace ", "ada@example.invalid").unwrap(),
            "Ada Lovelace <ada@example.invalid>"
        );
        for (name, email) in [
            ("", "a@example.invalid"),
            ("A <b>", "a@example.invalid"),
            ("A", "a.example.invalid"),
            ("A", "a@b@c"),
            ("A", "a b@example.invalid"),
            ("A", "@example.invalid"),
            ("A\nB", "a@example.invalid"),
        ] {
            assert!(user_id(name, email).is_err(), "{name:?} {email:?}");
        }
    }

    #[test]
    fn expiry_names_match_the_command_line() {
        use clap::ValueEnum;
        let names: Vec<_> = Expiry::value_variants().iter().map(|e| e.name()).collect();
        assert_eq!(names, ["1y", "2y", "5y", "never"]);
        for e in Expiry::value_variants() {
            assert_eq!(Expiry::from_str(e.name(), false).unwrap(), *e);
        }
        assert_eq!(Expiry::default(), Expiry::Years2);
    }
}
