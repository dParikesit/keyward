//! Verification the way GnuPG reports it to programs such as git: which key
//! made a signature, whether it is good now, or why not. It uses only the
//! certificates cached at unlock (the vault's keys, including public ones).
use super::{Known, usable_signer};
use anyhow::{Context, Result};
use sequoia_openpgp::{
    self as pgp, Cert, Fingerprint, KeyHandle, KeyID,
    cert::prelude::*,
    parse::{Parse, stream::*},
    policy::StandardPolicy,
    types::{RevocationStatus, RevocationType},
};
use std::{io::Read, time::SystemTime};

/// The parts of a signature GnuPG's status lines report.
#[derive(Clone, Debug)]
pub struct Made {
    pub created: SystemTime,
    pub pk_algo: u8,
    pub hash_algo: u8,
    pub class: u8,
    pub version: u8,
    pub expires: Option<SystemTime>,
}

impl Made {
    /// The details of one binary signature packet.
    pub fn parse(signature: &[u8]) -> Result<Self> {
        match pgp::Packet::from_bytes(signature).context("not an OpenPGP signature")? {
            pgp::Packet::Signature(sig) => Ok(Self::of(&sig)),
            _ => anyhow::bail!("not an OpenPGP signature"),
        }
    }

    fn of(sig: &pgp::packet::Signature) -> Self {
        Self {
            created: sig
                .signature_creation_time()
                .unwrap_or(SystemTime::UNIX_EPOCH),
            pk_algo: sig.pk_algo().into(),
            hash_algo: sig.hash_algo().into(),
            class: sig.typ().into(),
            version: sig.version(),
            expires: sig.signature_expiration_time(),
        }
    }
}

/// Who signed, from the cached certificate.
#[derive(Clone, Debug)]
pub struct Signer {
    pub label: String,
    pub key: Fingerprint,
    pub primary: Fingerprint,
    pub user_id: String,
    /// One of your own keys (the vault holds its secret).
    pub own: bool,
}

/// The result of verifying one detached signature.
#[derive(Debug)]
pub enum Outcome {
    /// A valid signature by a key that is valid now.
    Good(Signer, Made),
    /// A valid signature, but the key or certificate has expired.
    ExpiredKey(Signer, Made),
    /// A valid signature, but the key or certificate is revoked.
    RevokedKey(Signer, Made),
    /// The signature does not match the data, or the key could not have
    /// made it.
    Bad(Signer, Made),
    /// No cached certificate has the issuer.
    NoKey(Option<KeyID>, Option<Fingerprint>, Made),
    /// Anything else: malformed, unsupported or more than one signature.
    Error(Option<KeyID>, Option<Made>, String),
}

struct Helper<'a> {
    keys: &'a [Known],
    outcome: Option<Outcome>,
}

fn signer(keys: &[Known], cert: &Cert, key: Fingerprint) -> Signer {
    let policy = StandardPolicy::new();
    let user_id = cert
        .with_policy(&policy, None)
        .ok()
        .and_then(|vc| vc.primary_userid().ok().map(|u| u.userid().clone()))
        .or_else(|| cert.userids().next().map(|u| u.userid().clone()))
        .map(|u| String::from_utf8_lossy(u.value()).into_owned())
        .unwrap_or_default();
    let known = keys
        .iter()
        .find(|k| k.cert.fingerprint() == cert.fingerprint());
    Signer {
        label: known.map(|k| k.label.clone()).unwrap_or_default(),
        key,
        primary: cert.fingerprint(),
        user_id,
        own: known.is_some_and(|k| k.secret),
    }
}

/// Every revocation in `revocations` retires the key (a soft reason, such as
/// a subkey rotated out) after `signed`: signatures made before stay good.
fn retired_after(revocations: &[&pgp::packet::Signature], signed: SystemTime) -> bool {
    revocations.iter().all(|r| {
        r.reason_for_revocation()
            .is_some_and(|(reason, _)| reason.revocation_type() == RevocationType::Soft)
            && r.signature_creation_time().is_some_and(|t| t > signed)
    })
}

/// Valid now, else revoked or expired. A key retired after the signature
/// was made (a soft revocation) does not spoil it; a hard revocation
/// (compromised, or no reason) does, whenever it was made.
fn judge(cert: &Cert, key: &Fingerprint, signer: Signer, made: Made) -> Outcome {
    if usable_signer(cert, key).is_ok() {
        return Outcome::Good(signer, made);
    }
    let policy = StandardPolicy::new();
    let revoked = |status: RevocationStatus| match status {
        RevocationStatus::NotAsFarAsWeKnow => false,
        RevocationStatus::Revoked(sigs) => !retired_after(&sigs, made.created),
        // A third party's revocation: not checked, so not trusted either.
        RevocationStatus::CouldBe(_) => true,
    };
    let now = cert
        .keys()
        .key_handle(key.clone())
        .next()
        .and_then(|ka| ka.with_policy(&policy, None).ok());
    if revoked(cert.revocation_status(&policy, None))
        || now
            .as_ref()
            .is_some_and(|ka| revoked(ka.revocation_status()))
    {
        return Outcome::RevokedKey(signer, made);
    }
    let alive = cert
        .with_policy(&policy, None)
        .is_ok_and(|vc| vc.alive().is_ok())
        && now.is_some_and(|ka| ka.alive().is_ok() && ka.for_signing());
    if alive {
        Outcome::Good(signer, made)
    } else {
        Outcome::ExpiredKey(signer, made)
    }
}

fn issuer(sig: &pgp::packet::Signature) -> (Option<KeyID>, Option<Fingerprint>) {
    let issuers = sig.get_issuers();
    let fingerprint = issuers.iter().find_map(|h| match h {
        KeyHandle::Fingerprint(fp) => Some(fp.clone()),
        _ => None,
    });
    let keyid = fingerprint
        .as_ref()
        .map(KeyID::from)
        .or_else(|| issuers.first().map(|h| KeyID::from(h.clone())));
    (keyid, fingerprint)
}

impl VerificationHelper for Helper<'_> {
    fn get_certs(&mut self, _: &[KeyHandle]) -> pgp::Result<Vec<Cert>> {
        Ok(self.keys.iter().map(|k| k.cert.clone()).collect())
    }

    fn check(&mut self, structure: MessageStructure) -> pgp::Result<()> {
        let mut results = Vec::new();
        for layer in structure {
            match layer {
                MessageLayer::SignatureGroup { results: group } => results.extend(group),
                _ => {
                    self.outcome = Some(Outcome::Error(
                        None,
                        None,
                        "not a detached signature".into(),
                    ));
                    return Ok(());
                }
            }
        }
        if results.len() != 1 {
            self.outcome = Some(Outcome::Error(
                None,
                None,
                format!("expected one signature, found {}", results.len()),
            ));
            return Ok(());
        }
        let outcome = match results.pop().unwrap() {
            Ok(good) => {
                let key = good.ka.key().fingerprint();
                let cert = good.ka.cert();
                let made = Made::of(good.sig);
                judge(cert, &key, signer(self.keys, cert, key.clone()), made)
            }
            Err(VerificationError::BadKey { sig, ka, .. }) => {
                // The key was not valid when the signature was made (expired,
                // revoked); report it as GnuPG does if the math holds.
                let key = ka.key().fingerprint();
                let cert = ka.cert();
                let made = Made::of(sig);
                let who = signer(self.keys, cert, key.clone());
                if sig.verify_document(ka.key()).is_ok() {
                    match judge(cert, &key, who, made) {
                        Outcome::Good(who, made) => Outcome::Bad(who, made),
                        other => other,
                    }
                } else {
                    Outcome::Bad(who, made)
                }
            }
            // A policy rejection (such as SHA-1) is not a forgery: GnuPG's
            // "cannot check" rather than "bad".
            Err(VerificationError::BadSignature { sig, error, .. })
                if error.chain().any(|e| {
                    matches!(
                        e.downcast_ref::<pgp::Error>(),
                        Some(pgp::Error::PolicyViolation(..))
                    )
                }) =>
            {
                Outcome::Error(issuer(sig).0, Some(Made::of(sig)), format!("{error:#}"))
            }
            Err(VerificationError::BadSignature { sig, ka, .. }) => {
                let key = ka.key().fingerprint();
                Outcome::Bad(signer(self.keys, ka.cert(), key), Made::of(sig))
            }
            Err(VerificationError::MissingKey { sig }) => {
                let (keyid, fingerprint) = issuer(sig);
                Outcome::NoKey(keyid, fingerprint, Made::of(sig))
            }
            Err(VerificationError::UnboundKey { sig, error, .. }) => {
                Outcome::Error(issuer(sig).0, Some(Made::of(sig)), format!("{error:#}"))
            }
            Err(VerificationError::MalformedSignature { sig, error }) => {
                Outcome::Error(issuer(sig).0, Some(Made::of(sig)), format!("{error:#}"))
            }
            Err(e) => Outcome::Error(None, None, e.to_string()),
        };
        self.outcome = Some(outcome);
        Ok(())
    }
}

/// Verifies one detached `signature` over `data` against the cached `keys`.
pub(crate) fn verify(
    keys: &[Known],
    signature: &[u8],
    data: impl Read + Send + Sync,
) -> Result<Outcome> {
    let policy = StandardPolicy::new();
    let helper = Helper {
        keys,
        outcome: None,
    };
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)
        .context("not an OpenPGP signature")?
        .with_policy(&policy, None, helper)
        .context("could not read the signature")?;
    verifier
        .verify_reader(data)
        .context("could not verify the signature")?;
    verifier.into_helper().outcome.context("no signature found")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sequoia_openpgp::{
        serialize::stream::{Message, Signer as StreamSigner},
        types::ReasonForRevocation,
    };
    use std::{io::Write, time::Duration};

    /// A detached signature by `cert`'s signing key as of `at`.
    fn sign_at(cert: &Cert, data: &[u8], at: SystemTime) -> Vec<u8> {
        let policy = StandardPolicy::new();
        let key = cert
            .keys()
            .with_policy(&policy, at)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let mut sig = Vec::new();
        let mut signer = StreamSigner::new(Message::new(&mut sig), key)
            .unwrap()
            .creation_time(at)
            .detached()
            .build()
            .unwrap();
        signer.write_all(data).unwrap();
        signer.finalize().unwrap();
        sig
    }

    fn sign(cert: &Cert, data: &[u8]) -> Vec<u8> {
        sign_at(cert, data, SystemTime::now())
    }

    fn revoke_subkey(cert: &Cert, reason: ReasonForRevocation, at: SystemTime) -> Cert {
        let mut primary = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();
        let subkey = cert.keys().subkeys().next().unwrap().key().clone();
        let revocation = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(reason, b"")
            .unwrap()
            .set_signature_creation_time(at)
            .unwrap()
            .build(&mut primary, cert, &subkey, None)
            .unwrap();
        cert.clone().insert_packets(revocation).unwrap().0
    }

    fn known(label: &str, cert: &Cert, secret: bool) -> Known {
        Known {
            label: label.into(),
            secret,
            star: None,
            cert: cert.clone().strip_secret_key_material(),
        }
    }

    #[test]
    fn good_bad_unknown_and_revoked_signatures() -> Result<()> {
        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        let (mine, _) = CertBuilder::new()
            .set_creation_time(hour_ago)
            .add_userid("Mine <mine@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let (stranger, _) = CertBuilder::new()
            .set_creation_time(hour_ago)
            .add_userid("Stranger")
            .add_signing_subkey()
            .generate()?;
        let keys = vec![known("mine", &mine, true)];
        let sig = sign(&mine, b"data");
        match verify(&keys, &sig, &b"data"[..])? {
            Outcome::Good(who, made) => {
                assert_eq!(who.label, "mine");
                assert!(who.own);
                assert_eq!(who.primary, mine.fingerprint());
                assert_ne!(who.key, mine.fingerprint(), "the subkey signed");
                assert_eq!(who.user_id, "Mine <mine@example.invalid>");
                assert_eq!(made.class, 0);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            verify(&keys, &sig, &b"other"[..])?,
            Outcome::Bad(..)
        ));
        assert!(matches!(
            verify(&keys, &sign(&stranger, b"data"), &b"data"[..])?,
            Outcome::NoKey(Some(_), _, _)
        ));
        // Revoked since: the signature still checks out, the key does not.
        let mut primary = mine
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()?
            .into_keypair()?;
        let revocation = CertRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised, b"")?
            .build(&mut primary, &mine, None)?;
        let revoked = mine.clone().insert_packets(revocation)?.0;
        let keys = vec![known("mine", &revoked, true)];
        assert!(matches!(
            verify(&keys, &sig, &b"data"[..])?,
            Outcome::RevokedKey(..)
        ));
        Ok(())
    }

    #[test]
    fn a_retired_subkey_keeps_its_earlier_signatures_good() -> Result<()> {
        let now = SystemTime::now();
        let (cert, _) = CertBuilder::new()
            .set_creation_time(now - Duration::from_secs(7200))
            .add_userid("Rotating <rotating@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let before = sign_at(&cert, b"data", now - Duration::from_secs(600));
        let retired = revoke_subkey(
            &cert,
            ReasonForRevocation::KeyRetired,
            now - Duration::from_secs(60),
        );
        let keys = vec![known("rot", &retired, true)];
        assert!(matches!(
            verify(&keys, &before, &b"data"[..])?,
            Outcome::Good(..)
        ));
        // Made after the retirement: the key could not have made it.
        let after = sign_at(&cert, b"data", now - Duration::from_secs(30));
        assert!(matches!(
            verify(&keys, &after, &b"data"[..])?,
            Outcome::RevokedKey(..)
        ));
        // A compromised key spoils every signature, also earlier ones.
        let compromised = revoke_subkey(
            &cert,
            ReasonForRevocation::KeyCompromised,
            now - Duration::from_secs(60),
        );
        let keys = vec![known("rot", &compromised, true)];
        assert!(matches!(
            verify(&keys, &before, &b"data"[..])?,
            Outcome::RevokedKey(..)
        ));
        Ok(())
    }

    #[test]
    fn a_key_that_expired_since_reports_an_expired_key() -> Result<()> {
        let now = SystemTime::now();
        let day = Duration::from_secs(86400);
        let (cert, _) = CertBuilder::new()
            .set_creation_time(now - 3 * day)
            .set_validity_period(2 * day)
            .add_userid("Expired <expired@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let sig = sign_at(&cert, b"data", now - 2 * day);
        let keys = vec![known("old", &cert, false)];
        match verify(&keys, &sig, &b"data"[..])? {
            Outcome::ExpiredKey(who, _) => assert!(!who.own),
            other => panic!("{other:?}"),
        }
        Ok(())
    }

    #[test]
    fn a_signature_the_policy_rejects_cannot_be_checked_and_is_not_bad() -> Result<()> {
        use sequoia_openpgp::{
            packet::signature::SignatureBuilder,
            serialize::Serialize as _,
            types::{HashAlgorithm, SignatureType},
        };
        let (cert, _) = CertBuilder::new()
            .set_creation_time(SystemTime::now() - Duration::from_secs(7200))
            .add_userid("Old <old@example.invalid>")
            .add_signing_subkey()
            .generate()?;
        let policy = StandardPolicy::new();
        let mut key = cert
            .keys()
            .with_policy(&policy, None)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()?;
        let sig = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA1)
            .sign_message(&mut key, b"data")?;
        let mut bytes = Vec::new();
        pgp::Packet::from(sig).serialize(&mut bytes)?;
        let keys = vec![known("old", &cert, true)];
        match verify(&keys, &bytes, &b"data"[..])? {
            Outcome::Error(Some(_), Some(made), reason) => {
                assert_eq!(made.hash_algo, u8::from(HashAlgorithm::SHA1));
                assert!(reason.to_lowercase().contains("sha1"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        Ok(())
    }
}
