use crate::FormatError;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// SHA-256(domain bytes ‖ signed bytes): the message that Ed25519 signs.
pub fn signing_digest(domain: &str, signed: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(signed);
    h.finalize().into()
}

/// Strict Ed25519 verification of `sig` over `signing_digest(domain, signed)`.
pub(crate) fn check(domain: &str, signed: &[u8], sig: &[u8; 64], pubkey: &[u8; 32]) -> Result<(), FormatError> {
    let key = VerifyingKey::from_bytes(pubkey).map_err(|_| FormatError::BadSignature)?;
    key.verify_strict(&signing_digest(domain, signed), &Signature::from_bytes(sig))
        .map_err(|_| FormatError::BadSignature)
}

pub(crate) const SNAPSHOT_DOMAIN: &str = "blindfold-snapshot-v1";
pub(crate) const DELTA_DOMAIN: &str = "blindfold-delta-v1";
pub(crate) const MANIFEST_DOMAIN: &str = "blindfold-manifest-v1";
