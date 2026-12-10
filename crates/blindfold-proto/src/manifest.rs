//! `manifest.json` plus detached `manifest.sig` (64-byte Ed25519 over
//! `SHA-256("blindfold-manifest-v1" ‖ manifest bytes)`).

use crate::signing::{check, MANIFEST_DOMAIN};
use crate::FormatError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDelta {
    pub from: u64,
    pub to: u64,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub snapshot_version: u64,
    pub snapshot_file: String,
    pub snapshot_sha256: String,
    pub deltas: Vec<ManifestDelta>,
    /// SHA-256 over exactly the bytes the server delivers on `/v1/header`.
    ///
    /// Empty means "the manifest pins no PIR header"; the witness is then the primary check of
    /// the PIR header on the client. A non-empty value that does not match the header the
    /// client receives must cause refusal.
    pub pir_header_sha256: String,
    pub created_at: u64,
}

/// Check the signature over the exact manifest bytes, then parse.
pub fn verify_manifest(bytes: &[u8], sig: &[u8; 64], pubkey: &[u8; 32]) -> Result<Manifest, FormatError> {
    check(MANIFEST_DOMAIN, bytes, sig, pubkey)?;
    let m: Manifest = serde_json::from_slice(bytes).map_err(|_| FormatError::BadManifest)?;
    if m.format != 1 {
        return Err(FormatError::BadVersion);
    }
    Ok(m)
}
