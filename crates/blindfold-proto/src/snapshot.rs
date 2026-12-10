//! Signed snapshot `.bfs` (version 1).
//!
//! `"BFS1"`, u32 version=1, u64 snapshot_version, u64 created_unix, u32 entry_count (little
//! endian), zstd body, 64-byte Ed25519 signature over
//! `SHA-256("blindfold-snapshot-v1" ‖ header ‖ compressed body)`.

use crate::local::{decompress_capped, Cursor, LocalEntry, MAX_ENTRIES};
use crate::signing::{check, SNAPSHOT_DOMAIN};
use crate::FormatError;

pub(crate) const HEADER_LEN: usize = 28;

/// The decoded local copy. `entries` is sorted by name with no duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub version: u64,
    pub created_unix: u64,
    pub entries: Vec<LocalEntry>,
}

/// Uncompressed body (entries in the given order; the builder sorts them).
pub fn snapshot_body(entries: &[LocalEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        e.encode_into(&mut out);
    }
    out
}

/// Verify the signature first, then bound and decompress the body, then parse it.
pub fn verify_snapshot(bytes: &[u8], pubkey: &[u8; 32]) -> Result<Snapshot, FormatError> {
    if bytes.len() < HEADER_LEN + 64 {
        return Err(FormatError::Truncated);
    }
    let (signed, sig) = bytes.split_at(bytes.len() - 64);
    let sig: &[u8; 64] = sig.try_into().map_err(|_| FormatError::Truncated)?;
    check(SNAPSHOT_DOMAIN, signed, sig, pubkey)?;
    let (head, compressed) = signed.split_at(HEADER_LEN);
    if &head[0..4] != b"BFS1" {
        return Err(FormatError::BadMagic);
    }
    if u32::from_le_bytes(head[4..8].try_into().map_err(|_| FormatError::Truncated)?) != 1 {
        return Err(FormatError::BadVersion);
    }
    let version = u64::from_le_bytes(head[8..16].try_into().map_err(|_| FormatError::Truncated)?);
    let created_unix = u64::from_le_bytes(head[16..24].try_into().map_err(|_| FormatError::Truncated)?);
    let count = u32::from_le_bytes(head[24..28].try_into().map_err(|_| FormatError::Truncated)?);
    if count > MAX_ENTRIES {
        return Err(FormatError::TooManyEntries);
    }
    let body = decompress_capped(compressed)?;
    let mut cur = Cursor(&body);
    let entries = cur.entries(count as usize)?;
    cur.finish()?;
    Ok(Snapshot { version, created_unix, entries })
}
