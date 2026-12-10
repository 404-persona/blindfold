//! Signed delta `.bfd` (version 1).
//!
//! `"BFD1"`, u32 version=1, u64 from, u64 to, u32 removed_count, u32 upsert_count, zstd body
//! (removed names sorted, then upserts sorted), 64-byte signature with domain
//! `"blindfold-delta-v1"`.

use crate::local::{decompress_capped, Cursor, LocalEntry, MAX_ENTRIES};
use crate::signing::{check, DELTA_DOMAIN};
use crate::{FormatError, Snapshot};

const HEADER_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub from: u64,
    pub to: u64,
    pub removed: Vec<String>,
    pub upserts: Vec<LocalEntry>,
}

/// Uncompressed body: removed names (u8 length + name), then upserts.
pub fn delta_body(removed: &[String], upserts: &[LocalEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for n in removed {
        assert!(n.len() <= 253 && !n.is_empty(), "invalid removed name");
        out.push(n.len() as u8);
        out.extend_from_slice(n.as_bytes());
    }
    for e in upserts {
        e.encode_into(&mut out);
    }
    out
}

pub fn verify_delta(bytes: &[u8], pubkey: &[u8; 32]) -> Result<Delta, FormatError> {
    if bytes.len() < HEADER_LEN + 64 {
        return Err(FormatError::Truncated);
    }
    let (signed, sig) = bytes.split_at(bytes.len() - 64);
    let sig: &[u8; 64] = sig.try_into().map_err(|_| FormatError::Truncated)?;
    check(DELTA_DOMAIN, signed, sig, pubkey)?;
    let (head, compressed) = signed.split_at(HEADER_LEN);
    if &head[0..4] != b"BFD1" {
        return Err(FormatError::BadMagic);
    }
    let u32at = |i: usize| u32::from_le_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
    let u64at = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&head[i..i + 8]);
        u64::from_le_bytes(b)
    };
    if u32at(4) != 1 {
        return Err(FormatError::BadVersion);
    }
    let (from, to) = (u64at(8), u64at(16));
    let (nr, nu) = (u32at(24), u32at(28));
    if nr > MAX_ENTRIES || nu > MAX_ENTRIES {
        return Err(FormatError::TooManyEntries);
    }
    if to <= from {
        return Err(FormatError::VersionMismatch);
    }
    let body = decompress_capped(compressed)?;
    let mut cur = Cursor(&body);
    let removed = cur.names(nr as usize)?;
    let upserts = cur.entries(nu as usize)?;
    cur.finish()?;
    Ok(Delta { from, to, removed, upserts })
}

/// Apply `d` to `snap`. `d.from` must equal `snap.version`.
pub fn apply_delta(snap: &Snapshot, d: &Delta) -> Result<Snapshot, FormatError> {
    if d.from != snap.version || d.to <= d.from {
        return Err(FormatError::VersionMismatch);
    }
    let mut map: std::collections::BTreeMap<&str, &LocalEntry> =
        snap.entries.iter().map(|e| (e.name.as_str(), e)).collect();
    for n in &d.removed {
        map.remove(n.as_str());
    }
    for e in &d.upserts {
        map.insert(e.name.as_str(), e);
    }
    if map.len() > MAX_ENTRIES as usize {
        return Err(FormatError::TooManyEntries);
    }
    Ok(Snapshot {
        version: d.to,
        created_unix: snap.created_unix,
        entries: map.into_values().cloned().collect(),
    })
}
