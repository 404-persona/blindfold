//! Layer 1: the signed local copy, and the witness checks (split-view defence).
//!
//! Everything here is I/O-free. The caller reads files and fetches bytes; this module only
//! verifies and holds them. Errors never contain names.

use crate::{CoreError, Outcome};
use blindfold_proto::{
    apply_delta, normalize, verify_delta, verify_snapshot, witness_contains, Header, LocalEntry,
    Snapshot, WitnessEntry,
};
use sha2::{Digest, Sha256};

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// In-memory local copy built only from verified bytes.
#[derive(Clone)]
pub struct LocalStore {
    snap: Snapshot,
    witnessed: bool,
}

/// Redacting: no names or addresses.
impl core::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "LocalStore {{ version: {}, entries: {}, witnessed: {} }}",
            self.snap.version,
            self.snap.entries.len(),
            self.witnessed
        )
    }
}

impl LocalStore {
    /// Verifies the snapshot signature. With a witness, the exact bytes must be listed as
    /// `("snapshot", version, sha256)`, otherwise `NotWitnessed`. Without a witness the
    /// snapshot is accepted and `is_witnessed()` is false.
    pub fn from_verified(
        bytes: &[u8],
        pubkey: &[u8; 32],
        witness: Option<&[WitnessEntry]>,
    ) -> Result<Self, CoreError> {
        let snap = verify_snapshot(bytes, pubkey)?;
        if let Some(w) = witness {
            if !witness_contains(w, "snapshot", snap.version, &sha256_hex(bytes)) {
                return Err(CoreError::NotWitnessed);
            }
        }
        Ok(LocalStore {
            snap,
            witnessed: witness.is_some(),
        })
    }

    /// Applies a signed delta whose `from` equals the current version. With a witness the
    /// delta bytes must be listed as `("delta", to, sha256)`. The store is unchanged on error.
    /// `is_witnessed()` becomes false if the delta was applied without a witness.
    pub fn apply(
        &mut self,
        delta_bytes: &[u8],
        pubkey: &[u8; 32],
        witness: Option<&[WitnessEntry]>,
    ) -> Result<(), CoreError> {
        let d = verify_delta(delta_bytes, pubkey)?;
        if let Some(w) = witness {
            if !witness_contains(w, "delta", d.to, &sha256_hex(delta_bytes)) {
                return Err(CoreError::NotWitnessed);
            }
        }
        // Built as a new snapshot, then swapped: nothing is touched on error.
        let next = apply_delta(&self.snap, &d)?;
        self.snap = next;
        self.witnessed &= witness.is_some();
        Ok(())
    }

    /// `name` must already be normalized (see `lookup_local` for the normalizing helper).
    pub fn lookup(&self, name: &str) -> Option<&LocalEntry> {
        self.snap
            .entries
            .binary_search_by(|e| e.name.as_str().cmp(name))
            .ok()
            .map(|i| &self.snap.entries[i])
    }

    pub fn version(&self) -> u64 {
        self.snap.version
    }

    pub fn len(&self) -> usize {
        self.snap.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.snap.entries.is_empty()
    }

    /// True when the snapshot and every applied delta were checked against a witness.
    pub fn is_witnessed(&self) -> bool {
        self.witnessed
    }
}

/// Normalizes `name` and answers from layer 1. `None` for an invalid name or a miss (the
/// caller then goes on to `Core::prepare`, which reports invalid names itself).
pub fn lookup_local(store: &LocalStore, name: &str) -> Option<Outcome> {
    let norm = normalize(name).ok()?;
    store
        .lookup(&norm)
        .map(|e| Outcome::Local { entry: e.clone() })
}

/// Whether the witness (split-view check) was applied to a PIR header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitView {
    Checked,
    NotChecked,
}

/// Checks the exact header bytes the server delivered.
///
/// - `witness` `Some`: `("pir-header", header.db_version, sha256(header_bytes))` must be
///   listed, else `NotWitnessed`; the result is `SplitView::Checked`.
/// - `manifest_pin` `Some(non-empty)` must equal `sha256(header_bytes)` (hex, case-insensitive),
///   else `BadHeader`. `None` or `Some("")` means the manifest pins no header.
/// - Without a witness the result is `SplitView::NotChecked` and the caller must say so.
pub fn header_verified(
    header_bytes: &[u8],
    header: &Header,
    witness: Option<&[WitnessEntry]>,
    manifest_pin: Option<&str>,
) -> Result<SplitView, CoreError> {
    let sha = sha256_hex(header_bytes);
    if let Some(w) = witness {
        if !witness_contains(w, "pir-header", header.db_version, &sha) {
            return Err(CoreError::NotWitnessed);
        }
    }
    if let Some(pin) = manifest_pin.filter(|p| !p.is_empty()) {
        if !pin.eq_ignore_ascii_case(&sha) {
            return Err(CoreError::BadHeader(
                "header does not match the manifest pin",
            ));
        }
    }
    Ok(if witness.is_some() {
        SplitView::Checked
    } else {
        SplitView::NotChecked
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use blindfold_proto::{delta_body, signing_digest, snapshot_body};
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pubk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }
    fn entry(name: &str, last: u8) -> LocalEntry {
        LocalEntry {
            name: name.into(),
            ttl: 300,
            unsigned: false,
            a: vec![[192, 0, 2, last]],
            aaaa: vec![],
        }
    }
    fn sign(k: &SigningKey, domain: &str, signed: &[u8]) -> [u8; 64] {
        k.sign(&signing_digest(domain, signed)).to_bytes()
    }
    fn snapshot(k: &SigningKey, version: u64, es: &[LocalEntry]) -> Vec<u8> {
        let mut v = b"BFS1".to_vec();
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&1_700_000_000u64.to_le_bytes());
        v.extend_from_slice(&(es.len() as u32).to_le_bytes());
        v.extend_from_slice(&zstd::encode_all(&snapshot_body(es)[..], 3).unwrap());
        let s = sign(k, "blindfold-snapshot-v1", &v);
        v.extend_from_slice(&s);
        v
    }
    fn delta(k: &SigningKey, from: u64, to: u64, rm: &[String], up: &[LocalEntry]) -> Vec<u8> {
        let mut v = b"BFD1".to_vec();
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&from.to_le_bytes());
        v.extend_from_slice(&to.to_le_bytes());
        v.extend_from_slice(&(rm.len() as u32).to_le_bytes());
        v.extend_from_slice(&(up.len() as u32).to_le_bytes());
        v.extend_from_slice(&zstd::encode_all(&delta_body(rm, up)[..], 3).unwrap());
        let s = sign(k, "blindfold-delta-v1", &v);
        v.extend_from_slice(&s);
        v
    }
    fn w(kind: &str, version: u64, bytes: &[u8]) -> WitnessEntry {
        WitnessEntry {
            kind: kind.into(),
            version,
            sha256: sha256_hex(bytes),
        }
    }
    fn header(db_version: u64) -> Header {
        Header {
            format: 1,
            method: "hintless-v1".into(),
            region: "eu".into(),
            db_version,
            built_at: "2026-11-27T10:00:00Z".into(),
            rows: 64,
            cols: 1,
            slot_bytes: 64,
            hash_key_hex: "00".repeat(16),
            public_params_b64: String::new(),
            db_sha256: "ab".repeat(32),
            request_len: 0,
            response_len: 0,
        }
    }

    fn store(k: &SigningKey) -> LocalStore {
        let b = snapshot(k, 5, &[entry("a.example", 1), entry("b.example", 2)]);
        LocalStore::from_verified(&b, &pubk(k), None).unwrap()
    }

    #[test]
    fn lookup_hits_local() {
        let s = store(&key(1));
        assert_eq!(s.version(), 5);
        assert_eq!(s.lookup("b.example").unwrap().a, vec![[192, 0, 2, 2]]);
        assert!(s.lookup("c.example").is_none());
        assert!(!s.is_witnessed());
    }

    #[test]
    fn lookup_local_normalizes_case_and_trailing_dot() {
        let s = store(&key(1));
        for n in ["A.Example", "a.example.", "A.EXAMPLE."] {
            match lookup_local(&s, n) {
                Some(Outcome::Local { entry }) => assert_eq!(entry.name, "a.example"),
                other => panic!("{n}: {other:?}"),
            }
        }
        assert!(lookup_local(&s, "nope.example").is_none());
        assert!(lookup_local(&s, "bad name!").is_none());
    }

    #[test]
    fn outcome_local_debug_is_redacted() {
        let s = store(&key(1));
        let o = lookup_local(&s, "a.example").unwrap();
        let d = format!("{o:?}");
        assert!(
            !d.contains("example") && !d.contains("192") && !d.contains("300"),
            "{d}"
        );
        assert!(d.contains("Layer1"));
        assert!(!format!("{s:?}").contains("example"));
    }

    #[test]
    fn apply_delta_updates_and_removes() {
        let k = key(1);
        let mut s = store(&k);
        let d = delta(
            &k,
            5,
            6,
            &["a.example".into()],
            &[entry("b.example", 9), entry("c.example", 3)],
        );
        s.apply(&d, &pubk(&k), None).unwrap();
        assert_eq!(s.version(), 6);
        assert!(s.lookup("a.example").is_none());
        assert_eq!(s.lookup("b.example").unwrap().a, vec![[192, 0, 2, 9]]);
        assert_eq!(s.lookup("c.example").unwrap().a, vec![[192, 0, 2, 3]]);
    }

    #[test]
    fn bad_delta_leaves_store_unchanged() {
        let k = key(1);
        let mut s = store(&k);
        let good = delta(&k, 5, 6, &["a.example".into()], &[]);
        let wrong_from = delta(&k, 4, 6, &["a.example".into()], &[]);
        let mut tampered = good.clone();
        tampered[10] ^= 1;
        let other_key = delta(&key(2), 5, 6, &["a.example".into()], &[]);
        assert_eq!(
            s.apply(&wrong_from, &pubk(&k), None),
            Err(CoreError::BadLocalData(
                blindfold_proto::FormatError::VersionMismatch
            ))
        );
        assert_eq!(
            s.apply(&tampered, &pubk(&k), None),
            Err(CoreError::BadSignature)
        );
        assert_eq!(
            s.apply(&other_key, &pubk(&k), None),
            Err(CoreError::BadSignature)
        );
        // Unwitnessed delta against a witness: refused, store untouched.
        assert_eq!(
            s.apply(&good, &pubk(&k), Some(&[])),
            Err(CoreError::NotWitnessed)
        );
        assert_eq!(s.version(), 5);
        assert!(s.lookup("a.example").is_some());
    }

    #[test]
    fn witnessed_snapshot_and_delta() {
        let k = key(1);
        let b = snapshot(&k, 5, &[entry("a.example", 1)]);
        let mut s =
            LocalStore::from_verified(&b, &pubk(&k), Some(&[w("snapshot", 5, &b)])).unwrap();
        assert!(s.is_witnessed());
        let d = delta(&k, 5, 6, &[], &[entry("z.example", 1)]);
        s.apply(&d, &pubk(&k), Some(&[w("delta", 6, &d)])).unwrap();
        assert!(s.is_witnessed());
        let d2 = delta(&k, 6, 7, &[], &[]);
        s.apply(&d2, &pubk(&k), None).unwrap();
        assert!(!s.is_witnessed());
    }

    #[test]
    fn not_witnessed_snapshot_refused() {
        let k = key(1);
        let b = snapshot(&k, 5, &[entry("a.example", 1)]);
        let other = snapshot(&k, 5, &[entry("a.example", 2)]);
        for wit in [
            vec![],
            vec![w("snapshot", 5, &other)],
            vec![w("snapshot", 6, &b)],
            vec![w("delta", 5, &b)],
        ] {
            assert_eq!(
                LocalStore::from_verified(&b, &pubk(&k), Some(&wit)).unwrap_err(),
                CoreError::NotWitnessed
            );
        }
        // Bad signature is reported before the witness.
        assert_eq!(
            LocalStore::from_verified(&b, &pubk(&key(2)), Some(&[])).unwrap_err(),
            CoreError::BadSignature
        );
    }

    #[test]
    fn header_not_witnessed_refused() {
        let hb = br#"{"header":1}"#;
        let h = header(3);
        for wit in [
            vec![],
            vec![w("pir-header", 4, hb)],
            vec![w("pir-header", 3, b"other")],
            vec![w("snapshot", 3, hb)],
        ] {
            assert_eq!(
                header_verified(hb, &h, Some(&wit), None),
                Err(CoreError::NotWitnessed)
            );
        }
    }

    #[test]
    fn header_witnessed_ok_and_split_view_status() {
        let hb = br#"{"header":1}"#;
        let h = header(3);
        let mut e = w("pir-header", 3, hb);
        e.sha256 = e.sha256.to_uppercase();
        assert_eq!(
            header_verified(hb, &h, Some(&[e]), None),
            Ok(SplitView::Checked)
        );
        assert_eq!(
            header_verified(hb, &h, None, None),
            Ok(SplitView::NotChecked)
        );
    }

    #[test]
    fn manifest_pin_match_mismatch_and_empty() {
        let hb = br#"{"header":1}"#;
        let h = header(3);
        let wit = [w("pir-header", 3, hb)];
        let pin = sha256_hex(hb);
        assert_eq!(
            header_verified(hb, &h, Some(&wit), Some(&pin)),
            Ok(SplitView::Checked)
        );
        assert_eq!(
            header_verified(hb, &h, None, Some(&pin.to_uppercase())),
            Ok(SplitView::NotChecked)
        );
        assert!(matches!(
            header_verified(hb, &h, Some(&wit), Some(&"0".repeat(64))),
            Err(CoreError::BadHeader(_))
        ));
        assert!(matches!(
            header_verified(hb, &h, None, Some("deadbeef")),
            Err(CoreError::BadHeader(_))
        ));
        assert_eq!(
            header_verified(hb, &h, Some(&wit), Some("")),
            Ok(SplitView::Checked)
        );
    }
}
