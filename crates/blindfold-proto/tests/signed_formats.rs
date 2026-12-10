use blindfold_proto::*;
use ed25519_dalek::{Signer, SigningKey};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pubk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}
fn entry(name: &str) -> LocalEntry {
    LocalEntry { name: name.into(), ttl: 300, unsigned: false, a: vec![[192, 0, 2, 1]], aaaa: vec![[1; 16]] }
}
fn sign(k: &SigningKey, domain: &str, signed: &[u8]) -> [u8; 64] {
    k.sign(&signing_digest(domain, signed)).to_bytes()
}
fn build_with(k: &SigningKey, version: u64, count: u32, body: &[u8]) -> Vec<u8> {
    let mut v = b"BFS1".to_vec();
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&version.to_le_bytes());
    v.extend_from_slice(&1_700_000_000u64.to_le_bytes());
    v.extend_from_slice(&count.to_le_bytes());
    v.extend_from_slice(&zstd::encode_all(body, 3).unwrap());
    let s = sign(k, "blindfold-snapshot-v1", &v);
    v.extend_from_slice(&s);
    v
}
fn build_snapshot(k: &SigningKey, version: u64, entries: &[LocalEntry]) -> Vec<u8> {
    build_with(k, version, entries.len() as u32, &snapshot_body(entries))
}
fn build_delta(k: &SigningKey, from: u64, to: u64, removed: &[String], ups: &[LocalEntry]) -> Vec<u8> {
    let mut v = b"BFD1".to_vec();
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&from.to_le_bytes());
    v.extend_from_slice(&to.to_le_bytes());
    v.extend_from_slice(&(removed.len() as u32).to_le_bytes());
    v.extend_from_slice(&(ups.len() as u32).to_le_bytes());
    v.extend_from_slice(&zstd::encode_all(&delta_body(removed, ups)[..], 3).unwrap());
    let s = sign(k, "blindfold-delta-v1", &v);
    v.extend_from_slice(&s);
    v
}

#[test]
fn roundtrip_snapshot_signed_by_test_key() {
    let k = key(1);
    let es = vec![entry("a.example"), entry("b.example"), entry("c.example")];
    let bytes = build_snapshot(&k, 7, &es);
    let s = verify_snapshot(&bytes, &pubk(&k)).unwrap();
    assert_eq!((s.version, s.created_unix), (7, 1_700_000_000));
    assert_eq!(s.entries, es);
}

#[test]
fn tampered_header_body_or_signature_rejected() {
    let k = key(1);
    let bytes = build_snapshot(&k, 7, &[entry("a.example"), entry("b.example")]);
    for i in [0usize, 9, 20, 28, bytes.len() - 70, bytes.len() - 1] {
        let mut t = bytes.clone();
        t[i] ^= 1;
        assert_eq!(verify_snapshot(&t, &pubk(&k)), Err(FormatError::BadSignature), "byte {i}");
    }
    assert_eq!(verify_snapshot(&bytes[..10], &pubk(&k)), Err(FormatError::Truncated));
}

#[test]
fn wrong_key_rejected() {
    let bytes = build_snapshot(&key(1), 1, &[entry("a.example")]);
    assert_eq!(verify_snapshot(&bytes, &pubk(&key(2))), Err(FormatError::BadSignature));
}

#[test]
fn unsorted_or_duplicate_names_rejected() {
    let k = key(1);
    let b = build_snapshot(&k, 1, &[entry("b.example"), entry("a.example")]);
    assert_eq!(verify_snapshot(&b, &pubk(&k)), Err(FormatError::NotSorted));
    let b = build_snapshot(&k, 1, &[entry("a.example"), entry("a.example")]);
    assert_eq!(verify_snapshot(&b, &pubk(&k)), Err(FormatError::NotSorted));
}

#[test]
fn oversized_uncompressed_rejected_before_full_decompress() {
    let k = key(1);
    // 100 MiB of zeros compresses to a few KiB; the cap must trigger.
    let bomb = vec![0u8; 100 * 1024 * 1024];
    let b = build_with(&k, 1, 1, &bomb);
    assert!(b.len() < 200_000);
    assert_eq!(verify_snapshot(&b, &pubk(&k)), Err(FormatError::TooLarge));
    // entry_count above the cap is refused from the header alone.
    let b = build_with(&k, 1, 2_000_001, &[]);
    assert_eq!(verify_snapshot(&b, &pubk(&k)), Err(FormatError::TooManyEntries));
}

#[test]
fn delta_apply_upsert_and_remove() {
    let k = key(1);
    let snap = verify_snapshot(
        &build_snapshot(&k, 1, &[entry("a.example"), entry("b.example"), entry("c.example")]),
        &pubk(&k),
    )
    .unwrap();
    let mut changed = entry("b.example");
    changed.ttl = 60;
    let ups = vec![changed.clone(), entry("d.example")];
    let d = verify_delta(&build_delta(&k, 1, 2, &["a.example".into()], &ups), &pubk(&k)).unwrap();
    let n = apply_delta(&snap, &d).unwrap();
    assert_eq!(n.version, 2);
    let names: Vec<_> = n.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["b.example", "c.example", "d.example"]);
    assert_eq!(n.entries[0], changed);
}

#[test]
fn delta_wrong_from_rejected() {
    let k = key(1);
    let snap = verify_snapshot(&build_snapshot(&k, 1, &[entry("a.example")]), &pubk(&k)).unwrap();
    let d = verify_delta(&build_delta(&k, 3, 4, &[], &[entry("b.example")]), &pubk(&k)).unwrap();
    assert_eq!(apply_delta(&snap, &d), Err(FormatError::VersionMismatch));
    let mut bad = build_delta(&k, 1, 2, &[], &[]);
    bad[5] ^= 1;
    assert_eq!(verify_delta(&bad, &pubk(&k)), Err(FormatError::BadSignature));
}

#[test]
fn manifest_signature_checked() {
    let k = key(1);
    let m = Manifest {
        format: 1,
        snapshot_version: 5,
        snapshot_file: "snapshot-5.bfs".into(),
        snapshot_sha256: "ab".repeat(32),
        deltas: vec![ManifestDelta { from: 5, to: 6, file: "d.bfd".into(), sha256: "cd".repeat(32) }],
        pir_header_sha256: "ef".repeat(32),
        created_at: 1_700_000_000,
    };
    let bytes = serde_json::to_vec(&m).unwrap();
    let sig = sign(&k, "blindfold-manifest-v1", &bytes);
    assert_eq!(verify_manifest(&bytes, &sig, &pubk(&k)).unwrap(), m);
    let mut t = bytes.clone();
    t[3] ^= 1;
    assert_eq!(verify_manifest(&t, &sig, &pubk(&k)), Err(FormatError::BadSignature));
    assert_eq!(verify_manifest(&bytes, &sig, &pubk(&key(2))), Err(FormatError::BadSignature));
    let mut s2 = sig;
    s2[0] ^= 1;
    assert_eq!(verify_manifest(&bytes, &s2, &pubk(&k)), Err(FormatError::BadSignature));
    // validly signed garbage is a manifest error, not a panic
    let junk = b"not json";
    let js = sign(&k, "blindfold-manifest-v1", junk);
    assert_eq!(verify_manifest(junk, &js, &pubk(&k)), Err(FormatError::BadManifest));
}

#[test]
fn witness_lookup() {
    let w = vec![
        WitnessEntry { kind: "snapshot".into(), version: 5, sha256: "ab".repeat(32) },
        WitnessEntry { kind: "pir-header".into(), version: 5, sha256: "cd".repeat(32) },
    ];
    assert!(witness_contains(&w, "snapshot", 5, &"AB".repeat(32)));
    assert!(witness_contains(&w, "pir-header", 5, &"cd".repeat(32)));
    assert!(!witness_contains(&w, "snapshot", 6, &"ab".repeat(32)));
    assert!(!witness_contains(&w, "delta", 5, &"ab".repeat(32)));
    assert!(!witness_contains(&w, "snapshot", 5, &"ac".repeat(32)));
    assert!(!witness_contains(&[], "snapshot", 5, "ab"));
}

#[test]
fn local_entry_more_than_two_addresses_rejected() {
    let k = key(1);
    // hand-built body: name "a.example", ttl, flags, nA = 3
    let mut body = vec![9u8];
    body.extend_from_slice(b"a.example");
    body.extend_from_slice(&60u32.to_le_bytes());
    body.extend_from_slice(&[0, 3, 0]);
    body.extend_from_slice(&[0u8; 12]);
    let b = build_with(&k, 1, 1, &body);
    assert_eq!(verify_snapshot(&b, &pubk(&k)), Err(FormatError::TooManyAddresses));
}
