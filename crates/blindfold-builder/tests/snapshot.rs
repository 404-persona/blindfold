use blindfold_proto::{
    apply_delta, verify_delta, verify_manifest, verify_snapshot, witness_contains, Header, WitnessEntry,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bfsnap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blindfold-builder")).args(args).output().unwrap()
}

fn ok(o: &Output) {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Make a key in `d`, return (key path, public key bytes).
fn keygen(d: &Path) -> (PathBuf, [u8; 32]) {
    let k = d.join("sign.key");
    let o = cli(&["keygen", "--out", s(&k)]);
    ok(&o);
    let pk: [u8; 32] = hex::decode(String::from_utf8(o.stdout).unwrap().trim()).unwrap().try_into().unwrap();
    (k, pk)
}

fn fixture(n: &str) -> PathBuf {
    repo_root().join("fixtures").join(n)
}

fn write(d: &Path, n: &str, text: &str) -> PathBuf {
    let p = d.join(n);
    std::fs::write(&p, text).unwrap();
    p
}

fn snapshot(args: &[&str]) -> Output {
    let mut a = vec!["snapshot"];
    a.extend_from_slice(args);
    cli(&a)
}

fn witness_list(p: &Path) -> Vec<WitnessEntry> {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn fake_pird(dir: &Path) -> PathBuf {
    let p = dir.join("fake-pird.sh");
    std::fs::write(
        &p,
        r#"#!/bin/sh
rows=; cols=; out=
while [ $# -gt 0 ]; do
  case "$1" in --rows) rows=$2; shift;; --cols) cols=$2; shift;; --out) out=$2; shift;; esac
  shift
done
printf '{"rows":%s,"cols":%s,"db_version":0,"public_params_b64":"UFVCTElD","request_len":11,"response_len":22}' "$rows" "$cols" > "$out"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[test]
fn keygen_writes_0600_and_prints_pubkey() {
    let d = scratch("keygen");
    let k = d.join("k.key");
    let o = cli(&["keygen", "--out", s(&k)]);
    ok(&o);
    let mode = std::fs::metadata(&k).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let secret = std::fs::read(&k).unwrap();
    assert_eq!(secret.len(), 32);
    let out = String::from_utf8(o.stdout).unwrap();
    let pk_hex = out.trim();
    assert_eq!(pk_hex.len(), 64);
    assert!(pk_hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let sk = ed25519_dalek::SigningKey::from_bytes(&secret.clone().try_into().unwrap());
    assert_eq!(hex::encode(sk.verifying_key().to_bytes()), pk_hex);
    // The secret is never printed.
    assert!(!out.contains(&hex::encode(&secret)));
    assert!(!String::from_utf8_lossy(&o.stderr).contains(&hex::encode(&secret)));
    // Refuses to overwrite an existing key.
    assert!(!cli(&["keygen", "--out", s(&k)]).status.success());
    assert_eq!(std::fs::read(&k).unwrap(), secret);
}

#[test]
fn snapshot_verifies_with_pubkey() {
    let d = scratch("verify");
    let (key, pk) = keygen(&d);
    let out = d.join("out");
    ok(&snapshot(&["--input", s(&fixture("lager1-small.csv")), "--key", s(&key), "--out", s(&out)]));
    let bytes = std::fs::read(out.join("snapshot-1.bfs")).unwrap();
    let snap = verify_snapshot(&bytes, &pk).unwrap();
    assert_eq!(snap.version, 1);
    assert_eq!(snap.entries.len(), 20);
    assert!(snap.entries.windows(2).all(|w| w[0].name < w[1].name));
    assert!(snap.entries.iter().all(|e| e.unsigned));
    assert!(!out.join("delta-0-1.bfd").exists());
    // Wrong key and a flipped byte both fail.
    assert!(verify_snapshot(&bytes, &[9u8; 32]).is_err());
    let mut bad = bytes.clone();
    bad[40] ^= 1;
    assert!(verify_snapshot(&bad, &pk).is_err());
}

#[test]
fn later_input_wins_on_duplicates() {
    let d = scratch("later");
    let (key, pk) = keygen(&d);
    let a = write(&d, "a.csv", "one.example.test,300,192.0.2.1,\ntwo.example.test,300,192.0.2.2,\n");
    let b = write(&d, "b.csv", "ONE.example.test.,999,192.0.2.99,\n");
    let out = d.join("out");
    ok(&snapshot(&["--input", s(&a), "--input", s(&b), "--key", s(&key), "--out", s(&out)]));
    let snap = verify_snapshot(&std::fs::read(out.join("snapshot-1.bfs")).unwrap(), &pk).unwrap();
    assert_eq!(snap.entries.len(), 2);
    let one = snap.entries.iter().find(|e| e.name == "one.example.test").unwrap();
    assert_eq!((one.ttl, one.a.clone()), (999, vec![[192, 0, 2, 99]]));
}

#[test]
fn second_snapshot_writes_delta_and_increments_version() {
    let d = scratch("second");
    let (key, pk) = keygen(&d);
    let v1 = d.join("v1");
    let v2 = d.join("v2");
    ok(&snapshot(&["--input", s(&fixture("lager1-small.csv")), "--key", s(&key), "--out", s(&v1)]));
    let more = write(&d, "more.csv", "new.example.test,300,192.0.2.77,\n");
    ok(&snapshot(&[
        "--input", s(&fixture("lager1-small.csv")), "--input", s(&more),
        "--key", s(&key), "--out", s(&v2), "--prev", s(&v1),
    ]));
    assert!(v2.join("snapshot-2.bfs").exists());
    let delta = verify_delta(&std::fs::read(v2.join("delta-1-2.bfd")).unwrap(), &pk).unwrap();
    assert_eq!((delta.from, delta.to), (1, 2));
    assert!(delta.removed.is_empty());
    assert_eq!(delta.upserts.len(), 1);
    assert_eq!(delta.upserts[0].name, "new.example.test");
    // A tampered prev manifest is refused.
    let v3 = d.join("v3");
    let mut m = std::fs::read(v1.join("manifest.json")).unwrap();
    m[5] ^= 1;
    let bad_prev = d.join("badprev");
    std::fs::create_dir_all(&bad_prev).unwrap();
    std::fs::write(bad_prev.join("manifest.json"), &m).unwrap();
    std::fs::copy(v1.join("manifest.sig"), bad_prev.join("manifest.sig")).unwrap();
    let o = snapshot(&["--input", s(&more), "--key", s(&key), "--out", s(&v3), "--prev", s(&bad_prev)]);
    assert!(!o.status.success());
}

#[test]
fn delta_applied_to_prev_equals_new_snapshot() {
    let d = scratch("apply");
    let (key, pk) = keygen(&d);
    let a = write(
        &d,
        "a.csv",
        "keep.example.test,300,192.0.2.1,\nchange.example.test,300,192.0.2.2,\ngone.example.test,300,192.0.2.3,\n",
    );
    let b = write(
        &d,
        "b.csv",
        "keep.example.test,300,192.0.2.1,\nchange.example.test,600,192.0.2.22,2001:db8::2\nadded.example.test,60,192.0.2.4,\n",
    );
    let (v1, v2) = (d.join("v1"), d.join("v2"));
    ok(&snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&v1)]));
    ok(&snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1)]));
    let s1 = verify_snapshot(&std::fs::read(v1.join("snapshot-1.bfs")).unwrap(), &pk).unwrap();
    let s2 = verify_snapshot(&std::fs::read(v2.join("snapshot-2.bfs")).unwrap(), &pk).unwrap();
    let delta = verify_delta(&std::fs::read(v2.join("delta-1-2.bfd")).unwrap(), &pk).unwrap();
    assert_eq!(delta.removed, vec!["gone.example.test".to_string()]);
    let names: Vec<_> = delta.upserts.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["added.example.test", "change.example.test"]);
    let applied = apply_delta(&s1, &delta).unwrap();
    assert_eq!(applied.version, s2.version);
    assert_eq!(applied.entries, s2.entries);
}

/// The nightly build numbers past versions the witness repository already
/// has: `--min-version` skips them, and the delta goes from the previous
/// version straight to the new one, which a client applies as usual.
#[test]
fn min_version_skips_numbers_and_the_delta_spans_the_gap() {
    let d = scratch("minver");
    let (key, pk) = keygen(&d);
    let a = write(&d, "a.csv", "keep.example.test,300,192.0.2.1,\ngone.example.test,300,192.0.2.3,\n");
    let b = write(&d, "b.csv", "keep.example.test,300,192.0.2.1,\nadded.example.test,60,192.0.2.4,\n");
    let (v1, v4) = (d.join("v1"), d.join("v4"));
    ok(&snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&v1)]));
    // Lower than prev + 1: no effect.
    let v2 = d.join("v2");
    ok(&snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1), "--min-version", "1"]));
    assert!(v2.join("snapshot-2.bfs").exists());
    ok(&snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&v4), "--prev", s(&v1), "--min-version", "4"]));
    assert!(v4.join("snapshot-4.bfs").exists());
    assert!(!v4.join("snapshot-2.bfs").exists());
    let s1 = verify_snapshot(&std::fs::read(v1.join("snapshot-1.bfs")).unwrap(), &pk).unwrap();
    let s4 = verify_snapshot(&std::fs::read(v4.join("snapshot-4.bfs")).unwrap(), &pk).unwrap();
    assert_eq!(s4.version, 4);
    let delta = verify_delta(&std::fs::read(v4.join("delta-1-4.bfd")).unwrap(), &pk).unwrap();
    assert_eq!((delta.from, delta.to), (1, 4));
    let applied = apply_delta(&s1, &delta).unwrap();
    assert_eq!((applied.version, applied.entries.clone()), (4, s4.entries));
    let m: serde_json::Value = serde_json::from_slice(&std::fs::read(v4.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(m["snapshot_version"], 4);
    assert_eq!(m["deltas"][0]["from"], 1);
    assert_eq!(m["deltas"][0]["to"], 4);
    let o = snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&d.join("x")), "--min-version", "x"]);
    assert!(!o.status.success());
}

#[test]
fn manifest_lists_files_and_hashes() {
    let d = scratch("manifest");
    let (key, pk) = keygen(&d);
    let (v1, v2) = (d.join("v1"), d.join("v2"));
    let hdr = write(&d, "header.json", "{\"db_version\": 4, \"x\": 1}\n");
    let a = write(&d, "a.csv", "one.example.test,300,192.0.2.1,\n");
    let b = write(&d, "b.csv", "one.example.test,300,192.0.2.1,\ntwo.example.test,300,192.0.2.2,\n");
    let c = write(&d, "c.csv", "two.example.test,300,192.0.2.2,\n");
    ok(&snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&v1), "--pir-header", s(&hdr)]));
    let verify = |dir: &Path| {
        let mb = std::fs::read(dir.join("manifest.json")).unwrap();
        let sig: [u8; 64] = std::fs::read(dir.join("manifest.sig")).unwrap().try_into().unwrap();
        (verify_manifest(&mb, &sig, &pk).unwrap(), mb, sig)
    };
    let (m1, mb1, _) = verify(&v1);
    assert_eq!(m1.format, 1);
    assert_eq!((m1.snapshot_version, m1.snapshot_file.as_str()), (1, "snapshot-1.bfs"));
    assert_eq!(m1.snapshot_sha256, sha(&std::fs::read(v1.join("snapshot-1.bfs")).unwrap()));
    assert!(m1.deltas.is_empty());
    assert_eq!(m1.pir_header_sha256, sha(&std::fs::read(&hdr).unwrap()));
    assert!(m1.created_at > 1_700_000_000);
    // A flipped manifest byte fails the signature.
    let sig1: [u8; 64] = std::fs::read(v1.join("manifest.sig")).unwrap().try_into().unwrap();
    let mut bad = mb1.clone();
    bad[3] ^= 1;
    assert!(verify_manifest(&bad, &sig1, &pk).is_err());

    // v2 in the same dir as v1's files for the older delta rule: out == prev.
    ok(&snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&v1), "--prev", s(&v1), "--pir-header", s(&hdr)]));
    ok(&snapshot(&["--input", s(&c), "--key", s(&key), "--out", s(&v1), "--prev", s(&v1), "--pir-header", s(&hdr)]));
    let (m3, _, _) = verify(&v1);
    assert_eq!(m3.snapshot_version, 3);
    let spans: Vec<_> = m3.deltas.iter().map(|x| (x.from, x.to, x.file.clone())).collect();
    assert_eq!(spans, [(1, 2, "delta-1-2.bfd".into()), (2, 3, "delta-2-3.bfd".into())]);
    for dl in &m3.deltas {
        assert_eq!(dl.sha256, sha(&std::fs::read(v1.join(&dl.file)).unwrap()));
    }
    // Into a fresh out dir only deltas whose files exist there are listed.
    ok(&snapshot(&["--input", s(&c), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1)]));
    let (m4, _, _) = verify(&v2);
    assert_eq!(m4.snapshot_version, 4);
    assert_eq!(m4.deltas.len(), 1);
    assert_eq!((m4.deltas[0].from, m4.deltas[0].to), (3, 4));
    assert_eq!(m4.pir_header_sha256, "");
}

#[test]
fn witness_appends_never_removes() {
    let d = scratch("witness");
    let (key, _) = keygen(&d);
    let w = d.join("witness.json");
    let old = r#"[{"kind":"snapshot","version":99,"sha256":"aa"}]"#;
    std::fs::write(&w, old).unwrap();
    let hdr = write(&d, "header.json", "{\"db_version\": 7}");
    let a = write(&d, "a.csv", "one.example.test,300,192.0.2.1,\n");
    let b = write(&d, "b.csv", "two.example.test,300,192.0.2.2,\n");
    let (v1, v2) = (d.join("v1"), d.join("v2"));
    ok(&snapshot(&[
        "--input", s(&a), "--key", s(&key), "--out", s(&v1), "--pir-header", s(&hdr), "--witness", s(&w),
    ]));
    let l1 = witness_list(&w);
    assert_eq!(l1[0], WitnessEntry { kind: "snapshot".into(), version: 99, sha256: "aa".into() });
    let snap1 = sha(&std::fs::read(v1.join("snapshot-1.bfs")).unwrap());
    let hsha = sha(&std::fs::read(&hdr).unwrap());
    assert!(witness_contains(&l1, "snapshot", 1, &snap1));
    assert!(witness_contains(&l1, "pir-header", 7, &hsha));
    assert_eq!(l1.len(), 3);
    ok(&snapshot(&[
        "--input", s(&b), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1), "--pir-header", s(&hdr),
        "--witness", s(&w),
    ]));
    let l2 = witness_list(&w);
    assert_eq!(&l2[..l1.len()], &l1[..]);
    let delta = sha(&std::fs::read(v2.join("delta-1-2.bfd")).unwrap());
    let snap2 = sha(&std::fs::read(v2.join("snapshot-2.bfs")).unwrap());
    assert!(witness_contains(&l2, "delta", 2, &delta));
    assert!(witness_contains(&l2, "snapshot", 2, &snap2));
    assert_eq!(l2.len(), l1.len() + 2, "same header entry is not repeated");
    // Unparsable witness is an error and is left untouched.
    std::fs::write(&w, "not json").unwrap();
    let o = snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&d.join("v9")), "--witness", s(&w)]);
    assert!(!o.status.success());
    assert_eq!(std::fs::read(&w).unwrap(), b"not json");
}

fn pir_args<'a>(csv: &'a Path, out: &'a Path, pird: &'a Path, rows: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut a = vec!["--input", s(csv), "--rows", rows, "--cols", "64", "--out", s(out), "--pird", s(pird)];
    a.extend_from_slice(extra);
    a
}

#[test]
fn overflow_csv_has_full_rows() {
    let d = scratch("overflow");
    let pird = fake_pird(&d);
    // 40 names into 1 slot x 64 columns: many overflow.
    let mut text = String::new();
    for i in 0..120 {
        text.push_str(&format!("h{i}.example.test,{},192.0.2.{},2001:db8::{i:x}\n", 100 + i, i + 1));
    }
    let csv = write(&d, "many.csv", &text);
    let out = d.join("out");
    let o = cli(&pir_args(&csv, &out, &pird, "64", &["--hash-key", "07070707070707070707070707070707"]));
    ok(&o);
    let names: Vec<String> = serde_json::from_slice(&std::fs::read(out.join("overflow.json")).unwrap()).unwrap();
    assert!(!names.is_empty());
    let csv_text = std::fs::read_to_string(out.join("overflow.csv")).unwrap();
    let (rows, bad) = blindfold_builder::parse_csv(&csv_text);
    assert_eq!(bad, 0);
    let got: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(got, names.iter().map(String::as_str).collect::<Vec<_>>());
    let (all, _) = blindfold_builder::parse_csv(&text);
    for r in &rows {
        let orig = all.iter().find(|x| x.name == r.name).unwrap();
        assert_eq!(orig, r, "full row preserved");
    }
    // The overflow csv feeds straight into a snapshot.
    let (key, pk) = keygen(&d);
    let sout = d.join("snap");
    ok(&snapshot(&["--input", s(&out.join("overflow.csv")), "--key", s(&key), "--out", s(&sout)]));
    let snap = verify_snapshot(&std::fs::read(sout.join("snapshot-1.bfs")).unwrap(), &pk).unwrap();
    assert_eq!(snap.entries.len(), names.len());
}

#[test]
fn fixed_hash_key_gives_identical_db() {
    let d = scratch("hashkey");
    let pird = fake_pird(&d);
    let csv = fixture("names-small.csv");
    let (o1, o2, o3) = (d.join("o1"), d.join("o2"), d.join("o3"));
    let hk = "000102030405060708090a0b0c0d0e0f";
    ok(&cli(&pir_args(&csv, &o1, &pird, "256", &["--hash-key", hk])));
    ok(&cli(&pir_args(&csv, &o2, &pird, "256", &["--hash-key", hk])));
    ok(&cli(&pir_args(&csv, &o3, &pird, "256", &[])));
    assert_eq!(std::fs::read(o1.join("db.bin")).unwrap(), std::fs::read(o2.join("db.bin")).unwrap());
    assert_ne!(std::fs::read(o1.join("db.bin")).unwrap(), std::fs::read(o3.join("db.bin")).unwrap());
    let h: Header = serde_json::from_slice(&std::fs::read(o1.join("header.json")).unwrap()).unwrap();
    assert_eq!(h.hash_key_hex, hk);
    // Bad keys are rejected, and conflict with --reuse-header.
    assert!(!cli(&pir_args(&csv, &d.join("o4"), &pird, "256", &["--hash-key", "abcd"])).status.success());
    let rh = o1.join("header.json");
    assert!(!cli(&pir_args(&csv, &d.join("o5"), &pird, "256", &["--hash-key", hk, "--reuse-header", s(&rh)]))
        .status
        .success());
}

#[test]
fn explicit_pir_subcommand_matches_legacy_form() {
    let d = scratch("pirsub");
    let pird = fake_pird(&d);
    let csv = fixture("names-small.csv");
    let hk = "000102030405060708090a0b0c0d0e0f";
    let o1 = d.join("o1");
    let mut a = vec!["pir"];
    a.extend(pir_args(&csv, &o1, &pird, "256", &["--hash-key", hk]));
    ok(&cli(&a));
    assert!(o1.join("db.bin").exists());
}

#[test]
fn stderr_never_contains_names() {
    let d = scratch("privacy");
    let pird = fake_pird(&d);
    let (key, _) = keygen(&d);
    let hdr = write(&d, "header.json", "{\"db_version\": 1}");
    let l1 = fixture("lager1-small.csv");
    let small = fixture("names-small.csv");
    let mut names = std::collections::BTreeSet::new();
    for f in [&l1, &small] {
        for line in std::fs::read_to_string(f).unwrap().lines() {
            if !line.starts_with('#') && !line.is_empty() {
                names.insert(line.split(',').next().unwrap().to_string());
            }
        }
    }
    let bad = write(&d, "bad.csv", "secret-broken.example.test,notattl,192.0.2.1,\n");
    let out = d.join("snap");
    let outs = [
        snapshot(&["--input", s(&l1), "--input", s(&bad), "--key", s(&key), "--out", s(&out), "--pir-header", s(&hdr)]),
        snapshot(&["--input", s(&l1), "--key", s(&key), "--out", s(&out), "--prev", s(&out)]),
        snapshot(&["--input", s(&d.join("missing-secret.csv")), "--key", s(&key), "--out", s(&d.join("x"))]),
        cli(&pir_args(&small, &d.join("pir"), &pird, "64", &[])),
    ];
    for o in outs {
        let text = format!("{}{}", String::from_utf8_lossy(&o.stderr), String::from_utf8_lossy(&o.stdout));
        for n in &names {
            assert!(!text.contains(n.as_str()), "output leaked a name: {text}");
        }
        assert!(!text.contains("secret-broken"));
    }
}

#[test]
fn missing_pir_header_warns_in_swedish_and_header_silences_it() {
    let d = scratch("warn");
    let (key, _) = keygen(&d);
    let a = write(&d, "a.csv", "one.example.test,300,192.0.2.1,\n");
    let o = snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&d.join("o1"))]);
    ok(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("varning: inget PIR-huvud angivet, manifestet fäster inget huvud"), "{err}");
    assert!(!err.contains("one.example.test"));
    let hdr = write(&d, "header.json", "{\"db_version\": 1}");
    let o = snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&d.join("o2")), "--pir-header", s(&hdr)]);
    ok(&o);
    assert!(!String::from_utf8_lossy(&o.stderr).contains("varning"));
}

#[test]
fn concurrent_witness_appends_both_survive() {
    let d = scratch("concurrent");
    let (key, _) = keygen(&d);
    let w = d.join("witness.json");
    let a = write(&d, "a.csv", "one.example.test,300,192.0.2.1,\n");
    // Many processes at once, each with its own out dir and therefore its own snapshot hash.
    let n: u64 = 12;
    let kids: Vec<_> = (0..n)
        .map(|i| {
            let csv = write(&d, &format!("c{i}.csv"), &format!("n{i}.example.test,300,192.0.2.{},\n", i + 1));
            Command::new(env!("CARGO_BIN_EXE_blindfold-builder"))
                .args(["snapshot", "--input", s(&a), "--input", s(&csv), "--key", s(&key), "--out"])
                .arg(d.join(format!("o{i}")))
                .args(["--witness", s(&w)])
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut k in kids {
        assert!(k.wait().unwrap().success());
    }
    // Same through the library API with threads.
    let w2 = d.join("witness2.json");
    let handles: Vec<_> = (0..n)
        .map(|i| {
            let w2 = w2.clone();
            std::thread::spawn(move || {
                blindfold_builder::snapshot::append_witness(
                    &w2,
                    vec![WitnessEntry { kind: "snapshot".into(), version: i, sha256: format!("{i:02x}") }],
                )
                .unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let list = witness_list(&w2);
    assert_eq!(list.len(), n as usize, "lost update");
    for i in 0..n {
        assert!(list.iter().any(|e| e.version == i));
    }
    assert_eq!(witness_list(&w).len(), n as usize);
}

#[test]
fn refuses_populated_out_dir_without_prev() {
    let d = scratch("noprev");
    let (key, _pk) = keygen(&d);
    let out = d.join("pub");
    ok(&snapshot(&["--input", s(&fixture("lager1-small.csv")), "--key", s(&key), "--out", s(&out)]));
    let before = std::fs::read(out.join("snapshot-1.bfs")).unwrap();
    let o = snapshot(&["--input", s(&fixture("lager1-small.csv")), "--key", s(&key), "--out", s(&out)]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("--prev"), "{err}");
    assert!(err.contains("manifest.json"), "{err}");
    // Nothing was overwritten.
    assert_eq!(std::fs::read(out.join("snapshot-1.bfs")).unwrap(), before);
}

#[test]
fn refuses_rebuilding_a_version_that_out_dir_already_has() {
    let d = scratch("samever");
    let (key, _pk) = keygen(&d);
    let a = write(&d, "a.csv", "example.se,300,192.0.2.1,\n");
    let b = write(&d, "b.csv", "example.se,300,192.0.2.2,\n");
    let c = write(&d, "c.csv", "example.se,300,192.0.2.3,\n");
    let (v1, v2) = (d.join("v1"), d.join("v2"));
    ok(&snapshot(&["--input", s(&a), "--key", s(&key), "--out", s(&v1)]));
    ok(&snapshot(&["--input", s(&b), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1)]));
    let before = std::fs::read(v2.join("snapshot-2.bfs")).unwrap();
    // Same --prev again: version 2 would be rebuilt with other content.
    let o = snapshot(&["--input", s(&c), "--key", s(&key), "--out", s(&v2), "--prev", s(&v1)]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("version 2"), "{err}");
    assert_eq!(std::fs::read(v2.join("snapshot-2.bfs")).unwrap(), before);
    // Building on v2 itself (higher version) is still allowed.
    ok(&snapshot(&["--input", s(&c), "--key", s(&key), "--out", s(&v2), "--prev", s(&v2)]));
}
