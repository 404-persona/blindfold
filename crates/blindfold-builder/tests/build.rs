use blindfold_builder::*;
use blindfold_proto::{column_of, normalize, tag_of, Header, Record};
use std::path::{Path, PathBuf};
use std::process::Command;

const KEY: [u8; 16] = [7; 16];

fn input(name: &str, last: u8) -> InputName {
    InputName { name: name.into(), ttl: 300, a: vec![[192, 0, 2, last]], aaaa: vec![], signed: false }
}

/// Decode all records of column `c`.
fn column_records(db: &[u8], rows: u64, cols: u64, c: u64) -> Vec<Record> {
    let col: Vec<u8> = (0..rows).map(|r| db[(r * cols + c) as usize]).collect();
    blindfold_proto::slots_in_column(&col).iter().filter_map(Record::decode).collect()
}

fn find(db: &[u8], rows: u64, cols: u64, name: &str) -> Option<Record> {
    let n = normalize(name).unwrap();
    let tag = tag_of(&KEY, &n);
    column_records(db, rows, cols, column_of(&KEY, &n, cols)).into_iter().find(|r| r.tag == tag)
}

/// Names that all hash to the same column for KEY, cols = 64.
fn same_column_names(count: usize) -> Vec<String> {
    let target = column_of(&KEY, "n0.example.test", 64);
    let mut v = Vec::new();
    let mut i = 0;
    while v.len() < count {
        let n = format!("n{i}.example.test");
        if column_of(&KEY, &n, 64) == target {
            v.push(n);
        }
        i += 1;
    }
    v
}

#[test]
fn places_record_in_its_column() {
    let names = vec![input("Www.Example.SE.", 1), input("example.com", 2)];
    let out = build(&names, 128, 64, KEY);
    assert_eq!(out.db.len(), 128 * 64);
    assert!(out.overflow.is_empty());
    let r = find(&out.db, 128, 64, "www.example.se").expect("found");
    assert_eq!(r.a, vec![[192, 0, 2, 1]]);
    assert_eq!(find(&out.db, 128, 64, "example.com").unwrap().a, vec![[192, 0, 2, 2]]);
    assert!(find(&out.db, 128, 64, "absent.example.se").is_none());
}

#[test]
fn overflow_when_column_full() {
    let n = same_column_names(3);
    let names: Vec<_> = n.iter().enumerate().map(|(i, s)| input(s, i as u8)).collect();
    let out = build(&names, 128, 64, KEY);
    assert_eq!(out.overflow.len(), 1);
    let found = n.iter().filter(|s| find(&out.db, 128, 64, s).is_some()).count();
    assert_eq!(found, 2);
    // Sorted order: the last name sorted overflows.
    let mut sorted = n.clone();
    sorted.sort();
    assert_eq!(out.overflow, vec![sorted[2].clone()]);
    assert!(find(&out.db, 128, 64, &sorted[0]).is_some());
    assert!(find(&out.db, 128, 64, &sorted[1]).is_some());
}

#[test]
fn slot_k_occupies_rows_64k() {
    let n = same_column_names(2);
    let names: Vec<_> = n.iter().map(|s| input(s, 9)).collect();
    let out = build(&names, 128, 64, KEY);
    let mut sorted = n;
    sorted.sort();
    let c = column_of(&KEY, &sorted[1], 64) as usize;
    let slot1: Vec<u8> = (64..128).map(|r| out.db[r * 64 + c]).collect();
    assert_eq!(&slot1[0..8], &tag_of(&KEY, &sorted[1]));
}

#[test]
fn colliding_names_are_input_order_independent() {
    // Three names in one column with only two slots: which one overflows
    // depends on placement order, so this fails if the sort is removed.
    let n = same_column_names(3);
    let base: Vec<_> = n.iter().enumerate().map(|(i, s)| input(s, i as u8 + 1)).collect();
    let mut sorted = base.clone();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let expected = build(&sorted, 128, 64, KEY);
    assert_eq!(expected.overflow, vec![sorted[2].name.clone()]);
    let perms: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    for p in perms {
        let v: Vec<_> = p.iter().map(|&i| sorted[i].clone()).collect();
        let out = build(&v, 128, 64, KEY);
        assert_eq!(out.db, expected.db, "db differs for permutation {p:?}");
        assert_eq!(out.overflow, expected.overflow, "overflow differs for permutation {p:?}");
    }
}

#[test]
fn deterministic_output() {
    let a = vec![input("b.example.se", 1), input("a.example.se", 2), input("c.example.se", 3)];
    let b = vec![a[2].clone(), a[0].clone(), a[1].clone()];
    assert_eq!(build(&a, 128, 64, KEY).db, build(&b, 128, 64, KEY).db);
}

#[test]
fn duplicates_and_invalid_are_counted_not_placed() {
    let names = vec![
        input("dup.example.se", 1),
        input("DUP.example.se.", 2),
        input("bäd.example.se", 3),
        InputName { name: "many.example.se".into(), ttl: 1, a: vec![[1, 1, 1, 1]; 3], aaaa: vec![], signed: false },
    ];
    let out = build(&names, 128, 64, KEY);
    assert_eq!(out.duplicates, 1);
    assert_eq!(out.skipped, 2);
    assert!(find(&out.db, 128, 64, "many.example.se").is_none());
    // First in sorted order wins; both normalize equal, stable sort keeps input order.
    assert_eq!(find(&out.db, 128, 64, "dup.example.se").unwrap().a, vec![[192, 0, 2, 1]]);
}

#[test]
fn fixture_fits_without_overflow() {
    let text = std::fs::read_to_string(repo_root().join("fixtures/names-small.csv")).unwrap();
    let (names, bad) = parse_csv(&text);
    assert_eq!(bad, 0);
    assert!(names.len() >= 20);
    assert!(names.iter().any(|n| n.a.len() == 2 && n.aaaa.len() == 2));
    assert!(names.iter().any(|n| n.a.is_empty() && !n.aaaa.is_empty()));
    let out = build(&names, 128, 64, KEY);
    assert!(out.overflow.is_empty());
    assert_eq!(out.duplicates + out.skipped, 0);
}

#[test]
fn rfc3339_known_values() {
    assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339_from_unix(1_709_210_096), "2024-02-29T12:34:56Z");
}

// ---- CLI ----

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bf-builder-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Fake pird: writes a fixed gen-header JSON to the --out path.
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
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_blindfold-builder")).args(args).output().unwrap()
}

fn run_cli(pird: &Path, out: &Path, extra: &[&str], rows: &str, cols: &str) -> std::process::Output {
    let csv = repo_root().join("fixtures/names-small.csv");
    let mut args = vec![
        "--input", csv.to_str().unwrap(), "--rows", rows, "--cols", cols,
        "--out", out.to_str().unwrap(), "--pird", pird.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    cli(&args)
}

fn read_header(out: &Path) -> Header {
    serde_json::from_slice(&std::fs::read(out.join("header.json")).unwrap()).unwrap()
}

#[test]
fn cli_writes_three_files() {
    let d = scratch("three");
    let out = d.join("out");
    let r = run_cli(&fake_pird(&d), &out, &[], "256", "64");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let db = std::fs::read(out.join("db.bin")).unwrap();
    assert_eq!(db.len(), 256 * 64);
    let h = read_header(&out);
    assert_eq!((h.format, h.db_version, h.rows, h.cols, h.slot_bytes), (1, 1, 256, 64, 64));
    assert_eq!((h.method.as_str(), h.region.as_str()), ("hintless-v1", "eu"));
    assert_eq!(h.public_params_b64, "UFVCTElD");
    assert_eq!((h.request_len, h.response_len), (11, 22));
    assert_eq!(h.hash_key_hex.len(), 32);
    assert_eq!(h.db_sha256, sha256_hex(&db));
    assert!(h.built_at.ends_with('Z') && h.built_at.len() == 20);
    let of: Vec<String> = serde_json::from_slice(&std::fs::read(out.join("overflow.json")).unwrap()).unwrap();
    assert!(of.is_empty());
    // Records are findable with the header's key.
    let key = parse_key_hex(&h.hash_key_hex).unwrap();
    let n = normalize("www.example.se").unwrap();
    let c = column_of(&key, &n, 64);
    let col: Vec<u8> = (0..256u64).map(|r| db[(r * 64 + c) as usize]).collect();
    let tag = tag_of(&key, &n);
    assert!(blindfold_proto::slots_in_column(&col).iter().filter_map(Record::decode).any(|r| r.tag == tag));
    assert!(!out.join(".db.bin.tmp").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn reuse_header_keeps_params_and_key_and_bumps_version() {
    let d = scratch("reuse");
    let pird = fake_pird(&d);
    let o1 = d.join("v1");
    assert!(run_cli(&pird, &o1, &[], "128", "64").status.success());
    let h1 = read_header(&o1);
    let o2 = d.join("v2");
    // A nonexistent pird proves gen-header is not run on reuse.
    let r = run_cli(Path::new("/nonexistent/pird"), &o2, &["--reuse-header", o1.join("header.json").to_str().unwrap()], "128", "64");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let h2 = read_header(&o2);
    assert_eq!(h2.db_version, h1.db_version + 1);
    assert_eq!(h2.hash_key_hex, h1.hash_key_hex);
    assert_eq!(h2.public_params_b64, h1.public_params_b64);
    assert_eq!((h2.request_len, h2.response_len), (h1.request_len, h1.response_len));
    assert_eq!(std::fs::read(o1.join("db.bin")).unwrap(), std::fs::read(o2.join("db.bin")).unwrap());
    let _ = std::fs::remove_dir_all(&d);
}

/// `--min-db-version` skips `db_version` numbers that a witness repository
/// already lists, also for a new header (which otherwise starts at 1).
#[test]
fn min_db_version_skips_numbers() {
    let d = scratch("mindb");
    let pird = fake_pird(&d);
    let o1 = d.join("v1");
    assert!(run_cli(&pird, &o1, &["--min-db-version", "5"], "128", "64").status.success());
    assert_eq!(read_header(&o1).db_version, 5);
    let o2 = d.join("v2");
    let r = run_cli(&pird, &o2, &["--reuse-header", o1.join("header.json").to_str().unwrap(), "--min-db-version", "9"], "128", "64");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(read_header(&o2).db_version, 9);
    let o3 = d.join("v3");
    let r = run_cli(&pird, &o3, &["--reuse-header", o2.join("header.json").to_str().unwrap(), "--min-db-version", "2"], "128", "64");
    assert!(r.status.success());
    assert_eq!(read_header(&o3).db_version, 10, "a lower minimum changes nothing");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn reuse_header_refuses_shape_mismatch() {
    let d = scratch("mismatch");
    let pird = fake_pird(&d);
    let o1 = d.join("v1");
    assert!(run_cli(&pird, &o1, &[], "128", "64").status.success());
    let o2 = d.join("v2");
    let r = run_cli(&pird, &o2, &["--reuse-header", o1.join("header.json").to_str().unwrap()], "192", "64");
    assert!(!r.status.success());
    assert!(!o2.join("db.bin").exists());
    let r = run_cli(&pird, &o2, &["--reuse-header", o1.join("header.json").to_str().unwrap()], "128", "32");
    assert!(!r.status.success());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn stderr_and_stdout_never_contain_names() {
    let d = scratch("privacy");
    let pird = fake_pird(&d);
    // Include a duplicate, an invalid name and an overflow-prone shape.
    let csv = d.join("p.csv");
    let mut text = std::fs::read_to_string(repo_root().join("fixtures/names-small.csv")).unwrap();
    text.push_str("EXAMPLE.se.,60,192.0.2.1,\nbad-ü.example.se,60,192.0.2.1,\nmany.example.se,60,1.1.1.1;1.1.1.2;1.1.1.3,\n");
    std::fs::write(&csv, &text).unwrap();
    let out = d.join("out");
    let r = cli(&["--input", csv.to_str().unwrap(), "--rows", "64", "--cols", "1",
        "--out", out.to_str().unwrap(), "--pird", pird.to_str().unwrap()]);
    assert!(r.status.success());
    let all = format!("{}{}", String::from_utf8_lossy(&r.stderr), String::from_utf8_lossy(&r.stdout));
    assert!(all.contains("duplicates dropped 1"), "{all}");
    assert!(all.contains("overflow"), "{all}");
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let name = l.split(',').next().unwrap().to_lowercase();
        let base = name.trim_end_matches('.');
        assert!(!all.to_lowercase().contains(base), "name leaked: {base}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn real_pird_gen_header_if_built() {
    let pird = repo_root().join("native/bazel-bin/pird/pird");
    if !pird.exists() {
        eprintln!("pird not built; skipping");
        return;
    }
    let d = scratch("real");
    let out = d.join("out");
    let r = run_cli(&pird, &out, &[], "128", "64");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let h = read_header(&out);
    assert!(!h.public_params_b64.is_empty() && h.request_len > 0 && h.response_len > 0);
    let _ = std::fs::remove_dir_all(&d);
}

// ---- synthetic names ----

#[test]
fn synthetic_names_are_deterministic_and_documentation_addresses() {
    let a = synthetic_names(300);
    assert_eq!(a, synthetic_names(300));
    assert_eq!(a.len(), 300);
    assert_eq!(a[0].name, "s0.synthetic.test");
    assert_eq!(a[299].name, "s299.synthetic.test");
    for n in &a {
        assert!(n.a.iter().all(|x| x[..3] == [192, 0, 2]));
        assert!(n.aaaa.iter().all(|x| x[..4] == [0x20, 0x01, 0x0d, 0xb8]));
        assert!(n.name.len() < 253);
    }
    let unique: std::collections::HashSet<_> = a.iter().map(|n| n.name.clone()).collect();
    assert_eq!(unique.len(), 300);
}

#[test]
fn synthetic_places_all_when_it_fits() {
    let names = synthetic_names(20);
    let out = build(&names, 128, 1024, KEY);
    assert!(out.overflow.is_empty());
    for n in &names {
        assert!(find(&out.db, 128, 1024, &n.name).is_some());
    }
}

#[test]
fn synthetic_reports_overflow_when_over_capacity() {
    // 128x64 holds 2 slots x 64 columns = 128 names at most.
    let names = synthetic_names(400);
    let out = build(&names, 128, 64, KEY);
    assert!(out.overflow.len() >= 400 - 128);
    let placed = names.iter().filter(|n| find(&out.db, 128, 64, &n.name).is_some()).count();
    assert_eq!(placed + out.overflow.len(), 400);
}

#[test]
fn cli_synthetic_flag_reports_counts() {
    let d = scratch("synth");
    let out = d.join("out");
    let r = cli(&["--synthetic", "400", "--rows", "128", "--cols", "64",
        "--out", out.to_str().unwrap(), "--pird", fake_pird(&d).to_str().unwrap()]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("overflow"), "{err}");
    let of: Vec<String> = serde_json::from_slice(&std::fs::read(out.join("overflow.json")).unwrap()).unwrap();
    assert!(of.len() >= 272);
    assert!(err.contains(&format!("placed {}", 400 - of.len())), "{err}");
    // --input and --synthetic together are refused.
    let csv = repo_root().join("fixtures/names-small.csv");
    let r = cli(&["--synthetic", "5", "--input", csv.to_str().unwrap(), "--rows", "128", "--cols", "64",
        "--out", out.to_str().unwrap(), "--pird", fake_pird(&d).to_str().unwrap()]);
    assert!(!r.status.success());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn csv_fifth_column_marks_signed_rows() {
    let text = "a.example,300,192.0.2.1,,s\n\
                b.example,300,192.0.2.2,,u\n\
                c.example,300,192.0.2.3,,\n\
                d.example,300,192.0.2.4,\n\
                e.example,300,192.0.2.5,,x\n\
                f.example,300,192.0.2.6,,s,extra\n";
    let (names, bad) = parse_csv(text);
    assert_eq!(bad, 2, "unknown flag and a sixth column are malformed");
    let flags: Vec<(&str, bool)> = names.iter().map(|n| (n.name.as_str(), n.signed)).collect();
    assert_eq!(flags, [("a.example", true), ("b.example", false), ("c.example", false), ("d.example", false)]);
    // The PIR record carries the flag.
    let out = build(&names, 256, 4, KEY);
    assert!(!find(&out.db, 256, 4, "a.example").unwrap().unsigned);
    assert!(find(&out.db, 256, 4, "b.example").unwrap().unsigned);
    assert!(find(&out.db, 256, 4, "d.example").unwrap().unsigned);
    // Round trip through the overflow CSV writer.
    assert_eq!(parse_csv(&rows_to_csv(&names)).0, names);
}

// ---- Layer 1 left out, the fill limit, the extra names ----

#[test]
fn select_excludes_dedups_and_cuts_in_input_order() {
    let names = vec![
        input("a.example", 1),
        input("L1.example", 2),
        input("A.example.", 3),
        input("b.example", 4),
        input("c.example", 5),
        input("b.example", 6),
        input("bad..example", 7),
        input("c.example", 8),
    ];
    let excl: std::collections::HashSet<String> = ["l1.example".to_string()].into();
    let (kept, excluded, dups, cut, skipped) = select(names.clone(), &excl, Some(2));
    let k: Vec<(&str, u8)> = kept.iter().map(|n| (n.name.as_str(), n.a[0][3])).collect();
    // The first row of a name wins; c.example comes after the limit.
    assert_eq!(k, [("a.example", 1), ("b.example", 4)]);
    assert_eq!((excluded, dups, cut, skipped), (1, 3, 1, 1));
    let (kept, _, _, cut, _) = select(names, &excl, None);
    assert_eq!((kept.len(), cut), (3, 0));
    assert_eq!(fill_limit(1_310_720, 78.0), 1_022_361);
    assert_eq!(fill_limit(256, 100.0), 256);
}

#[test]
fn cli_exclude_leaves_layer1_out_of_the_database() {
    let d = scratch("exclude");
    let pird = fake_pird(&d);
    let l1 = d.join("lager1.csv");
    std::fs::write(&l1, "www.example.se,300,192.0.2.1,,u\nnot-in-input.example,300,192.0.2.9,,u\n").unwrap();
    let out = d.join("out");
    let r = run_cli(&pird, &out, &["--exclude", l1.to_str().unwrap(), "--hash-key", "07070707070707070707070707070707"], "256", "64");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("excluded 1,"), "{err}");
    let db = std::fs::read(out.join("db.bin")).unwrap();
    assert!(find(&db, 256, 64, "www.example.se").is_none(), "layer 1 is not in PIR");
    // Without --exclude the name is there.
    let out2 = d.join("out2");
    assert!(run_cli(&pird, &out2, &["--hash-key", "07070707070707070707070707070707"], "256", "64").status.success());
    assert!(find(&std::fs::read(out2.join("db.bin")).unwrap(), 256, 64, "www.example.se").is_some());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cli_max_fill_cuts_the_tail_of_the_input() {
    let d = scratch("maxfill");
    let pird = fake_pird(&d);
    let csv = d.join("in.csv");
    let text: String = (0..300).map(|i| format!("n{i}.example,300,192.0.2.1,,u\n")).collect();
    std::fs::write(&csv, &text).unwrap();
    let out = d.join("out");
    // 128 x 64: 2 slots x 64 columns = 128 slots; 50 % is 64 names.
    let r = cli(&["--input", csv.to_str().unwrap(), "--rows", "128", "--cols", "64", "--out", out.to_str().unwrap(),
        "--pird", pird.to_str().unwrap(), "--hash-key", "07070707070707070707070707070707", "--max-fill", "50"]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("slots 128,"), "{err}");
    assert!(err.contains("cut by --max-fill 236"), "{err}");
    let db = std::fs::read(out.join("db.bin")).unwrap();
    let of: Vec<String> = serde_json::from_slice(&std::fs::read(out.join("overflow.json")).unwrap()).unwrap();
    let placed: Vec<usize> = (0..300).filter(|i| find(&db, 128, 64, &format!("n{i}.example")).is_some()).collect();
    // Only the first 64 rows were offered; each is placed or in the overflow.
    assert!(placed.iter().all(|i| *i < 64), "{placed:?}");
    assert_eq!(placed.len() + of.len(), 64);
    for bad in ["0", "101", "-5", "nan"] {
        let r = cli(&["--input", csv.to_str().unwrap(), "--rows", "128", "--cols", "64", "--out", out.to_str().unwrap(),
            "--pird", pird.to_str().unwrap(), "--max-fill", bad]);
        assert!(!r.status.success(), "--max-fill {bad}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cli_extra_writes_a_ranked_list_without_names_on_stderr() {
    let d = scratch("extra");
    let w = |n: &str, t: &str| {
        let p = d.join(n);
        std::fs::write(&p, t).unwrap();
        p
    };
    let tranco = w("tranco.csv", "1,example.com\r\n2,example.org\r\n");
    let umbrella = w("umbrella.csv", "1,cdn.example.net\r\n2,www.example.com\r\n3,1.0.0.10.in-addr.arpa\r\n4,api.example.org\r\n");
    let crux = w("crux.csv", "origin,rank\nhttps://shop.example.se,1000\nhttps://api.example.org:8443,1000\n");
    let out = d.join("extra.csv");
    let s = |p: &Path| p.to_str().unwrap().to_string();
    let r = cli(&["extra", "--tranco", &s(&tranco), "--tranco-to", "2", "--umbrella", &s(&umbrella), "--crux", &s(&crux),
        "--out", &s(&out)]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "1,cdn.example.net\n2,api.example.org\n3,shop.example.se\n");
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("  skrivna: 3\n") && err.contains("  täcks av Tranco: 1\n"), "{err}");
    for n in ["cdn.", "shop.", "api.", "example.com"] {
        assert!(!err.contains(n), "name leaked: {n}");
    }
    // --max, and one source alone.
    let r = cli(&["extra", "--tranco", &s(&tranco), "--tranco-to", "2", "--crux", &s(&crux), "--max", "1", "--out", &s(&out)]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 1);
    // No source at all is refused, and the old file stays.
    let r = cli(&["extra", "--tranco", &s(&tranco), "--tranco-to", "2", "--out", &s(&out)]);
    assert!(!r.status.success());
    assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 1);
    let _ = std::fs::remove_dir_all(&d);
}
