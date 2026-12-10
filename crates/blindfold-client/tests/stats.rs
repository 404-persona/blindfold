//! Statistics per layer without names: what `stats.json` (lasting disk)
//! and the runtime files (`stats.key`, the sketch) hold, the unique-name
//! estimate, and what survives a restart of the daemon and of the computer.

use blindfold_client::stats::{is_ram_fs, Stats, StatsView, KEY_FILE, SKETCH_FILE, STATS_FILE};
use blindfold_client::{Answer, Layer, Rcode};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A scratch directory with `state` (lasting disk) and `run` (runtime) in it.
fn dir(tag: &str) -> (Dir, PathBuf, PathBuf) {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-stats-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (state, run) = (d.join("state"), d.join("run"));
    (Dir(d), state, run)
}

fn answer(layer: Option<Layer>, from_cache: bool) -> Answer {
    Answer {
        records: Vec::new(),
        rcode: Rcode::NoError,
        layer,
        dnssec: None,
        os_ttl: 30,
        protected: layer != Some(Layer::Layer3),
        from_cache,
    }
}

fn count(v: &StatsView, key: &str) -> (u64, u64, u64) {
    let c = &v.per_layer[key];
    (c.lookups, c.unique_estimate, c.via_cache)
}

fn read_all(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

fn files(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// The notes of `open` but the one that the runtime directory is not on
/// tmpfs (the tests' scratch directory is lasting disk).
fn notes(s: &Stats) -> Vec<String> {
    s.take_notes().into_iter().filter(|n| !n.contains("tmpfs")).collect()
}

fn fixed_key(run: &Path, byte: u8) {
    std::fs::create_dir_all(run).unwrap();
    std::fs::write(run.join(KEY_FILE), [byte; 32]).unwrap();
    std::fs::set_permissions(run.join(KEY_FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn stats_file_contains_no_names() {
    let (_d, state, run) = dir("nonames");
    let stats = Stats::open(&state, &run).unwrap();
    let names: Vec<String> = (0..1000).map(|i| format!("namn-{i}.example")).collect();
    for (i, n) in names.iter().enumerate() {
        let layer = [Layer::Layer1, Layer::Layer2, Layer::Layer3][i % 3];
        stats.record(n, &answer(Some(layer), i % 7 == 0));
    }
    stats.record_fallback("namn-fallback.example");
    stats.record_error(Some("namn-fel.example"));
    stats.flush().unwrap();

    let mut hashes: Vec<String> = Vec::new();
    for n in names.iter().map(String::as_str).chain(["namn-fallback.example", "namn-fel.example"]) {
        for form in [n.to_string(), format!("{n}.")] {
            hashes.push(hex::encode(Sha256::digest(form.as_bytes())));
        }
    }
    // No temporary file is left either.
    assert_eq!(files(&state), vec![STATS_FILE.to_string()]);
    assert_eq!(files(&run), vec![SKETCH_FILE.to_string(), KEY_FILE.to_string()]);
    for f in [state.join(STATS_FILE), run.join(KEY_FILE), run.join(SKETCH_FILE)] {
        let bytes = read_all(&f);
        assert!(!contains(&bytes, b"namn-"), "{f:?} holds a name");
        assert!(!contains(&bytes, b"example"), "{f:?} holds a name");
        for h in &hashes {
            assert!(!contains(&bytes, h.as_bytes()), "{f:?} holds the hash of a name");
            assert!(!contains(&bytes, &hex::decode(h).unwrap()[..8]), "{f:?} holds part of the hash of a name");
        }
    }
}

#[test]
fn lasting_file_has_no_registers_or_key_and_runtime_files_are_private() {
    let (_d, state, run) = dir("split");
    let stats = Stats::open(&state, &run).unwrap();
    for i in 0..500 {
        stats.record(&format!("s{i}.se"), &answer(Some(Layer::Layer2), false));
    }
    stats.flush().unwrap();
    assert_eq!(mode(&run.join(KEY_FILE)), 0o600);
    assert_eq!(mode(&run.join(SKETCH_FILE)), 0o600);
    assert_eq!(read_all(&run.join(KEY_FILE)).len(), 32);

    let json = read_all(&state.join(STATS_FILE));
    let key = read_all(&run.join(KEY_FILE));
    assert!(!contains(&json, hex::encode(&key).as_bytes()));
    assert!(!contains(&json, b"registers"));
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["format"], 2);
    // Only numbers and flags: no string anywhere (registers would be one).
    fn no_strings(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(_) => false,
            serde_json::Value::Array(a) => a.iter().all(no_strings),
            serde_json::Value::Object(o) => o.values().all(no_strings),
            _ => true,
        }
    }
    assert!(no_strings(&v), "{v}");
    assert!(json.len() < 2000, "{} bytes", json.len());
    let lager2 = &v["per_layer"]["lager2"];
    assert_eq!(lager2["lookups"], 500);
    assert!(lager2["unique_estimate"].as_u64().unwrap().abs_diff(500) <= 25);
}

#[test]
fn unique_estimate_within_5_percent() {
    let (_d, state, run) = dir("unique");
    // A fixed key: the estimate is then the same on every run.
    fixed_key(&run, 7);
    let stats = Stats::open(&state, &run).unwrap();
    for i in 0..10_000 {
        let n = format!("unik-{i}.se");
        stats.record(&n, &answer(Some(Layer::Layer2), false));
        // The same name again (other case, trailing dot) is no new name.
        if i % 4 == 0 {
            stats.record(&format!("UNIK-{i}.SE."), &answer(Some(Layer::Layer2), false));
        }
    }
    let v = stats.snapshot();
    let (lookups, unique, _) = count(&v, "lager2");
    assert_eq!(lookups, 12_500);
    let err = (unique as f64 - 10_000.0).abs() / 10_000.0;
    assert!(err <= 0.05, "estimate {unique} for 10000 names");
    assert!((v.unique_total as f64 - 10_000.0).abs() / 10_000.0 <= 0.05, "total {}", v.unique_total);

    // Few names are counted (close to) exactly.
    let (_d2, state2, run2) = dir("few");
    // A fixed key here too: with a random one, two of 20 names share a
    // register about 5 % of the time.
    fixed_key(&run2, 7);
    let few = Stats::open(&state2, &run2).unwrap();
    for i in 0..20 {
        few.record(&format!("f{i}.se"), &answer(Some(Layer::Layer1), false));
    }
    assert_eq!(count(&few.snapshot(), "lager1").1, 20);
}

#[test]
fn layers_cache_local_https_fallback_errors_and_protection() {
    let (_d, state, run) = dir("layers");
    fixed_key(&run, 9);
    let stats = Stats::open(&state, &run).unwrap();
    stats.record("a.se", &answer(Some(Layer::Layer1), false));
    stats.record("a.se", &answer(Some(Layer::Layer1), true));
    stats.record("b.se", &answer(Some(Layer::Layer2), false));
    stats.record("c.se", &answer(Some(Layer::Layer3), false));
    stats.record("c.se", &answer(Some(Layer::Layer3), true));
    stats.record("localhost", &answer(None, false));
    stats.record("d.se", &answer(None, false));
    stats.record_local(None);
    stats.record_https_local();
    stats.record_https_local();
    stats.record_fallback("e.se");
    stats.record_error(Some("f.se"));
    stats.record_error(None);
    stats.record_unprotected_error("g.se");
    stats.set_fallback_enabled(true);
    let v = stats.snapshot();
    assert_eq!(count(&v, "lager1"), (2, 1, 1));
    assert_eq!(count(&v, "lager2"), (1, 1, 0));
    assert_eq!(count(&v, "lager3"), (2, 1, 1));
    assert_eq!(count(&v, "cache"), (2, 0, 2));
    assert_eq!(count(&v, "lokalt"), (3, 2, 0));
    assert_eq!(count(&v, "https-lokalt"), (2, 0, 0));
    assert_eq!(count(&v, "vanlig-dns"), (1, 1, 0));
    assert_eq!(count(&v, "fel"), (3, 2, 0));
    assert_eq!(v.per_layer.len(), 8);
    // Neither the cache (counted under its layer) nor HTTPS and SVCB.
    assert_eq!(v.lookups_total(), 12);
    // Layers 1 and 2 (2 + 1) and the local answers (3); unprotected: layer 3,
    // the fallback and the layer 3 error after a query went out.
    assert_eq!((v.protected, v.unprotected), (6, 4));
    // a b c localhost d e f g.
    assert_eq!(v.unique_total, 8);
    assert!(v.fallback_enabled);
}

#[test]
fn restart_of_the_daemon_keeps_everything_a_reboot_only_the_totals() {
    let (_d, state, run) = dir("restart");
    let (since, session);
    {
        let stats = Stats::open(&state, &run).unwrap();
        for i in 0..100 {
            stats.record(&format!("r{i}.se"), &answer(Some(Layer::Layer1), false));
        }
        stats.record_error(None);
        stats.set_fallback_enabled(true);
        stats.flush().unwrap();
        let v = stats.snapshot();
        (since, session) = (v.since_unix, v.session_since_unix);
    }
    let key = read_all(&run.join(KEY_FILE));

    // The daemon restarts: the runtime directory is still there.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    {
        let stats = Stats::open(&state, &run).unwrap();
        assert!(notes(&stats).is_empty());
        assert_eq!(read_all(&run.join(KEY_FILE)), key, "the key is kept");
        let v = stats.snapshot();
        assert_eq!((v.since_unix, v.session_since_unix), (since, session));
        assert_eq!(count(&v, "lager1").0, 100);
        assert_eq!(count(&v, "fel").0, 1);
        // The same names again are no new names: the sketch survived too.
        for i in 0..100 {
            stats.record(&format!("r{i}.se"), &answer(Some(Layer::Layer1), false));
        }
        let v = stats.snapshot();
        assert_eq!(count(&v, "lager1").0, 200);
        let u = count(&v, "lager1").1;
        assert!((95..=105).contains(&u), "{u}");
        // The flag is the running daemon's, not the last one's.
        assert!(!v.fallback_enabled);
        stats.flush().unwrap();
        // What the status command reads is what was written.
        let read = StatsView::load(&state.join(STATS_FILE)).unwrap();
        assert_eq!(read.per_layer, stats.snapshot().per_layer);
        assert_eq!((read.since_unix, read.session_since_unix), (since, session));
    }

    // The computer restarts: the runtime directory (tmpfs) is empty.
    std::fs::remove_dir_all(&run).unwrap();
    let stats = Stats::open(&state, &run).unwrap();
    assert_ne!(read_all(&run.join(KEY_FILE)), key, "a new key");
    let v = stats.snapshot();
    assert_eq!(v.since_unix, since);
    assert!(v.session_since_unix > session);
    assert_eq!(count(&v, "lager1"), (200, 0, 0));
    assert_eq!(v.unique_total, 0);
    for i in 0..10 {
        stats.record(&format!("r{i}.se"), &answer(Some(Layer::Layer1), false));
    }
    // A random new key: two of the 10 names may (rarely) share a register.
    assert!((9..=10).contains(&count(&stats.snapshot(), "lager1").1));
}

#[test]
fn broken_files_are_replaced_with_a_note_and_never_stop_counting() {
    // An empty key: a new key and new registers, and a note without a name.
    let (_d, state, run) = dir("emptykey");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join(KEY_FILE), b"").unwrap();
    let s = Stats::open(&state, &run).unwrap();
    assert_eq!(read_all(&run.join(KEY_FILE)).len(), 32);
    assert_eq!(mode(&run.join(KEY_FILE)), 0o600);
    assert_eq!(notes(&s).len(), 1);
    s.record("x.se", &answer(Some(Layer::Layer1), false));
    s.flush().unwrap();

    // Broken registers: new registers, the key is kept.
    std::fs::write(run.join(SKETCH_FILE), b"{trasig").unwrap();
    let key = read_all(&run.join(KEY_FILE));
    let s = Stats::open(&state, &run).unwrap();
    assert_eq!(notes(&s).len(), 1);
    assert_eq!(read_all(&run.join(KEY_FILE)), key);
    assert_eq!(count(&s.snapshot(), "lager1"), (1, 0, 0));

    // A broken stats.json is kept aside as stats.json.trasig-TID.
    std::fs::write(state.join(STATS_FILE), b"{inte json").unwrap();
    let s = Stats::open(&state, &run).unwrap();
    assert_eq!(notes(&s).len(), 1);
    assert_eq!(s.snapshot().lookups_total(), 0);
    let aside: Vec<String> = files(&state).into_iter().filter(|f| f.starts_with("stats.json.trasig-")).collect();
    assert_eq!(aside.len(), 1, "{:?}", files(&state));
    assert_eq!(read_all(&state.join(&aside[0])), b"{inte json");
    // A fresh stats.json was written at once.
    assert!(StatsView::load(&state.join(STATS_FILE)).is_ok());

    // A key readable by others is made private.
    std::fs::set_permissions(run.join(KEY_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
    Stats::open(&state, &run).unwrap();
    assert_eq!(mode(&run.join(KEY_FILE)), 0o600);
}

#[test]
fn open_fails_only_when_nothing_can_be_written() {
    let (_d, state, run) = dir("readonly");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = Stats::open(&state, &run);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let e = r.unwrap_err();
    assert!(e.contains("stats.json"), "{e}");
    // Swedish, not the operating system's English.
    assert!(!e.contains("Permission denied"), "{e}");
}

#[test]
fn old_files_with_registers_on_lasting_disk_are_removed() {
    let (_d, state, run) = dir("old");
    std::fs::create_dir_all(&state).unwrap();
    // What the first version of this code wrote to the state directory.
    let old = r#"{"format":1,"since_unix":1,"updated_unix":1,"fallback_enabled":false,"protected":0,"unprotected":0,"per_layer":{"lager1":{"lookups":5,"via_cache":0,"registers":"AAAA"}}}"#;
    std::fs::write(state.join(STATS_FILE), old).unwrap();
    std::fs::write(state.join(KEY_FILE), [1u8; 32]).unwrap();
    // A broken old file kept aside that holds registers.
    std::fs::write(state.join("stats.json.trasig-1"), r#"{"registers":"AAAA""#).unwrap();
    // Any other file is left alone.
    std::fs::write(state.join("CURRENT"), b"x").unwrap();
    let s = Stats::open(&state, &run).unwrap();
    let n = notes(&s);
    assert_eq!(n.len(), 3, "{n:?}");
    for note in &n {
        assert!(note.contains("togs bort"), "{note}");
    }
    assert_eq!(files(&state), vec!["CURRENT".to_string(), STATS_FILE.to_string()]);
    let v: serde_json::Value = serde_json::from_slice(&read_all(&state.join(STATS_FILE))).unwrap();
    assert_eq!(v["format"], 2);
    assert_eq!(s.snapshot().lookups_total(), 0);

    // A format 1 file without registers is removed too.
    std::fs::write(state.join(STATS_FILE), old.replace(r#","registers":"AAAA""#, "")).unwrap();
    let s = Stats::open(&state, &run).unwrap();
    assert_eq!(notes(&s).len(), 1);
    assert_eq!(files(&state), vec!["CURRENT".to_string(), STATS_FILE.to_string()]);
}

#[test]
fn state_and_runtime_must_be_apart() {
    let (d, state, run) = dir("apart");
    for (st, rt) in [
        (state.clone(), state.clone()),
        (state.clone(), state.join("run")),
        (run.join("state"), run.clone()),
        // The same directory spelled another way.
        (state.clone(), d.0.join("state/../state/.")),
    ] {
        let e = Stats::open(&st, &rt).unwrap_err();
        assert!(e.contains("samma katalog") || e.contains("inuti"), "{e}");
        assert!(!st.join(STATS_FILE).exists() && !rt.join(KEY_FILE).exists(), "nothing is written");
    }
    // Side by side is fine.
    Stats::open(&state, &run).unwrap();
}

#[test]
fn a_runtime_directory_on_lasting_disk_is_warned_about() {
    let (_d, state, run) = dir("tmpfs");
    let s = Stats::open(&state, &run).unwrap();
    let warned = s.take_notes().iter().any(|n| n.contains("tmpfs") && n.contains("ramfs"));
    assert_eq!(is_ram_fs(&run), Some(!warned));
    // The user's runtime directory is a tmpfs on this system: no warning.
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| is_ram_fs(p) == Some(true)) {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let rt = Dir(xdg.join(format!("bf-stats-test-{}-{nanos}", std::process::id())));
        let s = Stats::open(&state, &rt.0).unwrap();
        assert!(s.take_notes().iter().all(|n| !n.contains("tmpfs")));
    }
}

// Nyckeln i minnet (Windows, planens beslut 4). Samma konstruktor används på
// alla system, så läget prövas här på Linux.

#[test]
fn in_memory_key_never_reaches_disk_and_files_hold_no_names() {
    let (d, state, _run) = dir("mem-nonames");
    let stats = Stats::open_in_memory(&state).unwrap();
    let names: Vec<String> = (0..300).map(|i| format!("namn-{i}.example")).collect();
    for n in &names {
        stats.record(n, &answer(Some(Layer::Layer2), false));
    }
    stats.record_fallback("namn-fallback.example");
    stats.flush().unwrap();
    // Bara statistikfilen, i statuskatalogen. Ingen runtime-katalog, ingen
    // nyckel och ingen skiss någonstans.
    assert_eq!(files(&d.0), vec!["state".to_string()]);
    assert_eq!(files(&state), vec![STATS_FILE.to_string()]);
    let json = read_all(&state.join(STATS_FILE));
    assert!(!contains(&json, b"registers"));
    assert!(!contains(&json, b"namn-") && !contains(&json, b"example"));
    for n in names.iter().map(String::as_str).chain(["namn-fallback.example"]) {
        let h = Sha256::digest(n.as_bytes());
        assert!(!contains(&json, hex::encode(h).as_bytes()));
    }
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["format"], 2);
    assert_eq!(v["per_layer"]["lager2"]["lookups"], 300);
    assert!(v["per_layer"]["lager2"]["unique_estimate"].as_u64().unwrap().abs_diff(300) <= 15);
    // Debug skriver aldrig nyckeln, och säger att den finns i minnet.
    let dbg = format!("{stats:?}");
    assert!(dbg.contains("minnet"), "{dbg}");
}

#[test]
fn in_memory_restart_keeps_the_totals_and_starts_a_new_session() {
    let (_d, state, _run) = dir("mem-restart");
    let (since, session);
    {
        let stats = Stats::open_in_memory(&state).unwrap();
        for i in 0..100 {
            stats.record(&format!("m{i}.se"), &answer(Some(Layer::Layer1), false));
        }
        stats.flush().unwrap();
        let v = stats.snapshot();
        assert!((95..=105).contains(&count(&v, "lager1").1));
        (since, session) = (v.since_unix, v.session_since_unix);
    }
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Processen startar om: antalen finns kvar, skissen börjar om.
    let stats = Stats::open_in_memory(&state).unwrap();
    assert!(notes(&stats).is_empty());
    let v = stats.snapshot();
    assert_eq!(v.since_unix, since);
    assert!(v.session_since_unix > session);
    assert_eq!(count(&v, "lager1"), (100, 0, 0));
    assert_eq!(v.unique_total, 0);
    for i in 0..10 {
        stats.record(&format!("m{i}.se"), &answer(Some(Layer::Layer1), false));
    }
    assert!((9..=10).contains(&count(&stats.snapshot(), "lager1").1));
    assert_eq!(files(&state), vec![STATS_FILE.to_string()]);
}

#[test]
fn in_memory_removes_old_files_and_replaces_a_broken_stats_file() {
    let (_d, state, _run) = dir("mem-old");
    std::fs::create_dir_all(&state).unwrap();
    // En nyckel på bestående disk från första versionen tas bort.
    std::fs::write(state.join(KEY_FILE), [1u8; 32]).unwrap();
    let s = Stats::open_in_memory(&state).unwrap();
    let n = notes(&s);
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(n[0].contains("togs bort"), "{n:?}");
    assert_eq!(files(&state), vec![STATS_FILE.to_string()]);
    drop(s);
    std::fs::write(state.join(STATS_FILE), b"{inte json").unwrap();
    let s = Stats::open_in_memory(&state).unwrap();
    assert_eq!(notes(&s).len(), 1);
    assert!(StatsView::load(&state.join(STATS_FILE)).is_ok());
}

#[test]
fn in_memory_open_fails_only_when_nothing_can_be_written() {
    let (_d, state, _run) = dir("mem-readonly");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = Stats::open_in_memory(&state);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let e = r.unwrap_err();
    assert!(e.contains("stats.json"), "{e}");
}
