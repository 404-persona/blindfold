//! `blindfold sync`: real `blindfold-server` serving builder output from a
//! directory. No pird is needed: sync never touches the PIR path.

use blindfold_proto::Header;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Env {
    dir: PathBuf,
    builder: PathBuf,
    server_bin: PathBuf,
    key: PathBuf,
    pubkey: String,
    children: Vec<Child>,
}

impl Drop for Env {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sibling_binaries() -> (PathBuf, PathBuf) {
    let profile_dir = Path::new(env!("CARGO_BIN_EXE_blindfold"))
        .parent()
        .unwrap()
        .to_path_buf();
    let target_dir = profile_dir.parent().unwrap().to_path_buf();
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(repo_root())
        .args([
            "build",
            "-q",
            "-p",
            "blindfold-builder",
            "-p",
            "blindfold-server",
        ])
        .arg("--target-dir")
        .arg(&target_dir);
    if profile_dir.file_name().unwrap() == "release" {
        cmd.arg("--release");
    }
    assert!(
        cmd.status().expect("run cargo").success(),
        "cargo build failed"
    );
    (
        profile_dir.join("blindfold-builder"),
        profile_dir.join("blindfold-server"),
    )
}

fn env(tag: &str) -> Env {
    let (builder, server_bin) = sibling_binaries();
    let dir = std::env::temp_dir().join(format!("bfs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("sign.key");
    let o = Command::new(&builder)
        .args(["keygen", "--out"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success());
    let pubkey = String::from_utf8(o.stdout).unwrap().trim().to_string();
    Env {
        dir,
        builder,
        server_bin,
        key,
        pubkey,
        children: vec![],
    }
}

impl Env {
    fn csv(&self, name: &str, text: &str) -> PathBuf {
        let p = self.dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// Publish a snapshot into `out` (chaining onto `prev` when given).
    fn publish(&self, csv: &Path, out: &Path, prev: Option<&Path>, witness: Option<&Path>) {
        let mut c = Command::new(&self.builder);
        c.arg("snapshot")
            .arg("--input")
            .arg(csv)
            .arg("--key")
            .arg(&self.key)
            .arg("--out")
            .arg(out);
        if let Some(p) = prev {
            c.arg("--prev").arg(p);
        }
        if let Some(w) = witness {
            c.arg("--witness").arg(w);
        }
        let o = c.stderr(Stdio::piped()).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    fn serve(&mut self, snap_dir: &Path) -> String {
        let h = Header {
            format: 1,
            method: "hintless-v1".into(),
            region: "eu".into(),
            db_version: 1,
            built_at: "2026-11-27T10:00:00Z".into(),
            rows: 64,
            cols: 1,
            slot_bytes: 64,
            hash_key_hex: "00".repeat(16),
            public_params_b64: String::new(),
            db_sha256: "ab".repeat(32),
            request_len: 0,
            response_len: 0,
        };
        let hp = self.dir.join("header.json");
        std::fs::write(&hp, serde_json::to_vec(&h).unwrap()).unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        self.children.push(
            Command::new(&self.server_bin)
                .args(["--listen", &addr.to_string(), "--pird-socket"])
                .arg(self.dir.join("none.sock"))
                .arg("--header")
                .arg(&hp)
                .arg("--snapshot-dir")
                .arg(snap_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let end = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < end, "server did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        format!("http://{addr}")
    }

    fn sync(&self, server: &str, state: &Path, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_blindfold"))
            .args(["sync", "--server", server, "--state"])
            .arg(state)
            .args(extra)
            .output()
            .unwrap()
    }

    fn sync_pk(&self, server: &str, state: &Path) -> Output {
        self.sync(server, state, &["--pubkey", &self.pubkey])
    }
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Offline lookup against the local copy (no server needed on a hit).
fn local_lookup(pubkey: &str, state: &Path, name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .args(["lookup", name, "--server", "http://127.0.0.1:1", "--state"])
        .arg(state)
        .args(["--pubkey", pubkey])
        .output()
        .unwrap()
}

fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, d: &Path, acc: &mut Vec<(String, Vec<u8>)>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd {
                let p = e.unwrap().path();
                if p.file_name().unwrap() == ".lock" {
                    continue; // the advisory lock file is not state
                }
                if p.is_dir() {
                    walk(base, &p, acc);
                } else {
                    acc.push((
                        p.strip_prefix(base).unwrap().display().to_string(),
                        std::fs::read(&p).unwrap(),
                    ));
                }
            }
        }
    }
    let mut v = vec![];
    walk(dir, dir, &mut v);
    v.sort();
    v
}

fn flip(path: &Path, at: usize) {
    let mut b = std::fs::read(path).unwrap();
    let i = at % b.len();
    b[i] ^= 0x01;
    std::fs::write(path, b).unwrap();
}

#[test]
fn sync_full_then_delta() {
    let mut e = env("fd");
    let pubd = e.dir.join("pub");
    // Enough names that one delta is smaller than the snapshot.
    let filler = big_csv(300, 0);
    let c1 = e.csv(
        "v1.csv",
        &format!("one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n{filler}"),
    );
    e.publish(&c1, &pubd, None, None);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");

    let o = e.sync_pk(&url, &state);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{s}");
    assert!(s.contains("hel ögonblicksbild"), "{s}");
    assert!(s.contains("version:") && s.contains('1'), "{s}");
    assert!(s.contains("ej kontrollerad"), "{s}");
    assert_eq!(
        local_lookup(&e.pubkey, &state, "one.example").status.code(),
        Some(0)
    );

    let c2 = e.csv(
        "v2.csv",
        &format!("one.example,300,192.0.2.1,\nthree.example,300,192.0.2.3,\n{filler}"),
    );
    e.publish(&c2, &pubd, Some(&pubd), None);
    let o = e.sync_pk(&url, &state);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{s}");
    assert!(s.contains("deltor"), "{s}");
    assert!(!s.contains("hel ögonblicksbild"), "{s}");
    let line = s.lines().find(|l| l.starts_with("version:")).unwrap();
    assert!(line.trim_end().ends_with('2'), "{s}");
    // v2 content: three.example present, two.example removed (offline hit/miss).
    let hit = local_lookup(&e.pubkey, &state, "three.example");
    assert_eq!(hit.status.code(), Some(0), "{}", out(&hit));
    assert!(String::from_utf8_lossy(&hit.stdout).contains("lager:         1 (lokal kopia)"));
    assert_ne!(
        local_lookup(&e.pubkey, &state, "two.example").status.code(),
        Some(0)
    );

    // Already current.
    let o = e.sync_pk(&url, &state);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("redan aktuell"), "{}", out(&o));
}

#[test]
fn sync_gap_falls_back_to_full() {
    let mut e = env("gap");
    let a = e.dir.join("a");
    let b = e.dir.join("b");
    let c = e.dir.join("c");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    let c2 = e.csv(
        "v2.csv",
        "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n",
    );
    let c3 = e.csv(
        "v3.csv",
        "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\nthree.example,300,192.0.2.3,\n",
    );
    e.publish(&c1, &a, None, None);
    let url_a = e.serve(&a);
    let state = e.dir.join("state");
    assert_eq!(e.sync_pk(&url_a, &state).status.code(), Some(0));

    // The server now only offers 2 -> 3: no chain from 1.
    e.publish(&c2, &b, Some(&a), None);
    e.publish(&c3, &c, Some(&b), None);
    let url_c = e.serve(&c);
    let o = e.sync_pk(&url_c, &state);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{s}");
    assert!(s.contains("hel ögonblicksbild"), "{s}");
    assert!(!s.contains("deltor"), "{s}");
    assert_eq!(
        local_lookup(&e.pubkey, &state, "three.example")
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn sync_tampered_file_keeps_old_copy() {
    let mut e = env("tamper");
    let pubd = e.dir.join("pub");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, None, None);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    assert_eq!(e.sync_pk(&url, &state).status.code(), Some(0));
    let before = tree(&state);

    let c2 = e.csv(
        "v2.csv",
        "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n",
    );
    e.publish(&c2, &pubd, Some(&pubd), None);
    // Tamper with the delta, and with the snapshot the fallback would use.
    flip(&pubd.join("delta-1-2.bfd"), 40);
    let o = e.sync_pk(&url, &state);
    assert_ne!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(tree(&state), before, "old copy must be untouched");
    assert_eq!(
        local_lookup(&e.pubkey, &state, "one.example").status.code(),
        Some(0)
    );
    assert_ne!(
        local_lookup(&e.pubkey, &state, "two.example").status.code(),
        Some(0)
    );

    // A tampered full snapshot into a fresh state dir creates nothing.
    flip(&pubd.join("snapshot-2.bfs"), 30);
    let fresh = e.dir.join("fresh");
    let o = e.sync_pk(&url, &fresh);
    assert_ne!(o.status.code(), Some(0), "{}", out(&o));
    assert!(tree(&fresh).is_empty(), "no state may be written");
}

#[test]
fn sync_refuses_without_pubkey() {
    let mut e = env("nokey");
    let pubd = e.dir.join("pub");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, None, None);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    let o = e.sync(&url, &state, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert!(out(&o).contains("publik nyckel"), "{}", out(&o));
    assert!(tree(&state).is_empty());
    // A wrong key also refuses and writes nothing.
    let o = e.sync(&url, &state, &["--pubkey", &"11".repeat(32)]);
    assert_ne!(o.status.code(), Some(0));
    assert!(tree(&state).is_empty());
}

fn stored_gen(state: &Path) -> PathBuf {
    let cur = std::fs::read_to_string(state.join("CURRENT")).unwrap();
    state.join(cur.trim())
}

#[test]
fn sync_refuses_rollback_even_when_stored_copy_fails_to_verify() {
    let mut e = env("rollback");
    let a = e.dir.join("a");
    let b = e.dir.join("b");
    let w1 = e.dir.join("w1.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    let c2 = e.csv(
        "v2.csv",
        "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n",
    );
    e.publish(&c1, &a, None, Some(&w1)); // w1 only knows version 1
    e.publish(&c2, &b, Some(&a), None);
    let url_b = e.serve(&b);
    let state = e.dir.join("state");
    assert_eq!(e.sync_pk(&url_b, &state).status.code(), Some(0));
    let url_a = e.serve(&a);
    let before = tree(&state);

    // Stored v2 is not in the witness, so it fails to verify; v1 is validly
    // signed and witnessed. It must still be refused as a rollback.
    let o = e.sync(
        &url_a,
        &state,
        &["--pubkey", &e.pubkey, "--witness", w1.to_str().unwrap()],
    );
    assert_ne!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("äldre version"), "{}", out(&o));
    assert_eq!(tree(&state), before);

    // Same with a corrupt stored base.
    flip(&stored_gen(&state).join("base.bfs"), 30);
    let before = tree(&state);
    let o = e.sync_pk(&url_a, &state);
    assert_ne!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("äldre version"), "{}", out(&o));
    assert_eq!(tree(&state), before);
}

#[test]
fn sync_unwitnessed_snapshot_or_delta_exits_4() {
    let mut e = env("unwit");
    let pubd = e.dir.join("pub");
    let w = e.dir.join("w.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, None, Some(&w));
    let url = e.serve(&pubd);

    // Snapshot missing from the witness.
    let empty = e.dir.join("empty.json");
    std::fs::write(&empty, "[]").unwrap();
    let state = e.dir.join("state");
    let o = e.sync(
        &url,
        &state,
        &["--pubkey", &e.pubkey, "--witness", empty.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("databasversionen finns inte i vittnet"));
    assert!(tree(&state).is_empty());

    // Delta missing from the witness (version 2 published without --witness).
    let wargs = [
        "--pubkey",
        e.pubkey.as_str(),
        "--witness",
        w.to_str().unwrap(),
    ];
    assert_eq!(e.sync(&url, &state, &wargs).status.code(), Some(0));
    assert!(out(&e.sync(&url, &state, &wargs)).contains("vittne:        kontrollerad"));
    let before = tree(&state);
    let c2 = e.csv(
        "v2.csv",
        "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n",
    );
    e.publish(&c2, &pubd, Some(&pubd), None);
    let o = e.sync(&url, &state, &wargs);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert_eq!(tree(&state), before);
}

#[test]
fn local_hit_with_url_witness_makes_no_request() {
    let mut e = env("urlwit");
    let pubd = e.dir.join("pub");
    let w = e.dir.join("w.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, None, Some(&w));
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    let o = e.sync(
        &url,
        &state,
        &["--pubkey", &e.pubkey, "--witness", w.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    for c in &mut e.children {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    // Nothing listens anywhere: the witness URL and the server are both dead.
    let o = Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .args([
            "lookup",
            "one.example",
            "--server",
            "http://127.0.0.1:1",
            "--state",
        ])
        .arg(&state)
        .args([
            "--pubkey",
            &e.pubkey,
            "--witness",
            "http://127.0.0.1:1/w.json",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{s}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(s.contains("lager:         1 (lokal kopia)"), "{s}");
    assert!(s.contains("delad vy: kontrollerad"), "{s}");
    // A miss fetches the URL witness and fails hard when it cannot be read.
    let o = Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .args([
            "lookup",
            "other.example",
            "--server",
            "http://127.0.0.1:1",
            "--state",
        ])
        .arg(&state)
        .args([
            "--pubkey",
            &e.pubkey,
            "--witness",
            "http://127.0.0.1:1/w.json",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
}

#[test]
fn flag_without_value_is_usage_error() {
    for args in [
        vec!["sync", "--server", "http://127.0.0.1:1", "--state"],
        vec!["sync", "--state", "x", "--server"],
        vec![
            "lookup",
            "a.se",
            "--server",
            "http://127.0.0.1:1",
            "--witness",
        ],
        vec![
            "lookup",
            "a.se",
            "--server",
            "http://127.0.0.1:1",
            "--pubkey",
            "--state",
            "x",
        ],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("användning"),
            "{args:?}"
        );
    }
}

/// A CSV with `n` distinct names, so the snapshot is much bigger than a delta.
fn big_csv(n: usize, extra: usize) -> String {
    let mut s = String::new();
    for i in 0..n + extra {
        s.push_str(&format!(
            "host{i}-{}.example,300,192.0.2.{},\n",
            i.wrapping_mul(2654435761) % 100000,
            i % 250 + 1
        ));
    }
    s
}

fn stored_deltas(state: &Path) -> usize {
    std::fs::read_dir(stored_gen(state).join("deltas"))
        .map(|d| d.count())
        .unwrap_or(0)
}

#[test]
fn sync_replaces_long_delta_chain_with_fresh_base() {
    let mut e = env("chain");
    let pubd = e.dir.join("pub");
    let c = e.csv("v1.csv", &big_csv(1500, 0));
    e.publish(&c, &pubd, None, None);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    assert_eq!(e.sync_pk(&url, &state).status.code(), Some(0));
    let mut saw_full_again = false;
    for k in 1..=10usize {
        let c = e.csv("next.csv", &big_csv(1500, k));
        e.publish(&c, &pubd, Some(&pubd), None);
        let o = e.sync_pk(&url, &state);
        let s = out(&o);
        assert_eq!(o.status.code(), Some(0), "{s}");
        assert!(stored_deltas(&state) <= 7, "round {k}: {s}");
        if s.contains("hel ögonblicksbild") {
            saw_full_again = true;
            // A fresh base carries no deltas.
            assert_eq!(stored_deltas(&state), 0, "round {k}");
        } else {
            assert!(s.contains("deltor"), "{s}");
        }
        // Lookups still answer correctly: the newest and the oldest name.
        let newest = format!("host{}-{}.example", 1500 + k - 1, ((1500 + k - 1) as u64 * 2654435761 % 100000) as usize);
        let hit = local_lookup(&e.pubkey, &state, &newest);
        assert_eq!(hit.status.code(), Some(0), "round {k}: {}", out(&hit));
        let first = format!("host0-0.example");
        assert_eq!(local_lookup(&e.pubkey, &state, &first).status.code(), Some(0));
    }
    assert!(saw_full_again, "the chain was never replaced by a fresh snapshot");
}

#[test]
fn plain_http_witness_url_is_refused_without_traffic() {
    // Not loopback: refused before any request is made.
    let w = "http://witness.invalid/w.json";
    let key = "00".repeat(32);
    let st = std::env::temp_dir().join(format!("bfs-http-{}", std::process::id()));
    for args in [
        vec!["sync", "--server", "http://127.0.0.1:1", "--state", st.to_str().unwrap(), "--pubkey", &key, "--witness", w],
        vec!["lookup", "a.se", "--server", "http://127.0.0.1:1", "--state", st.to_str().unwrap(), "--pubkey", &key, "--witness", w],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold")).args(&args).output().unwrap();
        let s = out(&o);
        assert_eq!(o.status.code(), Some(4), "{args:?}: {s}");
        assert!(s.contains("https://"), "{s}");
    }
    let _ = std::fs::remove_dir_all(&st);
}

/// A version number that skips some (the nightly build numbers past
/// versions the witness repository has but that never became current): the
/// client takes the delta 1 to 4 and, after that, a later one.
#[test]
fn sync_takes_a_delta_across_skipped_version_numbers() {
    let mut e = env("gap");
    let pubd = e.dir.join("pub");
    let filler = big_csv(300, 0);
    let c1 = e.csv("v1.csv", &format!("one.example,300,192.0.2.1,\n{filler}"));
    e.publish(&c1, &pubd, None, None);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    let o = e.sync_pk(&url, &state);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));

    let c4 = e.csv("v4.csv", &format!("one.example,300,192.0.2.1,\nfour.example,300,192.0.2.4,\n{filler}"));
    let o = Command::new(&e.builder)
        .arg("snapshot")
        .args(["--input", c4.to_str().unwrap(), "--key", e.key.to_str().unwrap()])
        .args(["--out", pubd.to_str().unwrap(), "--prev", pubd.to_str().unwrap(), "--min-version", "4"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", out(&o));
    let o = e.sync_pk(&url, &state);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{s}");
    assert!(s.contains("deltor (1 st)"), "{s}");
    assert!(s.lines().any(|l| l.starts_with("version:") && l.trim_end().ends_with(" 4")), "{s}");
    assert_eq!(local_lookup(&e.pubkey, &state, "four.example").status.code(), Some(0));
}
