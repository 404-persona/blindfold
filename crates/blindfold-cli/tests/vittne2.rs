//! `blindfold sync` with the second channel (`--vittne2`): a version is used
//! only when the server's witness and the second channel both list it with
//! the same checksum. Both witnesses are served from loopback by a small
//! HTTP server that reads its files at every request, so a test can change
//! them between runs. The real `blindfold-server` serves the snapshots; no
//! pird is needed.
//!
//! The second channel's host is looked up in the stored copy (layer 1) and
//! then layer 3, never with the system resolver: a name that only the copy
//! knows reaches a listener on 127.0.0.2, and names the copy does not know
//! (also one the system knows from /etc/hosts) reach nothing.

use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
    let profile_dir = Path::new(env!("CARGO_BIN_EXE_blindfold")).parent().unwrap().to_path_buf();
    let target_dir = profile_dir.parent().unwrap().to_path_buf();
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(repo_root())
        .args(["build", "-q", "-p", "blindfold-builder", "-p", "blindfold-server"])
        .arg("--target-dir")
        .arg(&target_dir);
    if profile_dir.file_name().unwrap() == "release" {
        cmd.arg("--release");
    }
    assert!(cmd.status().expect("run cargo").success(), "cargo build failed");
    (profile_dir.join("blindfold-builder"), profile_dir.join("blindfold-server"))
}

fn env(tag: &str) -> Env {
    let (builder, server_bin) = sibling_binaries();
    let dir = std::env::temp_dir().join(format!("bfv2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("sign.key");
    let o = Command::new(&builder).args(["keygen", "--out"]).arg(&key).output().unwrap();
    assert!(o.status.success());
    let pubkey = String::from_utf8(o.stdout).unwrap().trim().to_string();
    Env { dir, builder, server_bin, key, pubkey, children: vec![] }
}

impl Env {
    fn csv(&self, name: &str, text: &str) -> PathBuf {
        let p = self.dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// Publishes a snapshot into `out` (a delta onto the one there with
    /// `chain`) and adds it to the witness file `witness`.
    fn publish(&self, csv: &Path, out: &Path, chain: bool, witness: &Path) {
        let mut c = Command::new(&self.builder);
        c.arg("snapshot").arg("--input").arg(csv).arg("--key").arg(&self.key).arg("--out").arg(out);
        if chain {
            c.arg("--prev").arg(out);
        }
        c.arg("--witness").arg(witness);
        let o = c.stderr(Stdio::piped()).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    fn serve(&mut self, snap_dir: &Path) -> String {
        let h = blindfold_proto::Header {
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
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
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
            .args(["--pubkey", &self.pubkey])
            .args(extra)
            .output()
            .unwrap()
    }

    fn lookup(&self, state: &Path, name: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_blindfold"))
            .args(["lookup", name, "--server", "http://127.0.0.1:1", "--state"])
            .arg(state)
            .args(["--pubkey", &self.pubkey])
            .output()
            .unwrap()
    }
}

fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Every file under `dir` (but the lock file), for "nothing changed".
fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, d: &Path, acc: &mut Vec<(String, Vec<u8>)>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd {
                let p = e.unwrap().path();
                if p.file_name().unwrap() == ".lock" {
                    continue;
                }
                if p.is_dir() {
                    walk(base, &p, acc);
                } else {
                    acc.push((p.strip_prefix(base).unwrap().display().to_string(), std::fs::read(&p).unwrap()));
                }
            }
        }
    }
    let mut v = vec![];
    walk(dir, dir, &mut v);
    v.sort();
    v
}

/// Serves `/w1.json` and `/w2.json` from two files, read at each request,
/// on loopback. Counts the requests for `/w2.json`.
struct Witnesses {
    url: String,
    w1: PathBuf,
    w2: PathBuf,
    w2_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Witnesses {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Witnesses {
    fn start(dir: &Path) -> Witnesses {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let (w1, w2) = (dir.join("w1-served.json"), dir.join("w2-served.json"));
        let (f1, f2) = (w1.clone(), w2.clone());
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, st) = (hits.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                let file = match req.url() {
                    "/w1.json" => &f1,
                    "/w2.json" => {
                        h.fetch_add(1, Ordering::SeqCst);
                        &f2
                    }
                    _ => {
                        let _ = req.respond(tiny_http::Response::empty(404));
                        continue;
                    }
                };
                let _ = match std::fs::read(file) {
                    Ok(b) => req.respond(tiny_http::Response::from_data(b)),
                    Err(_) => req.respond(tiny_http::Response::empty(404)),
                };
            }
        });
        Witnesses { url, w1, w2, w2_hits: hits, stop, thread: Some(thread) }
    }

    fn w1_url(&self) -> String {
        format!("{}/w1.json", self.url)
    }

    fn w2_url(&self) -> String {
        format!("{}/w2.json", self.url)
    }

    fn set_w1(&self, from: &Path) {
        std::fs::copy(from, &self.w1).unwrap();
    }

    fn set_w2(&self, from: &Path) {
        std::fs::copy(from, &self.w2).unwrap();
    }

    fn set_w2_text(&self, text: &str) {
        std::fs::write(&self.w2, text).unwrap();
    }

    fn w2_hits(&self) -> usize {
        self.w2_hits.load(Ordering::SeqCst)
    }
}

#[test]
fn sync_needs_the_version_in_both_witnesses() {
    let mut e = env("both");
    let pubd = e.dir.join("pub");
    let wfile = e.dir.join("witness.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\ntwo.example,300,192.0.2.2,\n");
    e.publish(&c1, &pubd, false, &wfile);
    let url = e.serve(&pubd);
    let w = Witnesses::start(&e.dir);
    w.set_w1(&wfile);
    let state = e.dir.join("state");
    let (w1, w2) = (w.w1_url(), w.w2_url());
    let args = ["--witness", w1.as_str(), "--vittne2", w2.as_str()];

    // Missing in the second channel: refused, nothing stored.
    w.set_w2_text("[]");
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("finns inte ännu i den andra kanalen"), "{}", out(&o));
    assert!(!state.join("CURRENT").exists());
    assert_eq!(w.w2_hits(), 1);

    // Listed in both: stored, and said so.
    w.set_w2(&wfile);
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("andra kanalen: kontrollerad"), "{}", out(&o));
    let o = e.lookup(&state, "one.example");
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));

    // A new version (a snapshot and a delta), in the server's witness only: the old copy
    // stays exactly as it was.
    let old_w = e.dir.join("witness-v1.json");
    std::fs::copy(&wfile, &old_w).unwrap();
    let c2 = e.csv("v2.csv", "one.example,300,192.0.2.1,\nthree.example,300,192.0.2.3,\n");
    e.publish(&c2, &pubd, true, &wfile);
    w.set_w1(&wfile);
    let before = tree(&state);
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("den gamla kopian behålls"), "{}", out(&o));
    assert_eq!(tree(&state), before, "a refused sync changed the stored copy");
    assert_ne!(e.lookup(&state, "three.example").status.code(), Some(0));
    assert_eq!(e.lookup(&state, "two.example").status.code(), Some(0));

    // The same version with another checksum in the second channel: refused
    // the same way, and the error says it differs.
    let mut list: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(&wfile).unwrap()).unwrap();
    for x in &mut list {
        if x["version"] == 2 {
            x["sha256"] = serde_json::json!("00".repeat(32));
        }
    }
    w.set_w2_text(&serde_json::to_string(&list).unwrap());
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("annan kontrollsumma"), "{}", out(&o));
    assert_eq!(tree(&state), before);

    // The second channel catches up (as GitHub's cache would): the next
    // sync takes the new version.
    w.set_w2(&wfile);
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("andra kanalen: kontrollerad"), "{}", out(&o));
    assert_eq!(e.lookup(&state, "three.example").status.code(), Some(0));

    // A version the server's witness lacks is a hard error as before, also
    // when the second channel lists it: both are needed.
    w.set_w1(&old_w);
    let o = e.sync(&url, &state, &args);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("databasversionen finns inte i vittnet"), "{}", out(&o));

    // Turned off: the server's witness alone, and the output says it is conditional.
    w.set_w1(&wfile);
    w.set_w2_text("[]");
    let hits = w.w2_hits();
    let o = e.sync(&url, &state, &["--witness", w1.as_str(), "--vittne2", "av"]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("andra kanalen: av, så skyddet mot delad vy är villkorat"), "{}", out(&o));
    assert_eq!(w.w2_hits(), hits, "the second channel was asked while off");
}

#[test]
fn unreachable_second_channel_keeps_the_old_copy() {
    let mut e = env("unreach");
    let pubd = e.dir.join("pub");
    let wfile = e.dir.join("witness.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, false, &wfile);
    let url = e.serve(&pubd);
    let w = Witnesses::start(&e.dir);
    w.set_w1(&wfile);
    w.set_w2(&wfile);
    let state = e.dir.join("state");
    let w1 = w.w1_url();
    let o = e.sync(&url, &state, &["--witness", &w1, "--vittne2", &w.w2_url()]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));

    let c2 = e.csv("v2.csv", "one.example,300,192.0.2.1,\nfour.example,300,192.0.2.4,\n");
    e.publish(&c2, &pubd, true, &wfile);
    w.set_w1(&wfile);
    let before = tree(&state);
    // Nothing listens on port 1: the check is stopped, which counts as missing.
    let o = e.sync(&url, &state, &["--witness", &w1, "--vittne2", "http://127.0.0.1:1/w2.json"]);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("finns inte ännu i den andra kanalen") && out(&o).contains("kunde inte nås"), "{}", out(&o));
    assert_eq!(tree(&state), before);
    // A 404 is the same.
    let o = e.sync(&url, &state, &["--witness", &w1, "--vittne2", &format!("{}/saknas.json", w.url)]);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("HTTP 404"), "{}", out(&o));
    assert_eq!(tree(&state), before);
}

#[test]
fn second_channel_address_and_flags_are_checked_before_any_traffic() {
    let e = env("flags");
    let state = e.dir.join("state");
    let w = Witnesses::start(&e.dir);
    // Plain http to another computer is refused before anything is sent.
    let o = e.sync("http://127.0.0.1:1", &state, &["--witness", &w.w1_url(), "--vittne2", "http://example.org/w2.json"]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert!(out(&o).contains("andra kanalens adress måste börja med https://"), "{}", out(&o));
    // The second channel is compared with the server's witness.
    let o = e.sync("http://127.0.0.1:1", &state, &["--vittne2", &w.w2_url()]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert!(out(&o).contains("--vittne2 kräver --witness"), "{}", out(&o));
    let o = e.sync("http://127.0.0.1:1", &state, &["--witness", &w.w1_url(), "--vittne2"]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert_eq!(w.w2_hits(), 0);
}

/// An empty `--vittne2` (BF_VITTNE2= in daemon.env) is the default address,
/// never an error: here with a witness file, whose copy does not know the
/// default host and without layer 3, so it is never contacted and the
/// version waits.
#[test]
fn empty_second_channel_is_the_default_address() {
    let mut e = env("tom");
    let pubd = e.dir.join("pub");
    let wfile = e.dir.join("witness.json");
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\n");
    e.publish(&c1, &pubd, false, &wfile);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    let wf = wfile.to_str().unwrap();
    let o = e.sync(&url, &state, &["--witness", wf, "--vittne2", ""]);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("kunde inte slås upp i lager 1 eller lager 3"), "{}", out(&o));
    // Without the flag a witness file means no second channel.
    let o = e.sync(&url, &state, &["--witness", wf]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
}

/// Accepts connections on `addr`, records the first bytes of each and closes it.
struct Listener {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Listener {
    fn start(ip: IpAddr) -> Listener {
        let l = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        let addr = l.local_addr().unwrap();
        l.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match l.accept() {
                    Ok((mut c, _)) => {
                        c.set_nonblocking(false).unwrap();
                        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut buf = vec![0u8; 4096];
                        let n = c.read(&mut buf).unwrap_or(0);
                        buf.truncate(n);
                        s.lock().unwrap().push(buf);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Listener { addr, seen, stop, thread: Some(thread) }
    }

    fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

/// A name in /etc/hosts (not localhost) with a loopback address, if any:
/// the system resolver knows it, Blindfold's layers do not.
fn system_only_name() -> Option<(String, IpAddr)> {
    let hosts = std::fs::read_to_string("/etc/hosts").ok()?;
    for l in hosts.lines() {
        let mut w = l.split('#').next()?.split_whitespace();
        let Some(Ok(ip)) = w.next().map(|a| a.parse::<IpAddr>()) else { continue };
        if !ip.is_loopback() || !ip.is_ipv4() {
            continue;
        }
        if let Some(n) = w.find(|n| n.contains('.') && !n.ends_with("localhost") && !n.contains("localhost.")) {
            return Some((n.to_string(), ip));
        }
    }
    None
}

#[test]
fn second_channel_host_is_looked_up_in_layer1_never_the_system_resolver() {
    let mut e = env("resolver");
    let pubd = e.dir.join("pub");
    let wfile = e.dir.join("witness.json");
    // The copy knows the second channel's host, at 127.0.0.2.
    let c1 = e.csv("v1.csv", "one.example,300,192.0.2.1,\nandra-kanalen.blindfold.test,300,127.0.0.2,\n");
    e.publish(&c1, &pubd, false, &wfile);
    let url = e.serve(&pubd);
    let state = e.dir.join("state");
    let wf = wfile.to_str().unwrap();
    let o = e.sync(&url, &state, &["--witness", wf]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));

    // Through layer 1 to 127.0.0.2, where the system resolver could never
    // have sent it (.test does not exist), and over TLS: the first bytes are
    // a ClientHello naming the host. The listener is no real HTTPS server, so
    // the check is stopped, which counts as missing.
    let l = Listener::start("127.0.0.2".parse().unwrap());
    let w2 = format!("https://andra-kanalen.blindfold.test:{}/witness.json", l.addr.port());
    let before = tree(&state);
    let o = e.sync(&url, &state, &["--witness", wf, "--vittne2", &w2]);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert_eq!(tree(&state), before);
    let seen = l.seen();
    assert_eq!(seen.len(), 1, "one connection expected, got {}", seen.len());
    assert_eq!(seen[0].first(), Some(&0x16), "not a TLS handshake");
    assert!(seen[0].windows(28).any(|x| x == b"andra-kanalen.blindfold.test"), "the ClientHello does not name the host");

    // A name the copy does not know, and no layer 3: nothing is contacted.
    let w2 = format!("https://saknas.blindfold.test:{}/witness.json", l.addr.port());
    let o = e.sync(&url, &state, &["--witness", wf, "--vittne2", &w2]);
    assert_eq!(o.status.code(), Some(4), "{}", out(&o));
    assert!(out(&o).contains("kunde inte slås upp i lager 1 eller lager 3"), "{}", out(&o));
    assert_eq!(l.seen().len(), 1);

    // A name the system resolver knows (from /etc/hosts) but Blindfold's
    // layers do not: still nothing is contacted.
    match system_only_name() {
        Some((name, ip)) => {
            let l2 = Listener::start(ip);
            let w2 = format!("https://{name}:{}/witness.json", l2.addr.port());
            let o = e.sync(&url, &state, &["--witness", wf, "--vittne2", &w2]);
            assert_eq!(o.status.code(), Some(4), "{}", out(&o));
            std::thread::sleep(Duration::from_millis(200));
            assert!(l2.seen().is_empty(), "{name} was looked up with the system resolver");
        }
        None => eprintln!("obs: /etc/hosts har inget namn på en loopbackadress, den delen av provet hoppas över"),
    }
}
