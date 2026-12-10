//! The daemon's background jobs, start and stop: the real binary on a free
//! loopback port, against local stand-ins only.
//!
//! - Blindfold side: the real builder, pird and blindfold-server, set up
//!   once per test program (`env()`, as in tests/dns.rs; the builder runs
//!   `pird --gen-header` once). A `Front` in front of the server counts and
//!   records every request, can play a server with a newer database version
//!   and can refuse the files of the local copy.
//! - Layer 3: bf-testdns behind the DNSCrypt resolver on 127.0.0.1:5443 and
//!   the relay on 127.0.0.1:5444 (testenv/dnscrypt-up.sh). Every daemon gets
//!   `--lager3` with that list, so its pair measurement goes to loopback.
//!
//! The intervals of the jobs are set with the daemon's hidden flags. Every
//! daemon is stopped by its PID.
//!
//! Needs the test tools built first (`cargo build -p blindfold-testenv`, and
//! testenv/dnscrypt-up.sh once for encrypted-dns, see testenv/README.md).

use blindfold_client::hickory_proto::op::Message;
use blindfold_client::hickory_proto::rr::RData;
use blindfold_client::stats::StatsView;
use blindfold_client::{Client, ClientConfig, Fetched, Layer};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Only in layer 1 (fixtures/lager1-small.csv): A 192.0.2.10.
const LAYER1_NAME: &str = "www.example.se";
const LAYER1_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// Only in layer 2 (fixtures/names-small.csv): A 192.0.2.25.
const LAYER2_NAME: &str = "mail.example.se";
const LAYER2_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 25);
/// The top zone bf-testdns serves the zones under.
const TOP: &str = "blindfold.example";
const SECURE: &str = "www.secure.blindfold.example";

const A: u16 = 1;
const MX: u16 = 15;
const AAAA: u16 = 28;

const NOERROR: u8 = 0;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// `$CARGO_TARGET_DIR` (relative to the workspace if relative), else `<workspace>/target`.
fn target_dir() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(d) if !d.is_empty() => {
            let d = PathBuf::from(d);
            if d.is_relative() {
                repo().join(d)
            } else {
                d
            }
        }
        _ => repo().join("target"),
    }
}

fn tool(name: &str) -> PathBuf {
    let p = target_dir().join("debug").join(name);
    assert!(
        p.exists(),
        "{} saknas: bygg testverktygen först (se testenv/README.md: cargo build -p blindfold-testenv)",
        p.display()
    );
    p
}

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-jobs-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Removes a scratch directory on drop.
struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

// ---- Blindfold (layers 1 and 2) and layer 3, once per test program ----

fn pird_binary() -> PathBuf {
    if let Ok(p) = std::env::var("BLINDFOLD_PIRD") {
        return PathBuf::from(p);
    }
    let native = repo().join("native");
    let bazel = std::env::var("BLINDFOLD_BAZEL")
        .unwrap_or_else(|_| format!("{}/.local/bin/bazelisk", std::env::var("HOME").unwrap()));
    let st = Command::new(bazel)
        .current_dir(&native)
        .env("CC", "clang")
        .env("CXX", "clang++")
        .args([
            "build",
            "--jobs=8",
            "-c",
            "opt",
            "--copt=-march=native",
            "--copt=-Wno-c2y-extensions",
            "--config=static",
            "//pird:pird",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run bazel");
    assert!(st.success(), "bazel build of pird failed");
    native.join("bazel-bin/pird/pird")
}

/// `blindfold-builder` and `blindfold-server` (debug profile, as the tests).
fn sibling_binaries() -> (PathBuf, PathBuf) {
    let st = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(repo())
        .args(["build", "-q", "-p", "blindfold-builder", "-p", "blindfold-server"])
        .arg("--target-dir")
        .arg(target_dir())
        .status()
        .expect("run cargo");
    assert!(st.success(), "cargo build failed");
    let d = target_dir().join("debug");
    (d.join("blindfold-builder"), d.join("blindfold-server"))
}

struct Env {
    /// The real blindfold-server, `http://127.0.0.1:PORT`.
    server: String,
    /// A local copy synced from it (copy it before a daemon uses it).
    state: PathBuf,
    pubkey_hex: String,
    l3_list: PathBuf,
    anchor: PathBuf,
    builder: PathBuf,
    server_bin: PathBuf,
    sign_key: PathBuf,
    header: PathBuf,
    socket: PathBuf,
}

static CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());
static ENV_DIR: OnceLock<PathBuf> = OnceLock::new();
static DNS_UP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop_children() {
    if let Some(d) = ENV_DIR.get() {
        if DNS_UP.load(Ordering::SeqCst) {
            let _ = Command::new(repo().join("testenv/dnscrypt-down.sh"))
                .arg(d.join("dns"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    if let Ok(mut cs) = CHILDREN.lock() {
        for c in cs.iter_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    if let Some(d) = ENV_DIR.get() {
        let _ = std::fs::remove_dir_all(d);
    }
}

extern "C" {
    fn atexit(f: extern "C" fn()) -> i32;
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Starts blindfold-server on a free port, serving `snapshot_dir`.
fn start_server(e_server_bin: &Path, socket: &Path, header: &Path, snapshot_dir: &Path) -> String {
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    CHILDREN.lock().unwrap().push(
        Command::new(e_server_bin)
            .args(["--listen", &addr.to_string(), "--pird-socket"])
            .arg(socket)
            .arg("--header")
            .arg(header)
            .arg("--snapshot-dir")
            .arg(snapshot_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("server", 30, || TcpStream::connect(addr).is_ok());
    format!("http://{addr}")
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        for t in ["testenv/.bin/bin/encrypted-dns", "testenv/.bin/loopback/bin/encrypted-dns"] {
            assert!(repo().join(t).exists(), "{t} saknas: kör testenv/dnscrypt-up.sh en gång (se testenv/README.md)");
        }
        let testdns = tool("bf-testdns");
        tool("bf-stamp");
        let pird = pird_binary();
        let (builder, server_bin) = sibling_binaries();
        let dir = scratch("env");
        ENV_DIR.set(dir.clone()).unwrap();
        // SAFETY: registers a plain function without arguments.
        unsafe { atexit(stop_children) };

        // Layer 2 database (the builder runs `pird --gen-header` once).
        let db = dir.join("db");
        let st = Command::new(&builder)
            .arg("--input")
            .arg(repo().join("fixtures/names-small.csv"))
            .args(["--rows", "256", "--cols", "64", "--hash-key", "000102030405060708090a0b0c0d0e0f", "--out"])
            .arg(&db)
            .arg("--pird")
            .arg(&pird)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "builder failed");
        let header = db.join("header.json");
        // Signed layer 1 copy pinned to that header.
        let sign_key = dir.join("sign.key");
        let o = Command::new(&builder).args(["keygen", "--out"]).arg(&sign_key).output().unwrap();
        assert!(o.status.success());
        let pubkey_hex = String::from_utf8(o.stdout).unwrap().trim().to_string();
        let pubd = dir.join("pub");
        publish(&builder, &sign_key, &header, &repo().join("fixtures/lager1-small.csv"), &pubd, false);

        let socket = dir.join("p.sock");
        assert!(socket.as_os_str().len() < 107);
        CHILDREN.lock().unwrap().push(
            Command::new(&pird)
                .arg("--db")
                .arg(db.join("db.bin"))
                .arg("--header")
                .arg(&header)
                .arg("--socket")
                .arg(&socket)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_until("pird socket", 60, || socket.exists());
        let server = start_server(&server_bin, &socket, &header, &pubd);

        // The local copy, straight from the server.
        let pubkey: [u8; 32] = hex_decode(&pubkey_hex).try_into().unwrap();
        let state = dir.join("state");
        let rep = blindfold_client::sync_layer1(&ClientConfig {
            server: Some(server.clone()),
            state: Some(state.clone()),
            pubkey: Some(pubkey),
            witness: None,
            witness2: None,
            lager3: None,
            cache_entries: 0,
            hosts: None,
        })
        .unwrap();
        assert!(matches!(rep.fetched, Fetched::Full));

        // Layer 3: bf-testdns, then the DNSCrypt resolver and relay.
        let dns = dir.join("dns");
        std::fs::create_dir_all(&dns).unwrap();
        let anchor = dns.join("anchor.ds");
        let dport = free_port();
        CHILDREN.lock().unwrap().push(
            Command::new(testdns)
                .args(["--listen", &format!("127.0.0.1:{dport}"), "--top", TOP, "--anchor-out"])
                .arg(&anchor)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("start bf-testdns"),
        );
        wait_until("bf-testdns anchor", 20, || anchor.exists());
        std::thread::sleep(Duration::from_millis(50));
        DNS_UP.store(true, Ordering::SeqCst);
        let o = Command::new(repo().join("testenv/dnscrypt-up.sh"))
            .arg(&dns)
            .arg(dport.to_string())
            .stdin(Stdio::null())
            .output()
            .expect("run dnscrypt-up.sh");
        assert!(o.status.success(), "dnscrypt-up.sh failed:\n{}", out(&o));
        Env {
            server,
            state,
            pubkey_hex,
            l3_list: dns.join("lager3.json"),
            anchor,
            builder,
            server_bin,
            sign_key,
            header,
            socket,
        }
    })
}

/// Publishes `csv` as a signed snapshot pinned to `header` into `out`
/// (the next version of what is there when `chain`).
fn publish(builder: &Path, key: &Path, header: &Path, csv: &Path, out: &Path, chain: bool) {
    publish_witnessed(builder, key, header, csv, out, chain, None)
}

/// Like `publish`, and adds the version to the witness file `witness`.
fn publish_witnessed(builder: &Path, key: &Path, header: &Path, csv: &Path, out: &Path, chain: bool, witness: Option<&Path>) {
    let mut c = Command::new(builder);
    c.arg("snapshot").arg("--input").arg(csv).arg("--key").arg(key).arg("--out").arg(out);
    c.arg("--pir-header").arg(header);
    if chain {
        c.arg("--prev").arg(out);
    }
    if let Some(w) = witness {
        c.arg("--witness").arg(w);
    }
    let o = c.stderr(Stdio::piped()).output().unwrap();
    assert!(o.status.success(), "snapshot failed: {}", String::from_utf8_lossy(&o.stderr));
}

// ---- Front: a recording pass-through in front of the server ----

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    url: String,
    body_len: usize,
}

/// `db_version` of a request frame (bytes 8..16, little endian).
const FRAME_VERSION: std::ops::Range<usize> = 8..16;

struct Front {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Added to the real `db_version`: the front plays a server that has
    /// switched to a newer database (same parameters and contents).
    version_offset: Arc<AtomicU64>,
    /// The manifest and the files of the local copy get 404.
    no_files: Arc<AtomicBool>,
    /// Every PIR query gets 409, the header stays as it is.
    refuse_pir: Arc<AtomicBool>,
    /// Requests whose URL starts with this are taken (and recorded) but
    /// never answered while the front runs.
    hang: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Front {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Front {
    fn start(upstream: &str) -> Front {
        Self::start_at("127.0.0.1:0".parse().unwrap(), upstream)
    }

    fn start_at(addr: SocketAddr, upstream: &str) -> Front {
        let server = tiny_http::Server::http(addr).unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let version_offset = Arc::new(AtomicU64::new(0));
        let no_files = Arc::new(AtomicBool::new(false));
        let refuse_pir = Arc::new(AtomicBool::new(false));
        let rp = refuse_pir.clone();
        let hang = Arc::new(Mutex::new(None::<String>));
        let stop = Arc::new(AtomicBool::new(false));
        let (sn, off, nf, st) = (seen.clone(), version_offset.clone(), no_files.clone(), stop.clone());
        let hg = hang.clone();
        let real_version = Arc::new(AtomicU64::new(0));
        let upstream = upstream.to_string();
        let thread = std::thread::spawn(move || {
            let agent = ureq::AgentBuilder::new().redirects(0).build();
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                let (agent, upstream, sn, off, real) =
                    (agent.clone(), upstream.clone(), sn.clone(), off.clone(), real_version.clone());
                let no_files = nf.load(Ordering::SeqCst);
                let refuse = rp.load(Ordering::SeqCst);
                let hangs = hg.lock().unwrap().as_deref().is_some_and(|p| req.url().starts_with(p));
                let st = st.clone();
                std::thread::spawn(move || {
                    let mut body = Vec::new();
                    let _ = std::io::Read::read_to_end(req.as_reader(), &mut body);
                    let url = req.url().to_string();
                    let post = *req.method() == tiny_http::Method::Post;
                    sn.lock().unwrap().push(Seen {
                        method: req.method().as_str().to_string(),
                        url: url.clone(),
                        body_len: body.len(),
                    });
                    if hangs {
                        while !st.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        return;
                    }
                    let offset = off.load(Ordering::SeqCst);
                    let mut refused = None;
                    if no_files && (url.starts_with("/v1/manifest") || url.starts_with("/v1/files/")) {
                        refused = Some(404);
                    }
                    if post && url == "/v1/pir" && refuse {
                        refused = Some(409);
                    } else if post && url == "/v1/pir" && body.len() >= FRAME_VERSION.end {
                        let v = u64::from_le_bytes(body[FRAME_VERSION].try_into().unwrap());
                        if v != real.load(Ordering::SeqCst) + offset {
                            // An old version: the real server refuses those too.
                            refused = Some(409);
                        } else {
                            let r = real.load(Ordering::SeqCst).to_le_bytes();
                            body[FRAME_VERSION].copy_from_slice(&r);
                        }
                    }
                    let (code, mut data) = match refused {
                        Some(code) => (code, Vec::new()),
                        None => {
                            let target = format!("{upstream}{url}");
                            let r = if post {
                                agent.post(&target).set("Content-Type", "application/octet-stream").send_bytes(&body)
                            } else {
                                agent.get(&target).call()
                            };
                            match r {
                                Ok(resp) => {
                                    let code = resp.status();
                                    let mut d = Vec::new();
                                    let _ = std::io::Read::read_to_end(&mut resp.into_reader(), &mut d);
                                    (code, d)
                                }
                                Err(ureq::Error::Status(code, _)) => (code, Vec::new()),
                                Err(_) => (502, Vec::new()),
                            }
                        }
                    };
                    if url == "/v1/header" && code == 200 {
                        let mut h: serde_json::Value = serde_json::from_slice(&data).unwrap();
                        let v = h["db_version"].as_u64().unwrap();
                        real.store(v, Ordering::SeqCst);
                        // The exact bytes stay as they are (a manifest pins
                        // them) until the version is switched.
                        if offset > 0 {
                            h["db_version"] = serde_json::json!(v + offset);
                            data = serde_json::to_vec(&h).unwrap();
                        }
                    }
                    let _ = req.respond(tiny_http::Response::from_data(data).with_status_code(code));
                });
            }
        });
        Front { url, seen, version_offset, no_files, refuse_pir, hang, stop, thread: Some(thread) }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn count(&self, method: &str, prefix: &str) -> usize {
        self.seen().iter().filter(|s| s.method == method && s.url.starts_with(prefix)).count()
    }

    fn headers(&self) -> usize {
        self.count("GET", "/v1/header")
    }

    fn pir(&self) -> usize {
        self.count("POST", "/v1/pir")
    }

    fn hang(&self, prefix: &str) {
        *self.hang.lock().unwrap() = Some(prefix.to_string());
    }

    fn bump_version(&self) {
        self.version_offset.fetch_add(1, Ordering::SeqCst);
    }
}

// ---- the daemon binary ----

/// The daemon on a free loopback port and its log lines. Stopped by PID.
struct Daemon {
    child: Child,
    addr: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn log(&self) -> String {
        self.log.lock().unwrap().join("\n")
    }

    fn signal(&self, sig: i32) {
        // SAFETY: kill(2) on our own child's PID.
        let r = unsafe { libc::kill(self.child.id() as libc::pid_t, sig) };
        assert_eq!(r, 0);
    }

    fn wait_exit(&mut self, secs: u64) -> Option<std::process::ExitStatus> {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if let Some(st) = self.child.try_wait().unwrap() {
                return Some(st);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

/// Arguments every daemon gets: loopback, its own runtime directory, the
/// test environment's layer 3 and the test key.
fn daemon_args(state: &Path, run: &Path) -> Vec<String> {
    let e = env();
    let mut v: Vec<String> = vec!["--listen".into(), "127.0.0.1:0".into(), "--state".into()];
    v.push(state.display().to_string());
    v.extend(["--runtime".into(), run.display().to_string()]);
    v.extend(["--lager3".into(), e.l3_list.display().to_string()]);
    v.extend(["--trust-anchor".into(), e.anchor.display().to_string()]);
    v.extend(["--pubkey".into(), e.pubkey_hex.clone()]);
    v
}

/// Starts the daemon. With `--listen 127.0.0.1:0` the UDP port is free but
/// the TCP port of the same number may be taken by another test's
/// connection; the start is then tried again, at most five times.
fn start_daemon(args: &[String]) -> Daemon {
    let any_port = args.iter().any(|a| a == "127.0.0.1:0");
    for _ in 0..4 {
        match try_start_daemon(args) {
            Ok(d) => return d,
            Err(log) if any_port && log.iter().any(|l| l.contains("Address already in use")) => continue,
            Err(log) => panic!("no start: {log:?}"),
        }
    }
    try_start_daemon(args).unwrap_or_else(|log| panic!("no start: {log:?}"))
}

fn try_start_daemon(args: &[String]) -> Result<Daemon, Vec<String>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_blindfold-daemon"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    let (stderr, lines) = (child.stderr.take().unwrap(), log.clone());
    std::thread::spawn(move || {
        for l in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = l.split("lyssnar på ").nth(1) {
                let a: String = rest.split(' ').next().unwrap().to_string();
                let _ = tx.send(a);
            }
            lines.lock().unwrap().push(l);
        }
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(addr) => Ok(Daemon { child, addr: addr.parse().unwrap(), log }),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            // The reader has the last lines once stderr is closed.
            std::thread::sleep(Duration::from_millis(50));
            let lines = log.lock().unwrap().clone();
            Err(lines)
        }
    }
}

fn secs(flag: &str, v: &str) -> [String; 2] {
    [flag.to_string(), v.to_string()]
}

// ---- DNS ----

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

/// RCODE and A addresses of the answer to one UDP query.
fn ask(addr: SocketAddr, name: &str, qtype: u16) -> (u8, Vec<Ipv4Addr>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    let id = NEXT.fetch_add(1, Ordering::SeqCst);
    s.send_to(&query(id, name, qtype), addr).unwrap();
    let mut buf = [0u8; 2048];
    let n = s.recv(&mut buf).expect("an answer");
    let m = Message::from_vec(&buf[..n]).expect("a valid DNS message");
    let a = m
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    (buf[3] & 0x0f, a)
}

// ---- tests ----

#[test]
fn starts_with_server_down_answers_layer1() {
    let e = env();
    let d = DirGuard(scratch("noserver"));
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    // Nothing listens on the server's port.
    let dead = format!("http://127.0.0.1:{}", free_port());
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), dead]);
    let started = Instant::now();
    let daemon = start_daemon(&args);
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    assert_eq!(ask(daemon.addr, "nas.local", A).0, NXDOMAIN);
    assert!(started.elapsed() < Duration::from_secs(10), "layer 1 did not answer at once: {:?}", started.elapsed());
    // A layer 1 miss with the server away is an error, never layer 3.
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A).0, SERVFAIL);
    let log = daemon.log();
    for n in [LAYER1_NAME, LAYER2_NAME, "nas.local"] {
        assert!(!log.contains(n), "{log}");
    }
}

#[test]
fn layer2_comes_back_when_server_appears() {
    let e = env();
    let d = DirGuard(scratch("appears"));
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), format!("http://{addr}")]);
    args.extend(secs("--header-every", "1"));
    args.extend(secs("--sync-every", "1"));
    let daemon = start_daemon(&args);
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A).0, SERVFAIL);
    // The server appears. A lookup alone would wait 30 s before it tries
    // again; the header job brings layer 2 back first.
    let front = Front::start_at(addr, &e.server);
    let h = front.headers();
    wait_until("a header fetched by the job", 10, || front.headers() > h);
    let t = Instant::now();
    let mut last = (0, Vec::new());
    while t.elapsed() < Duration::from_secs(10) {
        last = ask(daemon.addr, LAYER2_NAME, A);
        if last.0 == NOERROR {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(last, (NOERROR, vec![LAYER2_A]), "{}", daemon.log());
}

#[test]
fn sync_job_picks_up_new_snapshot_version() {
    let e = env();
    let d = DirGuard(scratch("sync"));
    // A server of its own whose snapshot directory this test republishes.
    let pubd = d.0.join("pub");
    let csv1 = repo().join("fixtures/lager1-small.csv");
    publish(&e.builder, &e.sign_key, &e.header, &csv1, &pubd, false);
    let server = start_server(&e.server_bin, &e.socket, &e.header, &pubd);
    // The state directory is empty: the first sync fills it after start.
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), server]);
    args.extend(secs("--sync-every", "1"));
    let daemon = start_daemon(&args);
    wait_until("layer 1 from the first sync", 15, || ask(daemon.addr, LAYER1_NAME, A) == (NOERROR, vec![LAYER1_A]));
    assert!(state.join("CURRENT").exists());

    // Version 2 adds a name.
    let mut text = std::fs::read_to_string(&csv1).unwrap();
    text.push_str("ny.example.se,300,192.0.2.99,\n");
    let csv2 = d.0.join("v2.csv");
    std::fs::write(&csv2, text).unwrap();
    publish(&e.builder, &e.sign_key, &e.header, &csv2, &pubd, true);
    let new = Ipv4Addr::new(192, 0, 2, 99);
    wait_until("the new name from layer 1", 15, || ask(daemon.addr, "ny.example.se", A) == (NOERROR, vec![new]));
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    let log = daemon.log();
    assert!(log.contains("version 2"), "{log}");
    assert!(!log.contains("ny.example.se"), "{log}");
}

#[test]
fn header_change_is_applied() {
    let e = env();
    let d = DirGuard(scratch("header"));
    // No local copy (so no manifest pin): the front refuses its files.
    let front = Front::start(&e.server);
    front.no_files.store(true, Ordering::SeqCst);
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), front.url.clone()]);
    args.extend(secs("--header-every", "1"));
    let daemon = start_daemon(&args);
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]));
    let pir = front.pir();
    // Cached: no new PIR query.
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]));
    assert_eq!(front.pir(), pir);
    // The server switches to a new database version. The job fetches the
    // header (the second fetch after the switch began after the first ended).
    front.bump_version();
    let h = front.headers();
    wait_until("the header job", 10, || front.headers() >= h + 2);
    // The new version emptied the layer 2 answers: the name is asked again,
    // with the new version, at once.
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]));
    assert_eq!(front.pir(), pir + 1, "{:?}", front.seen());
}

#[test]
fn sigterm_flushes_stats_and_exits_0() {
    let _ = env();
    for (sig, tag) in [(libc::SIGTERM, "term"), (libc::SIGINT, "int")] {
        let d = DirGuard(scratch(tag));
        let state = d.0.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let mut args = daemon_args(&state, &d.0.join("run"));
        // The periodic write never comes during the test.
        args.extend(secs("--flush-every", "3600"));
        let mut daemon = start_daemon(&args);
        for _ in 0..3 {
            assert_eq!(ask(daemon.addr, "nas.local", A).0, NXDOMAIN);
        }
        let path = state.join("stats.json");
        let local = |v: &StatsView| v.per_layer.get("lokalt").map_or(0, |c| c.lookups);
        let before = StatsView::load(&path).map(|v| local(&v)).unwrap_or(0);
        assert_eq!(before, 0, "{tag}: written before the signal");
        daemon.signal(sig);
        let st = daemon.wait_exit(30).unwrap_or_else(|| panic!("{tag}: still running: {}", daemon.log()));
        assert_eq!(st.code(), Some(0), "{tag}: {}", daemon.log());
        let v = StatsView::load(&path).unwrap();
        assert_eq!(local(&v), 3, "{tag}");
        let log = daemon.log();
        assert!(log.contains("stoppad"), "{tag}: {log}");
        assert!(!log.contains("nas.local"), "{tag}: {log}");
    }
}

#[test]
fn background_jobs_send_no_names() {
    let e = env();
    let d = DirGuard(scratch("nonames"));
    let front = Front::start(&e.server);
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), front.url.clone()]);
    for f in ["--sync-every", "--header-every", "--probe-every", "--flush-every"] {
        args.extend(secs(f, "1"));
    }
    let daemon = start_daemon(&args);
    let mut names = Vec::new();
    for i in 0..50 {
        let (name, qtype) = match i % 6 {
            0 => (LAYER1_NAME.to_string(), A),
            1 => (LAYER2_NAME.to_string(), A),
            2 => (format!("n{i}.example.se"), A),
            3 => (format!("n{i}.example.se"), AAAA),
            4 => (SECURE.to_string(), A),
            _ => (format!("x{i}.secure.{TOP}"), MX),
        };
        ask(daemon.addr, &name, qtype);
        names.push(name);
        std::thread::sleep(Duration::from_millis(60));
    }
    // Every job ran more than once meanwhile.
    wait_until("the jobs", 15, || {
        front.headers() >= 3 && front.count("GET", "/v1/manifest.json") >= 2 && daemon.log().matches("parpoolen mätt").count() >= 2
    });
    let seen = front.seen();
    let pir_len = seen.iter().find(|s| s.method == "POST").map(|s| s.body_len).expect("a PIR query");
    for s in &seen {
        let ok = match s.method.as_str() {
            "GET" => s.url == "/v1/header" || s.url.starts_with("/v1/manifest.") || s.url.starts_with("/v1/files/"),
            "POST" => s.url == "/v1/pir" && s.body_len == pir_len,
            _ => false,
        };
        assert!(ok, "request outside the allowed set: {s:?}");
        assert!(s.method == "POST" || s.body_len == 0, "{s:?}");
        for n in &names {
            assert!(!s.url.contains(n.as_str()), "{s:?}");
        }
    }
    let log = daemon.log();
    for n in &names {
        assert!(!log.contains(n.as_str()), "{log}");
    }
}

#[test]
fn starts_without_server_layer1_miss_goes_to_layer3() {
    let e = env();
    let d = DirGuard(scratch("nosrv"));
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let daemon = start_daemon(&daemon_args(&state, &d.0.join("run")));
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    // Not in layer 1, and no server: straight to layer 3.
    let (rcode, a) = ask(daemon.addr, SECURE, A);
    assert_eq!(rcode, NOERROR, "{}", daemon.log());
    assert!(!a.is_empty(), "no address from layer 3");
    let log = daemon.log();
    assert!(log.contains("lager 2: av"), "{log}");
    assert!(!log.contains(SECURE) && !log.contains(LAYER1_NAME), "{log}");
}

/// A daemon whose next layer 2 lookup hangs: the front takes the PIR query
/// and never answers.
fn daemon_with_hanging_layer2(d: &DirGuard) -> (Front, Daemon, UdpSocket) {
    let e = env();
    let front = Front::start(&e.server);
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), front.url.clone()]);
    args.extend(secs("--flush-every", "3600"));
    let daemon = start_daemon(&args);
    assert_eq!(ask(daemon.addr, "nas.local", A).0, NXDOMAIN);
    front.hang("/v1/pir");
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(&query(4242, LAYER2_NAME, A), daemon.addr).unwrap();
    wait_until("the PIR query at the front", 15, || front.pir() >= 1);
    (front, daemon, s)
}

#[test]
fn sigterm_with_a_hanging_layer2_lookup_exits_0_in_time() {
    let d = DirGuard(scratch("hang"));
    let (_front, mut daemon, _sock) = daemon_with_hanging_layer2(&d);
    let t = Instant::now();
    daemon.signal(libc::SIGTERM);
    let st = daemon.wait_exit(30).unwrap_or_else(|| panic!("still running after 30 s: {}", daemon.log()));
    assert_eq!(st.code(), Some(0), "{}", daemon.log());
    assert!(t.elapsed() < Duration::from_secs(30));
    let v = StatsView::load(&d.0.join("state").join("stats.json")).expect("stats.json written");
    assert_eq!(v.per_layer.get("lokalt").map_or(0, |c| c.lookups), 1);
    let log = daemon.log();
    assert!(log.contains("avslutar ändå"), "{log}");
    assert!(!log.contains(LAYER2_NAME), "{log}");
}

#[test]
fn a_second_signal_exits_at_once() {
    let d = DirGuard(scratch("twice"));
    let (_front, mut daemon, _sock) = daemon_with_hanging_layer2(&d);
    daemon.signal(libc::SIGTERM);
    wait_until("the first signal", 10, || daemon.log().contains("mottagen, stoppar"));
    let t = Instant::now();
    daemon.signal(libc::SIGINT);
    let st = daemon.wait_exit(5).unwrap_or_else(|| panic!("still running: {}", daemon.log()));
    assert_eq!(st.code(), Some(0), "{}", daemon.log());
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(daemon.log().contains("mottagen igen"), "{}", daemon.log());
    assert!(d.0.join("state").join("stats.json").exists());
}

/// A blindfold-server of its own over `pubd`, with version 1 of the layer 1
/// fixture published there (and added to `witness` when given).
fn own_server(d: &DirGuard, witness: Option<&Path>) -> (PathBuf, String) {
    let e = env();
    let pubd = d.0.join("pub");
    publish_witnessed(&e.builder, &e.sign_key, &e.header, &repo().join("fixtures/lager1-small.csv"), &pubd, false, witness);
    let server = start_server(&e.server_bin, &e.socket, &e.header, &pubd);
    (pubd, server)
}

/// Version 2: version 1 plus `ny.example.se` A 192.0.2.99.
fn publish_v2(d: &DirGuard, pubd: &Path, witness: Option<&Path>) {
    let e = env();
    let mut text = std::fs::read_to_string(repo().join("fixtures/lager1-small.csv")).unwrap();
    text.push_str("ny.example.se,300,192.0.2.99,\n");
    let csv2 = d.0.join("v2.csv");
    std::fs::write(&csv2, text).unwrap();
    publish_witnessed(&e.builder, &e.sign_key, &e.header, &csv2, pubd, true, witness);
}

fn sync_cfg(server: &str, state: &Path, witness: Option<&Path>) -> ClientConfig {
    let e = env();
    ClientConfig {
        server: Some(server.to_string()),
        state: Some(state.to_path_buf()),
        pubkey: Some(hex_decode(&e.pubkey_hex).try_into().unwrap()),
        witness: witness.map(|w| w.display().to_string()),
        witness2: None,
        lager3: None,
        cache_entries: 0,
        hosts: None,
    }
}

/// The local copy alone, as the daemon's client sees it.
fn local_client(state: &Path, witness: Option<&Path>) -> Client {
    Client::new(ClientConfig { server: None, ..sync_cfg("http://127.0.0.1:1", state, witness) }).unwrap()
}

#[test]
fn reload_keeps_a_newer_copy_in_use() {
    let d = DirGuard(scratch("older"));
    let (pubd, server) = own_server(&d, None);
    let state = d.0.join("state");
    blindfold_client::sync_layer1(&sync_cfg(&server, &state, None)).unwrap();
    let old = d.0.join("old");
    copy_dir(&state, &old);
    publish_v2(&d, &pubd, None);
    assert_eq!(blindfold_client::sync_layer1(&sync_cfg(&server, &state, None)).unwrap().version, 2);
    let client = local_client(&state, None);
    // The copy on disk goes back to version 1.
    std::fs::remove_dir_all(&state).unwrap();
    copy_dir(&old, &state);
    let err = client.reload_layer1().unwrap_err().to_string();
    assert!(err.contains("äldre"), "{err}");
    let a = client.resolve_addr("ny.example.se").unwrap();
    assert_eq!((a.layer, a.a.clone()), (Some(Layer::Layer1), vec![Ipv4Addr::new(192, 0, 2, 99)]));
}

#[test]
fn reload_reads_the_witness_file_as_the_sync_did() {
    let d = DirGuard(scratch("witness"));
    let w = d.0.join("w.json");
    let (pubd, server) = own_server(&d, Some(&w));
    let state = d.0.join("state");
    blindfold_client::sync_layer1(&sync_cfg(&server, &state, Some(&w))).unwrap();
    let client = local_client(&state, Some(&w));
    assert!(!client.resolve_addr(LAYER1_NAME).unwrap().nxdomain);
    // Version 2 goes into the witness file after the client read it.
    publish_v2(&d, &pubd, Some(&w));
    assert_eq!(blindfold_client::sync_layer1(&sync_cfg(&server, &state, Some(&w))).unwrap().version, 2);
    client.reload_layer1().unwrap();
    let a = client.resolve_addr("ny.example.se").unwrap();
    assert_eq!((a.layer, a.a.clone()), (Some(Layer::Layer1), vec![Ipv4Addr::new(192, 0, 2, 99)]));
}

#[test]
fn sync_is_cut_off_after_its_limit_and_keeps_the_old_copy() {
    let e = env();
    let d = DirGuard(scratch("limit"));
    let front = Front::start(&e.server);
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let before = std::fs::read_to_string(state.join("CURRENT")).unwrap();
    front.hang("/v1/manifest.json");
    let t = Instant::now();
    let err = blindfold_client::sync_layer1_within(&sync_cfg(&front.url, &state, None), Duration::from_secs(1))
        .unwrap_err()
        .to_string();
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(err.contains("för lång tid"), "{err}");
    assert_eq!(std::fs::read_to_string(state.join("CURRENT")).unwrap(), before);
    assert_eq!(blindfold_client::SYNC_LIMIT, Duration::from_secs(300));
}

#[test]
fn a_sync_already_running_makes_another_fail_at_once() {
    let e = env();
    let d = DirGuard(scratch("lock"));
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(state.join(".lock")).unwrap();
    held.lock().unwrap();
    let t = Instant::now();
    let err = blindfold_client::sync_layer1(&sync_cfg(&e.server, &state, None)).unwrap_err().to_string();
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(err.contains("pågår redan"), "{err}");
    drop(held);
    blindfold_client::sync_layer1(&sync_cfg(&e.server, &state, None)).unwrap();
}

// ---- a new version on the server (header and manifest pin together) ----

/// The server's header bytes as the front serves them once it has switched
/// to the next database version (`Front::bump_version`), written to a file
/// that a new manifest can pin.
fn bumped_header(server: &str, out: &Path) {
    let raw = ureq::get(&format!("{server}/v1/header")).call().unwrap();
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut raw.into_reader(), &mut body).unwrap();
    let mut h: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let v = h["db_version"].as_u64().unwrap();
    h["db_version"] = serde_json::json!(v + 1);
    std::fs::write(out, serde_json::to_vec(&h).unwrap()).unwrap();
}

/// A daemon over a front in front of a server of its own, with a local copy
/// pinned to the server's header from its first sync, and layer 2 in use.
fn daemon_with_pinned_copy(d: &DirGuard) -> (PathBuf, String, Front, Daemon) {
    daemon_with_pinned_copy_and(d, &[])
}

/// Like `daemon_with_pinned_copy`, with `extra` daemon arguments.
fn daemon_with_pinned_copy_and(d: &DirGuard, extra: &[&str]) -> (PathBuf, String, Front, Daemon) {
    let (pubd, server) = own_server(d, None);
    let front = Front::start(&server);
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), front.url.clone()]);
    args.extend(extra.iter().map(|s| s.to_string()));
    let daemon = start_daemon(&args);
    wait_until("the first sync", 15, || daemon.log().contains("lager 1 synkat: version 1"));
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]), "{}", daemon.log());
    (pubd, server, front, daemon)
}

fn manifests(front: &Front) -> usize {
    front.count("GET", "/v1/manifest.json")
}

#[test]
fn a_new_version_with_a_new_pin_reaches_layer2_within_seconds() {
    let e = env();
    let d = DirGuard(scratch("newpin"));
    let (pubd, server, front, daemon) = daemon_with_pinned_copy(&d);
    // The night build: a new database version, so a new header, and a new
    // manifest pinned to it, both at once.
    let hdr2 = d.0.join("header2.json");
    bumped_header(&server, &hdr2);
    let mut text = std::fs::read_to_string(repo().join("fixtures/lager1-small.csv")).unwrap();
    text.push_str("ny.example.se,300,192.0.2.99,\n");
    let csv2 = d.0.join("v2.csv");
    std::fs::write(&csv2, text).unwrap();
    publish(&e.builder, &e.sign_key, &hdr2, &csv2, &pubd, true);
    front.bump_version();
    let (h0, p0, m0) = (front.headers(), front.pir(), manifests(&front));
    let t = Instant::now();
    // The first lookup after the switch finds layer 2 stale. It is not
    // SERVFAIL: it goes on to layer 3, and the sync starts at once.
    let (rcode, a) = ask(daemon.addr, SECURE, A);
    assert_eq!(rcode, NOERROR, "{}", daemon.log());
    assert!(!a.is_empty(), "no address from layer 3");
    wait_until("the sync of version 2", 10, || daemon.log().contains("lager 1 synkat: version 2"));
    // The new copy pins the new header, which the sync fetched at once.
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]), "{}", daemon.log());
    assert_eq!(ask(daemon.addr, "ny.example.se", A), (NOERROR, vec![Ipv4Addr::new(192, 0, 2, 99)]));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    // Few requests: one refused PIR query and one answered, the header for
    // the retry and after the sync, one manifest.
    let (h, p, m) = (front.headers() - h0, front.pir() - p0, manifests(&front) - m0);
    assert!(h <= 2 && p <= 2 && m == 1, "headers {h}, pir {p}, manifests {m}: {:?}", front.seen());
    let log = daemon.log();
    for n in [SECURE, LAYER2_NAME, "ny.example.se"] {
        assert!(!log.contains(n), "{log}");
    }
}

#[test]
fn a_stale_server_without_a_new_manifest_gets_few_requests() {
    let d = DirGuard(scratch("stale"));
    let (_pubd, _server, front, daemon) = daemon_with_pinned_copy(&d);
    // A new header, but the manifest still pins the old one.
    front.bump_version();
    let (h0, p0, m0) = (front.headers(), front.pir(), manifests(&front));
    for i in 0..6 {
        // Layer 3 answers (NXDOMAIN, validated), never SERVFAIL.
        let n = format!("p{i}.secure.blindfold.example");
        assert_eq!(ask(daemon.addr, &n, A).0, NXDOMAIN, "{n}: {}", daemon.log());
    }
    wait_until("the sync started by the stale lookup", 10, || manifests(&front) > m0);
    for i in 6..10 {
        let n = format!("p{i}.secure.blindfold.example");
        assert_eq!(ask(daemon.addr, &n, A).0, NXDOMAIN, "{n}: {}", daemon.log());
    }
    std::thread::sleep(Duration::from_millis(500));
    // One refused PIR query and one header for its retry; then the failed
    // setup is given again for 30 s without a request, and the stale header
    // gets no PIR query. The sync found nothing new: the next one started
    // by a lookup waits a minute.
    let (h, p, m) = (front.headers() - h0, front.pir() - p0, manifests(&front) - m0);
    assert_eq!((h, p, m), (1, 1, 1), "{:?}", front.seen());
    assert!(!daemon.log().contains("secure.blindfold.example"), "{}", daemon.log());
}

#[test]
fn frames_refused_with_an_unchanged_header_go_to_layer3_only_briefly() {
    let d = DirGuard(scratch("refused"));
    let (_pubd, _server, front, daemon) = daemon_with_pinned_copy_and(&d, &["--stale-window", "2"]);
    // The server refuses every frame, but its header still matches the pin.
    front.refuse_pir.store(true, Ordering::SeqCst);
    let (h0, p0, m0) = (front.headers(), front.pir(), manifests(&front));
    let t = Instant::now();
    let mut rcodes = Vec::new();
    let mut i = 0;
    // A lookup every 200 ms for 4 s: the gaps are shorter than the window,
    // so it is one spell.
    while t.elapsed() < Duration::from_secs(4) {
        let n = format!("r{i}.secure.blindfold.example");
        rcodes.push(ask(daemon.addr, &n, A).0);
        i += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    // First layer 3 (NXDOMAIN, validated), then SERVFAIL once the window is
    // over, and never back.
    assert_eq!(rcodes.first(), Some(&NXDOMAIN), "{rcodes:?}");
    assert_eq!(rcodes.last(), Some(&SERVFAIL), "{rcodes:?}");
    let first_fail = rcodes.iter().position(|&r| r == SERVFAIL).unwrap();
    assert!(rcodes[..first_fail].iter().all(|&r| r == NXDOMAIN), "{rcodes:?}");
    assert!(rcodes[first_fail..].iter().all(|&r| r == SERVFAIL), "{rcodes:?}");
    // Two refused frames and one header for the first lookup; then the
    // failure is given again without a request. One sync asked for, which
    // found nothing new.
    let (h, p, m) = (front.headers() - h0, front.pir() - p0, manifests(&front) - m0);
    assert_eq!((h, p), (1, 2), "{} lookups: {:?}", rcodes.len(), front.seen());
    assert!(m <= 1, "{m}");
    let log = daemon.log();
    assert!(log.contains("fortfarande inaktuellt"), "{log}");
    assert!(!log.contains("secure.blindfold.example"), "{log}");
}

/// Lookups of fresh names under the secure test zone, one every 200 ms for
/// `secs`, numbered from `*next`. Their RCODEs.
fn pass(daemon: &Daemon, next: &mut u32, secs: f64) -> Vec<u8> {
    let t = Instant::now();
    let mut rcodes = Vec::new();
    while t.elapsed() < Duration::from_secs_f64(secs) {
        rcodes.push(ask(daemon.addr, &format!("q{next}.secure.blindfold.example"), A).0);
        *next += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    rcodes
}

#[test]
fn a_server_that_stays_stale_gets_no_new_window_after_a_quiet_while() {
    let d = DirGuard(scratch("quiet"));
    let (_pubd, _server, front, daemon) = daemon_with_pinned_copy_and(&d, &["--stale-window", "2"]);
    front.refuse_pir.store(true, Ordering::SeqCst);
    let lines = |daemon: &Daemon| daemon.log().matches("fortfarande inaktuellt").count();
    let p0 = front.pir();
    let mut next = 0;
    // First pass: layer 3 within the window, then SERVFAIL, one line.
    let first = pass(&daemon, &mut next, 3.0);
    assert_eq!((first.first(), first.last()), (Some(&NXDOMAIN), Some(&SERVFAIL)), "{first:?}");
    assert_eq!(lines(&daemon), 1, "{}", daemon.log());
    // A quiet while, longer than the window, with the server still between
    // versions.
    std::thread::sleep(Duration::from_secs(3));
    // Second pass: no new window, SERVFAIL at once, and no second line.
    let second = pass(&daemon, &mut next, 1.0);
    assert!(second.iter().all(|&r| r == SERVFAIL), "{second:?}");
    assert_eq!(lines(&daemon), 1, "{}", daemon.log());
    assert_eq!(front.pir() - p0, 2, "{:?}", front.seen());

    // The server answers again: after the pause a PIR lookup gets an
    // answer, which ends the spell. Refused again, a new spell starts with
    // a new window.
    front.refuse_pir.store(false, Ordering::SeqCst);
    wait_until("a layer 2 answer after the pause", 45, || {
        ask(daemon.addr, "example.com", A).0 == NOERROR
    });
    front.refuse_pir.store(true, Ordering::SeqCst);
    // A frame refused once with the header in place, then again after a
    // fresh one: a new spell, layer 3 again.
    assert_eq!(ask(daemon.addr, &format!("q{next}.secure.blindfold.example"), A).0, NXDOMAIN, "{}", daemon.log());
    assert!(!daemon.log().contains("secure.blindfold.example"), "{}", daemon.log());
}

#[test]
fn without_a_sync_a_stale_layer2_is_servfail() {
    let e = env();
    let d = DirGuard(scratch("nosync"));
    let front = Front::start(&e.server);
    // No local copy and no public key: no sync, so no stale hook.
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let args: Vec<String> = daemon_args(&state, &d.0.join("run"))
        .into_iter()
        .scan(false, |skip, a| {
            let keep = !*skip && a != "--pubkey";
            *skip = a == "--pubkey";
            Some(keep.then_some(a))
        })
        .flatten()
        .chain(["--server".to_string(), front.url.clone()])
        .collect();
    let daemon = start_daemon(&args);
    assert!(daemon.log().contains("synk av lager 1 är avstängd"), "{}", daemon.log());
    assert_eq!(ask(daemon.addr, LAYER2_NAME, A), (NOERROR, vec![LAYER2_A]));
    front.refuse_pir.store(true, Ordering::SeqCst);
    let p0 = front.pir();
    assert_eq!(ask(daemon.addr, SECURE, A).0, SERVFAIL, "{}", daemon.log());
    assert_eq!(ask(daemon.addr, "s2.secure.blindfold.example", A).0, SERVFAIL);
    assert_eq!(front.pir() - p0, 2, "{:?}", front.seen());
}

#[test]
fn start_with_a_hanging_header_listens_within_seconds() {
    let e = env();
    let d = DirGuard(scratch("hanghdr"));
    let front = Front::start(&e.server);
    front.hang("/v1/header");
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), front.url.clone()]);
    let t = Instant::now();
    let daemon = start_daemon(&args);
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}: {}", t.elapsed(), daemon.log());
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    assert_eq!(ask(daemon.addr, "x.invalid", A).0, NXDOMAIN);
    assert!(daemon.log().contains("kunde inte hämtas vid start"), "{}", daemon.log());
}

// ---- a stored copy that cannot be used ----

/// The generation directory that `CURRENT` names.
fn generation(state: &Path) -> PathBuf {
    state.join(std::fs::read_to_string(state.join("CURRENT")).unwrap().trim())
}

/// The `undanlagd-*` directories in `state`.
fn set_aside(state: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("undanlagd-"))
        .collect()
}

/// A daemon over the test server whose stored copy `spoil` made unusable,
/// with `pubkey` instead of the test key when given. It must listen at once
/// and answer local names and layer 3; the copy is set aside, not deleted.
fn daemon_with_unusable_copy(d: &DirGuard, pubkey: Option<&str>, spoil: impl FnOnce(&Path)) -> (Daemon, PathBuf) {
    let e = env();
    let state = d.0.join("state");
    copy_dir(&e.state, &state);
    let g = generation(&state);
    let gname = g.file_name().unwrap().to_owned();
    spoil(&g);
    let mut args = daemon_args(&state, &d.0.join("run"));
    if let Some(k) = pubkey {
        args.extend(["--pubkey".into(), k.to_string()]);
    }
    args.extend(["--server".into(), e.server.clone()]);
    let t = Instant::now();
    let daemon = start_daemon(&args);
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(ask(daemon.addr, "x.invalid", A).0, NXDOMAIN, "{}", daemon.log());
    let (rcode, a) = ask(daemon.addr, SECURE, A);
    assert_eq!(rcode, NOERROR, "{}", daemon.log());
    assert!(!a.is_empty(), "no address from layer 3");
    let log = daemon.log();
    assert!(log.contains("går inte att använda") && log.contains("undanlagd-"), "{log}");
    assert!(log.contains("lager 1: efter första synken"), "{log}");
    let aside = set_aside(&state);
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert!(aside[0].join("CURRENT").is_file() && aside[0].join(&gname).is_dir(), "{aside:?}");
    assert!(!log.contains(SECURE), "{log}");
    (daemon, state)
}

/// After the copy was set aside, the sync fetches a new one.
fn synced_again(daemon: &Daemon, state: &Path) {
    wait_until("the sync of a new copy", 15, || daemon.log().contains("lager 1 synkat: version 1"));
    assert!(state.join("CURRENT").is_file());
    assert_eq!(ask(daemon.addr, "alpha.example.net", A), (NOERROR, vec![Ipv4Addr::new(198, 51, 100, 21)]));
    assert_eq!(set_aside(state).len(), 1, "the copy set aside is kept");
}

#[test]
fn a_copy_signed_with_another_key_does_not_keep_the_daemon_from_starting() {
    let e = env();
    let d = DirGuard(scratch("wrongkey"));
    let key2 = d.0.join("other.key");
    let o = Command::new(&e.builder).args(["keygen", "--out"]).arg(&key2).output().unwrap();
    assert!(o.status.success());
    let other = String::from_utf8(o.stdout).unwrap().trim().to_string();
    // The configured key is not the one the copy (and the server) is signed with.
    let (daemon, state) = daemon_with_unusable_copy(&d, Some(&other), |_| {});
    // The sync cannot replace it either (the server is signed with the
    // other key): the daemon keeps running without layer 1.
    wait_until("the failed sync", 15, || daemon.log().contains("synk av lager 1 misslyckades"));
    assert!(!state.join("CURRENT").exists());
    assert_eq!(ask(daemon.addr, "x.invalid", A).0, NXDOMAIN);
}

#[test]
fn a_broken_copy_does_not_keep_the_daemon_from_starting() {
    let d = DirGuard(scratch("broken"));
    let (daemon, state) = daemon_with_unusable_copy(&d, None, |g| {
        let b = std::fs::read(g.join("base.bfs")).unwrap();
        std::fs::write(g.join("base.bfs"), &b[..b.len() / 2]).unwrap();
    });
    synced_again(&daemon, &state);
}

#[test]
fn a_copy_in_a_format_this_version_cannot_read_does_not_keep_the_daemon_from_starting() {
    use ed25519_dalek::Signer;
    use sha2::Digest;
    let e = env();
    let d = DirGuard(scratch("format"));
    let secret: [u8; 32] = std::fs::read(&e.sign_key).unwrap().try_into().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    let (daemon, state) = daemon_with_unusable_copy(&d, None, |g| {
        // A correctly signed snapshot of format version 2, as a later or
        // earlier version of Blindfold might have written.
        let mut b = std::fs::read(g.join("base.bfs")).unwrap();
        let n = b.len() - 64;
        b[4..8].copy_from_slice(&2u32.to_le_bytes());
        let mut h = sha2::Sha256::new();
        h.update(b"blindfold-snapshot-v1");
        h.update(&b[..n]);
        let digest: [u8; 32] = h.finalize().into();
        let sig = key.sign(&digest).to_bytes();
        b[n..].copy_from_slice(&sig);
        std::fs::write(g.join("base.bfs"), &b).unwrap();
    });
    synced_again(&daemon, &state);
}

/// Serves the file `file` at `/w2.json` on loopback, read at each request:
/// the second channel, which the test brings up to date when it wants.
fn second_channel(file: PathBuf) -> (String, Arc<AtomicBool>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}/w2.json", server.server_addr().to_ip().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    std::thread::spawn(move || {
        while !st.load(Ordering::SeqCst) {
            let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
            let _ = match (req.url() == "/w2.json").then(|| std::fs::read(&file).ok()).flatten() {
                Some(b) => req.respond(tiny_http::Response::from_data(b)),
                None => req.respond(tiny_http::Response::empty(404)),
            };
        }
    });
    (url, stop)
}

#[test]
fn a_version_waits_for_the_second_channel_and_is_taken_when_it_arrives() {
    let d = DirGuard(scratch("vittne2"));
    let w = d.0.join("w.json");
    let (pubd, server) = own_server(&d, Some(&w));
    let w2 = d.0.join("w2.json");
    std::fs::copy(&w, &w2).unwrap();
    let (w2_url, stop) = second_channel(w2.clone());
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), server, "--witness".into(), w.display().to_string(), "--vittne2".into(), w2_url.clone()]);
    args.extend(secs("--sync-every", "1"));
    args.extend(secs("--pending-retry", "0.3"));
    args.extend(secs("--vittne2-every", "0.2"));
    let daemon = start_daemon(&args);
    wait_until("the start line", 5, || daemon.log().contains(&format!("andra kanalen: på ({w2_url})")));
    wait_until("layer 1 from the first sync", 15, || ask(daemon.addr, LAYER1_NAME, A) == (NOERROR, vec![LAYER1_A]));
    let status = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(state.join("andra-kanalen.json")).unwrap()).unwrap()
    };
    let s = status();
    assert_eq!(s["on"], true, "{s}");
    assert_eq!(s["url"], w2_url.as_str());
    assert!(s["last_ok_unix"].as_u64().is_some(), "{s}");

    // Version 2 is in the server's witness only: the copy in use stays, and
    // the status says what waits.
    publish_v2(&d, &pubd, Some(&w));
    let new = Ipv4Addr::new(192, 0, 2, 99);
    wait_until("version 2 waiting for the second channel", 15, || {
        status()["waiting"].as_array().is_some_and(|a| a.iter().any(|x| x["version"] == 2))
    });
    assert_ne!(ask(daemon.addr, "ny.example.se", A), (NOERROR, vec![new]));
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    assert!(daemon.log().contains("väntar på den andra kanalen"), "{}", daemon.log());

    // The second channel catches up: the next sync, soon after, takes it.
    std::fs::copy(&w, &w2).unwrap();
    wait_until("the new name from layer 1", 15, || ask(daemon.addr, "ny.example.se", A) == (NOERROR, vec![new]));
    wait_until("nothing waiting", 5, || status()["waiting"].as_array().is_some_and(|a| a.is_empty()));
    assert!(!daemon.log().contains("ny.example.se"), "{}", daemon.log());
    stop.store(true, Ordering::SeqCst);
}

#[test]
fn the_second_channel_off_is_written_for_status() {
    let d = DirGuard(scratch("vittne2-av"));
    let (_pubd, server) = own_server(&d, None);
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), server.clone(), "--witness".into(), format!("{server}/v1/witness.json"), "--vittne2".into(), "av".into()]);
    let daemon = start_daemon(&args);
    wait_until("the start line", 5, || daemon.log().contains("andra kanalen: av"));
    let s: serde_json::Value = serde_json::from_slice(&std::fs::read(state.join("andra-kanalen.json")).unwrap()).unwrap();
    assert_eq!((s["on"].as_bool(), s["witness"].as_bool()), (Some(false), Some(true)), "{s}");
}

#[test]
fn a_restart_without_the_second_channel_keeps_layer2_for_a_confirmed_version() {
    let d = DirGuard(scratch("vittne2-omstart"));
    let w = d.0.join("w.json");
    let (_pubd, server) = own_server(&d, Some(&w));
    let w2 = d.0.join("w2.json");
    std::fs::copy(&w, &w2).unwrap();
    let (w2_url, stop) = second_channel(w2.clone());
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), server, "--witness".into(), w.display().to_string(), "--vittne2".into(), w2_url.clone()]);
    args.extend(secs("--vittne2-every", "0.2"));
    let daemon = start_daemon(&args);
    wait_until("layer 2 confirmed by the second channel", 15, || ask(daemon.addr, LAYER2_NAME, A) == (NOERROR, vec![LAYER2_A]));
    wait_until("layer 1 from the first sync", 15, || ask(daemon.addr, LAYER1_NAME, A) == (NOERROR, vec![LAYER1_A]));
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state.join("andra-kanalen-bekraftat.json")).unwrap()).unwrap();
    assert_eq!(saved["url"], w2_url.as_str(), "{saved}");
    let kinds: Vec<&str> = saved["confirmed"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"pir-header") && kinds.contains(&"snapshot"), "{saved}");
    drop(daemon);

    // The second channel is gone (its port is closed), and the daemon
    // starts again: layer 2 works for the version already confirmed, and
    // the channel is not even asked.
    stop.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    let daemon = start_daemon(&args);
    assert!(daemon.log().contains("poster som båda vittnena har bekräftat lästes"), "{}", daemon.log());
    wait_until("layer 2 after the restart", 15, || ask(daemon.addr, LAYER2_NAME, A) == (NOERROR, vec![LAYER2_A]));
    assert_eq!(ask(daemon.addr, LAYER1_NAME, A), (NOERROR, vec![LAYER1_A]));
    let s: serde_json::Value = serde_json::from_slice(&std::fs::read(state.join("andra-kanalen.json")).unwrap()).unwrap();
    assert!(s["last_try_unix"].is_null(), "the second channel was fetched: {s}");
    assert!(s["waiting"].as_array().is_some_and(|a| a.is_empty()), "{s}");
    let log = daemon.log();
    for n in [LAYER1_NAME, LAYER2_NAME] {
        assert!(!log.contains(n), "{log}");
    }
}

#[test]
fn a_broken_file_of_confirmed_entries_is_set_aside_and_the_daemon_starts() {
    let d = DirGuard(scratch("vittne2-trasig"));
    let w = d.0.join("w.json");
    let (_pubd, server) = own_server(&d, Some(&w));
    let w2 = d.0.join("w2.json");
    std::fs::copy(&w, &w2).unwrap();
    let (w2_url, stop) = second_channel(w2.clone());
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("andra-kanalen-bekraftat.json"), b"{trasig").unwrap();
    let mut args = daemon_args(&state, &d.0.join("run"));
    args.extend(["--server".into(), server, "--witness".into(), w.display().to_string(), "--vittne2".into(), w2_url]);
    args.extend(secs("--vittne2-every", "0.2"));
    let daemon = start_daemon(&args);
    assert!(daemon.log().contains("går inte att använda"), "{}", daemon.log());
    let aside: Vec<_> = std::fs::read_dir(&state)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("andra-kanalen-bekraftat.json.undanlagd-"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(std::fs::read(aside[0].path()).unwrap(), b"{trasig");
    // The channel is fetched as without a saved file, and the new file is good.
    wait_until("layer 2", 15, || ask(daemon.addr, LAYER2_NAME, A) == (NOERROR, vec![LAYER2_A]));
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state.join("andra-kanalen-bekraftat.json")).unwrap()).unwrap();
    assert!(saved["confirmed"].as_array().is_some_and(|a| !a.is_empty()), "{saved}");
    stop.store(true, Ordering::SeqCst);
}

#[test]
fn a_channel_host_without_layer3_or_a_copy_refuses_to_start() {
    if Path::new("/usr/local/lib/blindfold/lager3-standard.json").exists() {
        // The standard list turns layer 3 on; the case cannot arise here.
        return;
    }
    let d = DirGuard(scratch("vittne2-utan-lager3"));
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let base = |extra: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = vec!["--listen".into(), "127.0.0.1:0".into(), "--state".into(), state.display().to_string()];
        v.extend(["--runtime".into(), d.0.join("run").display().to_string()]);
        // A witness URL by IP address: the second channel is on by default,
        // at raw.githubusercontent.com.
        v.extend(["--witness".into(), "http://127.0.0.1:1/v1/witness.json".into()]);
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    for extra in [&[][..], &["--vittne2", "https://vittne.example.org/w.json"][..]] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold-daemon")).args(base(extra)).stdin(Stdio::null()).output().unwrap();
        let text = out(&o);
        assert_eq!(o.status.code(), Some(1), "{extra:?}: {text}");
        assert!(text.contains("Lager 3 är avstängt och ingen kopia av lager 1 finns"), "{text}");
        assert!(text.contains("--lager3") && text.contains("--vittne2 av"), "{text}");
    }
    // Started with the channel off or named by an IP address, it listens.
    for extra in [&["--vittne2", "av"][..], &["--vittne2", "http://127.0.0.1:1/w2.json"][..]] {
        let daemon = start_daemon(&base(extra));
        assert!(daemon.log().contains("lyssnar på"), "{}", daemon.log());
    }
}
