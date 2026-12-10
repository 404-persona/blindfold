//! The lookup flow of `blindfold-client` against local stand-ins only.
//!
//! Blindfold side: the real builder, pird and blindfold-server, set up once
//! per test program (`env()`): the builder runs `pird --gen-header` once,
//! which peaks at about 1.1 GB, so no test makes its own header. Each test
//! reaches the server through its own `Front`, an HTTP pass-through that
//! counts every request and can hold each PIR answer for a while.
//!
//! Layer 3: bf-testdns (signed zones) behind the DNSCrypt resolver on
//! 127.0.0.1:5443 and the loopback-patched relay on 127.0.0.1:5444
//! (testenv/dnscrypt-up.sh), as in the CLI's layer 3 tests. Needs the test
//! tools built first (`cargo build -p blindfold-testenv`, see testenv/README.md).
//!
//! Time is the client's injected clock, so TTLs expire without waiting.

use blindfold_client::{AddrAnswer, Client, ClientConfig, ClientError, Fetched, Layer};
use blindfold_core::DnssecStatus;
use blindfold_l3::{Layer3, Layer3Opts, OdohOpts, ServerList, TrustAnchors};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LAYER1_NAME: &str = "alpha.example.net";
const LAYER2_NAME: &str = "mail.example.se";
/// The top zone bf-testdns serves the zones under (`.test` is local).
const TOP: &str = "blindfold.example";
const SECURE: &str = "www.secure.blindfold.example";
const NX: &str = "nope.secure.blindfold.example";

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

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-flow-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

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

// ---- Blindfold, once per test program ----

/// The children live as long as the test program; they are stopped by PID
/// when the program exits (see `Children::drop` via `at_exit`).
struct Env {
    server: String,
    state: PathBuf,
    pubkey: [u8; 32],
    /// name -> (ttl, A, AAAA) from fixtures/names-small.csv.
    layer2: BTreeMap<String, (u32, Vec<Ipv4Addr>, Vec<Ipv6Addr>)>,
}

static CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());
static ENV_DIR: OnceLock<PathBuf> = OnceLock::new();

extern "C" fn stop_children() {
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

fn parse_layer2(csv: &str) -> BTreeMap<String, (u32, Vec<Ipv4Addr>, Vec<Ipv6Addr>)> {
    let mut m = BTreeMap::new();
    for line in csv.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = line.split(',').collect();
        let a = f[2].split(';').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect();
        let aaaa = f.get(3).unwrap_or(&"").split(';').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect();
        m.insert(f[0].to_string(), (f[1].parse().unwrap(), a, aaaa));
    }
    m
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let pird = pird_binary();
        let (builder, server_bin) = sibling_binaries();
        let dir = scratch("env");
        ENV_DIR.set(dir.clone()).unwrap();
        // SAFETY: registers a plain function without arguments.
        unsafe { atexit(stop_children) };

        // Layer 2 database (the builder runs `pird --gen-header` once).
        let out = dir.join("db");
        let st = Command::new(&builder)
            .arg("--input")
            .arg(repo().join("fixtures/names-small.csv"))
            .args(["--rows", "256", "--cols", "64", "--hash-key", "000102030405060708090a0b0c0d0e0f", "--out"])
            .arg(&out)
            .arg("--pird")
            .arg(&pird)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "builder failed");
        // Signed layer 1 copy pinned to that header.
        let key = dir.join("sign.key");
        let o = Command::new(&builder).args(["keygen", "--out"]).arg(&key).output().unwrap();
        assert!(o.status.success());
        let pubkey_hex = String::from_utf8(o.stdout).unwrap().trim().to_string();
        let pubd = dir.join("pub");
        let st = Command::new(&builder)
            .arg("snapshot")
            .arg("--input")
            .arg(repo().join("fixtures/lager1-small.csv"))
            .arg("--key")
            .arg(&key)
            .arg("--out")
            .arg(&pubd)
            .arg("--pir-header")
            .arg(out.join("header.json"))
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "snapshot failed");

        let socket = dir.join("p.sock");
        assert!(socket.as_os_str().len() < 107);
        let mut cs = CHILDREN.lock().unwrap();
        cs.push(
            Command::new(&pird)
                .arg("--db")
                .arg(out.join("db.bin"))
                .arg("--header")
                .arg(out.join("header.json"))
                .arg("--socket")
                .arg(&socket)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_until("pird socket", 60, || socket.exists());
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        cs.push(
            Command::new(server_bin)
                .args(["--listen", &addr.to_string(), "--pird-socket"])
                .arg(&socket)
                .arg("--header")
                .arg(out.join("header.json"))
                .arg("--snapshot-dir")
                .arg(&pubd)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        drop(cs);
        wait_until("server", 30, || TcpStream::connect(addr).is_ok());
        let server = format!("http://{addr}");

        // The local copy comes from `sync_layer1`, straight from the server.
        let pubkey: [u8; 32] = hex_decode(&pubkey_hex).try_into().unwrap();
        let state = dir.join("state");
        let cfg = ClientConfig {
            server: Some(server.clone()),
            state: Some(state.clone()),
            pubkey: Some(pubkey),
            witness: None,
            witness2: None,
            lager3: None,
            cache_entries: 0,
            hosts: None,
        };
        let rep = blindfold_client::sync_layer1(&cfg).unwrap();
        assert!(matches!(rep.fetched, Fetched::Full));
        assert!(rep.entries > 0);

        let layer2 = parse_layer2(&std::fs::read_to_string(repo().join("fixtures/names-small.csv")).unwrap());
        Env { server, state, pubkey, layer2 }
    })
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

// ---- Front: counting, optionally slow HTTP pass-through ----

struct Front {
    url: String,
    requests: Arc<AtomicUsize>,
    headers: Arc<AtomicUsize>,
    pir: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
    /// Added to the real `db_version`: the front plays a server that has
    /// switched to a newer database (same parameters and contents).
    version_offset: Arc<AtomicU64>,
    /// Non-zero: every `POST /v1/pir` gets this HTTP status (not forwarded).
    pir_status: Arc<AtomicU32>,
    /// Every PIR answer is replaced by zeros of the same length: a 200 that
    /// does not decode ("not in layer 2").
    garbage: Arc<AtomicBool>,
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

/// `db_version` of a request frame (bytes 8..16, little endian).
const FRAME_VERSION: std::ops::Range<usize> = 8..16;

impl Front {
    /// Forwards every request to `upstream`; each `POST /v1/pir` answer is
    /// held for `pir_delay` before it is sent back.
    fn start(upstream: &str, pir_delay: Duration) -> Front {
        Self::start_with(upstream, pir_delay, None)
    }

    /// Like `start`; with `pir_status` every `POST /v1/pir` gets that HTTP
    /// status (and is not forwarded).
    fn start_with(upstream: &str, pir_delay: Duration, pir_status: Option<u16>) -> Front {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let headers = Arc::new(AtomicUsize::new(0));
        let pir = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let version_offset = Arc::new(AtomicU64::new(0));
        let real_version = Arc::new(AtomicU64::new(0));
        let pir_status = Arc::new(AtomicU32::new(u32::from(pir_status.unwrap_or(0))));
        let garbage = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (rq, hq, pq, inf, mx, off, st) = (
            requests.clone(),
            headers.clone(),
            pir.clone(),
            in_flight.clone(),
            max_in_flight.clone(),
            version_offset.clone(),
            stop.clone(),
        );
        let (ps, gb) = (pir_status.clone(), garbage.clone());
        let upstream = upstream.to_string();
        let thread = std::thread::spawn(move || {
            let agent = ureq::AgentBuilder::new().redirects(0).build();
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                rq.fetch_add(1, Ordering::SeqCst);
                let is_pir = req.url() == "/v1/pir";
                if is_pir {
                    pq.fetch_add(1, Ordering::SeqCst);
                }
                if req.url() == "/v1/header" {
                    hq.fetch_add(1, Ordering::SeqCst);
                }
                let (agent, upstream) = (agent.clone(), upstream.clone());
                let (inf, mx, off, real) = (inf.clone(), mx.clone(), off.clone(), real_version.clone());
                let status = ps.load(Ordering::SeqCst);
                let garbage = gb.load(Ordering::SeqCst);
                std::thread::spawn(move || {
                    let n = inf.fetch_add(1, Ordering::SeqCst) + 1;
                    mx.fetch_max(n, Ordering::SeqCst);
                    let mut body = Vec::new();
                    let _ = std::io::Read::read_to_end(req.as_reader(), &mut body);
                    let offset = off.load(Ordering::SeqCst);
                    let mut refused = None;
                    if is_pir {
                        if status != 0 {
                            refused = Some(status as u16);
                        } else if body.len() >= FRAME_VERSION.end {
                            let v = u64::from_le_bytes(body[FRAME_VERSION].try_into().unwrap());
                            let want = real.load(Ordering::SeqCst) + offset;
                            if v != want {
                                // An old version: the real server refuses those too.
                                refused = Some(409);
                            } else {
                                let r = real.load(Ordering::SeqCst).to_le_bytes();
                                body[FRAME_VERSION].copy_from_slice(&r);
                            }
                        }
                    }
                    let (code, mut data) = match refused {
                        Some(code) => (code, Vec::new()),
                        None => {
                            let target = format!("{upstream}{}", req.url());
                            let r = if *req.method() == tiny_http::Method::Post {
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
                    if req.url() == "/v1/header" && code == 200 {
                        let mut h: serde_json::Value = serde_json::from_slice(&data).unwrap();
                        let v = h["db_version"].as_u64().unwrap();
                        real.store(v, Ordering::SeqCst);
                        // The exact bytes stay as they are (the manifest pins them)
                        // until the version is switched.
                        if offset > 0 {
                            h["db_version"] = serde_json::json!(v + offset);
                            data = serde_json::to_vec(&h).unwrap();
                        }
                    }
                    if is_pir && garbage && code == 200 {
                        data = vec![0u8; data.len()];
                    }
                    if is_pir {
                        std::thread::sleep(pir_delay);
                    }
                    inf.fetch_sub(1, Ordering::SeqCst);
                    let _ = req.respond(tiny_http::Response::from_data(data).with_status_code(code));
                });
            }
        });
        Front {
            url,
            requests,
            headers,
            pir,
            in_flight,
            max_in_flight,
            version_offset,
            pir_status,
            garbage,
            stop,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn headers(&self) -> usize {
        self.headers.load(Ordering::SeqCst)
    }

    fn pir(&self) -> usize {
        self.pir.load(Ordering::SeqCst)
    }

    /// The server switches to the next database version.
    fn bump_version(&self) {
        self.version_offset.fetch_add(1, Ordering::SeqCst);
    }

    /// From now on every PIR answer is a 200 that does not decode.
    fn set_garbage(&self, on: bool) {
        self.garbage.store(on, Ordering::SeqCst);
    }

    /// From now on every PIR request gets `code` (0: forward again).
    fn set_pir_status(&self, code: u16) {
        self.pir_status.store(u32::from(code), Ordering::SeqCst);
    }
}

// ---- layer 3 that must never be reached ----

/// Takes UDP datagrams and TCP connections on one loopback port, counts them
/// and never answers.
struct BlackHole {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for BlackHole {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl BlackHole {
    fn start() -> BlackHole {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (st, h) = (stop.clone(), hits.clone());
        let t1 = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                if sock.recv_from(&mut buf).is_ok() {
                    h.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let (st, h) = (stop.clone(), hits.clone());
        let t2 = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok(_) => {
                        h.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        BlackHole { addr, hits, stop, threads: vec![t1, t2] }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn sdns(raw: Vec<u8>) -> String {
    use base64::Engine;
    format!("sdns://{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

fn lp(out: &mut Vec<u8>, s: &[u8]) {
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

/// A layer 3 whose only pair is a DNSCrypt relay and resolver that are both
/// black holes: any use of layer 3 shows up in `hits`.
fn dead_layer3() -> (Layer3, BlackHole, BlackHole) {
    let (relay, resolver) = (BlackHole::start(), BlackHole::start());
    let mut r = vec![0x81];
    lp(&mut r, relay.addr.to_string().as_bytes());
    let relay_stamp = sdns(r);
    let mut r = vec![0x01];
    r.extend_from_slice(&7u64.to_le_bytes());
    lp(&mut r, resolver.addr.to_string().as_bytes());
    lp(&mut r, &[7u8; 32]);
    lp(&mut r, b"2.dnscrypt-cert.blackhole.test");
    let resolver_stamp = sdns(r);
    let list = serde_json::json!({"format": 1, "deny_operators": [], "servers": [
        {"name": "dead-relay", "role": "relay", "operator": "op-a", "stamp": relay_stamp},
        {"name": "dead-resolver", "role": "resolver", "operator": "op-b", "stamp": resolver_stamp},
    ]});
    let list = ServerList::from_json(&serde_json::to_vec(&list).unwrap()).unwrap();
    let opts = Layer3Opts { timeout: Duration::from_millis(300), total_timeout: Duration::from_secs(1), ..Layer3Opts::default() };
    (Layer3::new(list, TrustAnchors::root(), opts).unwrap(), relay, resolver)
}

/// A clock the test moves forward.
struct Clock(Arc<AtomicU64>);

impl Clock {
    fn new() -> Clock {
        Clock(Arc::new(AtomicU64::new(1_800_000_000)))
    }
    fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
    fn source(&self) -> Arc<dyn Fn() -> u64 + Send + Sync> {
        let c = self.0.clone();
        Arc::new(move || c.load(Ordering::SeqCst))
    }
}

/// The timing test runs alone (write lock); every other test that uses the
/// shared pird holds a read lock, so their queries do not skew its time.
static PIRD_USE: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn shared() -> std::sync::RwLockReadGuard<'static, ()> {
    PIRD_USE.read().unwrap_or_else(|e| e.into_inner())
}

fn cfg(server: Option<&str>, state: Option<&Path>, cache: usize) -> ClientConfig {
    ClientConfig {
        server: server.map(str::to_string),
        state: state.map(Path::to_path_buf),
        pubkey: Some(env().pubkey),
        witness: None,
        witness2: None,
        lager3: None,
        cache_entries: cache,
        hosts: None,
    }
}

fn v4(a: &AddrAnswer) -> Vec<Ipv4Addr> {
    a.a.clone()
}

// ---- tests ----

#[test]
fn layer1_hit_sends_nothing() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let client = Client::new(cfg(Some(&front.url), Some(&e.state), 1000)).unwrap();
    let a = client.resolve_addr(LAYER1_NAME).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer1));
    assert!(!a.from_cache);
    assert!(!a.a.is_empty() || !a.aaaa.is_empty());
    assert!(a.os_ttl <= 30);
    assert!(a.relay.is_none() && a.resolver.is_none());
    // Mixed case and a trailing dot are the same name.
    let b = client.resolve_addr(&format!("{}.", LAYER1_NAME.to_uppercase())).unwrap();
    assert_eq!(b.layer, Some(Layer::Layer1));
    assert_eq!(b.a, a.a);
    assert_eq!(front.requests(), 0, "a layer 1 hit made a request to Blindfold");
}

#[test]
fn layer2_hit_then_cache_hit() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let clock = Clock::new();
    let client = Client::new_with_clock(cfg(Some(&front.url), Some(&e.state), 1000), clock.source()).unwrap();
    let (ttl, a4, a6) = e.layer2[LAYER2_NAME].clone();
    let a = client.resolve_addr(LAYER2_NAME).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer2));
    assert!(!a.from_cache);
    assert_eq!(v4(&a), a4);
    assert_eq!(a.aaaa, a6);
    assert!(!a.nxdomain);
    assert_eq!(a.os_ttl, ttl.min(30));
    assert_eq!(a.dnssec, Some(DnssecStatus::Unsigned));
    assert_eq!(front.pir(), 1);
    let sent = front.requests();
    clock.advance(10);
    let b = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(b.from_cache, "second lookup did not come from the cache");
    assert_eq!(b.layer, Some(Layer::Layer2));
    assert_eq!(b.a, a.a);
    assert_eq!(b.os_ttl, 30);
    assert_eq!(front.requests(), sent, "a cache hit made a request");
}

#[test]
fn resolve_layer2_answer_then_from_cache_is_protected() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let client = Client::new(cfg(Some(&front.url), Some(&e.state), 1000)).unwrap();
    let (_, a4, _) = e.layer2[LAYER2_NAME].clone();
    let a = client.resolve(LAYER2_NAME, 1).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer2));
    assert!(a.protected && !a.from_cache);
    assert_eq!(a.records.len(), a4.len());
    assert_eq!(front.pir(), 1);
    let b = client.resolve(LAYER2_NAME, 1).unwrap();
    assert_eq!(b.layer, Some(Layer::Layer2));
    assert!(b.protected && b.from_cache, "{b:?}");
    assert_eq!(b.records, a.records.iter().cloned().map(|mut r| { r.ttl = b.os_ttl; r }).collect::<Vec<_>>());
    assert_eq!(front.pir(), 1, "a cache hit made a PIR query");
    // A layer 1 name: protected, never from the cache.
    let c = client.resolve(LAYER1_NAME, 1).unwrap();
    assert_eq!(c.layer, Some(Layer::Layer1));
    assert!(c.protected && !c.from_cache);
}

#[test]
fn stale_layer2_answer_is_served_with_os_ttl_30() {
    let e = env();
    let _shared = shared();
    // Each PIR answer is held, so the second stale hit comes while the
    // background refresh is still out.
    let front = Front::start(&e.server, Duration::from_millis(300));
    let clock = Clock::new();
    let client = Client::new_with_clock(cfg(Some(&front.url), None, 1000), clock.source()).unwrap();
    let (ttl, a4, _) = e.layer2[LAYER2_NAME].clone();
    let a = client.resolve_addr(LAYER2_NAME).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer2));
    assert!(!a.stale);
    let pir = front.pir();
    clock.advance(u64::from(ttl) + 3600);
    // Served at once, marked stale, with 30 s for the system.
    for _ in 0..2 {
        let b = client.resolve_addr(LAYER2_NAME).unwrap();
        assert!(b.from_cache && b.stale);
        assert_eq!(b.layer, Some(Layer::Layer2));
        assert_eq!(b.os_ttl, 30);
        assert_eq!(v4(&b), a4);
    }
    // Exactly one refresh in the background, through layer 2.
    wait_until("background refresh", 10, || client.refreshes_in_flight() == 0);
    assert_eq!(front.pir(), pir + 1, "not exactly one background refresh");
    let c = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(c.from_cache && !c.stale, "the refresh did not replace the stale entry");
    assert_eq!(v4(&c), a4);
    assert_eq!(front.pir(), pir + 1);
}

#[test]
fn refresh_not_in_layer2_removes_entry() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let clock = Clock::new();
    let client = Client::new_with_clock(cfg(Some(&front.url), None, 1000), clock.source()).unwrap();
    let (ttl, a4, _) = e.layer2[LAYER2_NAME].clone();
    client.resolve_addr(LAYER2_NAME).unwrap();
    clock.advance(u64::from(ttl) + 60);
    // The database no longer has the name: the refresh gets "not in layer 2".
    front.set_garbage(true);
    let pir = front.pir();
    let b = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(b.from_cache && b.stale);
    wait_until("background refresh", 10, || client.refreshes_in_flight() == 0);
    assert_eq!(front.pir(), pir + 1);
    // The entry is gone: the next lookup takes the usual way (no layer 3
    // here, so "not in layer 2" ends as NoLayer3) ...
    let r = client.resolve_addr(LAYER2_NAME);
    assert!(matches!(r, Err(ClientError::NoLayer3)), "the entry survived the refresh: {r:?}");
    assert_eq!(front.pir(), pir + 2);
    // ... and with the name back, a normal layer 2 answer.
    front.set_garbage(false);
    let c = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(!c.from_cache && !c.stale);
    assert_eq!(c.layer, Some(Layer::Layer2));
    assert_eq!(v4(&c), a4);
}

#[test]
fn refresh_never_reaches_layer3() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let (l3, relay, resolver) = dead_layer3();
    let clock = Clock::new();
    let mut c = cfg(Some(&front.url), None, 1000);
    c.lager3 = Some(l3);
    let client = Client::new_with_clock(c, clock.source()).unwrap();
    let names = ["mail.example.se", "shop.example.se"];
    for n in names {
        assert_eq!(client.resolve_addr(n).unwrap().layer, Some(Layer::Layer2));
    }
    // Past both TTLs (600 s and 300 s), well within the 6 h of stale use.
    clock.advance(700);
    // Refresh 1 gets "not in layer 2", refresh 2 an error (500 twice).
    front.set_garbage(true);
    assert!(client.resolve_addr(names[0]).unwrap().stale);
    wait_until("background refresh", 10, || client.refreshes_in_flight() == 0);
    front.set_garbage(false);
    front.set_pir_status(500);
    assert!(client.resolve_addr(names[1]).unwrap().stale);
    wait_until("background refresh", 10, || client.refreshes_in_flight() == 0);
    // The failed refresh keeps the stale entry.
    assert!(client.resolve_addr(names[1]).unwrap().stale);
    wait_until("background refresh", 10, || client.refreshes_in_flight() == 0);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(relay.hits() + resolver.hits(), 0, "a refresh went to layer 3");
}

#[test]
fn concurrent_refused_queries_share_one_new_header() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::from_millis(50));
    let client = Arc::new(Client::new(cfg(Some(&front.url), None, 1000)).unwrap());
    client.refresh_header().unwrap();
    assert_eq!(front.headers(), 1);
    // Every query below carries the old version and is refused with 409.
    front.bump_version();
    let names: Vec<String> = e.layer2.keys().take(8).cloned().collect();
    let handles: Vec<_> = names
        .iter()
        .map(|n| {
            let (c, n) = (client.clone(), n.clone());
            std::thread::spawn(move || (n.clone(), c.resolve_addr(&n)))
        })
        .collect();
    for h in handles {
        let (n, r) = h.join().unwrap();
        let a = r.unwrap_or_else(|e| panic!("lookup failed: {e}"));
        assert_eq!(a.layer, Some(Layer::Layer2));
        assert_eq!(a.a, e.layer2[&n].1);
    }
    assert_eq!(front.headers(), 2, "the refused queries fetched {} new headers", front.headers() - 1);
}

#[test]
fn layer2_answer_more_than_six_hours_past_ttl_is_not_served() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let clock = Clock::new();
    let client = Client::new_with_clock(cfg(Some(&front.url), None, 1000), clock.source()).unwrap();
    let (ttl, a4, _) = e.layer2[LAYER2_NAME].clone();
    client.resolve_addr(LAYER2_NAME).unwrap();
    let pir = front.pir();
    clock.advance(u64::from(ttl) + 6 * 3600);
    let b = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(!b.from_cache && !b.stale, "an answer older than TTL + 6 h was served");
    assert_eq!(b.layer, Some(Layer::Layer2));
    assert_eq!(v4(&b), a4);
    assert_eq!(front.pir(), pir + 1, "the lookup was not made again in layer 2");
}

#[test]
fn version_change_empties_layer2_entries() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let client = Client::new(cfg(Some(&front.url), None, 1000)).unwrap();
    client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(client.resolve_addr(LAYER2_NAME).unwrap().from_cache);
    // Same header again: the entry stays.
    client.refresh_header().unwrap();
    assert!(client.resolve_addr(LAYER2_NAME).unwrap().from_cache);
    // A new database version: layer 2 entries go.
    front.bump_version();
    client.refresh_header().unwrap();
    let pir = front.pir();
    let a = client.resolve_addr(LAYER2_NAME).unwrap();
    assert!(!a.from_cache, "an answer from the old database version was served");
    assert_eq!(a.layer, Some(Layer::Layer2));
    assert_eq!(front.pir(), pir + 1);
}

#[test]
fn server_version_switch_refetches_header_and_never_uses_layer3() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let (l3, relay, resolver) = dead_layer3();
    let mut c = cfg(Some(&front.url), None, 1000);
    c.lager3 = Some(l3);
    let client = Client::new(c).unwrap();
    client.refresh_header().unwrap();
    assert_eq!(front.headers(), 1);
    // The server moves on; the client's next query carries the old version.
    front.bump_version();
    let (_, a4, a6) = e.layer2[LAYER2_NAME].clone();
    let a = client.resolve_addr(LAYER2_NAME).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer2), "{a:?}");
    assert_eq!((a.a.clone(), a.aaaa.clone()), (a4, a6));
    assert_eq!(front.headers(), 2, "no new header after the refused query");
    assert_eq!(front.pir(), 2);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(relay.hits() + resolver.hits(), 0, "the name went to layer 3");
}

#[test]
fn pir_status_500_is_layer2_error_and_never_layer3() {
    let e = env();
    let _shared = shared();
    let front = Front::start_with(&e.server, Duration::ZERO, Some(500));
    let (l3, relay, resolver) = dead_layer3();
    let mut c = cfg(Some(&front.url), None, 1000);
    c.lager3 = Some(l3);
    let client = Client::new(c).unwrap();
    let r = client.resolve_addr(LAYER2_NAME);
    assert!(matches!(r, Err(ClientError::Layer2(_))), "{r:?}");
    let msg = r.unwrap_err().to_string();
    assert!(!msg.contains("example"), "{msg}");
    // One more try after a fresh header, then the error.
    assert_eq!(front.headers(), 2);
    assert_eq!(front.pir(), 2);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(relay.hits() + resolver.hits(), 0, "the name went to layer 3");
}

#[test]
fn unreachable_server_is_tried_again_only_after_30_s() {
    // Accepts and closes every connection at once: no usable answer.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (cn, st) = (conns.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        while !st.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((c, _)) => {
                    cn.fetch_add(1, Ordering::SeqCst);
                    drop(c);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    let client = Client::new(ClientConfig {
        server: Some(format!("http://{addr}")),
        state: None,
        pubkey: None,
        witness: None,
        witness2: None,
        lager3: None,
        cache_entries: 100,
        hosts: None,
    })
    .unwrap();
    let r = client.resolve_addr(LAYER2_NAME);
    assert!(matches!(r, Err(ClientError::Layer2(_))), "{r:?}");
    let after_first = conns.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    let start = Instant::now();
    for _ in 0..3 {
        let r = client.resolve_addr("www.example.se");
        assert!(matches!(r, Err(ClientError::Layer2(_))), "{r:?}");
    }
    assert!(start.elapsed() < Duration::from_millis(500), "lookups waited for the server");
    assert_eq!(conns.load(Ordering::SeqCst), after_first, "a new setup within 30 s");
    stop.store(true, Ordering::SeqCst);
    t.join().unwrap();
}

#[test]
fn concurrent_layer2_lookups_overlap() {
    let e = env();
    let _alone = PIRD_USE.write().unwrap_or_else(|e| e.into_inner());
    let front = Front::start(&e.server, Duration::from_millis(200));
    let client = Arc::new(Client::new(cfg(Some(&front.url), None, 1000)).unwrap());
    // The header is fetched once before the clock starts, so only PIR queries are timed.
    client.refresh_header().unwrap();
    let names: Vec<String> = e.layer2.keys().take(16).cloned().collect();
    assert_eq!(names.len(), 16);
    let start = Instant::now();
    let handles: Vec<_> = names
        .iter()
        .map(|n| {
            let (c, n) = (client.clone(), n.clone());
            std::thread::spawn(move || (n.clone(), c.resolve_addr(&n)))
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let elapsed = start.elapsed();
    eprintln!("16 samtidiga uppslag i lager 2: {elapsed:?}");
    // Every answer was decoded with its own query's secret.
    for (n, r) in &results {
        let a = r.as_ref().unwrap_or_else(|e| panic!("lookup failed: {e}"));
        let (_, a4, a6) = &e.layer2[n];
        assert_eq!(a.layer, Some(Layer::Layer2));
        assert!(!a.from_cache);
        assert_eq!(&a.a, a4);
        assert_eq!(&a.aaaa, a6);
    }
    assert_eq!(front.pir(), 16);
    assert!(
        elapsed < Duration::from_millis(16 * 200 / 2),
        "16 lookups took {elapsed:?}: they waited for each other"
    );
    assert!(front.max_in_flight.load(Ordering::SeqCst) > 1, "PIR queries never overlapped");
    assert_eq!(front.in_flight.load(Ordering::SeqCst), 0);
}

#[test]
fn invalid_name_sends_nothing() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let client = Client::new(cfg(Some(&front.url), Some(&e.state), 1000)).unwrap();
    // Invalid by `blindfold_proto::normalize`: empty, not ASCII, too long.
    for bad in ["", ".", "räksmörgås.example.se", &"a".repeat(300)] {
        let r = client.resolve_addr(bad);
        assert!(matches!(r, Err(ClientError::InvalidName)), "{bad:?}");
    }
    assert_eq!(front.requests(), 0);
    // The error text carries no name.
    assert_eq!(ClientError::InvalidName.to_string(), "ogiltigt namn");
}

#[test]
fn not_in_layer2_without_layer3_is_no_layer3() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let client = Client::new(cfg(Some(&front.url), None, 1000)).unwrap();
    let r = client.resolve_addr("not-there.example.se");
    assert!(matches!(r, Err(ClientError::NoLayer3)), "{r:?}");
    let msg = r.unwrap_err().to_string();
    assert!(!msg.contains("not-there"), "{msg}");
    assert_eq!(front.pir(), 1);
}

// ---- layer 3 ----

/// bf-testdns plus resolver and relay (fixed ports). Dropping it stops them.
struct DnsEnv {
    dir: PathBuf,
    testdns: Option<Child>,
    up: bool,
}

impl Drop for DnsEnv {
    fn drop(&mut self) {
        if self.up {
            let _ = Command::new(repo().join("testenv/dnscrypt-down.sh"))
                .arg(&self.dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(mut c) = self.testdns.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_dns() -> (DnsEnv, Layer3) {
    for t in ["testenv/.bin/bin/encrypted-dns", "testenv/.bin/loopback/bin/encrypted-dns"] {
        assert!(repo().join(t).exists(), "{t} saknas: kör testenv/dnscrypt-up.sh en gång (se testenv/README.md)");
    }
    let testdns = target_dir().join("debug/bf-testdns");
    assert!(testdns.exists(), "bf-testdns saknas: cargo build -p blindfold-testenv");
    let dir = scratch("dns");
    let anchor = dir.join("anchor.ds");
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut env = DnsEnv { dir: dir.clone(), testdns: None, up: false };
    env.testdns = Some(
        Command::new(testdns)
            .args(["--listen", &format!("127.0.0.1:{port}"), "--top", TOP, "--anchor-out"])
            .arg(&anchor)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("bf-testdns anchor", 20, || anchor.exists());
    std::thread::sleep(Duration::from_millis(50));
    env.up = true;
    let o = Command::new(repo().join("testenv/dnscrypt-up.sh"))
        .arg(&dir)
        .arg(port.to_string())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "dnscrypt-up.sh failed: {}", String::from_utf8_lossy(&o.stderr));
    let list = ServerList::from_json(&std::fs::read(dir.join("lager3.json")).unwrap()).unwrap();
    let anchors = TrustAnchors::from_ds_file(&std::fs::read_to_string(&anchor).unwrap()).unwrap();
    let opts = Layer3Opts { odoh: OdohOpts { allow_plain_http_to_loopback: true }, ..Layer3Opts::default() };
    let l3 = Layer3::new(list, anchors, opts).unwrap();
    (env, l3)
}

#[test]
fn layer3_answer_is_never_served_stale() {
    let (_dns, l3) = start_dns();
    let clock = Clock::new();
    let mut c = cfg(None, None, 1000);
    c.lager3 = Some(l3);
    let client = Client::new_with_clock(c, clock.source()).unwrap();
    let a = client.resolve_addr(SECURE).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer3));
    assert!(!a.from_cache);
    assert_eq!(a.dnssec, Some(DnssecStatus::Validated));
    assert!(a.os_ttl > 0 && a.os_ttl <= 300, "{}", a.os_ttl);
    assert!(a.relay.is_some() && a.resolver.is_some());
    // Fresh: from the cache, with the remaining TTL.
    clock.advance(1);
    let b = client.resolve_addr(SECURE).unwrap();
    assert!(b.from_cache);
    assert_eq!(b.layer, Some(Layer::Layer3));
    assert_eq!(b.os_ttl, a.os_ttl - 1);
    assert_eq!(b.a, a.a);
    // Expired: never served stale, asked again.
    clock.advance(u64::from(a.os_ttl));
    let c = client.resolve_addr(SECURE).unwrap();
    assert!(!c.from_cache, "an expired layer 3 answer was served from the cache");
    assert_eq!(c.layer, Some(Layer::Layer3));
    assert_eq!(c.dnssec, Some(DnssecStatus::Validated));
    assert!(!c.stale);

    // Negative answers: cached for 30 s, never served after that. (Same test,
    // since the resolver and relay use fixed ports.)
    let n = client.resolve_addr(NX).unwrap();
    assert!(n.nxdomain && n.a.is_empty() && n.aaaa.is_empty());
    assert!(!n.from_cache);
    assert_eq!(n.os_ttl, 30);
    clock.advance(10);
    let m = client.resolve_addr(NX).unwrap();
    assert!(m.from_cache && m.nxdomain && !m.stale);
    assert_eq!(m.os_ttl, 20);
    clock.advance(20);
    let o = client.resolve_addr(NX).unwrap();
    assert!(!o.from_cache, "an expired negative answer was served");
    assert!(o.nxdomain);
}

// ---- the second channel ----

/// Serves `/w1.json` and `/w2.json` from memory on loopback; the test
/// changes them between lookups.
struct Witnesses {
    url: String,
    w1: Arc<Mutex<Vec<u8>>>,
    w2: Arc<Mutex<Option<Vec<u8>>>>,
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
    fn start() -> Witnesses {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let w1 = Arc::new(Mutex::new(b"[]".to_vec()));
        let w2 = Arc::new(Mutex::new(Some(b"[]".to_vec())));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, b, h, st) = (w1.clone(), w2.clone(), hits.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                let body = match req.url() {
                    "/w1.json" => Some(a.lock().unwrap().clone()),
                    "/w2.json" => {
                        h.fetch_add(1, Ordering::SeqCst);
                        b.lock().unwrap().clone()
                    }
                    _ => None,
                };
                let _ = match body {
                    Some(b) => req.respond(tiny_http::Response::from_data(b)),
                    None => req.respond(tiny_http::Response::empty(404)),
                };
            }
        });
        Witnesses { url, w1, w2, w2_hits: hits, stop, thread: Some(thread) }
    }

    fn set(slot: &Mutex<Vec<u8>>, entries: &[(&str, u64, String)]) {
        *slot.lock().unwrap() = list(entries);
    }

    fn set_w2(&self, entries: Option<&[(&str, u64, String)]>) {
        *self.w2.lock().unwrap() = entries.map(list);
    }
}

fn list(entries: &[(&str, u64, String)]) -> Vec<u8> {
    let v: Vec<serde_json::Value> =
        entries.iter().map(|(k, v, s)| serde_json::json!({"kind": k, "version": v, "sha256": s})).collect();
    serde_json::to_vec(&v).unwrap()
}

/// The server's header: its `db_version` and the checksum of its exact bytes.
fn header_entry(server: &str) -> (u64, String) {
    use sha2::Digest;
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut ureq::get(&format!("{server}/v1/header")).call().unwrap().into_reader(), &mut body)
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (v["db_version"].as_u64().unwrap(), hex::encode(sha2::Sha256::digest(&body)))
}

#[test]
fn header_waiting_for_the_second_channel_sends_names_to_layer3_without_pir() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let w = Witnesses::start();
    let (version, sha) = header_entry(&e.server);
    Witnesses::set(&w.w1, &[("pir-header", version, sha.clone())]);
    let w2 = Arc::new(
        blindfold_client::SecondChannel::new(&format!("{}/w2.json", w.url)).unwrap().with_refetch_after(Duration::ZERO),
    );
    let (l3, relay, resolver) = dead_layer3();
    let mut c = cfg(Some(&front.url), Some(&e.state), 1000);
    c.witness = Some(format!("{}/w1.json", w.url));
    c.witness2 = Some(w2.clone());
    c.lager3 = Some(l3);
    let client = Client::new(c).unwrap();

    // The header is in the server's witness but not in the second channel:
    // no PIR query, and the name goes on to layer 3 (dead here).
    let r = client.resolve_addr(LAYER2_NAME);
    assert!(matches!(r, Err(ClientError::Layer3(_))), "{r:?}");
    assert!(relay.hits() + resolver.hits() > 0, "layer 3 was not tried");
    assert_eq!(front.pir(), 0, "a PIR query with a header the second channel does not list");
    let st = w2.status();
    assert!(st.last_ok_unix.is_some());
    assert_eq!(st.waiting.len(), 1, "{st:?}");
    assert_eq!((st.waiting[0].kind.as_str(), st.waiting[0].version, st.waiting[0].conflict), ("pir-header", version, false));
    // Layer 1 still answers from the copy in use.
    assert_eq!(client.resolve_addr(LAYER1_NAME).unwrap().layer, Some(Layer::Layer1));

    // Listed there with another checksum: the same, and marked.
    w.set_w2(Some(&[("pir-header", version, "00".repeat(32))]));
    let r = client.refresh_header();
    assert!(matches!(r, Err(ClientError::AwaitingSecondChannel(ref m)) if m.contains("annan kontrollsumma")), "{r:?}");
    assert!(w2.status().waiting[0].conflict);
    assert_eq!(front.pir(), 0);

    // Not reachable (404 here): the same as missing.
    w.set_w2(None);
    let r = client.refresh_header();
    assert!(matches!(r, Err(ClientError::AwaitingSecondChannel(ref m)) if m.contains("HTTP 404")), "{r:?}");
    assert_eq!(front.pir(), 0);

    // The second channel catches up: it is fetched again, the header is
    // used, and the lookup is a blind query in layer 2.
    w.set_w2(Some(&[("pir-header", version, sha.clone())]));
    let hits = w.w2_hits.load(Ordering::SeqCst);
    client.refresh_header().unwrap();
    assert_eq!(w.w2_hits.load(Ordering::SeqCst), hits + 1);
    assert!(w2.status().waiting.is_empty(), "{:?}", w2.status());
    let mut t = blindfold_client::Trace::default();
    let a = client.resolve_addr_traced(LAYER2_NAME, &mut t).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer2));
    assert_eq!(t.second, Some(true));
    assert!(!t.awaiting_second);
    assert_eq!(front.pir(), 1);
    // Confirmed once is kept: a new setup does not fetch the second channel again.
    let hits = w.w2_hits.load(Ordering::SeqCst);
    client.refresh_header().unwrap();
    assert_eq!(w.w2_hits.load(Ordering::SeqCst), hits);
}

#[test]
fn header_waiting_for_the_second_channel_without_layer3_is_an_error_without_pir() {
    let e = env();
    let _shared = shared();
    let front = Front::start(&e.server, Duration::ZERO);
    let w = Witnesses::start();
    let (version, sha) = header_entry(&e.server);
    Witnesses::set(&w.w1, &[("pir-header", version, sha)]);
    let mut c = cfg(Some(&front.url), None, 1000);
    c.witness = Some(format!("{}/w1.json", w.url));
    // Nothing listens on port 1.
    c.witness2 = Some(Arc::new(blindfold_client::SecondChannel::new("http://127.0.0.1:1/w2.json").unwrap()));
    let client = Client::new(c).unwrap();
    let mut t = blindfold_client::Trace::default();
    let r = client.resolve_addr_traced(LAYER2_NAME, &mut t);
    assert!(matches!(r, Err(ClientError::AwaitingSecondChannel(ref m)) if m.contains("kunde inte nås")), "{r:?}");
    assert!(t.awaiting_second);
    assert!(!r.unwrap_err().to_string().contains("mail"), "the error names the name");
    assert_eq!(front.pir(), 0);
}
