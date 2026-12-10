//! `blindfold-daemon` as a DNS service, against local stand-ins only.
//!
//! Most tests run the service in-process with `serve` on `127.0.0.1:0` and
//! stop it with `Handle::stop`. Two tests start the binary: the refusal of a
//! host name in `--server` on port 53 (in a private network namespace, so
//! that even a faulty daemon could not bind the computer's port 53), and the
//! check that no lookup uses the system resolver.
//!
//! Blindfold side (layers 1 and 2): the real builder, pird and
//! blindfold-server, set up once per test program (`env()`, as in
//! blindfold-client's tests/flow.rs): the builder runs `pird --gen-header`
//! once, which peaks at about 1.1 GB.
//!
//! Layer 3: bf-testdns (signed zones under `blindfold.example`) behind the
//! DNSCrypt resolver on 127.0.0.1:5443 and the loopback-patched relay on
//! 127.0.0.1:5444 (testenv/dnscrypt-up.sh), also once per test program.
//! Dead layer 3 relays are `BlackHole`s that never answer.
//!
//! "No system resolver": the binary runs in a private user and mount
//! namespace (`unshare -rm`) where /etc/nsswitch.conf, /etc/hosts,
//! /etc/resolv.conf and /etc/host.conf are bind-mounted copies watched with
//! inotify, as in blindfold-cli's tests/layer3.rs.
//!
//! Needs the test tools built first (`cargo build -p blindfold-testenv`, and
//! testenv/dnscrypt-up.sh once for encrypted-dns, see testenv/README.md).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use blindfold_client::hickory_proto::op::Message;
use blindfold_client::hickory_proto::rr::RData;
use blindfold_client::{Client, ClientConfig, Fetched};
use blindfold_daemon::server::{serve, Handle, ServeOpts};
use blindfold_l3::{Layer3, ServerList, TrustAnchors};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Only in layer 1 (fixtures/lager1-small.csv): A 192.0.2.10.
const LAYER1_NAME: &str = "www.example.se";
/// Only in layer 2 (fixtures/names-small.csv): A 192.0.2.25.
const LAYER2_NAME: &str = "mail.example.se";
/// The top zone bf-testdns serves the zones under (`.test` is local).
const TOP: &str = "blindfold.example";
const SECURE: &str = "www.secure.blindfold.example";
const BOGUS: &str = "www.bogus.blindfold.example";
/// A TXT set of about 2 KB in the signed top zone.
const BIG: &str = "big.blindfold.example";

const A: u16 = 1;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;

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
    let d = std::env::temp_dir().join(format!("bf-daemon-{tag}-{}-{nanos}", std::process::id()));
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

struct Stopper {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Stopper {
    fn new() -> Stopper {
        Stopper { stop: Arc::new(AtomicBool::new(false)), threads: Vec::new() }
    }
}

impl Drop for Stopper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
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
    state: PathBuf,
    pubkey: [u8; 32],
    pubkey_hex: String,
    /// The answering layer 3 list (relay 127.0.0.1:5444, resolver 127.0.0.1:5443).
    l3_list: PathBuf,
    anchor: PathBuf,
}

/// The children live as long as the test program; they are stopped by PID
/// when it exits (`stop_children`, registered with `atexit`).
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
            .arg(db.join("header.json"))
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
                .arg(db.join("db.bin"))
                .arg("--header")
                .arg(db.join("header.json"))
                .arg("--socket")
                .arg(&socket)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        drop(cs);
        wait_until("pird socket", 60, || socket.exists());
        let port = free_port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        CHILDREN.lock().unwrap().push(
            Command::new(server_bin)
                .args(["--listen", &addr.to_string(), "--pird-socket"])
                .arg(&socket)
                .arg("--header")
                .arg(db.join("header.json"))
                .arg("--snapshot-dir")
                .arg(&pubd)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_until("server", 30, || TcpStream::connect(addr).is_ok());
        let server = format!("http://{addr}");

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
        Env { server, state, pubkey, pubkey_hex, l3_list: dns.join("lager3.json"), anchor }
    })
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Layer 3 from a list file, with the daemon's options (key cache, empty pool).
fn layer3(list: &Path, anchor: &Path) -> Layer3 {
    let list = ServerList::from_json(&std::fs::read(list).unwrap()).unwrap();
    let anchors = TrustAnchors::from_ds_file(&std::fs::read_to_string(anchor).unwrap()).unwrap();
    let (opts, _pool) = blindfold_daemon::layer3_opts();
    Layer3::new(list, anchors, opts).unwrap()
}

/// Layer 3 over the dead list, with a short timeout per exchange so that the
/// tests do not wait long for relays that never answer.
fn layer3_dead(dead: &Dead) -> ClientConfig {
    let list = ServerList::from_json(&std::fs::read(&dead.list).unwrap()).unwrap();
    let (mut opts, _pool) = blindfold_daemon::layer3_opts();
    opts.timeout = Duration::from_millis(400);
    ClientConfig { lager3: Some(Layer3::new(list, TrustAnchors::root(), opts).unwrap()), ..no_layers() }
}

fn no_layers() -> ClientConfig {
    ClientConfig { server: None, state: None, pubkey: None, witness: None, witness2: None, lager3: None, cache_entries: 1000, hosts: None }
}

/// Layer 1 only (the synced local copy), no server, no layer 3.
fn layer1_only() -> ClientConfig {
    let e = env();
    ClientConfig { state: Some(e.state.clone()), pubkey: Some(e.pubkey), ..no_layers() }
}

/// Layer 3 only, answering.
fn layer3_only(list: &Path) -> ClientConfig {
    let e = env();
    ClientConfig { lager3: Some(layer3(list, &e.anchor)), ..no_layers() }
}

// ---- the service, in-process ----

struct Daemon {
    handle: Option<Handle>,
    addr: SocketAddr,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.stop();
        }
    }
}

fn daemon(cfg: ClientConfig, opts: ServeOpts) -> Daemon {
    let client = Arc::new(Client::new(cfg).unwrap());
    let h = serve(client, &["127.0.0.1:0".parse().unwrap()], opts).expect("serve");
    let addr = h.local_addrs()[0];
    assert_ne!(addr.port(), 0);
    Daemon { handle: Some(h), addr }
}

// ---- DNS messages ----

/// A query with RD set, the name spelled exactly as given (case kept), and
/// an OPT record with `edns` as its payload size when given.
fn query(id: u16, name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    if let Some(size) = edns {
        q.extend_from_slice(&[0, 0, 41]);
        q.extend_from_slice(&size.to_be_bytes());
        q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    }
    q
}

/// The question section of a message with one question (header excluded).
fn question(m: &[u8]) -> &[u8] {
    let mut i = 12;
    while m[i] != 0 {
        i += 1 + m[i] as usize;
    }
    &m[12..i + 5]
}

fn id(m: &[u8]) -> u16 {
    u16::from_be_bytes([m[0], m[1]])
}

fn rcode(m: &[u8]) -> u8 {
    m[3] & 0x0f
}

fn qr(m: &[u8]) -> bool {
    m[2] & 0x80 != 0
}

fn aa(m: &[u8]) -> bool {
    m[2] & 0x04 != 0
}

fn tc(m: &[u8]) -> bool {
    m[2] & 0x02 != 0
}

fn rd(m: &[u8]) -> bool {
    m[2] & 0x01 != 0
}

fn ra(m: &[u8]) -> bool {
    m[3] & 0x80 != 0
}

fn ad(m: &[u8]) -> bool {
    m[3] & 0x20 != 0
}

fn count(m: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([m[4 + 2 * i], m[5 + 2 * i]])
}

fn ancount(m: &[u8]) -> u16 {
    count(m, 1)
}

fn arcount(m: &[u8]) -> u16 {
    count(m, 3)
}

fn parse(m: &[u8]) -> Message {
    Message::from_vec(m).expect("the answer is a valid DNS message")
}

fn v4s(m: &[u8]) -> Vec<Ipv4Addr> {
    parse(m)
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect()
}

/// The OPT payload size of the answer, if it has an OPT record.
fn opt_size(m: &[u8]) -> Option<u16> {
    parse(m).edns.as_ref().map(|e| e.max_payload())
}

/// Flags every answer to a well-formed query must have.
fn assert_answer_flags(m: &[u8]) {
    assert!(qr(m), "QR not set");
    assert!(ra(m), "RA not set");
    assert!(!aa(m), "AA set");
    assert!(!ad(m), "AD set");
}

fn udp(addr: SocketAddr, msg: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    s.send_to(msg, addr).unwrap();
    let mut buf = vec![0u8; 65536];
    let (n, _) = s.recv_from(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

fn udp_ok(addr: SocketAddr, msg: &[u8]) -> Vec<u8> {
    udp(addr, msg, Duration::from_secs(20)).expect("no answer over UDP")
}

fn frame(m: &[u8]) -> Vec<u8> {
    let mut v = (m.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(m);
    v
}

fn read_framed(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut l = [0u8; 2];
    s.read_exact(&mut l).ok()?;
    let mut m = vec![0u8; u16::from_be_bytes(l) as usize];
    s.read_exact(&mut m).ok()?;
    Some(m)
}

fn tcp(addr: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(&frame(msg)).unwrap();
    read_framed(&mut s).expect("no answer over TCP")
}

// ---- stand-ins ----

fn lp(out: &mut Vec<u8>, s: &[u8]) {
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn sdns(raw: Vec<u8>) -> String {
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(raw))
}

fn dnscrypt_relay_stamp(addr: SocketAddr) -> String {
    let mut r = vec![0x81];
    lp(&mut r, addr.to_string().as_bytes());
    sdns(r)
}

fn dnscrypt_resolver_stamp(props: u64, addr: SocketAddr, pk: &[u8; 32], provider: &str) -> String {
    let mut r = vec![0x01];
    r.extend_from_slice(&props.to_le_bytes());
    lp(&mut r, addr.to_string().as_bytes());
    lp(&mut r, pk);
    lp(&mut r, provider.as_bytes());
    sdns(r)
}

fn server(name: &str, role: &str, operator: &str, stamp: &str) -> serde_json::Value {
    serde_json::json!({"name": name, "role": role, "operator": operator, "stamp": stamp})
}

fn write_list(path: &Path, servers: Vec<serde_json::Value>) {
    let v = serde_json::json!({"format": 1, "deny_operators": [], "servers": servers});
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

/// Takes UDP datagrams and TCP connections on one loopback port and never answers.
struct BlackHole {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    _stop: Stopper,
}

impl BlackHole {
    fn start() -> BlackHole {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut stop = Stopper::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let (st, cnt) = (stop.stop.clone(), hits.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                if sock.recv_from(&mut buf).is_ok() {
                    cnt.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
        let (st, cnt) = (stop.stop.clone(), hits.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut held = Vec::new();
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((c, _)) => {
                        cnt.fetch_add(1, Ordering::SeqCst);
                        held.push(c);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }));
        BlackHole { addr, hits, _stop: stop }
    }
}

/// Two usable DNSCrypt pairs whose relays never answer: every lookup ends in
/// `L3Error::AllPairsFailed`.
struct Dead {
    list: PathBuf,
    holes: Vec<BlackHole>,
}

impl Dead {
    fn hits(&self) -> usize {
        self.holes.iter().map(|h| h.hits.load(Ordering::SeqCst)).sum()
    }
}

fn dead(dir: &Path) -> Dead {
    let holes: Vec<BlackHole> = (0..3).map(|_| BlackHole::start()).collect();
    // DNSSEC, no logs, no filter: what layer 3 requires of a resolver.
    let rstamp = dnscrypt_resolver_stamp(7, holes[2].addr, &[7u8; 32], "2.dnscrypt-cert.test-resolver");
    let list = dir.join("dead.json");
    write_list(
        &list,
        vec![
            server("relay-a", "relay", "op-a", &dnscrypt_relay_stamp(holes[0].addr)),
            server("relay-b", "relay", "op-b", &dnscrypt_relay_stamp(holes[1].addr)),
            server("test-resolver", "resolver", "resolver-op", &rstamp),
        ],
    );
    Dead { list, holes }
}

/// UDP and TCP pass-through to the real relay that holds every datagram for
/// `delay` before forwarding it. Each datagram and connection has its own
/// thread, so held datagrams do not wait for each other.
struct SlowFront {
    addr: SocketAddr,
    _stop: Stopper,
}

impl SlowFront {
    fn start(delay: Duration) -> SlowFront {
        let relay: SocketAddr = "127.0.0.1:5444".parse().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = sock.local_addr().unwrap();
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut stop = Stopper::new();
        let (st, s) = (stop.stop.clone(), sock.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = s.recv_from(&mut buf) else { continue };
                let (m, s) = (buf[..n].to_vec(), s.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(delay);
                    let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                    up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    up.send_to(&m, relay).unwrap();
                    let mut rb = vec![0u8; 65536];
                    if let Ok((k, _)) = up.recv_from(&mut rb) {
                        let _ = s.send_to(&rb[..k], from);
                    }
                });
            }
        }));
        let st = stop.stop.clone();
        stop.threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                std::thread::spawn(move || {
                    c.set_nonblocking(false).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let Ok(mut up) = TcpStream::connect(relay) else { return };
                    up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    while let Some(q) = read_framed(&mut c) {
                        std::thread::sleep(delay);
                        if up.write_all(&frame(&q)).is_err() {
                            break;
                        }
                        let Some(r) = read_framed(&mut up) else { break };
                        if c.write_all(&frame(&r)).is_err() {
                            break;
                        }
                    }
                });
            }
        }));
        SlowFront { addr, _stop: stop }
    }
}

/// The answering list, with the relay replaced by `relay`.
fn list_via(relay: SocketAddr, path: &Path) {
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&env().l3_list).unwrap()).unwrap();
    for s in v["servers"].as_array_mut().unwrap() {
        if s["role"] == "relay" {
            s["stamp"] = serde_json::Value::String(dnscrypt_relay_stamp(relay));
        }
    }
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

#[derive(Clone, Copy, PartialEq)]
enum FakeMode {
    /// A 203.0.113.7 for the question, with AA and AD set, an NS record in
    /// the authority section and glue plus its own OPT (4096) in the
    /// additional section.
    Answer,
    /// The right ID, but another question.
    OtherQuestion,
    /// The right ID and question, but the name in lower case.
    LowerCase,
    /// Another ID.
    OtherId,
    /// The `Answer` records, but with TC set (a cut answer).
    Truncated,
}

/// A plain DNS server on loopback that counts queries and keeps them.
struct FakeDns {
    addr: SocketAddr,
    queries: Arc<Mutex<Vec<Vec<u8>>>>,
    _stop: Stopper,
}

impl FakeDns {
    fn start(mode: FakeMode) -> FakeDns {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut stop = Stopper::new();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let (st, qs) = (stop.stop.clone(), queries.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
                let q = buf[..n].to_vec();
                qs.lock().unwrap().push(q.clone());
                let mut qsec = question(&q).to_vec();
                let mut r = q[..2].to_vec();
                if mode == FakeMode::OtherId {
                    r[1] ^= 0x55;
                }
                // QR, RD, AA (and TC); RA, AD. One question, one answer, one NS, glue and OPT.
                let tc = if mode == FakeMode::Truncated { 0x02 } else { 0 };
                r.extend_from_slice(&[0x85 | tc, 0xa0, 0, 1, 0, 1, 0, 1, 0, 2]);
                match mode {
                    FakeMode::OtherQuestion => qsec = query(0, "other.example.org", A, None)[12..].to_vec(),
                    FakeMode::LowerCase => {
                        let k = qsec.len() - 4;
                        qsec[..k].make_ascii_lowercase();
                    }
                    _ => {}
                }
                r.extend_from_slice(&qsec);
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
                r.extend_from_slice(&[0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 99]);
                r.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
                let _ = sock.send_to(&r, from);
            }
        }));
        FakeDns { addr, queries, _stop: stop }
    }

    fn count(&self) -> usize {
        self.queries.lock().unwrap().len()
    }
}

// ---- watching the system resolver ----

const WATCHED: [&str; 4] = ["/etc/nsswitch.conf", "/etc/hosts", "/etc/resolv.conf", "/etc/host.conf"];

/// Private copies of the resolver files, watched with inotify.
struct ResolverWatch {
    fd: i32,
    wds: Vec<(i32, &'static str)>,
    binds: Vec<(PathBuf, &'static str)>,
}

impl Drop for ResolverWatch {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl ResolverWatch {
    fn new(dir: &Path) -> ResolverWatch {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify_init1");
        let mut w = ResolverWatch { fd, wds: Vec::new(), binds: Vec::new() };
        for (i, f) in WATCHED.iter().enumerate() {
            if !Path::new(f).exists() {
                continue;
            }
            // Harmless contents: even a faulty daemon can only consult files.
            let content = match *f {
                "/etc/nsswitch.conf" => "passwd: files\ngroup: files\nhosts: files\n",
                "/etc/hosts" => "127.0.0.1 localhost\n",
                "/etc/resolv.conf" => "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
                _ => "multi on\n",
            };
            let p = dir.join(format!("watched-{i}"));
            std::fs::write(&p, content).unwrap();
            let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
            let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), libc::IN_OPEN | libc::IN_ACCESS) };
            assert!(wd >= 0, "inotify_add_watch");
            w.wds.push((wd, f));
            w.binds.push((p, f));
        }
        assert!(w.wds.iter().any(|(_, f)| *f == "/etc/nsswitch.conf"), "/etc/nsswitch.conf saknas");
        w
    }

    /// `program args` in a private user and mount namespace where the watched
    /// files are the private copies. The returned child is the program itself
    /// (`unshare` and `sh` exec into it).
    fn spawn(&self, program: &Path, a: &[OsString]) -> Child {
        let mut script = String::new();
        for (i, _) in self.binds.iter().enumerate() {
            script.push_str(&format!("mount --bind \"${}\" \"${}\" && ", 2 * i + 1, 2 * i + 2));
        }
        script.push_str(&format!("shift {} && exec \"$@\"", 2 * self.binds.len()));
        let mut c = Command::new("unshare");
        c.args(["-rm", "--", "sh", "-c", &script, "sh"]);
        for (p, f) in &self.binds {
            c.arg(p).arg(f);
        }
        c.arg(program).args(a).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.spawn().expect("run unshare")
    }

    /// The watched files opened or read since the last call.
    fn touched(&self) -> Vec<&'static str> {
        let mut seen = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let mut i = 0usize;
            while i + 16 <= n as usize {
                let wd = i32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
                let len = u32::from_ne_bytes(buf[i + 12..i + 16].try_into().unwrap()) as usize;
                if let Some((_, f)) = self.wds.iter().find(|(w, _)| *w == wd) {
                    if !seen.contains(f) {
                        seen.push(*f);
                    }
                }
                i += 16 + len;
            }
        }
        seen
    }
}

/// Waits for a child to exit, at most `secs`; kills it after that.
fn wait_or_kill(mut c: Child, secs: u64) -> (Option<i32>, String) {
    let end = Instant::now() + Duration::from_secs(secs);
    let code = loop {
        if let Some(st) = c.try_wait().unwrap() {
            break st.code();
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut s = String::new();
    if let Some(mut e) = c.stderr.take() {
        let _ = e.read_to_string(&mut s);
    }
    if let Some(mut o) = c.stdout.take() {
        let _ = o.read_to_string(&mut s);
    }
    (code, s)
}

// ---- tests ----

#[test]
fn answers_a_from_layer1_over_udp_and_tcp() {
    let d = daemon(layer1_only(), ServeOpts::default());
    let q = query(0x1234, LAYER1_NAME, A, None);
    for (how, r) in [("udp", udp_ok(d.addr, &q)), ("tcp", tcp(d.addr, &q))] {
        assert_eq!(id(&r), 0x1234, "{how}");
        assert_eq!(rcode(&r), NOERROR, "{how}");
        assert_answer_flags(&r);
        assert!(rd(&r), "{how}: RD not echoed");
        assert!(!tc(&r), "{how}");
        assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 10)], "{how}");
        let m = parse(&r);
        assert!(m.answers.iter().all(|a| a.ttl <= 30), "{how}: layer 1 TTL over 30 s");
        // Without EDNS in the query, none in the answer.
        assert_eq!(opt_size(&r), None, "{how}");
    }
    // AAAA too, and RD unset is echoed unset.
    let mut q = query(7, LAYER1_NAME, AAAA, None);
    q[2] &= !0x01;
    let r = udp_ok(d.addr, &q);
    assert_eq!(rcode(&r), NOERROR);
    assert!(!rd(&r));
    assert_eq!(parse(&r).answers.len(), 1);
    // A local name: NXDOMAIN, nothing sent anywhere.
    let r = udp_ok(d.addr, &query(8, "router", A, None));
    assert_eq!(rcode(&r), NXDOMAIN);
    assert_answer_flags(&r);
}

#[test]
fn question_case_is_echoed() {
    let d = daemon(layer1_only(), ServeOpts::default());
    for name in ["WwW.ExAmPle.SE.", "WWW.EXAMPLE.SE", "www.example.se"] {
        let q = query(0x0a0b, name, A, Some(1232));
        for (how, r) in [("udp", udp_ok(d.addr, &q)), ("tcp", tcp(d.addr, &q))] {
            assert_eq!(rcode(&r), NOERROR, "{name} {how}");
            assert_eq!(count(&r, 0), 1);
            assert_eq!(question(&r), question(&q), "{name} {how}: the question was not echoed byte for byte");
            assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 10)], "{name} {how}");
            assert_answer_flags(&r);
        }
    }
}

#[test]
fn edns_size_is_respected_and_tc_set() {
    let e = env();
    let d = daemon(layer3_only(&e.l3_list), ServeOpts::default());
    // About 2 KB: does not fit in 1232 bytes over UDP.
    for size in [1232u16, 4096, 65535] {
        let r = udp_ok(d.addr, &query(0x2000, BIG, TXT, Some(size)));
        assert_eq!(id(&r), 0x2000);
        assert!(tc(&r), "EDNS {size}: TC not set on a too large answer");
        assert_eq!(ancount(&r), 0, "EDNS {size}: a truncated answer must have empty sections");
        assert_eq!(count(&r, 0), 1);
        assert_eq!(opt_size(&r), Some(1232), "EDNS {size}");
        assert!(r.len() <= 1232);
        assert_answer_flags(&r);
    }
    // Without EDNS: 512 bytes, TC, and no OPT.
    let r = udp_ok(d.addr, &query(0x2001, BIG, TXT, None));
    assert!(tc(&r) && ancount(&r) == 0 && arcount(&r) == 0);
    // Over TCP the whole answer.
    let r = tcp(d.addr, &query(0x2002, BIG, TXT, Some(1232)));
    assert!(!tc(&r), "TC over TCP");
    assert_eq!(rcode(&r), NOERROR);
    assert!(r.len() > 2000, "the whole TXT set: {} bytes", r.len());
    assert_eq!(opt_size(&r), Some(1232));
    let m = parse(&r);
    assert!(m.answers.iter().any(|a| matches!(a.data, RData::TXT(_))));
    assert_answer_flags(&r);
    // A small answer with a small EDNS size: never under 512, OPT says 1232.
    let r = udp_ok(d.addr, &query(0x2003, SECURE, A, Some(100)));
    assert_eq!(rcode(&r), NOERROR);
    assert!(!tc(&r));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 53)]);
    assert_eq!(opt_size(&r), Some(1232));
    // Validated by DNSSEC, and still no AD from the local service.
    assert!(!ad(&r));
}

#[test]
fn burst_of_60_queries_is_answered_concurrently() {
    let dir = scratch("burst");
    let _g = DirGuard(dir.clone());
    // Every datagram to the relay is held 200 ms: one at a time, 60 lookups
    // would take at least 12 s.
    let front = SlowFront::start(Duration::from_millis(200));
    let list = dir.join("slow.json");
    list_via(front.addr, &list);
    let d = daemon(layer3_only(&list), ServeOpts::default());
    // Warm the key cache.
    let r = udp_ok(d.addr, &query(1, "warm.secure.blindfold.example", A, None));
    assert_eq!(rcode(&r), NXDOMAIN);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let t = Instant::now();
    for i in 0..60u16 {
        s.send_to(&query(1000 + i, &format!("n{i}.secure.blindfold.example"), A, None), d.addr).unwrap();
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut buf = vec![0u8; 65536];
    while seen.len() < 60 {
        let (n, _) = s.recv_from(&mut buf).expect("not all 60 queries were answered");
        let r = &buf[..n];
        assert_eq!(rcode(r), NXDOMAIN, "query {}", id(r));
        assert!((1000..1060).contains(&id(r)));
        assert!(seen.insert(id(r)), "two answers to one query");
    }
    let took = t.elapsed();
    assert!(took < Duration::from_secs(5), "60 queries took {took:?}: they waited for each other");
}

#[test]
fn servfail_on_layer3_failure_without_fallback() {
    let dir = scratch("servfail");
    let _g = DirGuard(dir.clone());
    let dead = dead(&dir);
    let d = daemon(layer3_dead(&dead), ServeOpts::default());
    let t = Instant::now();
    let r = udp_ok(d.addr, &query(0x5151, SECURE, A, Some(1232)));
    assert_eq!(id(&r), 0x5151);
    assert_eq!(rcode(&r), SERVFAIL);
    assert_answer_flags(&r);
    assert_eq!(ancount(&r), 0);
    assert_eq!(question(&r), question(&query(0x5151, SECURE, A, Some(1232))));
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
    assert!(dead.hits() >= 1, "layer 3 was not tried");
    // Other types too, and over TCP.
    let r = tcp(d.addr, &query(0x5152, SECURE, TXT, None));
    assert_eq!(rcode(&r), SERVFAIL);
    // Without layer 3 at all, a miss is SERVFAIL as well.
    let d = daemon(no_layers(), ServeOpts::default());
    let r = udp_ok(d.addr, &query(0x5153, SECURE, A, None));
    assert_eq!(rcode(&r), SERVFAIL);
}

#[test]
fn formerr_on_garbage() {
    let d = daemon(no_layers(), ServeOpts::default());
    let to = Duration::from_millis(700);
    // Too short for a header: dropped, also over TCP (the connection closes).
    assert_eq!(udp(d.addr, &[1, 2, 3, 4, 5], to), None);
    assert_eq!(udp(d.addr, &[], to), None);
    // A response is never answered.
    let mut resp = query(0x0101, LAYER1_NAME, A, None);
    resp[2] |= 0x80;
    assert_eq!(udp(d.addr, &resp, to), None);
    // A header with a broken question: FORMERR.
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(&[40, b'x', b'y']);
    let r = udp(d.addr, &q, to).expect("FORMERR expected");
    assert_eq!((id(&r), rcode(&r)), (0xabcd, FORMERR));
    assert!(qr(&r) && !aa(&r) && !ad(&r));
    // Two questions, or none: FORMERR.
    for qd in [0u8, 2] {
        let mut q = query(0x0202, LAYER1_NAME, A, None);
        q[5] = qd;
        let r = udp(d.addr, &q, to).expect("FORMERR expected");
        assert_eq!((id(&r), rcode(&r)), (0x0202, FORMERR), "qdcount {qd}");
    }
    // A compression pointer in the question: FORMERR.
    let mut q = vec![0x03, 0x03, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
    let r = udp(d.addr, &q, to).expect("FORMERR expected");
    assert_eq!(rcode(&r), FORMERR);
    // A name the client refuses (an escape, a dot inside a label, a byte
    // outside ASCII): FORMERR.
    for bad in [&b"x\\y"[..], b"a.b", b"r\xc3\xa4k"] {
        q = vec![0x04, 0x04, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(bad.len() as u8);
        q.extend_from_slice(bad);
        q.extend_from_slice(&[2, b's', b'e', 0, 0, 1, 0, 1]);
        let r = udp(d.addr, &q, to).expect("FORMERR expected");
        assert_eq!(rcode(&r), FORMERR, "{bad:?}");
        assert_eq!(question(&r), question(&q));
    }
    // A broken OPT record (two of them): FORMERR.
    let mut q = query(0x0505, LAYER1_NAME, A, Some(1232));
    q[11] = 2;
    q.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
    let r = udp(d.addr, &q, to).expect("FORMERR expected");
    assert_eq!(rcode(&r), FORMERR);
    // TCP: garbage closes the connection without an answer.
    let mut s = TcpStream::connect(d.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&frame(&[9, 9, 9])).unwrap();
    assert_eq!(read_framed(&mut s), None);
    // The service still answers.
    let r = udp(d.addr, &query(0x0606, "x.example.com", HTTPS, None), to).expect("answer");
    assert_eq!(rcode(&r), NOERROR);
}

#[test]
fn notimp_on_update_opcode() {
    let d = daemon(no_layers(), ServeOpts::default());
    for opcode in [5u8, 2, 4] {
        let mut q = query(0x7777, LAYER1_NAME, A, None);
        q[2] = (q[2] & 0x87) | (opcode << 3);
        let r = udp_ok(d.addr, &q);
        assert_eq!(id(&r), 0x7777);
        assert_eq!(rcode(&r), NOTIMP, "opcode {opcode}");
        assert_eq!((r[2] >> 3) & 0x0f, opcode, "opcode echoed");
        assert!(qr(&r) && !aa(&r) && !ad(&r));
        assert_eq!(ancount(&r), 0);
    }
    // A type the service never looks up (ANY): NOTIMP as well.
    let r = udp_ok(d.addr, &query(0x7778, LAYER1_NAME, 255, None));
    assert_eq!(rcode(&r), NOTIMP);
}

#[test]
fn id_is_echoed() {
    let d = daemon(no_layers(), ServeOpts::default());
    for qid in [0x0000u16, 0x0001, 0xbeef, 0xffff] {
        // HTTPS is answered locally with an empty NOERROR.
        let q = query(qid, "www.example.com", HTTPS, Some(1232));
        for (how, r) in [("udp", udp_ok(d.addr, &q)), ("tcp", tcp(d.addr, &q))] {
            assert_eq!(id(&r), qid, "{how}");
            assert_eq!(rcode(&r), NOERROR, "{how}");
            assert_eq!(ancount(&r), 0);
            assert_answer_flags(&r);
        }
    }
    // Several queries on one TCP connection, each answered with its own ID.
    let mut s = TcpStream::connect(d.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for qid in [11u16, 12, 13] {
        s.write_all(&frame(&query(qid, "www.example.com", HTTPS, None))).unwrap();
        assert_eq!(id(&read_framed(&mut s).unwrap()), qid);
    }
}

/// On port 53 the daemon never asks the system for a name. A host name in
/// `--server` or a `--witness` URL is resolved by the daemon itself through
/// layer 1 and layer 3, so it needs a list for layer 3 and `https://`;
/// another local name is refused. `localhost` needs no lookup and starts.
#[test]
fn host_names_on_port_53() {
    let dir = scratch("port53");
    let _g = DirGuard(dir.clone());
    let bin = Path::new(env!("CARGO_BIN_EXE_blindfold-daemon"));
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let s = state.to_str().unwrap();
    // A private network namespace: even a faulty daemon could not bind the
    // computer's port 53 here.
    let run = |a: &[&str], secs: u64| {
        let c = Command::new("unshare")
            .args(["-rn", "--"])
            .arg(bin)
            .args(a)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_or_kill(c, secs)
    };
    let refused: Vec<(Vec<&str>, &str)> = vec![
        // Without --listen: 127.0.0.1:53 and [::1]:53.
        (vec!["--state", s, "--server", "http://nas.lan:8080"], "lokalt namn"),
        (vec!["--listen", "127.0.0.1:53", "--state", s, "--server", "http://blindfold.example.org"], "kräver https://"),
        (vec!["--listen", "127.0.0.1:53", "--state", s, "--server", "http://127.0.0.1:8080", "--witness", "http://x.localhost:8080/v1/witness"], "lokalt namn"),
        (vec!["--listen", "127.0.0.1:53", "--state", s, "--witness", "/w.json", "--vittne2", "https://vittne.lan/w.json"], "lokalt namn"),
    ];
    let mut cases = refused;
    if !Path::new("/usr/local/lib/blindfold/lager3-standard.json").exists() {
        // No standard list on this machine: a public host name needs --lager3.
        cases.push((vec!["--listen", "127.0.0.1:53", "--state", s, "--server", "https://blindfold.example.org"], "--lager3"));
    }
    for (a, why) in cases {
        let (code, text) = run(&a, 10);
        assert_eq!(code, Some(1), "{a:?}: {text}");
        assert!(text.contains(why), "{a:?}: {text}");
    }
    // localhost: 127.0.0.1 and ::1 without any lookup; the daemon starts.
    let (code, text) = run(&["--listen", "127.0.0.1:53", "--state", s, "--server", "http://localhost:8080"], 8);
    assert_eq!(code, None, "{text}");
    assert!(text.contains("lyssnar på 127.0.0.1:53"), "{text}");
}

#[test]
fn no_system_resolver_use() {
    let e = env();
    let dir = scratch("nores");
    let _g = DirGuard(dir.clone());
    let w = ResolverWatch::new(&dir);
    // The watch sees a system lookup (answered from the private hosts file).
    let c = w.spawn(Path::new("/usr/bin/getent"), &[OsString::from("hosts"), OsString::from("localhost")]);
    let (code, text) = wait_or_kill(c, 10);
    assert_eq!(code, Some(0), "{text}");
    assert!(w.touched().contains(&"/etc/nsswitch.conf"), "the watch does not work");

    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let a: Vec<OsString> = [
        "--listen",
        &addr.to_string(),
        "--state",
        e.state.to_str().unwrap(),
        "--pubkey",
        &e.pubkey_hex,
        "--server",
        &e.server,
        "--lager3",
        e.l3_list.to_str().unwrap(),
        "--trust-anchor",
        e.anchor.to_str().unwrap(),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let child = w.spawn(Path::new(env!("CARGO_BIN_EXE_blindfold-daemon")), &a);
    wait_until("the daemon", 60, || udp(addr, &query(1, "x.example.com", HTTPS, None), Duration::from_millis(200)).is_some());
    // One lookup per layer, and the local answers.
    let r = udp_ok(addr, &query(2, LAYER1_NAME, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 10)], "layer 1");
    let r = udp_ok(addr, &query(3, LAYER2_NAME, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 25)], "layer 2");
    let r = udp_ok(addr, &query(4, SECURE, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 53)], "layer 3");
    let r = tcp(addr, &query(5, "router", A, None));
    assert_eq!(rcode(&r), NXDOMAIN, "local");
    let r = udp_ok(addr, &query(6, "1.2.0.192.in-addr.arpa", 12, None));
    assert_eq!(rcode(&r), NXDOMAIN, "PTR");
    assert_eq!(w.touched(), Vec::<&str>::new(), "the system resolver was used");
    // Stopped by PID; its log names no name.
    let (_, log) = wait_or_kill(child, 0);
    assert!(log.contains(&addr.to_string()), "the start line names the address: {log}");
    for name in [LAYER1_NAME, LAYER2_NAME, SECURE, "router", "in-addr", "example"] {
        assert!(!log.contains(name), "the log names {name}: {log}");
    }

    // With the fallback on and layer 3 down: the fallback answers, and the
    // system resolver is still not used.
    let fake = FakeDns::start(FakeMode::Answer);
    let dead = dead(&dir);
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let a: Vec<OsString> = [
        "--listen",
        &addr.to_string(),
        "--state",
        e.state.to_str().unwrap(),
        "--pubkey",
        &e.pubkey_hex,
        "--server",
        &e.server,
        "--lager3",
        dead.list.to_str().unwrap(),
        "--reserv-vanlig-dns",
        &fake.addr.to_string(),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let child = w.spawn(Path::new(env!("CARGO_BIN_EXE_blindfold-daemon")), &a);
    wait_until("the daemon", 60, || udp(addr, &query(1, "x.example.com", HTTPS, None), Duration::from_millis(200)).is_some());
    let r = udp_ok(addr, &query(7, SECURE, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(203, 0, 113, 7)], "the fallback");
    assert_eq!(fake.count(), 1);
    assert!(dead.hits() >= 1);
    let r = udp_ok(addr, &query(8, LAYER1_NAME, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 10)], "layer 1");
    assert_eq!(fake.count(), 1);
    assert_eq!(w.touched(), Vec::<&str>::new(), "the system resolver was used with the fallback on");
    let (_, log) = wait_or_kill(child, 0);
    assert!(log.contains(&format!("reserv till vanlig DNS: på ({})", fake.addr)), "{log}");
    assert!(!log.contains(SECURE) && !log.contains("example"), "{log}");
}

#[test]
fn fallback_is_off_by_default() {
    assert_eq!(ServeOpts::default().fallback, None);
    let dir = scratch("fboff");
    let _g = DirGuard(dir.clone());
    let fake = FakeDns::start(FakeMode::Answer);
    let dead = dead(&dir);
    let d = daemon(layer3_dead(&dead), ServeOpts::default());
    let r = udp_ok(d.addr, &query(0x0f0f, SECURE, A, None));
    assert_eq!(rcode(&r), SERVFAIL);
    assert!(dead.hits() >= 1);
    assert_eq!(fake.count(), 0);
}

#[test]
fn fallback_used_only_on_transport_error() {
    let e = env();
    let dir = scratch("fb");
    let _g = DirGuard(dir.clone());
    let fake = FakeDns::start(FakeMode::Answer);
    let dead = dead(&dir);
    let with_fallback = || ServeOpts { fallback: Some(fake.addr), ..ServeOpts::default() };

    // Layer 3 down: the fallback answers, with the client's ID and question,
    // and without AA or AD.
    let d = daemon(layer3_dead(&dead), with_fallback());
    let q = query(0x4242, "WwW.Secure.Blindfold.Example", A, Some(1232));
    let r = udp_ok(d.addr, &q);
    assert_eq!(id(&r), 0x4242);
    assert_eq!(rcode(&r), NOERROR);
    assert_eq!(question(&r), question(&q));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(203, 0, 113, 7)]);
    assert!(!aa(&r) && !ad(&r), "AA or AD from the fallback passed through");
    // Rebuilt: the fallback's answer section only, and our own OPT.
    assert_eq!(ancount(&r), 1);
    assert_eq!(count(&r, 2), 0, "the fallback's authority section passed through");
    assert_eq!(arcount(&r), 1, "the fallback's additional section passed through");
    assert_eq!(opt_size(&r), Some(1232), "not our own OPT");
    assert!(!tc(&r));
    assert_eq!(fake.count(), 1);
    // Sent as asked (case kept), with a new ID.
    let mut ids = Vec::new();
    {
        let sent = fake.queries.lock().unwrap();
        assert_eq!(question(&sent[0]), question(&q));
        assert_eq!(&sent[0][2..], &q[2..], "the query was changed beyond its ID");
        ids.push(id(&sent[0]));
    }
    for i in 0..2u16 {
        let r = tcp(d.addr, &query(0x4242, SECURE, A, None));
        assert_eq!(rcode(&r), NOERROR, "over TCP {i}");
        // Without EDNS in the query, no OPT and nothing else in the answer.
        assert_eq!((ancount(&r), count(&r, 2), arcount(&r)), (1, 0, 0));
        ids.push(id(&fake.queries.lock().unwrap()[1 + i as usize]));
    }
    assert!(ids.iter().any(|&i| i != 0x4242), "the fallback query kept the client's ID: {ids:?}");
    let n = fake.count();
    // Local answers never reach it.
    for (name, qtype, want) in [("router", A, NXDOMAIN), ("localhost", A, NOERROR), ("www.example.com", HTTPS, NOERROR), ("1.2.0.192.in-addr.arpa", 12, NXDOMAIN)] {
        let r = udp_ok(d.addr, &query(9, name, qtype, None));
        assert_eq!(rcode(&r), want, "{name}");
    }
    assert_eq!(fake.count(), n, "a local answer went to the fallback");
    drop(d);

    // A DNSSEC failure is SERVFAIL, never the fallback.
    let d = daemon(layer3_only(&e.l3_list), with_fallback());
    let r = udp_ok(d.addr, &query(0x4343, BOGUS, A, None));
    assert_eq!(rcode(&r), SERVFAIL);
    let r = udp_ok(d.addr, &query(0x4344, BOGUS, TXT, None));
    assert_eq!(rcode(&r), SERVFAIL);
    assert_eq!(fake.count(), n, "a DNSSEC failure went to the fallback");
    drop(d);

    // Layer 3 off: not a transport error, SERVFAIL.
    let d = daemon(no_layers(), with_fallback());
    let r = udp_ok(d.addr, &query(0x4345, SECURE, A, None));
    assert_eq!(rcode(&r), SERVFAIL);
    assert_eq!(fake.count(), n, "a miss without layer 3 went to the fallback");
    drop(d);

    // A fallback answer with another ID or another question is not used.
    for mode in [FakeMode::OtherId, FakeMode::OtherQuestion, FakeMode::LowerCase] {
        let liar = FakeDns::start(mode);
        let d = daemon(
            layer3_dead(&dead),
            ServeOpts { fallback: Some(liar.addr), ..ServeOpts::default() },
        );
        let r = udp_ok(d.addr, &query(0x4646, "Www.Secure.Blindfold.Example", A, None));
        assert_eq!(rcode(&r), SERVFAIL);
        assert!(v4s(&r).is_empty());
        assert_eq!(liar.count(), 1);
    }
}

#[test]
fn fast_path_is_not_held_up_by_slow_layer3() {
    let dir = scratch("fast");
    let _g = DirGuard(dir.clone());
    let dead = dead(&dir);
    // Layer 1, and a layer 3 that never answers (2 s per exchange).
    let list = ServerList::from_json(&std::fs::read(&dead.list).unwrap()).unwrap();
    let (opts, _pool) = blindfold_daemon::layer3_opts();
    let l3 = Layer3::new(list, TrustAnchors::root(), opts).unwrap();
    let cfg = ClientConfig { lager3: Some(l3), ..layer1_only() };
    let d = daemon(cfg, ServeOpts::default());
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    // 40 misses that hang in layer 3, more than the network workers ...
    for i in 0..40u16 {
        s.send_to(&query(100 + i, &format!("m{i}.secure.blindfold.example"), A, None), d.addr).unwrap();
    }
    // ... and in the same burst a layer 1 name and a local name.
    let t = Instant::now();
    s.send_to(&query(1, LAYER1_NAME, A, None), d.addr).unwrap();
    s.send_to(&query(2, "router", A, None), d.addr).unwrap();
    let mut got = std::collections::BTreeMap::new();
    let mut buf = vec![0u8; 65536];
    while got.len() < 2 && t.elapsed() < Duration::from_secs(10) {
        let Ok((n, _)) = s.recv_from(&mut buf) else { continue };
        let r = buf[..n].to_vec();
        if id(&r) <= 2 {
            got.insert(id(&r), (t.elapsed(), r));
        }
    }
    let (t1, r1) = got.get(&1).expect("no answer for the layer 1 name");
    let (t2, r2) = got.get(&2).expect("no answer for the local name");
    assert_eq!(v4s(r1), vec![Ipv4Addr::new(192, 0, 2, 10)]);
    assert_eq!(rcode(r2), NXDOMAIN);
    assert!(*t1 < Duration::from_millis(200), "the layer 1 answer took {t1:?}");
    assert!(*t2 < Duration::from_millis(200), "the local answer took {t2:?}");
    // Over TCP the same, while the misses still hang.
    let t = Instant::now();
    let r = tcp(d.addr, &query(3, LAYER1_NAME, A, None));
    assert_eq!(v4s(&r), vec![Ipv4Addr::new(192, 0, 2, 10)]);
    assert!(t.elapsed() < Duration::from_millis(200), "over TCP {:?}", t.elapsed());
    assert!(dead.hits() >= 1, "the misses did not reach layer 3");
}

/// Whether the peer has closed `s`: a read gives 0 bytes or an error other
/// than a timeout.
fn closed(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

#[test]
fn tcp_message_has_absolute_deadline() {
    let d = daemon(no_layers(), ServeOpts::default());
    let mut s = TcpStream::connect(d.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    // A frame of 40 bytes, one byte every 2 s: each read alone is quick.
    let t = Instant::now();
    let mut next = Instant::now();
    let mut sent = 0;
    let took = loop {
        if closed(&mut s) {
            break t.elapsed();
        }
        if Instant::now() >= next {
            // The length prefix (0, 40), then the message.
            let byte = [0u8, 40].get(sent).copied().unwrap_or(0x41);
            if s.write_all(&[byte]).is_err() {
                break t.elapsed();
            }
            sent += 1;
            next += Duration::from_secs(2);
        }
        assert!(t.elapsed() < Duration::from_secs(20), "a slow sender kept the connection for 20 s");
    };
    assert!(took >= Duration::from_secs(9) && took < Duration::from_secs(13), "closed after {took:?}");
}

#[test]
fn tcp_connection_lifetime_is_capped() {
    let opts = ServeOpts { tcp_lifetime: Duration::from_secs(3), ..ServeOpts::default() };
    let d = daemon(no_layers(), opts);
    let mut s = TcpStream::connect(d.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t = Instant::now();
    let mut answered = 0;
    while t.elapsed() < Duration::from_secs(10) {
        if s.write_all(&frame(&query(answered, "x.example.com", HTTPS, None))).is_err() {
            break;
        }
        match read_framed(&mut s) {
            Some(r) => assert_eq!(id(&r), answered),
            None => break,
        }
        answered += 1;
        std::thread::sleep(Duration::from_millis(250));
    }
    let took = t.elapsed();
    assert!(answered >= 5, "only {answered} answers before the cap");
    assert!(took >= Duration::from_millis(2500) && took < Duration::from_secs(5), "closed after {took:?}");
    assert_eq!(ServeOpts::default().tcp_lifetime, Duration::from_secs(120));
    assert_eq!(ServeOpts::default().tcp_message, Duration::from_secs(10));
}

#[test]
fn tcp_connection_cap_is_64() {
    let d = daemon(no_layers(), ServeOpts::default());
    let q = query(5, "x.example.com", HTTPS, None);
    let mut open = Vec::new();
    for i in 0..64 {
        let mut s = TcpStream::connect(d.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&frame(&q)).unwrap();
        assert!(read_framed(&mut s).is_some(), "connection {i} got no answer");
        open.push(s);
    }
    // The 65th is closed without an answer.
    let mut extra = TcpStream::connect(d.addr).unwrap();
    extra.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = extra.write_all(&frame(&q));
    assert_eq!(read_framed(&mut extra), None, "a 65th connection was served");
    // The 64 still work.
    for s in open.iter_mut().take(3) {
        s.write_all(&frame(&q)).unwrap();
        assert!(read_framed(s).is_some());
    }
    // A closed one frees its place.
    drop(open.pop());
    wait_until("a free place", 5, || {
        let Ok(mut s) = TcpStream::connect(d.addr) else { return false };
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&frame(&q)).is_ok() && read_framed(&mut s).is_some()
    });
}

#[test]
fn idn_with_capitals_is_echoed_and_answered() {
    let e = env();
    let d = daemon(layer3_only(&e.l3_list), ServeOpts::default());
    for (name, qtype, want) in [
        ("XN--BCHER-KVA.Example.COM", HTTPS, NOERROR),
        ("Www.XN--Bcher-Kva.LAN", A, NXDOMAIN),
        // Through layer 3: a proven NXDOMAIN.
        ("XN--Bcher-Kva.Secure.Blindfold.Example.", A, NXDOMAIN),
    ] {
        let q = query(0x1d11, name, qtype, Some(1232));
        for (how, r) in [("udp", udp_ok(d.addr, &q)), ("tcp", tcp(d.addr, &q))] {
            assert_eq!(rcode(&r), want, "{name} {how}");
            assert_eq!(question(&r), question(&q), "{name} {how}: the question was not echoed");
            assert_answer_flags(&r);
        }
    }
}

#[test]
fn root_name_is_refused() {
    let d = daemon(no_layers(), ServeOpts::default());
    // The root name: one zero byte.
    for qtype in [A, 2] {
        let mut q = vec![0x0e, 0x0e, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        let r = udp_ok(d.addr, &q);
        assert_eq!(rcode(&r), 5, "type {qtype}: not REFUSED");
        assert_eq!(question(&r), question(&q));
        assert_answer_flags(&r);
    }
}

#[test]
fn truncated_fallback_answer_is_never_passed_on_as_complete() {
    let dir = scratch("fbtc");
    let _g = DirGuard(dir.clone());
    let fake = FakeDns::start(FakeMode::Truncated);
    let dead = dead(&dir);
    let d = daemon(layer3_dead(&dead), ServeOpts { fallback: Some(fake.addr), ..ServeOpts::default() });
    // UDP: TC and no records, so that the client asks again over TCP.
    let q = query(0x7c7c, SECURE, A, Some(1232));
    let r = udp_ok(d.addr, &q);
    assert_eq!(id(&r), 0x7c7c);
    assert!(tc(&r), "a cut fallback answer lost its TC bit");
    assert_eq!(rcode(&r), NOERROR);
    assert_eq!((ancount(&r), count(&r, 2)), (0, 0), "records of a cut answer were passed on");
    assert_eq!(arcount(&r), 1, "only our OPT");
    assert_eq!(question(&r), question(&q));
    assert_answer_flags(&r);
    // TCP: the fallback is asked over UDP only, so a cut answer is SERVFAIL.
    let r = tcp(d.addr, &q);
    assert_eq!(rcode(&r), SERVFAIL);
    assert!(!tc(&r), "TC over TCP");
    assert_eq!(ancount(&r), 0);
    assert_eq!(fake.count(), 2);
}

#[test]
fn full_network_queue_is_servfail_at_once() {
    let dir = scratch("full");
    let _g = DirGuard(dir.clone());
    let dead = dead(&dir);
    // One network worker and room for one waiting query.
    let opts = ServeOpts { workers: 1, net_queue: 1, ..ServeOpts::default() };
    let d = daemon(layer3_dead(&dead), opts);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let t = Instant::now();
    for i in 0..6u16 {
        s.send_to(&query(300 + i, &format!("f{i}.secure.blindfold.example"), A, None), d.addr).unwrap();
    }
    let mut quick = 0;
    let mut buf = vec![0u8; 65536];
    while t.elapsed() < Duration::from_millis(300) {
        let Ok((n, _)) = s.recv_from(&mut buf) else { continue };
        assert_eq!(rcode(&buf[..n]), SERVFAIL);
        assert!((300..306).contains(&id(&buf[..n])));
        quick += 1;
    }
    // At most two are in the network pool (one working, one waiting).
    assert!(quick >= 4, "only {quick} of 6 got SERVFAIL at once");
    let st = d.handle.as_ref().unwrap().stats();
    assert_eq!(st.net_queue_full(), quick as u64);
    assert_eq!(st.net_queue_stale(), 0);
}

#[test]
fn stale_network_jobs_are_dropped() {
    let dir = scratch("stale");
    let _g = DirGuard(dir.clone());
    let dead = dead(&dir);
    // One network worker; a lookup over the dead pairs takes about 0.8 s,
    // longer than a job may wait here.
    let opts = ServeOpts { workers: 1, net_max_wait: Duration::from_millis(500), ..ServeOpts::default() };
    assert_eq!(ServeOpts::default().net_max_wait, Duration::from_secs(4));
    let d = daemon(layer3_dead(&dead), opts);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    for i in 0..3u16 {
        s.send_to(&query(400 + i, &format!("s{i}.secure.blindfold.example"), A, None), d.addr).unwrap();
    }
    let t = Instant::now();
    let mut answered = Vec::new();
    let mut buf = vec![0u8; 65536];
    while t.elapsed() < Duration::from_secs(6) {
        let Ok((n, _)) = s.recv_from(&mut buf) else { continue };
        answered.push(id(&buf[..n]));
    }
    // The first to reach the worker is looked up (SERVFAIL); the two that
    // waited too long get nothing, since their clients have given up already.
    assert_eq!(answered.len(), 1, "{answered:?}");
    assert!((400..403).contains(&answered[0]));
    let st = d.handle.as_ref().unwrap().stats();
    assert_eq!(st.net_queue_stale(), 2);
    assert_eq!(st.net_queue_full(), 0);
}

#[test]
fn localhost_gets_the_loopback_addresses_without_any_layer() {
    // RFC 6761 section 6.3. No layer is configured: nothing can be sent.
    let d = daemon(no_layers(), ServeOpts::default());
    for name in ["localhost", "LocalHost.", "www.app.localhost"] {
        let r = udp_ok(d.addr, &query(1, name, A, None));
        assert_eq!(rcode(&r), NOERROR, "{name}");
        assert_eq!(v4s(&r), vec![Ipv4Addr::LOCALHOST], "{name}");
        assert_eq!(question(&r), question(&query(1, name, A, None)), "{name}: the question as asked");
        let r = udp_ok(d.addr, &query(2, name, AAAA, None));
        assert_eq!(rcode(&r), NOERROR, "{name}");
        let six: Vec<_> = parse(&r)
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::AAAA(a) => Some(a.0),
                _ => None,
            })
            .collect();
        assert_eq!(six, vec![std::net::Ipv6Addr::LOCALHOST], "{name}");
        // Every other type: an empty NOERROR.
        let r = udp_ok(d.addr, &query(3, name, TXT, None));
        assert_eq!((rcode(&r), ancount(&r)), (NOERROR, 0), "{name}");
    }
    // Not a name under localhost: still NXDOMAIN without sending anything.
    let r = udp_ok(d.addr, &query(4, "notlocalhost", A, None));
    assert_eq!(rcode(&r), NXDOMAIN);
}
