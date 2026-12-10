//! `blindfold lookup` with all three layers, against local stand-ins only.
//!
//! Blindfold side (layers 1 and 2): the real builder, pird and blindfold-server
//! (as in e2e.rs), reached through `Proxy`, a pass-through that counts every
//! connection and records when the client sent data. `/v1/seen` on the real
//! server counts PIR queries. `FakeBlindfold` serves an honest header and a
//! destroyed PIR answer and logs every request.
//!
//! Layer 3: bf-testdns (signed zones) behind the DNSCrypt resolver on
//! 127.0.0.1:5443 and the loopback-patched relay on 127.0.0.1:5444
//! (testenv/dnscrypt-up.sh). The CLI's server list points at `Front`, a
//! counting pass-through on 127.0.0.3 in front of the relay, and names the
//! resolver as 127.0.0.2:5443, where `FakeResolver` counts every datagram
//! that does not come from the relay process. `BlackHole` relays take
//! datagrams and connections and never answer.
//!
//! The resolver and relay use fixed ports, so every test holds `ENV_LOCK`.
//!
//! "No plain DNS": the CLI is started in a private user and mount namespace
//! (`unshare -rm`) where /etc/nsswitch.conf, /etc/hosts, /etc/resolv.conf and
//! /etc/host.conf are bind-mounted copies watched with inotify. Any use of the
//! system resolver (getaddrinfo) opens nsswitch.conf; the copies only allow
//! `hosts: files`, so even a faulty client sends nothing. Nothing outside the
//! throwaway namespace is changed. `watch_detects_system_resolver` shows that
//! the watch sees a real lookup.
//!
//! Runs only with the `testenv` feature and needs the test tools built first
//! (`cargo build -p blindfold-testenv`, and testenv/dnscrypt-up.sh once for
//! encrypted-dns, see testenv/README.md). pird is built with Bazel unless
//! `BLINDFOLD_PIRD` points at one; the builder and server with cargo.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RESOLVER: &str = "127.0.0.1:5443";
const RELAY: &str = "127.0.0.1:5444";
const FAKE_RESOLVER: &str = "127.0.0.2:5443";
/// The top zone bf-testdns serves the zones under: names under `.test` are
/// local to `blindfold` and never looked up.
const TOP: &str = "blindfold.example";
const SECURE: &str = "www.secure.blindfold.example";
const INSECURE: &str = "www.insecure.blindfold.example";
const BOGUS: &str = "www.bogus.blindfold.example";
const NX: &str = "nope.secure.blindfold.example";
/// The apex of the NSEC3 zone exists but has no A or AAAA (signed NODATA).
const NODATA: &str = "nsec3.blindfold.example";
/// A missing name in the unsigned zone (unsigned NXDOMAIN, not proven).
const INSECURE_NX: &str = "nope.insecure.blindfold.example";
/// Only in layer 1 (fixtures/lager1-small.csv).
const LAYER1_NAME: &str = "alpha.example.net";
/// Only in layer 2 (fixtures/names-small.csv).
const LAYER2_NAME: &str = "mail.example.se";

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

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
    let d = std::env::temp_dir().join(format!("bf-cli3-{tag}-{}-{nanos}", std::process::id()));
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

fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

// ---- the CLI ----

fn cli(args: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blindfold")).args(args).stdin(Stdio::null()).output().unwrap()
}

fn args(v: &[&dyn AsRef<std::ffi::OsStr>]) -> Vec<OsString> {
    v.iter().map(|a| a.as_ref().to_os_string()).collect()
}

// ---- stamps and server lists ----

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

fn odoh_relay_stamp(addr: SocketAddr, host: &str, path: &str) -> String {
    let mut r = vec![0x85];
    r.extend_from_slice(&0u64.to_le_bytes());
    lp(&mut r, addr.to_string().as_bytes());
    r.push(0);
    lp(&mut r, host.as_bytes());
    lp(&mut r, path.as_bytes());
    sdns(r)
}

fn odoh_target_stamp(host: &str, path: &str) -> String {
    let mut r = vec![0x05];
    // DNSSEC, no logs, no filter: what layer 3 requires of a resolver.
    r.extend_from_slice(&7u64.to_le_bytes());
    lp(&mut r, host.as_bytes());
    lp(&mut r, path.as_bytes());
    sdns(r)
}

fn server(name: &str, role: &str, operator: &str, stamp: &str) -> serde_json::Value {
    serde_json::json!({"name": name, "role": role, "operator": operator, "stamp": stamp})
}

fn write_list(path: &Path, servers: Vec<serde_json::Value>) {
    let v = serde_json::json!({"format": 1, "deny_operators": [], "servers": servers});
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

// ---- layer 3: the DNSCrypt environment ----

/// bf-testdns plus resolver and relay. Dropping it stops all of them.
struct DnsEnv {
    dir: PathBuf,
    testdns: Option<Child>,
    up: bool,
    anchor: PathBuf,
    resolver_stamp: Option<blindfold_l3::Stamp>,
    relay_pid: u32,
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

fn start_dns(tag: &str) -> DnsEnv {
    for t in ["testenv/.bin/bin/encrypted-dns", "testenv/.bin/loopback/bin/encrypted-dns"] {
        assert!(
            repo().join(t).exists(),
            "{t} saknas: kör testenv/dnscrypt-up.sh en gång (se testenv/README.md)"
        );
    }
    let testdns_bin = tool("bf-testdns");
    tool("bf-stamp");
    let dir = scratch(&format!("dns-{tag}"));
    let mut env = DnsEnv {
        dir: dir.clone(),
        testdns: None,
        up: false,
        anchor: dir.join("anchor.ds"),
        resolver_stamp: None,
        relay_pid: 0,
    };
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    env.testdns = Some(
        Command::new(testdns_bin)
            .args(["--listen", &format!("127.0.0.1:{port}"), "--top", TOP, "--anchor-out"])
            .arg(&env.anchor)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start bf-testdns"),
    );
    let anchor = env.anchor.clone();
    wait_until("bf-testdns anchor", 20, || anchor.exists());
    std::thread::sleep(Duration::from_millis(50));
    env.up = true;
    let o = Command::new(repo().join("testenv/dnscrypt-up.sh"))
        .arg(&dir)
        .arg(port.to_string())
        .stdin(Stdio::null())
        .output()
        .expect("run dnscrypt-up.sh");
    assert!(o.status.success(), "dnscrypt-up.sh failed:\n{}", out(&o));
    let list: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("lager3.json")).unwrap()).unwrap();
    let stamp = list["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["role"] == "resolver")
        .unwrap()["stamp"]
        .as_str()
        .unwrap()
        .to_string();
    let stamp = blindfold_l3::parse_stamp(&stamp).unwrap();
    assert_eq!(stamp.addr, Some(RESOLVER.parse().unwrap()));
    env.resolver_stamp = Some(stamp);
    env.relay_pid = std::fs::read_to_string(dir.join("relay.pid")).unwrap().trim().parse().unwrap();
    env
}

/// Counting UDP/TCP pass-through on 127.0.0.3 to the real relay.
struct Front {
    addr: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
    first: Arc<Mutex<Option<Instant>>>,
    _stop: Stopper,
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

impl Front {
    fn start() -> Front {
        let relay: SocketAddr = RELAY.parse().unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.3:0").unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        udp_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut stop = Stopper::new();
        let udp = Arc::new(AtomicUsize::new(0));
        let tcp = Arc::new(AtomicUsize::new(0));
        let first = Arc::new(Mutex::new(None));

        let (st, cnt, fst) = (stop.stop.clone(), udp.clone(), first.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = udp_sock.recv_from(&mut buf) else { continue };
                fst.lock().unwrap().get_or_insert_with(Instant::now);
                cnt.fetch_add(1, Ordering::SeqCst);
                let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                up.send_to(&buf[..n], relay).unwrap();
                let mut rb = vec![0u8; 65536];
                if let Ok((m, _)) = up.recv_from(&mut rb) {
                    let _ = udp_sock.send_to(&rb[..m], from);
                }
            }
        }));
        let (st, cnt, fst) = (stop.stop.clone(), tcp.clone(), first.clone());
        stop.threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                fst.lock().unwrap().get_or_insert_with(Instant::now);
                cnt.fetch_add(1, Ordering::SeqCst);
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let Ok(mut up) = TcpStream::connect(relay) else { continue };
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                while let Some(q) = read_framed(&mut c) {
                    if up.write_all(&frame(&q)).is_err() {
                        break;
                    }
                    let Some(r) = read_framed(&mut up) else { break };
                    if c.write_all(&frame(&r)).is_err() {
                        break;
                    }
                }
            }
        }));
        Front { addr, udp, tcp, first, _stop: stop }
    }

    fn packets(&self) -> usize {
        self.udp.load(Ordering::SeqCst) + self.tcp.load(Ordering::SeqCst)
    }

    fn first(&self) -> Option<Instant> {
        *self.first.lock().unwrap()
    }
}

/// Socket inodes of the local UDP/TCP sockets bound to `port` (any address).
fn socket_inodes(port: u16) -> Vec<String> {
    let mut v = Vec::new();
    for f in ["/proc/net/udp", "/proc/net/udp6", "/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((_, p)) = cols[1].rsplit_once(':') else { continue };
            if u16::from_str_radix(p, 16).ok() == Some(port) {
                v.push(cols[9].to_string());
            }
        }
    }
    v
}

/// True if a socket bound to local `port` is an open file of process `pid`.
fn port_owned_by(pid: u32, port: u16) -> bool {
    let inodes = socket_inodes(port);
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    for fd in fds.flatten() {
        if let Ok(target) = std::fs::read_link(fd.path()) {
            let t = target.to_string_lossy().to_string();
            if let Some(ino) = t.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                if inodes.iter().any(|i| i == ino) {
                    return true;
                }
            }
        }
    }
    false
}

/// Pass-through resolver on 127.0.0.2:5443 in front of the real resolver.
/// `foreign` counts datagrams not sent by the relay process and TCP connections.
struct FakeResolver {
    packets: Arc<AtomicUsize>,
    foreign: Arc<AtomicUsize>,
    _stop: Stopper,
}

impl FakeResolver {
    fn start(relay_pid: u32) -> FakeResolver {
        let resolver: SocketAddr = RESOLVER.parse().unwrap();
        let sock = UdpSocket::bind(FAKE_RESOLVER).expect("bind 127.0.0.2:5443");
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let listener = TcpListener::bind(FAKE_RESOLVER).expect("bind tcp 127.0.0.2:5443");
        listener.set_nonblocking(true).unwrap();
        let mut stop = Stopper::new();
        let packets = Arc::new(AtomicUsize::new(0));
        let foreign = Arc::new(AtomicUsize::new(0));
        let (st, pk, fo) = (stop.stop.clone(), packets.clone(), foreign.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
                pk.fetch_add(1, Ordering::SeqCst);
                if !port_owned_by(relay_pid, from.port()) {
                    fo.fetch_add(1, Ordering::SeqCst);
                }
                let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                up.send_to(&buf[..n], resolver).unwrap();
                let mut rb = vec![0u8; 65536];
                if let Ok((m, _)) = up.recv_from(&mut rb) {
                    let _ = sock.send_to(&rb[..m], from);
                }
            }
        }));
        let (st, fo) = (stop.stop.clone(), foreign.clone());
        stop.threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok(_) => {
                        fo.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }));
        FakeResolver { packets, foreign, _stop: stop }
    }
}

/// Layer 3 that answers: list -> Front -> relay -> FakeResolver -> resolver.
struct Answering {
    list: PathBuf,
    anchor: PathBuf,
    front: Front,
    resolver: FakeResolver,
    _dns: DnsEnv,
}

fn answering(tag: &str, dir: &Path) -> Answering {
    let dns = start_dns(tag);
    let front = Front::start();
    let resolver = FakeResolver::start(dns.relay_pid);
    let s = dns.resolver_stamp.as_ref().unwrap();
    let rstamp = dnscrypt_resolver_stamp(s.props, FAKE_RESOLVER.parse().unwrap(), &s.provider_pk.unwrap(), &s.hostname);
    let list = dir.join("lager3.json");
    write_list(
        &list,
        vec![
            server("test-relay", "relay", "relay-op", &dnscrypt_relay_stamp(front.addr)),
            server("test-resolver", "resolver", "resolver-op", &rstamp),
        ],
    );
    Answering { list, anchor: dns.anchor.clone(), front, resolver, _dns: dns }
}

// ---- layer 3: dead relays ----

/// Takes UDP datagrams and TCP connections on one loopback port and never answers.
struct BlackHole {
    addr: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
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
        let udp = Arc::new(AtomicUsize::new(0));
        let tcp = Arc::new(AtomicUsize::new(0));
        let (st, cnt) = (stop.stop.clone(), udp.clone());
        stop.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                if sock.recv_from(&mut buf).is_ok() {
                    cnt.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
        let (st, cnt) = (stop.stop.clone(), tcp.clone());
        stop.threads.push(std::thread::spawn(move || {
            // Accepted connections stay open (and unanswered) until the end.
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
        BlackHole { addr, udp, tcp, _stop: stop }
    }

    fn hits(&self) -> usize {
        self.udp.load(Ordering::SeqCst) + self.tcp.load(Ordering::SeqCst)
    }
}

/// The pinned ODoH configuration of a throwaway bf-odoh target (base64).
fn odoh_config(dir: &Path) -> String {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let cfg = dir.join("target.odohconfig");
    let mut c = Command::new(tool("bf-odoh"))
        .args(["target", "--listen", &format!("127.0.0.1:{port}"), "--upstream", "127.0.0.1:9", "--config-out"])
        .arg(dir.join("target.stamp"))
        .arg("--odoh-config-out")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !cfg.exists() && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(50));
    let _ = c.kill();
    let _ = c.wait();
    std::fs::read_to_string(&cfg).expect("bf-odoh wrote no configuration").trim().to_string()
}

/// Three usable pairs whose relays never answer: two DNSCrypt relays and one
/// ODoH relay with host names under `.invalid` (only the stamp IP may be used).
struct Dead {
    list: PathBuf,
    holes: Vec<BlackHole>,
}

impl Dead {
    fn hits(&self) -> usize {
        self.holes.iter().map(BlackHole::hits).sum()
    }
}

fn dead(dir: &Path) -> Dead {
    let holes: Vec<BlackHole> = (0..3).map(|_| BlackHole::start()).collect();
    let pk = [7u8; 32];
    // DNSSEC, no logs, no filter: what layer 3 requires of a resolver.
    let rstamp = dnscrypt_resolver_stamp(7, FAKE_RESOLVER.parse().unwrap(), &pk, "2.dnscrypt-cert.test-resolver");
    let mut target = server(
        "odoh-target",
        "resolver",
        "target-op",
        &odoh_target_stamp("odoh-target.blindfold.invalid", "/dns-query"),
    );
    target["odoh_config"] = serde_json::Value::String(odoh_config(dir));
    let list = dir.join("dead.json");
    write_list(
        &list,
        vec![
            server("relay-a", "relay", "op-a", &dnscrypt_relay_stamp(holes[0].addr)),
            server("relay-b", "relay", "op-b", &dnscrypt_relay_stamp(holes[1].addr)),
            server("test-resolver", "resolver", "resolver-op", &rstamp),
            server("odoh-relay", "relay", "op-c", &odoh_relay_stamp(holes[2].addr, "odoh-relay.blindfold.invalid", "/proxy")),
            target,
        ],
    );
    Dead { list, holes }
}

// ---- Blindfold (layers 1 and 2) ----

fn pird_binary() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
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
    })
    .clone()
}

/// `blindfold-builder` and `blindfold-server`, built next to the CLI.
fn sibling_binaries() -> (PathBuf, PathBuf) {
    static B: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    B.get_or_init(|| {
        let profile_dir = Path::new(env!("CARGO_BIN_EXE_blindfold")).parent().unwrap().to_path_buf();
        let target = profile_dir.parent().unwrap().to_path_buf();
        let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        cmd.current_dir(repo())
            .args(["build", "-q", "-p", "blindfold-builder", "-p", "blindfold-server"])
            .arg("--target-dir")
            .arg(&target);
        if profile_dir.file_name().unwrap() == "release" {
            cmd.arg("--release");
        }
        assert!(cmd.status().expect("run cargo").success(), "cargo build failed");
        (profile_dir.join("blindfold-builder"), profile_dir.join("blindfold-server"))
    })
    .clone()
}

/// TCP pass-through that counts connections and records when the client sent data.
struct Proxy {
    url: String,
    conns: Arc<AtomicUsize>,
    sent: Arc<Mutex<Vec<Instant>>>,
    _stop: Stopper,
}

impl Proxy {
    fn start(upstream: SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stop = Stopper::new();
        let conns = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (st, cn, se) = (stop.stop.clone(), conns.clone(), sent.clone());
        stop.threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                cn.fetch_add(1, Ordering::SeqCst);
                c.set_nonblocking(false).unwrap();
                let Ok(u) = TcpStream::connect(upstream) else { continue };
                let (mut c_rd, mut u_wr) = (c.try_clone().unwrap(), u.try_clone().unwrap());
                let se = se.clone();
                // Connection threads end when either side closes.
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = c_rd.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        se.lock().unwrap().push(Instant::now());
                        if u_wr.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = u_wr.shutdown(std::net::Shutdown::Write);
                });
                let (mut u_rd, mut c_wr) = (u, c);
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut u_rd, &mut c_wr);
                    let _ = c_wr.shutdown(std::net::Shutdown::Both);
                });
            }
        }));
        Proxy { url: format!("http://{addr}"), conns, sent, _stop: stop }
    }

    fn conns(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }

    fn last_sent(&self) -> Option<Instant> {
        self.sent.lock().unwrap().last().copied()
    }
}

/// Built database, signed local copy and the files the server needs.
struct Db {
    out: PathBuf,
    pubd: PathBuf,
    pubkey: String,
}

fn build_db(dir: &Path) -> Db {
    let pird = pird_binary();
    let (builder, _) = sibling_binaries();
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
    let key = dir.join("sign.key");
    let o = Command::new(&builder).args(["keygen", "--out"]).arg(&key).output().unwrap();
    assert!(o.status.success());
    let pubkey = String::from_utf8(o.stdout).unwrap().trim().to_string();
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
    Db { out, pubd, pubkey }
}

/// pird and blindfold-server for `db`, reached through a counting proxy.
struct Blindfold {
    children: Vec<Child>,
    real: String,
    proxy: Proxy,
    state: PathBuf,
    pubkey: String,
}

impl Drop for Blindfold {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Blindfold {
    fn seen(&self) -> usize {
        let body = ureq::get(&format!("{}/v1/seen", self.real)).call().unwrap().into_string().unwrap();
        serde_json::from_str::<Vec<serde_json::Value>>(&body).unwrap().len()
    }

    /// `lookup NAME --server PROXY --state STATE --pubkey KEY` plus `extra`.
    fn lookup(&self, name: &str, extra: &[OsString]) -> Output {
        let mut a = args(&[&"lookup", &name, &"--server", &self.proxy.url, &"--state", &self.state, &"--pubkey", &self.pubkey]);
        a.extend_from_slice(extra);
        cli(&a)
    }
}

fn start_blindfold(dir: &Path) -> Blindfold {
    let db = build_db(dir);
    let (_, server_bin) = sibling_binaries();
    let mut bf = Blindfold {
        children: Vec::new(),
        real: String::new(),
        proxy: Proxy::start("127.0.0.1:9".parse().unwrap()),
        state: dir.join("state"),
        pubkey: db.pubkey.clone(),
    };
    let socket = dir.join("p.sock");
    assert!(socket.as_os_str().len() < 107);
    bf.children.push(
        Command::new(pird_binary())
            .arg("--db")
            .arg(db.out.join("db.bin"))
            .arg("--header")
            .arg(db.out.join("header.json"))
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
    bf.children.push(
        Command::new(server_bin)
            .args(["--listen", &addr.to_string(), "--pird-socket"])
            .arg(&socket)
            .arg("--header")
            .arg(db.out.join("header.json"))
            .arg("--snapshot-dir")
            .arg(&db.pubd)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("server", 30, || TcpStream::connect(addr).is_ok());
    bf.real = format!("http://{addr}");
    bf.proxy = Proxy::start(addr);
    // The local copy is fetched straight from the server, not through the proxy.
    let o = cli(&args(&[&"sync", &"--server", &bf.real, &"--state", &bf.state, &"--pubkey", &bf.pubkey]));
    assert_eq!(o.status.code(), Some(0), "sync: {}", out(&o));
    bf
}

/// Serves `header` on `GET /v1/header` and answers `POST /v1/pir` with a
/// destroyed body of the right length. Logs every request line.
struct FakeBlindfold {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    _stop: Stopper,
}

impl FakeBlindfold {
    fn start(header: Vec<u8>, response_len: usize) -> FakeBlindfold {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stop = Stopper::new();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (st, rq) = (stop.stop.clone(), requests.clone());
        stop.threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((mut sock, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut rd = BufReader::new(sock.try_clone().unwrap());
                let mut first = String::new();
                if rd.read_line(&mut first).is_err() {
                    continue;
                }
                rq.lock().unwrap().push(first.trim().to_string());
                let mut len = 0usize;
                loop {
                    let mut l = String::new();
                    if rd.read_line(&mut l).is_err() || l.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = l.to_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut sink = vec![0u8; len];
                let _ = rd.read_exact(&mut sink);
                if first.starts_with("GET /v1/header") {
                    let _ = write!(
                        sock,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        header.len()
                    );
                    let _ = sock.write_all(&header);
                } else if first.starts_with("POST /v1/pir") {
                    let _ = write!(sock, "HTTP/1.1 200 OK\r\nContent-Length: {response_len}\r\nConnection: close\r\n\r\n");
                    let _ = sock.write_all(&vec![0xa5u8; response_len]);
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        }));
        FakeBlindfold { url: format!("http://{addr}"), requests, _stop: stop }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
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
            // Harmless contents: even a faulty client can only consult files.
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

    /// Runs `program args` in a private user and mount namespace where the
    /// watched files are the private copies.
    fn run(&self, program: &Path, a: &[OsString]) -> Output {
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
        c.arg(program).args(a).stdin(Stdio::null());
        c.output().expect("run unshare")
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

// ---- tests ----

#[test]
fn watch_detects_system_resolver() {
    let _l = lock();
    let dir = scratch("watch");
    let _g = DirGuard(dir.clone());
    let w = ResolverWatch::new(&dir);
    // A program that does nothing touches nothing ...
    let o = w.run(Path::new("/usr/bin/true"), &[]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(w.touched(), Vec::<&str>::new(), "the namespace setup itself reads the files");
    // ... and a system lookup of a host name is seen (answered from the
    // private hosts file, nothing is sent).
    let o = w.run(Path::new("/usr/bin/getent"), &args(&[&"hosts", &"localhost"]));
    assert!(o.status.success(), "{}", out(&o));
    assert!(w.touched().contains(&"/etc/nsswitch.conf"));
}

#[test]
fn layer1_hit_touches_nothing() {
    let _l = lock();
    let dir = scratch("l1");
    let _g = DirGuard(dir.clone());
    let bf = start_blindfold(&dir);
    let d = dead(&dir);
    let seen = bf.seen();
    let o = bf.lookup(LAYER1_NAME, &args(&[&"--lager3", &d.list]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(s.contains("lager:         1 (lokal kopia)"), "{s}");
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");
    assert!(!s.contains("osignerat:"), "{s}");
    assert_eq!(bf.proxy.conns(), 0, "a layer 1 hit made a request to Blindfold");
    assert_eq!(bf.seen(), seen);
    assert_eq!(d.hits(), 0, "a layer 1 hit reached layer 3");
}

#[test]
fn layer2_hit_touches_no_layer3() {
    let _l = lock();
    let dir = scratch("l2");
    let _g = DirGuard(dir.clone());
    let bf = start_blindfold(&dir);
    let d = dead(&dir);
    let seen = bf.seen();
    let o = bf.lookup(LAYER2_NAME, &args(&[&"--lager3", &d.list]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(s.contains("lager:         2 (blind fråga)"), "{s}");
    assert!(s.contains("192.0.2.25"), "{s}");
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");
    assert!(!s.contains("osignerat:"), "{s}");
    assert_eq!(bf.seen(), seen + 1);
    assert_eq!(d.hits(), 0, "a layer 2 hit reached layer 3");
}

#[test]
fn layer2_miss_goes_to_layer3_via_relay_only() {
    let _l = lock();
    let dir = scratch("miss");
    let _g = DirGuard(dir.clone());
    let bf = start_blindfold(&dir);
    let l3 = answering("miss", &dir);
    let seen = bf.seen();
    let o = bf.lookup(SECURE, &args(&[&"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    for want in [
        "lager:         3 (inte skyddat av Blindfold)",
        "ombud:         test-relay (relay-op)",
        "resolver:      test-resolver (resolver-op)",
        "adress:        192.0.2.53",
        "adress:        2001:db8::53",
        "DNSSEC:        validerat",
    ] {
        assert!(s.contains(want), "missing {want} in:\n{s}");
    }
    assert_eq!(bf.seen(), seen + 1, "exactly one PIR query");
    // Blindfold first, then layer 3, never both at once.
    let (last_bf, first_l3) = (bf.proxy.last_sent().unwrap(), l3.front.first().unwrap());
    assert!(last_bf < first_l3, "layer 3 started before the PIR query was done");
    assert!(l3.front.packets() >= 2, "certificate and queries went through the relay");
    assert!(l3.resolver.packets.load(Ordering::SeqCst) >= 2);
    assert_eq!(l3.resolver.foreign.load(Ordering::SeqCst), 0, "the resolver was reached other than via the relay");
    // An unsigned zone is reported as such.
    let o = bf.lookup(INSECURE, &args(&[&"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(stdout(&o).contains("DNSSEC:        osignerat"), "{}", out(&o));
    assert!(stdout(&o).contains("lager:         3 (inte skyddat av Blindfold)"));
    assert_eq!(l3.resolver.foreign.load(Ordering::SeqCst), 0);
}

#[test]
fn layer3_down_is_exit_5_without_plain_dns() {
    let _l = lock();
    let dir = scratch("down");
    let _g = DirGuard(dir.clone());
    let d = dead(&dir);
    let w = ResolverWatch::new(&dir);
    let t = Instant::now();
    let o = w.run(Path::new(env!("CARGO_BIN_EXE_blindfold")), &args(&[&"lookup", &SECURE, &"--lager3", &d.list]));
    let all = out(&o);
    assert_eq!(o.status.code(), Some(5), "{all}");
    assert!(t.elapsed() < Duration::from_secs(20), "the lookup took {:?}", t.elapsed());
    assert!(all.contains("fel:"), "{all}");
    assert!(!all.contains(SECURE), "the name leaked into the output: {all}");
    // All three pairs were tried, each through its relay only.
    for (i, h) in d.holes.iter().enumerate() {
        assert!(h.hits() >= 1, "relay {i} was not tried");
    }
    assert_eq!(w.touched(), Vec::<&str>::new(), "the system resolver was used");
}

#[test]
fn bogus_answer_is_exit_5() {
    let _l = lock();
    let dir = scratch("bogus");
    let _g = DirGuard(dir.clone());
    let l3 = answering("bogus", &dir);
    let o = cli(&args(&[&"lookup", &BOGUS, &"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let all = out(&o);
    assert_eq!(o.status.code(), Some(5), "{all}");
    assert!(all.contains("DNSSEC-kontrollen underkände svaret"), "{all}");
    assert!(!all.contains("192.0.2.53") && !all.contains("198.51.100.66"), "{all}");
    assert!(!all.contains(BOGUS), "{all}");
    // A DNSSEC failure is not retried on another pair: one relay was used.
    assert!(l3.front.packets() >= 1);
}

#[test]
fn proven_nxdomain_is_exit_2() {
    let _l = lock();
    let dir = scratch("nx");
    let _g = DirGuard(dir.clone());
    let l3 = answering("nx", &dir);
    let o = cli(&args(&[&"lookup", &NX, &"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(s.contains("lager:         3 (inte skyddat av Blindfold)"), "{s}");
    assert!(s.contains("DNSSEC:        validerat"), "{s}");
    assert!(!s.contains("adress:"), "{s}");
    assert!(s.contains("svar:          namnet finns inte"), "{s}");
}

#[test]
fn proven_nodata_is_exit_2_with_no_addresses() {
    let _l = lock();
    let dir = scratch("nodata");
    let _g = DirGuard(dir.clone());
    let l3 = answering("nodata", &dir);
    let o = cli(&args(&[&"lookup", &NODATA, &"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(s.contains("DNSSEC:        validerat"), "{s}");
    assert!(!s.contains("adress:"), "{s}");
    // The name exists, it only has no addresses.
    assert!(s.contains("svar:          inga adresser"), "{s}");
    assert!(!s.contains("namnet finns inte"), "{s}");
}

#[test]
fn unsigned_answer_without_addresses_is_exit_2() {
    let _l = lock();
    let dir = scratch("insecnx");
    let _g = DirGuard(dir.clone());
    let l3 = answering("insecnx", &dir);
    let o = cli(&args(&[&"lookup", &INSECURE_NX, &"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");
    assert!(!s.contains("adress:"), "{s}");
    // Unsigned NXDOMAIN: the name is missing by the resolver's response
    // code, and "osignerat" says that DNSSEC does not prove it.
    assert!(s.contains("svar:          namnet finns inte"), "{s}");
    assert!(!s.contains("inga adresser"), "{s}");
}

#[test]
fn invalid_name_never_reaches_layer3() {
    let _l = lock();
    let dir = scratch("invalid");
    let _g = DirGuard(dir.clone());
    let d = dead(&dir);
    // Anything that connects here is counted.
    let bf = Proxy::start("127.0.0.1:9".parse().unwrap());
    // Also escapes, which could spell a local name another way.
    for name in ["räk.se", "", "x.loca\\l", "x.onio\\156", "a\\.b", "a..b.se"] {
        let o = cli(&args(&[&"lookup", &name, &"--server", &bf.url, &"--lager3", &d.list]));
        assert_eq!(o.status.code(), Some(3), "{name:?}: {}", out(&o));
        assert!(stdout(&o).contains("ogiltigt namn"));
        let o = cli(&args(&[&"lookup", &name, &"--lager3", &d.list]));
        assert_eq!(o.status.code(), Some(3), "{name:?}: {}", out(&o));
    }
    assert_eq!(bf.conns(), 0);
    assert_eq!(d.hits(), 0);
}

#[test]
fn local_name_never_reaches_layer3() {
    let _l = lock();
    let dir = scratch("local");
    let _g = DirGuard(dir.clone());
    let d = dead(&dir);
    // Anything that connects here is counted.
    let bf = Proxy::start("127.0.0.1:9".parse().unwrap());
    for name in ["router", "ROUTER.", "nas.local", "x.lan", "x.home.arpa", "x.test", "abc.onion", "1.2.0.192.in-addr.arpa"] {
        for extra in [vec![], vec!["--server", bf.url.as_str()]] {
            let mut a = args(&[&"lookup", &name, &"--lager3", &d.list]);
            a.extend(extra.into_iter().map(OsString::from));
            let o = cli(&a);
            let s = stdout(&o);
            assert_eq!(o.status.code(), Some(2), "{name}: {}", out(&o));
            assert!(s.contains("svar:          namnet finns inte"), "{s}");
            assert!(s.contains("lager:         lokalt (lämnar inte datorn)"), "{s}");
        }
    }
    assert_eq!(bf.conns(), 0, "a local name went to the Blindfold server");
    assert_eq!(d.hits(), 0, "a local name went to layer 3");
}

#[test]
fn without_lager3_flag_behaves_like_etapp2() {
    let _l = lock();
    let dir = scratch("nol3");
    let _g = DirGuard(dir.clone());
    let bf = start_blindfold(&dir);
    let seen = bf.seen();
    let o = bf.lookup(SECURE, &[]);
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(s.contains("inte i lager 2 (lager 3 är inte påslaget)"), "{s}");
    assert!(!s.contains("lager:         3"), "{s}");
    assert_eq!(bf.seen(), seen + 1);
    // Without --server and without --lager3 there is nothing to ask.
    let o = cli(&args(&[&"lookup", &SECURE]));
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("användning"));
    // A flag without a value is a usage error.
    for a in [vec!["lookup", SECURE, "--lager3"], vec!["lookup", SECURE, "--lager3", "x", "--trust-anchor"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold")).args(&a).output().unwrap();
        assert_eq!(o.status.code(), Some(1), "{a:?}");
    }
}

#[test]
fn pir_failure_then_layer3_reports_nothing_to_server() {
    let _l = lock();
    let dir = scratch("pirfail");
    let _g = DirGuard(dir.clone());
    let db = build_db(&dir);
    let header = std::fs::read(db.out.join("header.json")).unwrap();
    let h: serde_json::Value = serde_json::from_slice(&header).unwrap();
    let fake = FakeBlindfold::start(header, h["response_len"].as_u64().unwrap() as usize);
    let l3 = answering("pirfail", &dir);
    let o = cli(&args(&[&"lookup", &SECURE, &"--server", &fake.url, &"--lager3", &l3.list, &"--trust-anchor", &l3.anchor]));
    let s = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(s.contains("lager:         3 (inte skyddat av Blindfold)"), "{s}");
    assert!(s.contains("DNSSEC:        validerat"), "{s}");
    assert!(!String::from_utf8_lossy(&o.stderr).contains(SECURE));
    // Give a late request time to show up.
    std::thread::sleep(Duration::from_millis(300));
    let reqs = fake.requests();
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    assert!(reqs[0].starts_with("GET /v1/header"), "{reqs:?}");
    assert!(reqs[1].starts_with("POST /v1/pir"), "{reqs:?}");
    assert!(l3.front.packets() >= 2);
}
