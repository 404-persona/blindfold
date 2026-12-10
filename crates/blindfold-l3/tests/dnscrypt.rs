//! Anonymized DNSCrypt against the local test environment: bf-testdns (signed
//! zones), an encrypted-dns resolver on 127.0.0.1:5443 and a loopback-patched
//! encrypted-dns relay on 127.0.0.1:5444 (testenv/dnscrypt-up.sh).
//!
//! Every test starts and stops its own environment. The resolver and relay
//! use fixed ports, so the tests are serialized with `ENV_LOCK`.
//!
//! Test doubles, all on loopback and all inside this process:
//! - `Front`: a pass-through relay front on 127.0.0.3 that the client is
//!   pointed at instead of the relay. It counts UDP datagrams and TCP
//!   connections from the client and can tamper with what the relay returns.
//! - `FakeResolver`: a pass-through resolver on 127.0.0.2:5443 (an allowed
//!   relay port) in front of the real resolver. It records whether every
//!   datagram came from a socket owned by the relay process.
//!
//! Runs only with the `testenv` feature and needs the test tools built first
//! (`cargo build -p blindfold-testenv`, see testenv/README.md). The tests do
//! not run cargo themselves, since `cargo test` holds the build directory
//! lock. The tools are looked up in `$CARGO_TARGET_DIR/debug`, or in
//! `target/debug` of the workspace when that is not set.

use blindfold_l3::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(2);
const RESOLVER: &str = "127.0.0.1:5443";
const RELAY: &str = "127.0.0.1:5444";
const FAKE_RESOLVER: &str = "127.0.0.2:5443";
const RESOLVER_MAGIC: [u8; 8] = [0x72, 0x36, 0x66, 0x6e, 0x76, 0x57, 0x6a, 0x38];
const WWW_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// `$CARGO_TARGET_DIR` (relative to the workspace if relative), else `<workspace>/target`.
fn target_dir() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(d) if !d.is_empty() => {
            let d = PathBuf::from(d);
            if d.is_relative() { repo().join(d) } else { d }
        }
        _ => repo().join("target"),
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The running environment. Dropping it stops everything it started, also
/// when the test panics.
struct Env {
    dir: PathBuf,
    testdns: Option<Child>,
    up: bool,
    anchors: TrustAnchors,
    pair: Pair,
    relay_pid: u32,
}

impl Drop for Env {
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

/// Partially started environment, cleaned up if a later step panics.
struct Starting {
    dir: PathBuf,
    testdns: Option<Child>,
    up: bool,
    armed: bool,
}

impl Drop for Starting {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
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

fn start_env(name: &str) -> Env {
    let repo = repo();
    let bin = target_dir().join("debug");
    for tool in [
        bin.join("bf-testdns"),
        bin.join("bf-stamp"),
        repo.join("testenv/.bin/bin/encrypted-dns"),
        repo.join("testenv/.bin/loopback/bin/encrypted-dns"),
    ] {
        assert!(
            tool.exists(),
            "{} saknas: bygg testverktygen först (se testenv/README.md: cargo build -p \
             blindfold-testenv, och kör testenv/dnscrypt-up.sh en gång för encrypted-dns)",
            tool.display()
        );
    }
    let base = std::env::temp_dir();
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = base.join(format!("bf-dnscrypt-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = Starting { dir: dir.clone(), testdns: None, up: false, armed: true };

    let port = free_port();
    let anchor = dir.join("anchor.ds");
    let child = Command::new(bin.join("bf-testdns"))
        .args(["--listen", &format!("127.0.0.1:{port}"), "--anchor-out"])
        .arg(&anchor)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start bf-testdns");
    s.testdns = Some(child);
    let t = Instant::now();
    while !anchor.exists() {
        assert!(t.elapsed() < Duration::from_secs(20), "bf-testdns wrote no anchor");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The anchor is written once the sockets are bound; give the write a moment.
    std::thread::sleep(Duration::from_millis(50));
    let anchors = TrustAnchors::from_ds_file(&std::fs::read_to_string(&anchor).unwrap()).expect("anchor parses");

    s.up = true;
    let out = Command::new(repo.join("testenv/dnscrypt-up.sh"))
        .arg(&dir)
        .arg(port.to_string())
        .stdin(Stdio::null())
        .output()
        .expect("run dnscrypt-up.sh");
    assert!(
        out.status.success(),
        "dnscrypt-up.sh failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let list = ServerList::from_json(&std::fs::read(dir.join("lager3.json")).unwrap()).expect("lager3.json parses");
    let pair = list.pairs().into_iter().next().expect("the test list has a usable pair");
    assert_eq!(pair.protocol, Protocol::DnsCrypt);
    assert_eq!(pair.relay.stamp.addr, Some(RELAY.parse().unwrap()));
    assert_eq!(pair.resolver.stamp.addr, Some(RESOLVER.parse().unwrap()));
    let relay_pid: u32 = std::fs::read_to_string(dir.join("relay.pid")).unwrap().trim().parse().unwrap();

    let env = Env { dir, testdns: s.testdns.take(), up: true, anchors, pair, relay_pid };
    s.armed = false;
    env
}

/// A DNS query in wire format with EDNS (payload 1232), optionally with DO.
fn query(id: u16, name: &str, qtype: u16, dnssec_ok: bool) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, if dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
    q
}

fn ancount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[6], resp[7]])
}

fn nscount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[8], resp[9]])
}

fn is_truncated(resp: &[u8]) -> bool {
    resp[2] & 0x02 != 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tamper {
    None,
    /// First byte of the resolver magic of an encrypted response.
    Magic,
    /// First byte of the response nonce (the echoed client nonce).
    Nonce,
    /// Last byte of the ciphertext.
    Ciphertext,
    /// First byte of the Ed25519 signature in the certificate (plain DNS).
    CertSignature,
}

fn tamper(mode: Tamper, resp: &mut [u8]) {
    let encrypted = resp.len() >= 8 && resp[..8] == RESOLVER_MAGIC;
    match mode {
        Tamper::None => {}
        Tamper::Magic if encrypted => resp[0] ^= 0x01,
        Tamper::Nonce if encrypted => resp[8] ^= 0x01,
        Tamper::Ciphertext if encrypted => {
            let n = resp.len();
            resp[n - 1] ^= 0x01
        }
        Tamper::CertSignature if !encrypted => {
            if let Some(i) = resp.windows(4).position(|w| w == b"DNSC") {
                resp[i + 8] ^= 0x01;
            }
        }
        _ => {}
    }
}

struct Stopper {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for Stopper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Pass-through relay front on 127.0.0.3 (UDP and TCP) to the real relay.
struct Front {
    addr: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
    _stop: Stopper,
}

impl Front {
    fn start(mode: Tamper) -> Front {
        let relay: SocketAddr = RELAY.parse().unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.3:0").unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        udp_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let udp = Arc::new(AtomicUsize::new(0));
        let tcp = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();

        let (st, cnt) = (stop.clone(), udp.clone());
        threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = udp_sock.recv_from(&mut buf) else { continue };
                cnt.fetch_add(1, Ordering::SeqCst);
                let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                up.send_to(&buf[..n], relay).unwrap();
                let mut rb = vec![0u8; 65536];
                if let Ok((m, _)) = up.recv_from(&mut rb) {
                    let mut r = rb[..m].to_vec();
                    tamper(mode, &mut r);
                    let _ = udp_sock.send_to(&r, from);
                }
            }
        }));

        let (st, cnt) = (stop.clone(), tcp.clone());
        threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                cnt.fetch_add(1, Ordering::SeqCst);
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let Ok(mut up) = TcpStream::connect(relay) else { continue };
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                while let Some(q) = read_framed(&mut c) {
                    if up.write_all(&frame(&q)).is_err() {
                        break;
                    }
                    let Some(mut r) = read_framed(&mut up) else { break };
                    tamper(mode, &mut r);
                    if c.write_all(&frame(&r)).is_err() {
                        break;
                    }
                }
            }
        }));
        Front { addr, udp, tcp, _stop: Stopper { stop, threads } }
    }

    fn udp(&self) -> usize {
        self.udp.load(Ordering::SeqCst)
    }

    fn tcp(&self) -> usize {
        self.tcp.load(Ordering::SeqCst)
    }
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

/// Socket inodes of the local UDP/TCP sockets bound to `port` (any address).
fn socket_inodes(port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for f in ["/proc/net/udp", "/proc/net/udp6", "/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((_, p)) = cols[1].rsplit_once(':') else { continue };
            if u16::from_str_radix(p, 16).ok() == Some(port) {
                out.push(cols[9].to_string());
            }
        }
    }
    out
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
/// `from_relay` counts datagrams whose source socket belongs to the relay
/// process, `foreign` all others; `tcp` counts TCP connections (the relay
/// only ever talks UDP to resolvers, so any TCP connection is foreign).
struct FakeResolver {
    packets: Arc<AtomicUsize>,
    from_relay: Arc<AtomicUsize>,
    foreign: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
    _stop: Stopper,
}

impl FakeResolver {
    fn start(relay_pid: u32, mode: Tamper) -> FakeResolver {
        let resolver: SocketAddr = RESOLVER.parse().unwrap();
        let sock = UdpSocket::bind(FAKE_RESOLVER).expect("bind 127.0.0.2:5443");
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let listener = TcpListener::bind(FAKE_RESOLVER).expect("bind tcp 127.0.0.2:5443");
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let packets = Arc::new(AtomicUsize::new(0));
        let from_relay = Arc::new(AtomicUsize::new(0));
        let foreign = Arc::new(AtomicUsize::new(0));
        let tcp = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();

        let (st, pk, fr, fo) = (stop.clone(), packets.clone(), from_relay.clone(), foreign.clone());
        threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
                pk.fetch_add(1, Ordering::SeqCst);
                if port_owned_by(relay_pid, from.port()) {
                    fr.fetch_add(1, Ordering::SeqCst);
                } else {
                    fo.fetch_add(1, Ordering::SeqCst);
                }
                let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                up.send_to(&buf[..n], resolver).unwrap();
                let mut rb = vec![0u8; 65536];
                if let Ok((m, _)) = up.recv_from(&mut rb) {
                    let mut r = rb[..m].to_vec();
                    tamper(mode, &mut r);
                    let _ = sock.send_to(&r, from);
                }
            }
        }));
        let (st, t) = (stop.clone(), tcp.clone());
        threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok(_) => {
                        t.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }));
        FakeResolver { packets, from_relay, foreign, tcp, _stop: Stopper { stop, threads } }
    }
}

fn with_relay(pair: &Pair, addr: SocketAddr) -> Pair {
    let mut p = pair.clone();
    p.relay.stamp.addr = Some(addr);
    p
}

fn with_resolver(pair: &Pair, addr: SocketAddr) -> Pair {
    let mut p = pair.clone();
    p.resolver.stamp.addr = Some(addr);
    p
}

#[test]
fn resolves_secure_name_through_relay() {
    let _l = lock();
    let env = start_env("secure");
    let mut up = DnsCryptUpstream::new(&env.pair, TIMEOUT);
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &env.anchors, now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    assert!(!v.nx);
}

#[test]
fn only_the_relay_is_contacted() {
    let _l = lock();
    let env = start_env("onlyrelay");
    let fake = FakeResolver::start(env.relay_pid, Tamper::None);
    // The client knows the resolver only as 127.0.0.2:5443 from the stamp.
    let pair = with_resolver(&env.pair, FAKE_RESOLVER.parse().unwrap());
    let mut up = DnsCryptUpstream::new(&pair, TIMEOUT);
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &env.anchors, now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);
    let packets = fake.packets.load(Ordering::SeqCst);
    assert!(packets >= 2, "the resolver saw the certificate query and the queries, got {packets}");
    assert_eq!(fake.foreign.load(Ordering::SeqCst), 0, "a datagram reached the resolver from outside the relay");
    assert_eq!(fake.from_relay.load(Ordering::SeqCst), packets);
    assert_eq!(fake.tcp.load(Ordering::SeqCst), 0, "a TCP connection reached the resolver directly");

    // The check tells the relay from anyone else: a datagram sent straight
    // from this process counts as foreign.
    let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct.send_to(&query(0x5555, "www.secure.blindfold.test", 1, false), FAKE_RESOLVER).unwrap();
    let t = Instant::now();
    while fake.packets.load(Ordering::SeqCst) == packets {
        assert!(t.elapsed() < Duration::from_secs(5), "the direct datagram did not arrive");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fake.foreign.load(Ordering::SeqCst), 1);
}

#[test]
fn wrong_resolver_magic_is_rejected() {
    let _l = lock();
    let env = start_env("magic");
    let q = query(0x4242, "www.secure.blindfold.test", 1, false);

    // A relay (or anything on the path) that changes the response.
    for mode in [Tamper::Magic, Tamper::Nonce, Tamper::Ciphertext] {
        let front = Front::start(mode);
        let mut up = DnsCryptUpstream::new(&with_relay(&env.pair, front.addr), TIMEOUT);
        match up.exchange(&q) {
            Err(TransportError::BadResponse(_)) => {}
            other => panic!("{mode:?}: expected BadResponse, got {other:?}"),
        }
        assert!(front.udp() >= 2, "{mode:?}: certificate and query went through the front");
    }

    // A fake resolver behind the real relay that changes the magic. The
    // encrypted-dns relay itself drops responses without the resolver magic,
    // so the client sees nothing and times out; it must never accept it.
    let _fake = FakeResolver::start(env.relay_pid, Tamper::Magic);
    let mut up = DnsCryptUpstream::new(&with_resolver(&env.pair, FAKE_RESOLVER.parse().unwrap()), TIMEOUT);
    match up.exchange(&q) {
        Err(TransportError::BadResponse(_)) | Err(TransportError::Timeout) => {}
        other => panic!("fake resolver: expected an error, got {other:?}"),
    }
}

#[test]
fn dnssec_answers_fit_in_udp() {
    let _l = lock();
    let env = start_env("udp");
    let front = Front::start(Tamper::None);
    let pair = with_relay(&env.pair, front.addr);

    // DNSKEY, DS and a signed NSEC3 NXDOMAIN, all with DO: no TCP.
    let mut up = DnsCryptUpstream::new(&pair, TIMEOUT);
    for (id, name, qtype) in [
        (0x2001, "blindfold.test", 48),
        (0x2002, "secure.blindfold.test", 43),
        (0x2003, "nope.nsec3.blindfold.test", 1),
    ] {
        let resp = up.exchange(&query(id, name, qtype, true)).expect("answer");
        assert_eq!(&resp[..2], &id.to_be_bytes());
        assert!(!is_truncated(&resp));
        assert!(ancount(&resp) + nscount(&resp) >= 2, "{name}: records and signatures");
    }
    assert_eq!(front.udp(), 4, "certificate and three queries, one datagram each");
    assert_eq!(front.tcp(), 0, "a DNSSEC answer needed TCP");

    // A whole validated lookup also stays on UDP.
    let mut up = DnsCryptUpstream::new(&pair, TIMEOUT);
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &env.anchors, now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(front.tcp(), 0, "the validated lookup needed TCP");
}

#[test]
fn truncated_udp_retries_over_tcp() {
    let _l = lock();
    let env = start_env("tcp");
    let front = Front::start(Tamper::None);
    let mut up = DnsCryptUpstream::new(&with_relay(&env.pair, front.addr), TIMEOUT);

    // A small answer fits in UDP: no TCP.
    let small = up.exchange(&query(0x1111, "ns.blindfold.test", 1, false)).expect("small answer");
    assert_eq!(&small[..2], &[0x11, 0x11]);
    assert!(!is_truncated(&small));
    assert_eq!(front.tcp(), 0, "small answer used TCP");
    let udp_before = front.udp();

    // About 2 KB of TXT does not fit in the padded UDP query: TC, then TCP.
    let big = up.exchange(&query(0x2222, "big.blindfold.test", 16, false)).expect("big answer");
    assert_eq!(&big[..2], &[0x22, 0x22]);
    assert!(!is_truncated(&big), "the TCP answer is complete");
    assert!(big.len() > 2000, "the whole TXT set: {}", big.len());
    assert_eq!(ancount(&big), 1);
    assert_eq!(front.udp(), udp_before + 1, "one UDP attempt, no UDP retry");
    assert_eq!(front.tcp(), 1, "one TCP retry");
}

#[test]
fn certificate_with_bad_signature_is_rejected() {
    let _l = lock();
    let env = start_env("cert");
    let q = query(0x3333, "www.secure.blindfold.test", 1, false);

    // The certificate is changed on the way: the signature no longer verifies.
    let front = Front::start(Tamper::CertSignature);
    let mut up = DnsCryptUpstream::new(&with_relay(&env.pair, front.addr), TIMEOUT);
    match up.exchange(&q) {
        Err(TransportError::BadResponse(_)) => {}
        other => panic!("tampered certificate: expected BadResponse, got {other:?}"),
    }
    assert_eq!(front.udp(), 1, "no query is sent without a valid certificate");

    // An untouched certificate under a provider key other than the stamp's.
    let front = Front::start(Tamper::None);
    let mut pair = with_relay(&env.pair, front.addr);
    let mut pk = pair.resolver.stamp.provider_pk.unwrap();
    pk[0] ^= 0x01;
    pair.resolver.stamp.provider_pk = Some(pk);
    let mut up = DnsCryptUpstream::new(&pair, TIMEOUT);
    match up.exchange(&q) {
        Err(TransportError::BadResponse(_)) => {}
        other => panic!("wrong provider key: expected BadResponse, got {other:?}"),
    }
    assert_eq!(front.udp(), 1, "no query is sent without a valid certificate");
    assert_eq!(front.tcp(), 0);
}

#[test]
fn dnscrypt_probe_measures_cert_query() {
    let _l = lock();
    let env = start_env("probe");
    let front = Front::start(Tamper::None);
    let pair = with_relay(&env.pair, front.addr);
    let mut probe = NetProbe::default();
    let took = probe.probe(&pair, TIMEOUT).expect("the certificate came back through the relay");
    assert!(took > Duration::ZERO && took < TIMEOUT, "{took:?}");
    assert_eq!(front.udp(), 1, "the measurement is the certificate query alone");
    assert_eq!(front.tcp(), 0);

    // A pair whose certificate does not verify is not healthy.
    let mut bad = pair.clone();
    let mut pk = bad.resolver.stamp.provider_pk.unwrap();
    pk[0] ^= 0x01;
    bad.resolver.stamp.provider_pk = Some(pk);
    assert!(matches!(probe.probe(&bad, TIMEOUT), Err(TransportError::BadResponse(_))));
    assert_eq!(front.udp(), 2);

    // A silent relay times out within the limit.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let t = Instant::now();
    let r = probe.probe(&with_relay(&env.pair, silent.local_addr().unwrap()), Duration::from_millis(300));
    assert!(matches!(r, Err(TransportError::Timeout)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}
