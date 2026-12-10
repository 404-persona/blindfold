//! Oblivious DoH against the local test environment: bf-testdns (signed zones),
//! a bf-odoh target and a bf-odoh relay, all on loopback with free ports.
//!
//! Test doubles, all on loopback and all inside this process:
//! - `Front`: an HTTP pass-through in front of the relay or the target. It logs
//!   every request (method, path and query, whether the connection came from
//!   the relay process) and can tamper with what comes back.
//!
//! Runs only with the `testenv` feature and needs the test tools built first
//! (`cargo build -p blindfold-testenv`, see testenv/README.md). The tools are
//! looked up in `$CARGO_TARGET_DIR/debug`, or in `target/debug` of the
//! workspace when that is not set.

use base64::{engine::general_purpose::STANDARD, Engine};
use blindfold_l3::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(3);
const WWW_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const OBLIVIOUS: &str = "application/oblivious-dns-message";
const SECURE: &str = "www.secure.blindfold.test";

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

fn free_ports(n: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..n).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    listeners.iter().map(|l| l.local_addr().unwrap().port()).collect()
}

/// The running environment. Dropping it stops every process it started, also
/// when the test panics.
struct Env {
    dir: PathBuf,
    procs: Vec<Child>,
    anchors: Option<TrustAnchors>,
    relay_pid: u32,
    relay: SocketAddr,
    target: SocketAddr,
}

impl Drop for Env {
    fn drop(&mut self) {
        for c in &mut self.procs {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(20), "{what} did not come up");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start_env(name: &str) -> Env {
    let bin = target_dir().join("debug");
    for tool in ["bf-testdns", "bf-odoh"] {
        assert!(
            bin.join(tool).exists(),
            "{} saknas: bygg testverktygen först (se testenv/README.md: cargo build -p blindfold-testenv)",
            bin.join(tool).display()
        );
    }
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("bf-odoh-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ports = free_ports(3);
    let (dns, tp, rp) = (ports[0], ports[1], ports[2]);
    let mut env = Env {
        dir: dir.clone(),
        procs: Vec::new(),
        anchors: None,
        relay_pid: 0,
        relay: format!("127.0.0.1:{rp}").parse().unwrap(),
        target: format!("127.0.0.1:{tp}").parse().unwrap(),
    };
    let spawn = |args: Vec<String>, tool: &str| {
        Command::new(bin.join(tool))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("start {tool}: {e}"))
    };

    let anchor = dir.join("anchor.ds");
    env.procs.push(spawn(
        vec!["--listen".into(), format!("127.0.0.1:{dns}"), "--anchor-out".into(), anchor.display().to_string()],
        "bf-testdns",
    ));
    wait_for("bf-testdns", || anchor.exists());
    std::thread::sleep(Duration::from_millis(50));
    env.anchors = Some(TrustAnchors::from_ds_file(&std::fs::read_to_string(&anchor).unwrap()).expect("anchor parses"));

    let target_stamp = dir.join("target.stamp");
    let target_config = dir.join("target.odohconfig");
    env.procs.push(spawn(
        vec![
            "target".into(),
            "--odoh-config-out".into(),
            target_config.display().to_string(),
            "--listen".into(),
            env.target.to_string(),
            "--upstream".into(),
            format!("127.0.0.1:{dns}"),
            "--config-out".into(),
            target_stamp.display().to_string(),
        ],
        "bf-odoh",
    ));
    wait_for("bf-odoh target", || target_stamp.exists() && target_config.exists() && TcpStream::connect(env.target).is_ok());

    let relay_stamp = dir.join("relay.stamp");
    let relay = spawn(
        vec![
            "relay".into(),
            "--listen".into(),
            env.relay.to_string(),
            "--allow-plain-target".into(),
            "127.0.0.1".into(),
            "--stamp-out".into(),
            relay_stamp.display().to_string(),
        ],
        "bf-odoh",
    );
    env.relay_pid = relay.id();
    env.procs.push(relay);
    wait_for("bf-odoh relay", || relay_stamp.exists() && TcpStream::connect(env.relay).is_ok());
    env
}

impl Env {
    fn anchors(&self) -> &TrustAnchors {
        self.anchors.as_ref().unwrap()
    }

    fn stamp(&self, file: &str) -> Stamp {
        let text = std::fs::read_to_string(self.dir.join(file)).unwrap();
        parse_stamp(text.trim()).expect("stamp parses")
    }

    /// A pair whose relay is reached at `relay_host` (stamp host name) and `relay_addr`
    /// (stamp address) and whose target is named `target_host` in the stamp.
    fn pair(&self, relay_host: &str, relay_addr: SocketAddr, target_host: &str) -> Pair {
        let mut relay = self.stamp("relay.stamp");
        assert_eq!(relay.kind, StampKind::OdohRelay);
        relay.hostname = relay_host.to_string();
        relay.addr = Some(relay_addr);
        let mut target = self.stamp("target.stamp");
        assert_eq!(target.kind, StampKind::OdohTarget);
        assert_eq!(target.path, "/dns-query");
        target.hostname = target_host.to_string();
        // The target's configuration is pinned in the (reviewed) server list.
        let config = STANDARD.decode(std::fs::read_to_string(self.dir.join("target.odohconfig")).unwrap().trim()).unwrap();
        Pair {
            relay: Server { name: "test-relay".into(), operator: "test-relay-op".into(), stamp: relay, odoh_config: None },
            resolver: Server {
                name: "test-target".into(),
                operator: "test-target-op".into(),
                stamp: target,
                odoh_config: Some(config),
            },
            protocol: Protocol::Odoh,
        }
    }

    /// The plain pair: relay and target at their own addresses.
    fn direct_pair(&self) -> Pair {
        self.pair(&self.relay.to_string(), self.relay, &self.target.to_string())
    }
}

const PLAIN: OdohOpts = OdohOpts { allow_plain_http_to_loopback: true };

/// A DNS query in wire format with EDNS (payload 1232) and DO.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    q
}

/// Socket inodes of the local TCP sockets bound to `port` (any address).
fn socket_inodes(port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Pass,
    /// Flip the last byte of an oblivious-dns-message body.
    Flip,
    /// Label an oblivious-dns-message body as text/plain.
    WrongType,
    /// Replace an oblivious-dns-message body by 100 KiB.
    Oversize,
    /// Answer an oblivious-dns-message with this status instead of 200.
    Status(u16),
}

#[derive(Clone, Debug)]
struct Seen {
    /// "METHOD /path?query"
    request: String,
    /// The connection's source socket belongs to the relay process.
    from_relay: bool,
    /// The Accept-Encoding header the client sent, if any.
    accept_encoding: Option<String>,
}

/// One-request-per-connection HTTP pass-through to `backend`.
struct Front {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Front {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn read_request(c: &mut TcpStream) -> Option<(String, String, Option<String>, Option<String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = c.read(&mut chunk).ok()?;
        if n == 0 || buf.len() > 70_000 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?.to_string());
    let mut len = 0usize;
    let mut ctype = None;
    let mut accept_encoding = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            } else if k.eq_ignore_ascii_case("content-type") {
                ctype = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("accept-encoding") {
                accept_encoding = Some(v.trim().to_string());
            }
        }
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = c.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some((method, target, ctype, accept_encoding, body))
}

impl Front {
    fn start(backend: SocketAddr, mode: Mode, relay_pid: Option<u32>) -> Front {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, st) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).redirects(0).build();
            while !st.load(Ordering::SeqCst) {
                let Ok((mut c, peer)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                // Judge the source socket right away, while the connection is open.
                let from_relay = relay_pid.is_some_and(|pid| port_owned_by(pid, peer.port()));
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let Some((method, target, ctype, accept_encoding, body)) = read_request(&mut c) else { continue };
                log.lock().unwrap().push(Seen { request: format!("{method} {target}"), from_relay, accept_encoding });
                let mut req = agent.request(&method, &format!("http://{backend}{target}"));
                if let Some(ct) = ctype {
                    req = req.set("Content-Type", &ct);
                }
                let res = if method == "GET" { req.call() } else { req.send_bytes(&body) };
                let r = match res {
                    Ok(r) | Err(ureq::Error::Status(_, r)) => Some(r),
                    Err(_) => None,
                };
                let (mut status, mut ct, mut out) = match r {
                    Some(r) => {
                        let (s, ct) = (r.status(), r.content_type().to_string());
                        let mut b = Vec::new();
                        let _ = r.into_reader().take(200_000).read_to_end(&mut b);
                        (s, ct, b)
                    }
                    None => (502, "text/plain".to_string(), Vec::new()),
                };
                if ct == OBLIVIOUS {
                    match mode {
                        Mode::Pass => {}
                        Mode::Flip => {
                            if let Some(l) = out.last_mut() {
                                *l ^= 0x01;
                            }
                        }
                        Mode::WrongType => ct = "text/plain".to_string(),
                        Mode::Oversize => out = vec![0x41; 100 * 1024],
                        Mode::Status(code) => status = code,
                    }
                }
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    out.len()
                );
                let _ = c.write_all(head.as_bytes());
                let _ = c.write_all(&out);
            }
        });
        Front { addr, seen, stop, thread: Some(thread) }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// Plain HTTP GET straight to `addr`, from this process.
fn get(addr: SocketAddr, path: &str) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut sink = Vec::new();
    let _ = s.read_to_end(&mut sink);
}

#[test]
fn resolves_secure_name_via_odoh_relay() {
    let env = start_env("secure");
    let mut up = OdohUpstream::new(&env.direct_pair(), TIMEOUT, PLAIN);
    let v = resolve_validated(&mut up, SECURE, env.anchors(), now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    assert!(!v.nx);
}

#[test]
fn client_makes_no_get_and_never_contacts_the_target() {
    let env = start_env("noget");
    // Everything the client sends goes to `relay_front`; the target is only
    // known by the address of `tap`, which sits in front of the real target.
    let relay_front = Front::start(env.relay, Mode::Pass, None);
    let tap = Front::start(env.target, Mode::Pass, Some(env.relay_pid));
    let pair = env.pair(&relay_front.addr.to_string(), relay_front.addr, &tap.addr.to_string());
    let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
    let v = resolve_validated(&mut up, SECURE, env.anchors(), now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);

    // The configuration comes from the pinned list entry: no GET anywhere, and
    // nothing but encrypted queries posted to the relay.
    let via_relay = relay_front.seen();
    assert!(via_relay.len() >= 3, "{via_relay:?}");
    assert!(via_relay.iter().all(|s| s.request.starts_with("POST /proxy?")), "{via_relay:?}");
    assert!(via_relay.iter().all(|s| !s.request.contains("odohconfigs")), "{via_relay:?}");
    // The request headers do not depend on which ureq features other crates enable.
    assert!(
        via_relay.iter().all(|s| s.accept_encoding.as_deref() == Some("identity")),
        "Accept-Encoding must be exactly identity: {via_relay:?}"
    );

    let at_target = tap.seen();
    assert!(!at_target.is_empty());
    assert!(at_target.iter().all(|s| s.request == "POST /dns-query"), "{at_target:?}");
    assert!(
        at_target.iter().all(|s| s.from_relay),
        "a connection reached the target from outside the relay: {at_target:?}"
    );
    // The check tells the relay from anyone else: a request sent straight from
    // this process counts as foreign.
    get(tap.addr, "/.well-known/odohconfigs");
    let after = tap.seen();
    assert_eq!(after.len(), at_target.len() + 1);
    assert!(!after.last().unwrap().from_relay);
}

#[test]
fn a_pinned_config_that_differs_from_the_targets_key_fails() {
    use odoh_rs::*;
    let env = start_env("wrongkey");
    let kp = ObliviousDoHKeyPair::from_parameters(0x0020, 0x0001, 0x0001, &[5u8; 32]);
    let configs = ObliviousDoHConfigs::from(vec![ObliviousDoHConfig::from(kp.public().clone())]);
    let mut pair = env.direct_pair();
    pair.resolver.odoh_config = Some(compose(&configs).unwrap().to_vec());
    let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
    for _ in 0..2 {
        let r = up.exchange(&query(0x7777, SECURE));
        assert!(r.is_err(), "an answer came back although the target does not hold the pinned key: {r:?}");
    }
    assert!(resolve_validated(&mut up, SECURE, env.anchors(), now()).is_err());
}

#[test]
fn a_pair_without_a_usable_config_never_sends() {
    let env = start_env("noconfig");
    let front = Front::start(env.relay, Mode::Pass, None);
    for cfg in [None, Some(vec![1, 2, 3])] {
        let mut pair = env.pair(&front.addr.to_string(), front.addr, &env.target.to_string());
        pair.resolver.odoh_config = cfg;
        let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
        assert!(up.exchange(&query(0x3333, SECURE)).is_err());
    }
    assert!(front.seen().is_empty(), "something was sent to the relay without a pinned config");
}

#[test]
fn tampered_odoh_response_is_rejected() {
    let env = start_env("tamper");
    let front = Front::start(env.relay, Mode::Flip, None);
    let pair = env.pair(&front.addr.to_string(), front.addr, &env.target.to_string());
    let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
    let r = up.exchange(&query(0x1234, SECURE));
    assert!(matches!(r, Err(TransportError::BadResponse(_))), "got {r:?}");
    let r = resolve_validated(&mut up, SECURE, env.anchors(), now());
    assert!(r.is_err(), "a tampered response gave an answer");

    // The same environment without tampering works.
    let mut ok = OdohUpstream::new(&env.direct_pair(), TIMEOUT, PLAIN);
    let resp = ok.exchange(&query(0x1234, SECURE)).expect("untampered answer");
    assert_eq!(&resp[..2], &[0x12, 0x34]);
}

#[test]
fn wrong_content_type_oversized_and_non_200_responses_are_rejected() {
    let env = start_env("limits");
    for mode in [Mode::WrongType, Mode::Oversize, Mode::Status(203), Mode::Status(302)] {
        let front = Front::start(env.relay, mode, None);
        let pair = env.pair(&front.addr.to_string(), front.addr, &env.target.to_string());
        let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
        let r = up.exchange(&query(0x4321, SECURE));
        assert!(matches!(r, Err(TransportError::BadResponse(_))), "{mode:?}: got {r:?}");
    }
}

#[test]
fn relay_hostname_is_never_resolved_by_the_os() {
    let env = start_env("noresolve");
    // `.invalid` never resolves (RFC 6761); only the stamp address makes this work.
    let pair = env.pair("relay.invalid", env.relay, &env.target.to_string());
    let mut up = OdohUpstream::new(&pair, TIMEOUT, PLAIN);
    let v = resolve_validated(&mut up, SECURE, env.anchors(), now()).expect("validated answer");
    assert_eq!(v.proof, Proof::Secure);
}

#[test]
fn plain_http_needs_the_test_option() {
    let env = start_env("https");
    // The relay speaks plain http; without the option the client insists on https.
    let front = Front::start(env.relay, Mode::Pass, None);
    let pair = env.pair(&front.addr.to_string(), front.addr, &env.target.to_string());
    let mut up = OdohUpstream::new(&pair, TIMEOUT, OdohOpts::default());
    let r = up.exchange(&query(0x1111, SECURE));
    assert!(r.is_err(), "plain http was used without the option: {r:?}");
    assert!(front.seen().is_empty(), "an http request reached the relay: {:?}", front.seen());
}

#[test]
fn a_silent_relay_times_out() {
    let env = start_env("timeout");
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let pair = env.pair(&addr.to_string(), addr, &env.target.to_string());
    let mut up = OdohUpstream::new(&pair, Duration::from_millis(500), PLAIN);
    let t = Instant::now();
    let r = up.exchange(&query(0x2222, SECURE));
    assert_eq!(r, Err(TransportError::Timeout));
    assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
    drop(silent);
}

#[test]
fn a_dripping_relay_is_cut_off_by_the_deadline() {
    let env = start_env("drip");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let Ok((mut c, _)) = listener.accept() else { return };
        c.set_read_timeout(Some(Duration::from_millis(200))).ok();
        let mut sink = [0u8; 4096];
        let _ = c.read(&mut sink);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {OBLIVIOUS}\r\nContent-Length: 1000\r\n\r\n");
        if c.write_all(head.as_bytes()).is_err() {
            return;
        }
        // One byte per 100 ms until the client gives up.
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(100));
            if c.write_all(&[0x41]).is_err() || c.flush().is_err() {
                return;
            }
        }
    });
    let pair = env.pair(&addr.to_string(), addr, &env.target.to_string());
    let mut up = OdohUpstream::new(&pair, Duration::from_millis(600), PLAIN);
    let t = Instant::now();
    let r = up.exchange(&query(0x4444, SECURE));
    assert_eq!(r, Err(TransportError::Timeout));
    assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
    let _ = thread.join();
}

#[test]
fn odoh_probe_measures_root_ns() {
    let env = start_env("probe");
    let relay_front = Front::start(env.relay, Mode::Pass, None);
    let tap = Front::start(env.target, Mode::Pass, Some(env.relay_pid));
    let pair = env.pair(&relay_front.addr.to_string(), relay_front.addr, &tap.addr.to_string());
    let mut probe = NetProbe { odoh: PLAIN };
    let took = probe.probe(&pair, TIMEOUT).expect("an answer came back through the relay");
    assert!(took > Duration::ZERO && took < TIMEOUT, "{took:?}");

    // One encrypted query through the relay, and the target reached only from the relay.
    let via_relay = relay_front.seen();
    assert_eq!(via_relay.len(), 1, "{via_relay:?}");
    assert!(via_relay[0].request.starts_with("POST /proxy?"), "{via_relay:?}");
    let at_target = tap.seen();
    assert_eq!(at_target.len(), 1, "{at_target:?}");
    assert_eq!(at_target[0].request, "POST /dns-query");
    assert!(at_target[0].from_relay, "{at_target:?}");

    // A relay that tampers with the answer makes the pair unhealthy.
    let flip = Front::start(env.relay, Mode::Flip, None);
    let pair = env.pair(&flip.addr.to_string(), flip.addr, &env.target.to_string());
    assert!(matches!(probe.probe(&pair, TIMEOUT), Err(TransportError::BadResponse(_))));
}
