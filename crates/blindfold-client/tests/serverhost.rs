//! The server's host name, resolved by the client itself
//! (`blindfold_client::serverhost`): layer 1 first, then layer 3, never
//! layer 2 and never the operating system; the cache and its bounds; a new
//! resolution after a failed connection, at most once per 30 s; TLS checked
//! against the host name with a test root of its own.
//!
//! Nothing here leaves the computer: the servers are on loopback, layer 3
//! runs on the signed in-process test zones through a fake transport.

use blindfold_client::serverhost::{AddrSource, Found, HostResolver, HostStatus, MAX_KEEP, MIN_KEEP, RETRY_AFTER};
use blindfold_client::{http_agent, http_agent_with, Client, ClientConfig, DnssecStatus, Http, Layer};
use blindfold_l3::{test_zones_under, Layer3, Layer3Opts, Pair, ServerList, TestZones, TransportError, TrustAnchors, Upstream};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HOST: &str = "server.blindfold.example";
const ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80));

// ---- a fake source and a clock ----

/// Layer 1 and layer 3 as the resolver sees them, counted.
struct Fake {
    layer1: Mutex<Option<Found>>,
    layer3: Mutex<Result<Found, String>>,
    l1_calls: AtomicUsize,
    l3_calls: AtomicUsize,
    /// Set when the resolver must not ask at all (IP literals).
    forbid: AtomicBool,
}

impl Fake {
    fn new(layer1: Option<Found>, layer3: Result<Found, String>) -> Arc<Fake> {
        Arc::new(Fake {
            layer1: Mutex::new(layer1),
            layer3: Mutex::new(layer3),
            l1_calls: AtomicUsize::new(0),
            l3_calls: AtomicUsize::new(0),
            forbid: AtomicBool::new(false),
        })
    }
    fn l1(&self) -> usize {
        self.l1_calls.load(Ordering::SeqCst)
    }
    fn l3(&self) -> usize {
        self.l3_calls.load(Ordering::SeqCst)
    }
    fn set_layer3(&self, r: Result<Found, String>) {
        *self.layer3.lock().unwrap() = r;
    }
}

impl AddrSource for Fake {
    fn layer1(&self, _host: &str) -> Option<Found> {
        assert!(!self.forbid.load(Ordering::SeqCst), "the resolver asked for an IP literal");
        self.l1_calls.fetch_add(1, Ordering::SeqCst);
        self.layer1.lock().unwrap().clone()
    }
    fn layer3(&self, _host: &str) -> Result<Found, String> {
        assert!(!self.forbid.load(Ordering::SeqCst), "the resolver asked for an IP literal");
        self.l3_calls.fetch_add(1, Ordering::SeqCst);
        self.layer3.lock().unwrap().clone()
    }
}

fn found(addrs: &[IpAddr], ttl: u32, layer: Layer, dnssec: DnssecStatus) -> Found {
    Found { addrs: addrs.to_vec(), ttl, layer, dnssec }
}

/// A clock that only moves when told to.
#[derive(Clone)]
struct Clock {
    base: Instant,
    secs: Arc<AtomicU64>,
}

impl Clock {
    fn new() -> Clock {
        Clock { base: Instant::now(), secs: Arc::new(AtomicU64::new(0)) }
    }
    fn set(&self, s: u64) {
        self.secs.store(s, Ordering::SeqCst);
    }
    fn resolver(&self) -> Arc<HostResolver> {
        let c = self.clone();
        HostResolver::with_clock(Arc::new(move || c.base + Duration::from_secs(c.secs.load(Ordering::SeqCst))))
    }
}

fn attach(r: &HostResolver, f: &Arc<Fake>) {
    let w: std::sync::Weak<dyn AddrSource> = Arc::downgrade(f) as std::sync::Weak<Fake>;
    r.attach(w);
}

// ---- order of the layers ----

#[test]
fn layer1_first_then_layer3() {
    let f = Fake::new(
        Some(found(&[ADDR], 300, Layer::Layer1, DnssecStatus::BuilderChecked)),
        Ok(found(&["192.0.2.33".parse().unwrap()], 300, Layer::Layer3, DnssecStatus::Validated)),
    );
    let r = HostResolver::new();
    attach(&r, &f);
    assert_eq!(r.lookup(HOST).unwrap(), vec![ADDR]);
    assert_eq!((f.l1(), f.l3()), (1, 0), "a layer 1 hit asks nothing else");
    let s = r.status(HOST).unwrap();
    assert_eq!((s.layer, s.dnssec), (Some(Layer::Layer1), Some(DnssecStatus::BuilderChecked)));

    let f = Fake::new(None, Ok(found(&["192.0.2.33".parse().unwrap()], 300, Layer::Layer3, DnssecStatus::Validated)));
    let r = HostResolver::new();
    attach(&r, &f);
    assert_eq!(r.lookup("Server.Blindfold.Example.").unwrap(), vec!["192.0.2.33".parse::<IpAddr>().unwrap()]);
    assert_eq!((f.l1(), f.l3()), (1, 1));
    let s = r.status(HOST).unwrap();
    assert_eq!((s.layer, s.dnssec, s.error), (Some(Layer::Layer3), Some(DnssecStatus::Validated), None));

    // A layer 1 entry without addresses is a miss.
    let f = Fake::new(Some(found(&[], 300, Layer::Layer1, DnssecStatus::BuilderChecked)), Ok(found(&[ADDR], 300, Layer::Layer3, DnssecStatus::Unsigned)));
    let r = HostResolver::new();
    attach(&r, &f);
    assert_eq!(r.lookup(HOST).unwrap(), vec![ADDR]);
    assert_eq!((f.l1(), f.l3()), (1, 1));
    // Layer 3 without addresses is an error, not an empty answer.
    let f = Fake::new(None, Ok(found(&[], 300, Layer::Layer3, DnssecStatus::Validated)));
    let r = HostResolver::new();
    attach(&r, &f);
    assert!(r.lookup(HOST).is_err());
}

#[test]
fn ip_literals_are_never_looked_up() {
    let f = Fake::new(None, Err("inget".into()));
    f.forbid.store(true, Ordering::SeqCst);
    let r = HostResolver::new();
    attach(&r, &f);
    assert_eq!(r.lookup("127.0.0.1").unwrap(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(r.lookup("[::1]").unwrap(), vec!["::1".parse::<IpAddr>().unwrap()]);
    r.connection_failed("127.0.0.1");
    assert!(r.status("127.0.0.1").is_none());

    // Through the agent, as before: a request to an IP literal reaches it.
    let srv = Recorder::start("127.0.0.1:0");
    let http = http_agent_with(Some(r.clone()));
    let body = http.agent().get(&format!("http://{}/v1/header", srv.addr)).call().unwrap().into_string().unwrap();
    assert_eq!(body, "ok");
    assert_eq!(srv.hosts(), vec![srv.addr.to_string()]);
}

/// `localhost` is 127.0.0.1 and ::1 without asking the layers or the system,
/// so a local server named `http://localhost:PORT` works as before.
#[test]
fn localhost_is_loopback_without_a_lookup() {
    let f = Fake::new(None, Err("inget".into()));
    f.forbid.store(true, Ordering::SeqCst);
    let r = HostResolver::new();
    attach(&r, &f);
    let lo = vec!["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()];
    assert_eq!(r.lookup("localhost").unwrap(), lo);
    assert_eq!(r.lookup("LocalHost.").unwrap(), lo);
    assert!(r.status("localhost").is_none());
    // A resolver without any source works too: nothing is asked.
    assert_eq!(HostResolver::new().lookup("localhost").unwrap(), lo);
    // Not other names under .localhost.
    assert!(HostResolver::new().lookup("x.localhost").is_err());

    let srv = Recorder::start("127.0.0.1:0");
    let http = http_agent_with(Some(r.clone()));
    let url = format!("http://localhost:{}/v1/header", srv.addr.port());
    assert_eq!(http.agent().get(&url).call().unwrap().into_string().unwrap(), "ok");
    assert_eq!(srv.hosts(), vec![format!("localhost:{}", srv.addr.port())]);
    assert_eq!((f.l1(), f.l3()), (0, 0));
}

// ---- never the system: a decoy behind the system's own answer ----

/// A plain HTTP server on loopback that records the `Host` header of every
/// request and answers 200 "ok".
struct Recorder {
    addr: SocketAddr,
    hosts: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Recorder {
    fn start(at: &str) -> Recorder {
        let server = tiny_http::Server::http(at).unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let hosts = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, st) = (hosts.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                let host = req.headers().iter().find(|x| x.field.equiv("Host")).map(|x| x.value.to_string());
                h.lock().unwrap().push(host.unwrap_or_default());
                let _ = req.respond(tiny_http::Response::from_string("ok"));
            }
        });
        Recorder { addr, hosts, stop, thread: Some(thread) }
    }
    fn hosts(&self) -> Vec<String> {
        self.hosts.lock().unwrap().clone()
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A listener that only counts connections: what the system's answer for
/// `localhost` would reach.
struct Decoy {
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Decoy {
    fn bind(at: SocketAddr) -> Option<Decoy> {
        let l = TcpListener::bind(at).ok()?;
        l.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, st) = (hits.clone(), stop.clone());
        std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match l.accept() {
                    Ok((mut s, _)) => {
                        h.fetch_add(1, Ordering::SeqCst);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ndecoy");
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Some(Decoy { hits, stop })
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Decoy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// The resolver maps `blindfold-prov.localhost` to 127.0.0.2, where the real
/// server is. The system either maps the name to loopback (systemd-resolved
/// does, RFC 6761), where decoys listen on the same port, or cannot resolve
/// it at all. A request that used the system resolver would reach a decoy or
/// fail; it reaches 127.0.0.2. When the system resolves the name, the same
/// request with the system resolver (the CLI's agent) shows that the decoy
/// catches it. (`localhost` itself is answered without any lookup, see
/// `localhost_is_loopback_without_a_lookup`.)
#[test]
fn the_system_resolver_is_never_asked() {
    use std::net::ToSocketAddrs;
    const NAME: &str = "blindfold-prov.localhost";
    // A port free on 127.0.0.2, 127.0.0.1 and (if there is IPv6) ::1.
    let (real, decoy4, decoy6) = (0..50)
        .find_map(|_| {
            let real = Recorder::start("127.0.0.2:0");
            let port = real.addr.port();
            let d4 = Decoy::bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
            let d6 = Decoy::bind(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)));
            Some((real, d4, d6))
        })
        .expect("no common free port");
    let port = real.addr.port();
    let url = format!("http://{NAME}:{port}/v1/header");
    let hits = || decoy4.hits() + decoy6.as_ref().map_or(0, Decoy::hits);

    // What the system makes of the name.
    let system: Vec<SocketAddr> = (NAME, port).to_socket_addrs().map(|a| a.collect()).unwrap_or_default();
    assert!(system.iter().all(|a| a.ip().is_loopback() && a.ip() != "127.0.0.2".parse::<IpAddr>().unwrap()), "{system:?}");
    let control = if system.is_empty() {
        eprintln!("the system does not resolve {NAME}: a request through it would fail");
        assert!(http_agent().agent().get(&url).call().is_err());
        0
    } else {
        // Control: the system's resolver sends it to a decoy.
        let body = http_agent().agent().get(&url).call().unwrap().into_string().unwrap();
        assert_eq!(body, "decoy");
        assert_eq!(hits(), 1);
        1
    };

    let f = Fake::new(None, Ok(found(&["127.0.0.2".parse().unwrap()], 300, Layer::Layer3, DnssecStatus::Validated)));
    let r = HostResolver::new();
    attach(&r, &f);
    let http = http_agent_with(Some(r.clone()));
    let body = http.agent().get(&url).call().unwrap().into_string().unwrap();
    assert_eq!(body, "ok");
    assert_eq!(hits(), control, "a decoy was reached");
    // The Host header stays the name.
    assert_eq!(real.hosts(), vec![format!("{NAME}:{port}")]);
    assert_eq!((f.l1(), f.l3()), (1, 1));

    // Without an answer from the layers the request fails: no fallback.
    let f = Fake::new(None, Err("lager 3 svarar inte".into()));
    let r = HostResolver::new();
    attach(&r, &f);
    let http = http_agent_with(Some(r));
    assert!(http.agent().get(&url).call().is_err());
    assert_eq!(hits(), control, "a decoy was reached");
    assert_eq!(real.hosts().len(), 1);
}

// ---- the cache ----

#[test]
fn the_cache_follows_the_ttl_within_bounds() {
    for (ttl, keep) in [(5u32, MIN_KEEP), (300, Duration::from_secs(300)), (86_400, MAX_KEEP)] {
        let clock = Clock::new();
        let f = Fake::new(None, Ok(found(&[ADDR], ttl, Layer::Layer3, DnssecStatus::Validated)));
        let r = clock.resolver();
        attach(&r, &f);
        r.lookup(HOST).unwrap();
        assert_eq!(f.l3(), 1);
        clock.set(keep.as_secs() - 1);
        r.lookup(HOST).unwrap();
        assert_eq!(f.l3(), 1, "ttl {ttl}: asked again before {} s", keep.as_secs());
        clock.set(keep.as_secs());
        r.lookup(HOST).unwrap();
        assert_eq!(f.l3(), 2, "ttl {ttl}: not asked again after {} s", keep.as_secs());
    }
}

#[test]
fn a_failed_connection_resolves_again_at_most_every_30_s() {
    let clock = Clock::new();
    let f = Fake::new(None, Ok(found(&[ADDR], 3600, Layer::Layer3, DnssecStatus::Validated)));
    let r = clock.resolver();
    attach(&r, &f);
    r.lookup(HOST).unwrap();
    r.connection_failed("SERVER.blindfold.example");
    clock.set(10);
    assert_eq!(r.lookup(HOST).unwrap(), vec![ADDR], "the addresses are tried again meanwhile");
    assert_eq!(f.l3(), 1);
    clock.set(RETRY_AFTER.as_secs());
    let other: IpAddr = "192.0.2.81".parse().unwrap();
    f.set_layer3(Ok(found(&[other], 3600, Layer::Layer3, DnssecStatus::Validated)));
    assert_eq!(r.lookup(HOST).unwrap(), vec![other]);
    assert_eq!(f.l3(), 2);
    // Without a new failure the answer is kept.
    clock.set(100);
    r.lookup(HOST).unwrap();
    assert_eq!(f.l3(), 2);
    // Long after the last resolution a failure resolves again at once.
    r.connection_failed(HOST);
    r.lookup(HOST).unwrap();
    assert_eq!(f.l3(), 3);
    // A failure soon after a resolution waits for the 30 s from it.
    clock.set(110);
    r.connection_failed(HOST);
    clock.set(129);
    r.lookup(HOST).unwrap();
    assert_eq!(f.l3(), 3);
    clock.set(130);
    r.lookup(HOST).unwrap();
    assert_eq!(f.l3(), 4);
}

/// The same through the agent: a refused connection marks the name, and
/// the next request after 30 s resolves it again.
#[test]
fn the_agent_reports_a_failed_connection() {
    let clock = Clock::new();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let srv = Recorder::start("127.0.0.1:0");
    let f = Fake::new(None, Ok(found(&["127.0.0.1".parse().unwrap()], 3600, Layer::Layer3, DnssecStatus::Validated)));
    let r = clock.resolver();
    attach(&r, &f);
    let http = http_agent_with(Some(r.clone()));
    // The closed port (nothing listens there any more).
    assert!(blindfold_client::layer2::fetch_header(&http, &format!("http://{HOST}:{}", closed.port())).is_err());
    assert_eq!(f.l3(), 1);
    clock.set(31);
    // Now the name is asked again; the server's port answers.
    let body = http.agent().get(&format!("http://{HOST}:{}/", srv.addr.port())).call().unwrap().into_string().unwrap();
    assert_eq!(body, "ok");
    assert_eq!(f.l3(), 2);
    assert_eq!(srv.hosts(), vec![format!("{HOST}:{}", srv.addr.port())]);
}

#[test]
fn a_name_that_does_not_resolve_waits_and_keeps_old_addresses() {
    let clock = Clock::new();
    let f = Fake::new(None, Err("lager 3 svarar inte".into()));
    let r = clock.resolver();
    attach(&r, &f);
    let e = r.lookup(HOST).unwrap_err();
    assert!(e.contains("lager 3 svarar inte"), "{e}");
    // Never resolved: the waits are 2, 4, 8 and 16 s, then 30 s.
    for (at, asked) in [(1, 1), (2, 2), (5, 2), (6, 3), (13, 3), (14, 4), (29, 4), (30, 5), (59, 5), (60, 6)] {
        clock.set(at);
        assert!(r.lookup(HOST).is_err());
        assert_eq!(f.l3(), asked, "after {at} s");
    }
    let s = r.status(HOST).unwrap();
    assert!(s.addrs.is_empty() && s.error.is_some());

    // Found once, then not: the old addresses are tried, and status says so.
    f.set_layer3(Ok(found(&[ADDR], 60, Layer::Layer3, DnssecStatus::Validated)));
    clock.set(100);
    assert_eq!(r.lookup(HOST).unwrap(), vec![ADDR]);
    f.set_layer3(Err("lager 3 svarar inte".into()));
    clock.set(160);
    assert_eq!(r.lookup(HOST).unwrap(), vec![ADDR]);
    assert_eq!(f.l3(), 8);
    let s = r.status(HOST).unwrap();
    assert_eq!(s.addrs, vec![ADDR]);
    assert!(s.error.is_some());
    // Found before: a failure holds 30 s.
    clock.set(189);
    r.lookup(HOST).unwrap();
    assert_eq!(f.l3(), 8);
}

#[test]
fn the_observer_sees_every_resolution() {
    let seen: Arc<Mutex<Vec<HostStatus>>> = Arc::default();
    let f = Fake::new(None, Ok(found(&[ADDR, "2001:db8::80".parse().unwrap()], 300, Layer::Layer3, DnssecStatus::Unsigned)));
    let r = HostResolver::new();
    attach(&r, &f);
    let s2 = seen.clone();
    r.set_observer(Arc::new(move |s: &HostStatus| s2.lock().unwrap().push(s.clone())));
    r.lookup(HOST).unwrap();
    r.lookup(HOST).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "a cache hit is no resolution");
    assert_eq!(seen[0].host, HOST);
    assert_eq!(seen[0].addrs.len(), 2);
    assert_eq!((seen[0].layer, seen[0].dnssec), (Some(Layer::Layer3), Some(DnssecStatus::Unsigned)));
}

// ---- TLS against the host name ----

struct Tls {
    port: u16,
    /// (SNI, Host header) of every request that got through the handshake.
    seen: Arc<Mutex<Vec<(String, String)>>>,
    root: rustls::pki_types::CertificateDer<'static>,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A TLS server on 127.0.0.1 with a certificate for `HOST` from a root of
/// its own.
fn tls_server() -> Tls {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose};
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "Blindfold provrot");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_string()]).unwrap().signed_by(&leaf_key, &ca).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            let (cfg, seen) = (cfg.clone(), s2.clone());
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&req).to_string();
                let host = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Host: ").or_else(|| l.strip_prefix("host: ")))
                    .unwrap_or("")
                    .to_string();
                let sni = tls.conn.server_name().unwrap_or("").to_string();
                seen.lock().unwrap().push((sni, host));
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    Tls { port, seen, root: ca.der().clone() }
}

/// The production agent's settings and resolver, with the test root as the
/// only root.
fn agent_with_root(r: &Arc<HostResolver>, root: &rustls::pki_types::CertificateDer<'static>) -> Http {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let agent = blindfold_client::layer2::http_builder(Some(r)).tls_config(Arc::new(cfg)).build();
    Http::from_parts(agent, Some(r.clone()))
}

#[test]
fn tls_is_checked_against_the_host_name() {
    let srv = tls_server();
    // Both names resolve to the server: only the certificate tells them apart.
    let f = Fake::new(None, Ok(found(&["127.0.0.1".parse().unwrap()], 300, Layer::Layer3, DnssecStatus::Validated)));
    let r = HostResolver::new();
    attach(&r, &f);
    let http = agent_with_root(&r, &srv.root);

    let ok = http.agent().get(&format!("https://{HOST}:{}/v1/header", srv.port)).call().unwrap().into_string().unwrap();
    assert_eq!(ok, "ok");
    assert_eq!(*srv.seen.lock().unwrap(), vec![(HOST.to_string(), format!("{HOST}:{}", srv.port))]);

    // The wrong name: the same address, refused in the handshake.
    let wrong = http.agent().get(&format!("https://other.blindfold.example:{}/v1/header", srv.port)).call();
    assert!(matches!(wrong, Err(ureq::Error::Transport(_))), "{wrong:?}");
    // The IP address itself is not in the certificate either.
    let ip = http.agent().get(&format!("https://127.0.0.1:{}/v1/header", srv.port)).call();
    assert!(matches!(ip, Err(ureq::Error::Transport(_))), "{ip:?}");
    assert_eq!(srv.seen.lock().unwrap().len(), 1, "a request got through with the wrong name");

    // The daemon's own agent uses the usual roots, which do not know the
    // test root: refused also for the right name.
    let usual = http_agent_with(Some(r.clone()));
    assert!(usual.agent().get(&format!("https://{HOST}:{}/v1/header", srv.port)).call().is_err());
    assert_eq!(srv.seen.lock().unwrap().len(), 1);
}

// ---- the client's own layers ----

const TOP: &str = "blindfold.example";
const L1_NAME: &str = "srv.blindfold.example";
const L1_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-serverhost-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Scratch(d)
}

/// A signed local copy with `L1_NAME`, laid out as `sync` stores it.
fn layer1(dir: &Path) -> (PathBuf, [u8; 32]) {
    use blindfold_builder::snapshot::{keygen, run_snapshot, SnapshotConfig};
    let csv = dir.join("lager1.csv");
    std::fs::write(&csv, format!("{L1_NAME},300,{L1_A},2001:db8::10\n")).unwrap();
    let key = dir.join("sign.key");
    let pubkey = keygen(&key).unwrap();
    let out = dir.join("pub");
    run_snapshot(&SnapshotConfig { inputs: vec![csv], key, out_dir: out.clone(), prev: None, pir_header: None, witness: None, min_version: None })
        .unwrap();
    let state = dir.join("state");
    let g = state.join("g1-1");
    std::fs::create_dir_all(&g).unwrap();
    for (from, to) in [("snapshot-1.bfs", "base.bfs"), ("manifest.json", "manifest.json"), ("manifest.sig", "manifest.sig")] {
        std::fs::copy(out.join(from), g.join(to)).unwrap();
    }
    std::fs::write(state.join("CURRENT"), "g1-1").unwrap();
    (state, pubkey)
}

/// Every query layer 3 sent, by name.
type Log = Arc<Mutex<Vec<String>>>;

struct Zones {
    zones: Arc<TestZones>,
    log: Log,
}

impl Upstream for Zones {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = hickory_proto::op::Message::from_vec(query).unwrap();
        self.log.lock().unwrap().push(msg.queries[0].name.to_ascii().to_ascii_lowercase());
        Ok(self.zones.answer(query))
    }
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn lp(v: &mut Vec<u8>, s: &[u8]) {
    v.push(s.len() as u8);
    v.extend_from_slice(s);
}

/// One DNSCrypt pair; the transport is replaced, so the addresses are never used.
fn one_pair() -> ServerList {
    let mut res = vec![0x01];
    res.extend_from_slice(&7u64.to_le_bytes());
    lp(&mut res, b"192.0.2.10:443");
    lp(&mut res, &[7u8; 32]);
    lp(&mut res, b"2.dnscrypt-cert.example");
    let mut rel = vec![0x81];
    lp(&mut rel, b"198.51.100.100:443");
    let json = format!(
        r#"{{"format":1,"servers":[{{"name":"res","role":"resolver","operator":"ro","stamp":"sdns://{}"}},{{"name":"rel","role":"relay","operator":"lo","stamp":"sdns://{}"}}]}}"#,
        b64(&res),
        b64(&rel)
    );
    ServerList::from_json(json.as_bytes()).unwrap()
}

fn layer3() -> (Layer3, Log) {
    let zones = Arc::new(test_zones_under(TOP));
    let anchors = TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap();
    let log: Log = Arc::default();
    let (z, l) = (zones.clone(), log.clone());
    let l3 = Layer3::with_transport_factory(
        one_pair(),
        anchors,
        Layer3Opts::default(),
        Box::new(move |_pair: &Pair| -> Box<dyn Upstream> { Box::new(Zones { zones: z.clone(), log: l.clone() }) }),
    )
    .unwrap();
    (l3, log)
}

/// A client with a server URL (a counting stand-in that would see any use
/// of layer 2), its local copy and layer 3 on the test zones, attached to
/// its resolver.
#[test]
fn the_client_resolves_through_layer1_then_layer3_never_layer2() {
    let dir = scratch("client");
    let (state, pubkey) = layer1(&dir.0);
    let (l3, log) = layer3();
    let server = Recorder::start("127.0.0.1:0");
    let r = HostResolver::new();
    let client = Client::new(ClientConfig {
        server: Some(format!("http://{}", server.addr)),
        state: Some(state),
        pubkey: Some(pubkey),
        witness: None,
        witness2: None,
        lager3: Some(l3),
        cache_entries: 100,
        hosts: Some(r.clone()),
    })
    .unwrap();

    // In layer 1: nothing is sent at all.
    let a = r.lookup(L1_NAME).unwrap();
    assert_eq!(a, vec![IpAddr::V4(L1_A), "2001:db8::10".parse().unwrap()], "A before AAAA");
    let s = r.status(L1_NAME).unwrap();
    // The builder's flag: a CSV row without a DNSSEC check is unsigned.
    assert_eq!((s.layer, s.dnssec), (Some(Layer::Layer1), Some(DnssecStatus::Unsigned)));
    assert!(log.lock().unwrap().is_empty());

    // Not in layer 1: layer 3, validated.
    r.lookup("www.secure.blindfold.example").unwrap();
    let s = r.status("www.secure.blindfold.example").unwrap();
    assert_eq!((s.layer, s.dnssec), (Some(Layer::Layer3), Some(DnssecStatus::Validated)));
    assert!(log.lock().unwrap().iter().any(|n| n == "www.secure.blindfold.example."));
    // An unsigned zone: used, and marked unsigned.
    r.lookup("www.insecure.blindfold.example").unwrap();
    let s = r.status("www.insecure.blindfold.example").unwrap();
    assert_eq!((s.layer, s.dnssec), (Some(Layer::Layer3), Some(DnssecStatus::Unsigned)));
    // A bogus signature: refused.
    assert!(r.lookup("www.bogus.blindfold.example").is_err());
    // A name that does not exist: no address.
    assert!(r.lookup("nope.secure.blindfold.example").is_err());

    // Layer 2 (the server) was never asked, and the client's answer cache
    // got none of these names.
    assert!(server.hosts().is_empty());
    assert!(client.resolve_local("www.secure.blindfold.example", 1).is_none());

    // Without layer 3 a name outside layer 1 fails, and nothing is sent.
    let r2 = HostResolver::new();
    let dir2 = scratch("nol3");
    let (state2, pubkey2) = layer1(&dir2.0);
    let _c2 = Client::new(ClientConfig {
        server: None,
        state: Some(state2),
        pubkey: Some(pubkey2),
        witness: None,
        witness2: None,
        lager3: None,
        cache_entries: 0,
        hosts: Some(r2.clone()),
    })
    .unwrap();
    assert!(r2.lookup(L1_NAME).is_ok());
    let e = r2.lookup("www.secure.blindfold.example").unwrap_err();
    assert!(e.contains("lager 3"), "{e}");
}
