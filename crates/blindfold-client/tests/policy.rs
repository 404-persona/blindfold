//! Answer rules per record type and local names (`route`, `Client::resolve`).
//!
//! Nothing here opens a socket to anything but a counting stand-in on
//! loopback:
//! - layer 1 is a signed local copy built in-process with the builder's
//!   library (no PIR header, so no `pird`);
//! - "the Blindfold server" is a loopback HTTP server that counts every
//!   request and answers 503, so any use of layer 2 or sync shows up;
//! - layer 3 runs on the signed in-process test zones through a fake
//!   transport that logs every query. The zones are moved from
//!   `blindfold.test.` to `blindfold.example.`, since names under `.test`
//!   are local and never looked up.

use blindfold_client::hickory_proto::rr::{RData, Record, RecordType};
use blindfold_client::{route, Answer, Client, ClientConfig, ClientError, DnssecStatus, Layer, Rcode, Route};
use blindfold_l3::{test_zones_under, Layer3, Layer3Opts, Pair, ServerList, TestZones, TransportError, TrustAnchors, Upstream};
use hickory_proto::op::Message;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TOP: &str = "blindfold.example";
/// In layer 1 (and, with an MX record, in the test zones).
const L1_NAME: &str = "secure.blindfold.example";
const L1_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const L1_AAAA: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
/// In layer 1 with an A record only.
const L1_V4_ONLY: &str = "v4only.blindfold.example";
/// Not in layer 1; signed in the test zones.
const SECURE: &str = "www.secure.blindfold.example";
const ZONE_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const ZONE_AAAA: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);

const A: u16 = 1;
const AAAA: u16 = 28;
const MX: u16 = 15;
const PTR: u16 = 12;
const TXT: u16 = 16;

// ---- scratch, layer 1 ----

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-policy-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Scratch(d)
}

/// A signed local copy with `L1_NAME` and `L1_V4_ONLY`, laid out as `sync`
/// stores it. Returns the state directory and the public key.
fn layer1(dir: &Path) -> (PathBuf, [u8; 32]) {
    use blindfold_builder::snapshot::{keygen, run_snapshot, SnapshotConfig};
    let csv = dir.join("lager1.csv");
    std::fs::write(
        &csv,
        format!("{L1_NAME},300,{L1_A},{L1_AAAA}\n{L1_V4_ONLY},300,192.0.2.11,\n"),
    )
    .unwrap();
    let key = dir.join("sign.key");
    let pubkey = keygen(&key).unwrap();
    let out = dir.join("pub");
    run_snapshot(&SnapshotConfig {
        inputs: vec![csv],
        key,
        out_dir: out.clone(),
        prev: None,
        pir_header: None,
        witness: None,
        min_version: None,
    })
    .unwrap();
    let state = dir.join("state");
    let g = state.join("g1-1");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::copy(out.join("snapshot-1.bfs"), g.join("base.bfs")).unwrap();
    std::fs::copy(out.join("manifest.json"), g.join("manifest.json")).unwrap();
    std::fs::copy(out.join("manifest.sig"), g.join("manifest.sig")).unwrap();
    std::fs::write(state.join("CURRENT"), "g1-1").unwrap();
    (state, pubkey)
}

// ---- the Blindfold server: counts and refuses ----

struct Server {
    url: String,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Server {
    fn start() -> Server {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (rq, st) = (requests.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                rq.fetch_add(1, Ordering::SeqCst);
                let _ = req.respond(tiny_http::Response::empty(503));
            }
        });
        Server { url, requests, stop, thread: Some(thread) }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

// ---- layer 3 on the test zones ----

/// Every query layer 3 sent, as (name, type).
type Log = Arc<Mutex<Vec<(String, RecordType)>>>;

struct Fake {
    zones: Arc<TestZones>,
    log: Log,
}

impl Upstream for Fake {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = Message::from_vec(query).unwrap();
        let q = &msg.queries[0];
        self.log.lock().unwrap().push((q.name.to_ascii().to_ascii_lowercase(), q.query_type));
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
        Box::new(move |_pair: &Pair| -> Box<dyn Upstream> { Box::new(Fake { zones: z.clone(), log: l.clone() }) }),
    )
    .unwrap();
    (l3, log)
}

/// Everything that can carry a name off the computer, counted.
struct Setup {
    client: Client,
    server: Server,
    log: Log,
    _dir: Scratch,
}

impl Setup {
    /// Layer 1, the counting server (if `with_server`) and layer 3.
    fn new(with_server: bool) -> Setup {
        let dir = scratch("s");
        let (state, pubkey) = layer1(&dir.0);
        let server = Server::start();
        let (l3, log) = layer3();
        let client = Client::new(ClientConfig {
            server: with_server.then(|| server.url.clone()),
            state: Some(state),
            pubkey: Some(pubkey),
            witness: None,
            witness2: None,
            lager3: Some(l3),
            cache_entries: 1000,
            hosts: None,
        })
        .unwrap();
        Setup { client, server, log, _dir: dir }
    }

    fn sent(&self) -> usize {
        self.server.requests() + self.log.lock().unwrap().len()
    }

    fn layer3_queries(&self) -> Vec<(String, RecordType)> {
        self.log.lock().unwrap().clone()
    }
}

fn fqdn(n: &str) -> String {
    format!("{n}.")
}

fn owner(r: &Record) -> String {
    r.name.to_ascii().to_ascii_lowercase()
}

fn no_name_in_debug(a: &Answer, names: &[&str]) {
    let d = format!("{a:?}");
    for n in names {
        assert!(!d.contains(n), "Debug shows the name: {d}");
    }
    assert!(!d.contains("blindfold"), "Debug shows a name: {d}");
}

// ---- route ----

#[test]
fn route_is_pure_and_takes_any_spelling() {
    assert_eq!(route("www.example.se", A), Route::Layers);
    assert_eq!(route("WWW.Example.SE.", AAAA), Route::Layers);
    assert_eq!(route("www.example.se", 65), Route::LocalEmpty);
    assert_eq!(route("www.example.se", 64), Route::LocalEmpty);
    assert_eq!(route("www.example.se", PTR), Route::LocalNxdomain);
    assert_eq!(route("www.example.se", MX), Route::Layer3Only);
    assert_eq!(route("www.example.se", 257), Route::Layer3Only);
    assert_eq!(route("www.example.se", 255), Route::NotImplemented);
    // Single labels, also spelled oddly; names that cannot exist in DNS.
    for n in ["router", "ROUTER.", "", ".", "..", "x..", ".x", "a..b.se", "Nas.LOCAL", "notlocalhost"] {
        assert_eq!(route(n, A), Route::LocalNxdomain, "{n:?}");
    }
    // localhost and names under it (RFC 6761 section 6.3), every type.
    for n in ["localhost", "LOCALHOST.", "x.localhost", "a.b.LocalHost."] {
        for t in [A, AAAA, MX, PTR, 65, 255] {
            assert_eq!(route(n, t), Route::Loopback, "{n:?} {t}");
        }
        assert!(blindfold_client::is_localhost(n) && blindfold_client::is_local_name(n), "{n:?}");
    }
    for n in ["notlocalhost", "localhost.se", "xlocalhost", "localhostx.com"] {
        assert!(!blindfold_client::is_localhost(n), "{n:?}");
    }
    assert_eq!(route(&format!("{}.example.se", "a".repeat(64)), A), Route::LocalNxdomain);
    // Only whole labels count: these are ordinary names.
    for n in ["notlocal.se", "mytest.se", "test.example.se", "onion.se", "xlan.com"] {
        assert_eq!(route(n, A), Route::Layers, "{n:?}");
    }
    // Not ASCII: no panic.
    assert_eq!(route("ä.test", A), Route::LocalNxdomain);
    // Escapes are local whatever they spell (normalize refuses them anyway).
    for n in ["x.loca\\l", "x.onio\\156", "a\\.b", "www.example.s\\e"] {
        assert_eq!(route(n, A), Route::LocalNxdomain, "{n:?}");
    }
    // Reverse names, .localdomain and .alt: local for every type.
    for n in ["1.0.0.127.in-addr.arpa", "in-addr.arpa", "1.ip6.arpa", "x.localdomain", "x.alt"] {
        for t in [A, MX, PTR] {
            assert_eq!(route(n, t), Route::LocalNxdomain, "{n:?} {t}");
        }
    }
    assert_eq!(route("arpa.example.se", A), Route::Layers);
    assert_eq!(route("alt.example.se", A), Route::Layers);
}

// ---- the brief's tests ----

#[test]
fn a_and_aaaa_go_through_layers() {
    // Layer 1: answered with nothing sent.
    let s = Setup::new(true);
    let a = s.client.resolve(L1_NAME, A).unwrap();
    assert_eq!(a.rcode, Rcode::NoError);
    assert_eq!(a.layer, Some(Layer::Layer1));
    assert_eq!(a.dnssec, Some(DnssecStatus::Unsigned));
    assert!(a.protected);
    assert!(!a.from_cache, "layer 1 answers are not cached");
    assert!(a.os_ttl > 0 && a.os_ttl <= 30, "{}", a.os_ttl);
    assert_eq!(a.records.len(), 1);
    assert_eq!(owner(&a.records[0]), fqdn(L1_NAME));
    assert_eq!(a.records[0].ttl, a.os_ttl);
    assert!(matches!(&a.records[0].data, RData::A(x) if x.0 == L1_A));
    let b = s.client.resolve(&format!("{}.", L1_NAME.to_uppercase()), AAAA).unwrap();
    assert_eq!(b.layer, Some(Layer::Layer1));
    assert!(b.protected && !b.from_cache);
    assert_eq!(b.records.len(), 1);
    assert_eq!(owner(&b.records[0]), fqdn(L1_NAME));
    assert!(matches!(&b.records[0].data, RData::AAAA(x) if x.0 == L1_AAAA));
    // The name has no AAAA: an empty answer, 30 s at most.
    let c = s.client.resolve(L1_V4_ONLY, AAAA).unwrap();
    assert_eq!(c.rcode, Rcode::NoError);
    assert!(c.records.is_empty());
    assert_eq!(c.layer, Some(Layer::Layer1));
    assert!(c.os_ttl <= 30);
    assert_eq!(s.sent(), 0, "a layer 1 hit sent something");
    no_name_in_debug(&a, &[L1_NAME]);

    // A layer 1 miss goes to layer 2 next (here a server that fails), never
    // to layer 3.
    let r = s.client.resolve(SECURE, A);
    assert!(matches!(r, Err(ClientError::Layer2(_))), "{r:?}");
    assert!(s.server.requests() > 0, "layer 2 was skipped");
    assert!(s.layer3_queries().is_empty(), "the name went to layer 3 after a layer 2 failure");

    // Without a server, a layer 1 miss goes to layer 3, once for A and AAAA.
    let s = Setup::new(false);
    let a = s.client.resolve(SECURE, A).unwrap();
    assert_eq!(a.layer, Some(Layer::Layer3));
    assert_eq!(a.dnssec, Some(DnssecStatus::Validated));
    assert!(!a.protected);
    assert!(!a.from_cache);
    assert_eq!(a.records.len(), 1);
    assert_eq!(owner(&a.records[0]), fqdn(SECURE));
    assert!(matches!(&a.records[0].data, RData::A(x) if x.0 == ZONE_A));
    assert!(a.os_ttl > 0 && a.os_ttl <= 300);
    assert_eq!(a.records[0].ttl, a.os_ttl);
    let sent = s.sent();
    assert!(sent > 0);
    let b = s.client.resolve(SECURE, AAAA).unwrap();
    assert_eq!(b.layer, Some(Layer::Layer3));
    // From the cache, still a layer 3 answer: not protected.
    assert!(b.from_cache);
    assert!(!b.protected, "a cached layer 3 answer counted as protected");
    assert!(matches!(&b.records[0].data, RData::AAAA(x) if x.0 == ZONE_AAAA));
    assert_eq!(s.sent(), sent, "AAAA after A was not served from the cache");
    assert_eq!(s.server.requests(), 0);
}

#[test]
fn https_and_svcb_are_answered_empty_locally() {
    let s = Setup::new(true);
    for name in [L1_NAME, SECURE, "www.example.se"] {
        for t in [64, 65] {
            let a = s.client.resolve(name, t).unwrap();
            assert_eq!(a.rcode, Rcode::NoError, "{t}");
            assert!(a.records.is_empty());
            assert_eq!(a.layer, None);
            assert_eq!(a.dnssec, None);
            assert!(a.protected);
            assert_eq!(a.os_ttl, 30);
        }
    }
    assert_eq!(s.sent(), 0, "HTTPS or SVCB left the computer");
}

#[test]
fn ptr_is_nxdomain_locally() {
    let s = Setup::new(true);
    for name in ["10.2.0.192.in-addr.arpa", "3.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", L1_NAME] {
        let a = s.client.resolve(name, PTR).unwrap();
        assert_eq!(a.rcode, Rcode::NxDomain);
        assert!(a.records.is_empty());
        assert_eq!(a.layer, None);
        assert!(a.protected);
        assert_eq!(a.os_ttl, 30);
    }
    assert_eq!(s.sent(), 0, "a PTR query left the computer");
}

#[test]
fn local_names_never_leave() {
    let s = Setup::new(true);
    let names = [
        "router", "nas.local", "x.lan", "x.home.arpa", "x.internal", "x.invalid", "x.test",
        "abc.onion",
        // Other spellings of the same.
        "ROUTER.", "Nas.Local.", "home.arpa", "www.secure.blindfold.test",
        // Also local: .localdomain, .alt and reverse names for every type.
        "nas.localdomain", "x.alt", "10.2.0.192.in-addr.arpa", "in-addr.arpa", "8.b.d.0.1.0.0.2.IP6.ARPA",
    ];
    for n in names {
        for t in [A, AAAA, MX, TXT, 64, 65, PTR, 255, 43] {
            let a = s.client.resolve(n, t).unwrap_or_else(|e| panic!("{n} {t}: {e}"));
            assert_eq!(a.rcode, Rcode::NxDomain, "{n} {t}");
            assert!(a.records.is_empty());
            assert_eq!(a.layer, None);
            assert!(a.protected && !a.from_cache);
            assert_eq!(a.os_ttl, 30);
        }
        // The address lookup of the CLI keeps them local too.
        let r = s.client.resolve_addr(n).unwrap();
        assert!(r.nxdomain && r.a.is_empty() && r.aaaa.is_empty(), "{n}");
        assert_eq!((r.layer, r.dnssec, r.from_cache), (None, None, false));
    }
    // Server without layer 1 and layer 3: still nothing.
    let s2 = Setup::new(true);
    let c = Client::new(ClientConfig {
        server: Some(s2.server.url.clone()),
        state: None,
        pubkey: None,
        witness: None,
        witness2: None,
        lager3: None,
        cache_entries: 0,
        hosts: None,
    })
    .unwrap();
    for n in names {
        assert_eq!(c.resolve(n, A).unwrap().rcode, Rcode::NxDomain);
    }
    assert_eq!(s.sent() + s2.sent(), 0, "a local name left the computer");
    // localhost and names under it: the loopback addresses, nothing sent.
    for n in ["localhost", "LocalHost.", "x.localhost"] {
        for c in [&s.client, &c] {
            let a = c.resolve(n, A).unwrap();
            assert_eq!(a.rcode, Rcode::NoError, "{n}");
            assert!(matches!(&a.records[..], [r] if r.data == RData::A(Ipv4Addr::LOCALHOST.into())), "{n}");
            let a = c.resolve(n, AAAA).unwrap();
            assert!(matches!(&a.records[..], [r] if r.data == RData::AAAA(Ipv6Addr::LOCALHOST.into())), "{n}");
            assert_eq!((a.layer, a.protected, a.from_cache, a.os_ttl), (None, true, false, 30));
            for t in [MX, TXT, PTR, 65] {
                let a = c.resolve(n, t).unwrap();
                assert_eq!((a.rcode, a.records.len()), (Rcode::NoError, 0), "{n} {t}");
            }
            assert!(c.resolve_local(n, A).is_some_and(|r| r.is_ok_and(|a| a.records.len() == 1)), "{n}");
            let r = c.resolve_addr(n).unwrap();
            assert_eq!((r.a.clone(), r.aaaa.clone(), r.nxdomain), (vec![Ipv4Addr::LOCALHOST], vec![Ipv6Addr::LOCALHOST], false));
        }
    }
    assert_eq!(s.sent() + s2.sent(), 0, "localhost left the computer");
    // Invalid names are still invalid, and send nothing: also escapes that
    // would spell a local name in another way, empty and overlong labels.
    for bad in [
        "", "räksmörgås.example.se", &"a".repeat(300), "x.loca\\l", "x.onio\\156", "a\\.b", "a..b.se",
        &format!("{}.se", "a".repeat(64)),
    ] {
        for t in [A, AAAA, MX, PTR, 65] {
            assert!(matches!(s.client.resolve(bad, t), Err(ClientError::InvalidName)), "{bad:?} {t}");
        }
        assert!(matches!(s.client.resolve_addr(bad), Err(ClientError::InvalidName)), "{bad:?}");
    }
    assert_eq!(s.sent(), 0);
}

#[test]
fn other_types_go_only_to_layer3() {
    let s = Setup::new(true);
    // The name is in layer 1; its MX record comes from layer 3 only.
    let a = s.client.resolve(L1_NAME, MX).unwrap();
    assert_eq!(a.rcode, Rcode::NoError);
    assert_eq!(a.layer, Some(Layer::Layer3));
    assert_eq!(a.dnssec, Some(DnssecStatus::Validated));
    assert!(!a.protected);
    assert_eq!(a.records.len(), 1);
    assert_eq!(owner(&a.records[0]), fqdn(L1_NAME));
    assert!(matches!(&a.records[0].data, RData::MX(m) if m.exchange.to_ascii() == fqdn(&format!("mail.{L1_NAME}"))));
    assert_eq!(a.records[0].ttl, a.os_ttl);
    assert!(a.os_ttl > 0 && a.os_ttl <= 300);
    no_name_in_debug(&a, &[L1_NAME]);
    let q = s.layer3_queries();
    assert!(q.contains(&(fqdn(L1_NAME), RecordType::MX)), "{q:?}");
    assert!(
        !q.iter().any(|(n, t)| n == &fqdn(L1_NAME) && matches!(t, RecordType::A | RecordType::AAAA)),
        "layer 3 was asked for addresses of a layer 1 name"
    );
    // A name not in layer 1 does not go to layer 2 either.
    let t = s.client.resolve(SECURE, TXT).unwrap();
    assert_eq!(t.rcode, Rcode::NoError);
    assert!(!t.protected);
    assert_eq!(s.server.requests(), 0, "another type went to the Blindfold server");
    // The addresses still come from layer 1, with nothing more sent.
    let before = s.sent();
    let b = s.client.resolve(L1_NAME, A).unwrap();
    assert_eq!(b.layer, Some(Layer::Layer1));
    assert_eq!(s.sent(), before);
    // NODATA and NXDOMAIN: 30 s, and the negative answer is cached.
    let n = s.client.resolve(SECURE, MX).unwrap();
    assert_eq!(n.rcode, Rcode::NoError);
    assert!(n.records.is_empty());
    assert_eq!(n.os_ttl, 30);
    let x = s.client.resolve(&format!("nope.secure.{TOP}"), MX).unwrap();
    assert_eq!(x.rcode, Rcode::NxDomain);
    assert_eq!(x.os_ttl, 30);
    assert!(!n.from_cache && !x.from_cache && !n.protected && !x.protected);
    let before = s.sent();
    let n = s.client.resolve(SECURE, MX).unwrap();
    let x = s.client.resolve(&format!("nope.secure.{TOP}"), MX).unwrap();
    assert_eq!((n.rcode, x.rcode), (Rcode::NoError, Rcode::NxDomain));
    assert_eq!(s.sent(), before, "a negative answer was not cached");
    // From the negative cache: still layer 3, not protected.
    for c in [&n, &x] {
        assert!(c.from_cache && !c.protected);
        assert_eq!(c.layer, Some(Layer::Layer3));
        assert!(c.records.is_empty());
    }
    // Positive answers for other types are not cached.
    let before = s.sent();
    let m = s.client.resolve(L1_NAME, MX).unwrap();
    assert!(!m.from_cache && !m.protected);
    assert!(s.sent() > before, "a positive MX answer came from a cache");
    // A negative answer for another type never hides the addresses: the
    // layer 1 name has no MX in the zones (NXDOMAIN there), and its A record
    // still comes from layer 1.
    let x = s.client.resolve(L1_V4_ONLY, MX).unwrap();
    assert_eq!(x.rcode, Rcode::NxDomain);
    let b = s.client.resolve(L1_V4_ONLY, A).unwrap();
    assert_eq!((b.rcode, b.layer, b.records.len()), (Rcode::NoError, Some(Layer::Layer1), 1));
    assert_eq!(s.server.requests(), 0);

    // Without layer 3: NoLayer3, and nothing sent.
    let s2 = Setup::new(true);
    let c = Client::new(ClientConfig {
        server: Some(s2.server.url.clone()),
        state: None,
        pubkey: None,
        witness: None,
        witness2: None,
        lager3: None,
        cache_entries: 100,
        hosts: None,
    })
    .unwrap();
    let r = c.resolve(L1_NAME, MX);
    assert!(matches!(r, Err(ClientError::NoLayer3)), "{r:?}");
    assert_eq!(s2.server.requests(), 0);
}

#[test]
fn any_axfr_ixfr_are_notimp() {
    let s = Setup::new(true);
    for name in [L1_NAME, SECURE] {
        for t in [255, 252, 251] {
            let a = s.client.resolve(name, t).unwrap();
            assert_eq!(a.rcode, Rcode::NotImp, "{t}");
            assert!(a.records.is_empty());
            assert_eq!(a.layer, None);
            assert!(a.protected);
        }
    }
    assert_eq!(s.sent(), 0);
}

#[test]
fn dnssec_and_meta_types_are_notimp() {
    let s = Setup::new(true);
    // DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, OPT, type 0 and other meta types.
    for t in [43, 48, 46, 47, 50, 51, 41, 0, 128, 249, 250, 253, 254] {
        let a = s.client.resolve(SECURE, t).unwrap();
        assert_eq!(a.rcode, Rcode::NotImp, "{t}");
        assert!(a.records.is_empty());
    }
    assert_eq!(s.sent(), 0);
}

#[test]
fn cname_answer_has_chain_then_addresses() {
    let s = Setup::new(false);
    let alias = format!("alias.secure.{TOP}");
    let target = format!("www.insecure.{TOP}");
    for t in [A, AAAA] {
        // First from layer 3, then from the cache: the same records.
        for round in 0..2 {
            let a = s.client.resolve(&alias, t).unwrap();
            assert_eq!(a.rcode, Rcode::NoError);
            assert_eq!(a.layer, Some(Layer::Layer3));
            assert!(!a.protected, "round {round} type {t}");
            assert_eq!(a.from_cache, !(round == 0 && t == A), "round {round} type {t}");
            assert_eq!(a.records.len(), 2, "round {round} type {t}");
            assert_eq!(owner(&a.records[0]), fqdn(&alias));
            assert!(matches!(&a.records[0].data, RData::CNAME(c) if c.0.to_ascii() == fqdn(&target)));
            assert_eq!(owner(&a.records[1]), fqdn(&target));
            match t {
                A => assert!(matches!(&a.records[1].data, RData::A(x) if x.0 == ZONE_A)),
                _ => assert!(matches!(&a.records[1].data, RData::AAAA(x) if x.0 == ZONE_AAAA)),
            }
            assert!(a.records.iter().all(|r| r.ttl == a.os_ttl));
            no_name_in_debug(&a, &[&alias, &target]);
        }
    }
    // A chain that ends in a name that does not exist: NXDOMAIN, with the chain.
    let gone = format!("gone.insecure.{TOP}");
    let a = s.client.resolve(&gone, A).unwrap();
    assert_eq!(a.rcode, Rcode::NxDomain);
    assert_eq!(a.records.len(), 1);
    assert_eq!(owner(&a.records[0]), fqdn(&gone));
    assert!(matches!(&a.records[0].data, RData::CNAME(c) if c.0.to_ascii() == fqdn(&format!("nope.secure.{TOP}"))));
    assert_eq!(a.os_ttl, 30);
    // Another type through the chain: the chain, then the records.
    let tx = s.client.resolve(&format!("alias.insecure.{TOP}"), TXT).unwrap();
    assert_eq!(tx.records.len(), 2);
    assert!(matches!(&tx.records[0].data, RData::CNAME(_)));
    assert!(matches!(&tx.records[1].data, RData::TXT(_)));
    assert_eq!(owner(&tx.records[1]), fqdn(&target));
}

#[test]
fn resolve_local_answers_only_what_needs_no_network() {
    let s = Setup::new(true);
    let local = |n: &str, t: u16| s.client.resolve_local(n, t);
    // Layer 1, the local rules and invalid names: answered, nothing sent.
    let a = local(&L1_NAME.to_uppercase(), A).unwrap().unwrap();
    assert_eq!(a, s.client.resolve(L1_NAME, A).unwrap());
    assert_eq!(a.layer, Some(Layer::Layer1));
    for (n, t, rc) in [
        ("router", A, Rcode::NxDomain),
        ("x.test", MX, Rcode::NxDomain),
        (SECURE, PTR, Rcode::NxDomain),
        (SECURE, 65, Rcode::NoError),
        (SECURE, 64, Rcode::NoError),
        (SECURE, 255, Rcode::NotImp),
    ] {
        let r = local(n, t).unwrap().unwrap();
        assert_eq!(r.rcode, rc, "{n} {t}");
        assert_eq!(r, s.client.resolve(n, t).unwrap(), "{n} {t}");
    }
    assert!(matches!(local("a..b.se", A), Some(Err(ClientError::InvalidName))));
    assert!(matches!(local("räk.se", A), Some(Err(ClientError::InvalidName))));
    assert_eq!(s.sent(), 0, "resolve_local sent something");
    // A miss in layer 1 and the cache, and another type: the network is needed.
    assert!(local(SECURE, A).is_none());
    assert!(local(SECURE, AAAA).is_none());
    assert!(local(L1_NAME, MX).is_none());
    assert_eq!(s.sent(), 0, "resolve_local sent something for a miss");

    // Without a server: a layer 3 answer and a negative answer for another
    // type are cached, and resolve_local then serves them.
    let s = Setup::new(false);
    assert!(s.client.resolve_local(SECURE, A).is_none());
    let a = s.client.resolve(SECURE, A).unwrap();
    let sent = s.sent();
    let b = s.client.resolve_local(SECURE, AAAA).unwrap().unwrap();
    assert!(b.from_cache && !b.protected);
    assert_eq!(b.layer, Some(Layer::Layer3));
    let c = s.client.resolve_local(SECURE, A).unwrap().unwrap();
    assert_eq!(c.records, a.records);
    assert_eq!(s.sent(), sent, "cache hits sent something");
    let n = s.client.resolve(SECURE, MX).unwrap();
    assert!(n.records.is_empty());
    let sent = s.sent();
    let m = s.client.resolve_local(SECURE, MX).unwrap().unwrap();
    assert!(m.from_cache && m.records.is_empty());
    assert_eq!(s.sent(), sent, "a negative cache hit sent something");
}
