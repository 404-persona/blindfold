//! The Layer3 orchestrator: one pair per lookup, failover rules and DNSSEC
//! through the chosen transport. The transports are fakes backed by the
//! signed in-process test zones; no sockets are opened.

use blindfold_l3::*;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn lp(v: &mut Vec<u8>, s: &[u8]) {
    v.push(s.len() as u8);
    v.extend_from_slice(s);
}

fn resolver_stamp(addr: &str) -> String {
    let mut v = vec![0x01];
    // DNSSEC, no logs, no filter.
    v.extend_from_slice(&7u64.to_le_bytes());
    lp(&mut v, addr.as_bytes());
    lp(&mut v, &[7u8; 32]);
    lp(&mut v, b"2.dnscrypt-cert.test");
    format!("sdns://{}", b64(&v))
}

fn relay_stamp(addr: &str) -> String {
    let mut v = vec![0x81];
    lp(&mut v, addr.as_bytes());
    format!("sdns://{}", b64(&v))
}

/// `n` resolvers and `n` relays of distinct operators, so every combination is a pair.
fn list_with(n: usize) -> ServerList {
    let mut servers = Vec::new();
    for i in 0..n {
        servers.push(format!(
            r#"{{"name":"res{i}","role":"resolver","operator":"ro{i}","stamp":"{}"}}"#,
            resolver_stamp(&format!("192.0.2.{}:443", 10 + i))
        ));
        servers.push(format!(
            r#"{{"name":"rel{i}","role":"relay","operator":"lo{i}","stamp":"{}"}}"#,
            relay_stamp(&format!("198.51.100.{}:443", 100 + i))
        ));
    }
    let json = format!(r#"{{"format":1,"servers":[{}]}}"#, servers.join(","));
    ServerList::from_json(json.as_bytes()).unwrap()
}

fn anchors(zones: &TestZones) -> TrustAnchors {
    TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap()
}

#[derive(Default)]
struct Log {
    /// (instance id, query type) for every query sent.
    queries: Mutex<Vec<(usize, RecordType)>>,
    instances: AtomicUsize,
}

/// Answers from the test zones, tagging every query with the instance id.
struct Fake {
    id: usize,
    zones: Arc<TestZones>,
    log: Arc<Log>,
}

impl Upstream for Fake {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = Message::from_vec(query).unwrap();
        self.log.queries.lock().unwrap().push((self.id, msg.queries[0].query_type));
        Ok(self.zones.answer(query))
    }
}

struct Dead;
impl Upstream for Dead {
    fn exchange(&mut self, _q: &[u8]) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Timeout)
    }
}

fn layer(n: usize, dead_first: usize) -> (Layer3, Arc<Log>) {
    let zones = Arc::new(test_zones());
    let log = Arc::new(Log::default());
    let (z, l) = (zones.clone(), log.clone());
    let l3 = Layer3::with_transport_factory(
        list_with(n),
        anchors(&zones),
        Layer3Opts::default(),
        Box::new(move |_pair: &Pair| -> Box<dyn Upstream> {
            let id = l.instances.fetch_add(1, Ordering::SeqCst);
            if id < dead_first {
                Box::new(Dead)
            } else {
                Box::new(Fake { id, zones: z.clone(), log: l.clone() })
            }
        }),
    )
    .unwrap();
    (l3, log)
}

#[test]
fn defaults_are_as_decided() {
    let o = Layer3Opts::default();
    assert_eq!(o.max_pairs, 3);
    assert_eq!(o.timeout, Duration::from_secs(2));
}

#[test]
fn uses_one_pair_for_whole_lookup() {
    let (l3, log) = layer(3, 0);
    let a = l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(a.validated.proof, Proof::Secure);
    assert!(a.relay.0.starts_with("rel") && a.resolver.0.starts_with("res"));
    assert_eq!(log.instances.load(Ordering::SeqCst), 1);
    let q = log.queries.lock().unwrap();
    let types: Vec<RecordType> = q.iter().map(|(_, t)| *t).collect();
    assert!(types.contains(&RecordType::A) && types.contains(&RecordType::AAAA));
    assert!(types.contains(&RecordType::DS) && types.contains(&RecordType::DNSKEY), "{types:?}");
    assert!(q.iter().all(|(id, _)| *id == 0), "all queries on one instance");
}

#[test]
fn every_lookup_gets_a_fresh_transport() {
    let (l3, log) = layer(3, 0);
    l3.resolve("www.secure.blindfold.test").unwrap();
    l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(log.instances.load(Ordering::SeqCst), 2);
}

#[test]
fn transport_failure_tries_next_pair_up_to_three() {
    // 16 pairs (4 x 4); the first three attempts are dead.
    let (l3, log) = layer(4, 99);
    let r = l3.resolve("www.secure.blindfold.test");
    assert!(matches!(r, Err(L3Error::AllPairsFailed)), "{r:?}");
    assert_eq!(log.instances.load(Ordering::SeqCst), 3, "exactly three attempts");
}

#[test]
fn failover_succeeds_on_a_later_pair() {
    let (l3, log) = layer(4, 2);
    let a = l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(a.validated.proof, Proof::Secure);
    assert_eq!(log.instances.load(Ordering::SeqCst), 3);
}

#[test]
fn fewer_pairs_than_max_all_tried() {
    // One resolver and one relay: a single pair, a single attempt.
    let (l3, log) = layer(1, 99);
    assert!(matches!(l3.resolve("www.secure.blindfold.test"), Err(L3Error::AllPairsFailed)));
    assert_eq!(log.instances.load(Ordering::SeqCst), 1);
}

#[test]
fn bogus_does_not_try_another_pair() {
    let (l3, log) = layer(4, 0);
    let r = l3.resolve("www.bogus.blindfold.test");
    assert!(matches!(r, Err(L3Error::Dnssec(DnssecError::Bogus))), "{r:?}");
    assert_eq!(log.instances.load(Ordering::SeqCst), 1);
}

#[test]
fn indeterminate_does_not_try_another_pair() {
    // An unknown zone has no chain to the anchor.
    let (l3, log) = layer(4, 0);
    let r = l3.resolve("www.unknown.invalid");
    assert_eq!(r.unwrap_err(), L3Error::Dnssec(DnssecError::Indeterminate));
    assert_eq!(log.instances.load(Ordering::SeqCst), 1);
}

#[test]
fn empty_list_is_no_pairs() {
    let zones = test_zones();
    let list = ServerList::from_json(br#"{"format":1,"servers":[]}"#).unwrap();
    let r = Layer3::new(list, anchors(&zones), Layer3Opts::default());
    assert!(matches!(r, Err(L3Error::NoPairs)));
}

#[test]
fn errors_do_not_contain_the_name() {
    let (l3, _) = layer(4, 99);
    let e = l3.resolve("secret-name.secure.blindfold.test").unwrap_err();
    assert!(!format!("{e} {e:?}").contains("secret-name"));
}

#[test]
fn max_pairs_zero_is_no_pairs() {
    let zones = test_zones();
    let opts = Layer3Opts { max_pairs: 0, ..Layer3Opts::default() };
    let r = Layer3::new(list_with(2), anchors(&zones), opts);
    assert!(matches!(r, Err(L3Error::NoPairs)));
}

#[test]
fn answer_names_the_pair_actually_used() {
    let zones = Arc::new(test_zones());
    let used: Arc<Mutex<Vec<Pair>>> = Arc::default();
    let (z, u) = (zones.clone(), used.clone());
    let l3 = Layer3::with_transport_factory(
        list_with(3),
        anchors(&zones),
        Layer3Opts::default(),
        Box::new(move |pair: &Pair| -> Box<dyn Upstream> {
            u.lock().unwrap().push(pair.clone());
            Box::new(Fake { id: 0, zones: z.clone(), log: Arc::default() })
        }),
    )
    .unwrap();
    let a = l3.resolve("www.secure.blindfold.test").unwrap();
    let used = used.lock().unwrap();
    assert_eq!(used.len(), 1);
    assert_eq!(a.relay, (used[0].relay.name.clone(), used[0].relay.operator.clone()));
    assert_eq!(a.resolver, (used[0].resolver.name.clone(), used[0].resolver.operator.clone()));
}

/// Alive but slow: answers correctly after a delay.
struct Slow {
    zones: Arc<TestZones>,
}
impl Upstream for Slow {
    fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
        std::thread::sleep(Duration::from_millis(50));
        Ok(self.zones.answer(q))
    }
}

#[test]
fn total_timeout_bounds_the_lookup() {
    let zones = Arc::new(test_zones());
    let instances = Arc::new(AtomicUsize::new(0));
    let (z, i) = (zones.clone(), instances.clone());
    let total = Duration::from_millis(120);
    let opts = Layer3Opts { total_timeout: total, ..Layer3Opts::default() };
    assert_eq!(Layer3Opts::default().total_timeout, Duration::from_secs(10));
    let l3 = Layer3::with_transport_factory(
        list_with(4),
        anchors(&zones),
        opts,
        Box::new(move |_p: &Pair| -> Box<dyn Upstream> {
            i.fetch_add(1, Ordering::SeqCst);
            Box::new(Slow { zones: z.clone() })
        }),
    )
    .unwrap();
    let t = std::time::Instant::now();
    let r = l3.resolve("www.secure.blindfold.test");
    let took = t.elapsed();
    assert!(matches!(r, Err(L3Error::AllPairsFailed)), "{r:?}");
    assert!(took < total + Duration::from_millis(50) + Duration::from_millis(150), "{took:?}");
    assert_eq!(instances.load(Ordering::SeqCst), 1, "no new attempt after the deadline");
}

fn standard_list() -> ServerList {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/lager3-standard.json")).unwrap();
    ServerList::from_json(&bytes).unwrap()
}

/// With the checked in standard list (tens of thousands of pairs) the pair
/// choice must not eat the lookup's time budget. Regression test: the choice
/// used to take about 11 s in a debug build, so the 10 s deadline had passed
/// before the first pair was tried and every lookup failed without sending.
#[test]
fn standard_list_tries_three_pairs_within_the_deadline() {
    let zones = test_zones();
    let tried = Arc::new(AtomicUsize::new(0));
    let t2 = tried.clone();
    let l3 = Layer3::with_transport_factory(
        standard_list(),
        anchors(&zones),
        Layer3Opts::default(),
        Box::new(move |pair: &Pair| -> Box<dyn Upstream> {
            assert_eq!(pair.protocol, Protocol::DnsCrypt, "DNSCrypt pairs come first");
            t2.fetch_add(1, Ordering::SeqCst);
            Box::new(Dead)
        }),
    )
    .unwrap();
    // Best of five runs, so a busy machine does not make the test flaky. The
    // work (choosing 3 of the pairs and three transports that fail at once)
    // takes well under a millisecond; 50 ms leaves a wide margin for a debug
    // build and still catches any choice that walks all pairs more than once.
    let mut best = Duration::MAX;
    for _ in 0..5 {
        tried.store(0, Ordering::SeqCst);
        let t = std::time::Instant::now();
        let r = l3.resolve("www.secure.blindfold.test");
        best = best.min(t.elapsed());
        assert!(matches!(r, Err(L3Error::AllPairsFailed)), "{r:?}");
        assert_eq!(tried.load(Ordering::SeqCst), 3, "all three pairs must be tried");
    }
    assert!(best < Duration::from_millis(50), "the lookup took {best:?} before any network work");
}

#[test]
fn resolve_rrset_uses_one_pair_and_validates() {
    let (l3, log) = layer(3, 0);
    let (v, relay, resolver) = l3.resolve_rrset("secure.blindfold.test", 15).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.records.len(), 1);
    assert!(relay.0.starts_with("rel") && resolver.0.starts_with("res"));
    assert_eq!(log.instances.load(Ordering::SeqCst), 1);
    let q = log.queries.lock().unwrap();
    assert!(q.iter().any(|(_, t)| *t == RecordType::MX));
    assert!(q.iter().all(|(id, _)| *id == 0), "all queries on one instance");
}

#[test]
fn resolve_rrset_fails_over_on_transport_errors_only() {
    let (l3, log) = layer(4, 2);
    let (v, _, _) = l3.resolve_rrset("www.insecure.blindfold.test", 16).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(log.instances.load(Ordering::SeqCst), 3);

    let (l3, log) = layer(4, 0);
    let r = l3.resolve_rrset("www.bogus.blindfold.test", 16);
    assert!(matches!(r, Err(L3Error::Dnssec(DnssecError::Bogus))), "{r:?}");
    assert_eq!(log.instances.load(Ordering::SeqCst), 1, "Bogus is not retried");

    let (l3, log) = layer(4, 0);
    let r = l3.resolve_rrset("secure.blindfold.test", 255);
    assert!(matches!(r, Err(L3Error::Dnssec(DnssecError::Indeterminate))), "{r:?}");
    assert!(log.queries.lock().unwrap().is_empty(), "ANY is never sent");

    let (l3, log) = layer(4, 99);
    let r = l3.resolve_rrset("secure.blindfold.test", 15);
    assert!(matches!(r, Err(L3Error::AllPairsFailed)), "{r:?}");
    assert_eq!(log.instances.load(Ordering::SeqCst), 3);
}
