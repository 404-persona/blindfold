//! The pair pool: pairs measured by latency, spread evenly per operator pair,
//! evicted after two transport failures in a row, and used by `Layer3`
//! before the random choice. The probes are fakes, except in
//! `probes_carry_no_user_name`, which runs the real `NetProbe` against fake
//! relays on loopback.

use blindfold_l3::*;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

/// A DNSCrypt list from (name, operator) of relays and resolvers. Every
/// server gets its own address; relays and resolvers lie in different networks.
fn list(relays: &[(String, String)], resolvers: &[(String, String)]) -> ServerList {
    let mut servers = Vec::new();
    for (i, (name, op)) in resolvers.iter().enumerate() {
        servers.push(format!(
            r#"{{"name":"{name}","role":"resolver","operator":"{op}","stamp":"{}"}}"#,
            resolver_stamp(&format!("192.0.2.{}:443", 1 + i))
        ));
    }
    for (i, (name, op)) in relays.iter().enumerate() {
        servers.push(format!(
            r#"{{"name":"{name}","role":"relay","operator":"{op}","stamp":"{}"}}"#,
            relay_stamp(&format!("198.51.100.{}:443", 1 + i))
        ));
    }
    let json = format!(r#"{{"format":1,"servers":[{}]}}"#, servers.join(","));
    ServerList::from_json(json.as_bytes()).unwrap()
}

/// `list`, with `deny` as denied operators.
fn list_denying(relays: &[(String, String)], resolvers: &[(String, String)], deny: &str) -> ServerList {
    let mut servers = Vec::new();
    for (i, (name, op)) in resolvers.iter().enumerate() {
        servers.push(format!(
            r#"{{"name":"{name}","role":"resolver","operator":"{op}","stamp":"{}"}}"#,
            resolver_stamp(&format!("192.0.2.{}:443", 1 + i))
        ));
    }
    for (i, (name, op)) in relays.iter().enumerate() {
        servers.push(format!(
            r#"{{"name":"{name}","role":"relay","operator":"{op}","stamp":"{}"}}"#,
            relay_stamp(&format!("198.51.100.{}:443", 1 + i))
        ));
    }
    let json = format!(r#"{{"format":1,"deny_operators":["{deny}"],"servers":[{}]}}"#, servers.join(","));
    ServerList::from_json(json.as_bytes()).unwrap()
}

fn named(prefix: &str, op: &str, n: usize) -> Vec<(String, String)> {
    (0..n).map(|i| (format!("{prefix}{i}"), op.to_string())).collect()
}

/// `n` relays and `n` resolvers of distinct operators: n * n pairs, each its own operator pair.
fn grid(n: usize) -> ServerList {
    let relays: Vec<_> = (0..n).map(|i| (format!("rel{i}"), format!("lo{i}"))).collect();
    let resolvers: Vec<_> = (0..n).map(|i| (format!("res{i}"), format!("ro{i}"))).collect();
    list(&relays, &resolvers)
}

fn key(p: &Pair) -> (String, String) {
    (p.relay.name.clone(), p.resolver.name.clone())
}

fn ops(p: &Pair) -> (String, String) {
    (p.relay.operator.clone(), p.resolver.operator.clone())
}

type Answer = Box<dyn FnMut(&Pair) -> Result<Duration, TransportError>>;

/// A probe with answers chosen by the test. Records every pair it measures and the timeout.
struct FakeProbe {
    answer: Answer,
    seen: Vec<(Pair, Duration)>,
}

impl FakeProbe {
    fn new(answer: impl FnMut(&Pair) -> Result<Duration, TransportError> + 'static) -> FakeProbe {
        FakeProbe { answer: Box::new(answer), seen: Vec::new() }
    }
}

impl Probe for FakeProbe {
    fn probe(&mut self, pair: &Pair, timeout: Duration) -> Result<Duration, TransportError> {
        self.seen.push((pair.clone(), timeout));
        (self.answer)(pair)
    }
}

/// Everything in the pool: `choose` with an `n` above the pool size returns all of it.
fn contents(pool: &PairPool) -> HashSet<(String, String)> {
    let mut rng = StdRng::seed_from_u64(1);
    pool.choose(1000, &mut rng).iter().map(key).collect()
}

#[test]
fn pool_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<PairPool>();
}

#[test]
fn refresh_keeps_the_fastest_healthy_pairs() {
    // 25 pairs, each its own operator pair, so all are measured.
    let pairs = grid(5).pairs();
    assert_eq!(pairs.len(), 25);
    let latency = |p: &Pair| -> Result<Duration, TransportError> {
        let r: u64 = p.relay.name[3..].parse().unwrap();
        let s: u64 = p.resolver.name[3..].parse().unwrap();
        // The pairs rel_i-res_i are the fastest; their operators all differ,
        // so the per-operator cap (1 of 4) does not decide here.
        let ms = if r == s { 10 + r } else { 100 + r * 5 + s };
        // The fastest pair of all and a few others are unreachable.
        if (r, s) == (0, 0) || (r + s) % 4 == 1 {
            Err(TransportError::Timeout)
        } else {
            Ok(Duration::from_millis(ms))
        }
    };
    let mut expected: Vec<(Duration, (String, String))> =
        pairs.iter().filter_map(|p| latency(p).ok().map(|d| (d, key(p)))).collect();
    expected.sort();
    let expected: HashSet<_> = expected.into_iter().take(4).map(|(_, k)| k).collect();

    let pool = PairPool::new(40, 4);
    assert_eq!(pool.len(), 0);
    let mut probe = FakeProbe::new(latency);
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(7));
    assert_eq!(probe.seen.len(), 25, "every pair measured once");
    let distinct: HashSet<_> = probe.seen.iter().map(|(p, _)| key(p)).collect();
    assert_eq!(distinct.len(), 25);
    assert!(probe.seen.iter().all(|(_, t)| *t == Duration::from_secs(2)), "2 s per measurement");
    assert_eq!(pool.len(), 4);
    assert_eq!(contents(&pool), expected);

    // A new measurement replaces the pool.
    let mut probe = FakeProbe::new(|_p: &Pair| Err(TransportError::Timeout));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(8));
    assert_eq!(pool.len(), 0, "no healthy pair, empty pool");
}

#[test]
fn refresh_measures_at_most_the_sample_size() {
    // 100 pairs, 100 operator pairs.
    let pairs = grid(10).pairs();
    let pool = PairPool::new(40, 8);
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(20)));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(3));
    assert_eq!(probe.seen.len(), 40);
    let distinct: HashSet<_> = probe.seen.iter().map(|(p, _)| key(p)).collect();
    assert_eq!(distinct.len(), 40, "no pair is measured twice");
    assert_eq!(pool.len(), 8);
}

#[test]
fn sample_is_spread_over_operator_pairs() {
    // One operator ("big") runs 30 relays and 30 resolvers; six small
    // operators run one relay each and six others one resolver each.
    let mut relays = named("bigrel", "big", 30);
    relays.extend((0..6).map(|i| (format!("arel{i}"), format!("a{i}"))));
    let mut resolvers = named("bigres", "big", 30);
    resolvers.extend((0..6).map(|i| (format!("bres{i}"), format!("b{i}"))));
    let pairs = list(&relays, &resolvers).pairs();
    let is_big = |p: &Pair| p.relay.operator == "big" || p.resolver.operator == "big";
    let big = pairs.iter().filter(|p| is_big(p)).count();
    assert!(big * 10 >= pairs.len() * 9, "big is in {big} of {} pairs", pairs.len());

    for seed in 0..20 {
        let pool = PairPool::new(40, 8);
        let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(20)));
        pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(seed));
        assert_eq!(probe.seen.len(), 40);
        let sampled_big = probe.seen.iter().filter(|(p, _)| is_big(p)).count();
        assert!(sampled_big <= 20, "seed {seed}: {sampled_big} of 40 measured pairs have big on one side");
        // Each operator pair once before any comes twice (48 operator pairs, 40 measured).
        let per_ops: HashSet<_> = probe.seen.iter().map(|(p, _)| ops(p)).collect();
        assert_eq!(per_ops.len(), 40, "seed {seed}: an operator pair was measured twice");
    }
}

#[test]
fn sample_within_an_operator_pair_is_random() {
    // Two operator pairs with ten pairs each: the measured pair of each varies.
    let relays = named("rel", "r", 1);
    let resolvers = named("res", "s", 10);
    let mut relays2 = relays.clone();
    relays2.extend(named("relb", "r2", 1));
    let pairs = list(&relays2, &resolvers).pairs();
    assert_eq!(pairs.len(), 20);
    let mut first: HashMap<(String, String), HashSet<String>> = HashMap::new();
    for seed in 0..40 {
        let pool = PairPool::new(2, 2);
        let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(20)));
        pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(seed));
        assert_eq!(probe.seen.len(), 2);
        let o: HashSet<_> = probe.seen.iter().map(|(p, _)| ops(p)).collect();
        assert_eq!(o.len(), 2, "one pair per operator pair");
        for (p, _) in &probe.seen {
            first.entry(ops(p)).or_default().insert(p.resolver.name.clone());
        }
    }
    assert!(first.values().all(|s| s.len() >= 5), "{first:?}");
}

#[test]
fn choose_is_uniform_over_operator_pairs() {
    // Eight healthy pairs in four operator pairs, of sizes 1, 2, 2 and 3.
    let relays = vec![
        ("ra0".to_string(), "A".to_string()),
        ("rb0".to_string(), "B".to_string()),
        ("rc0".to_string(), "C".to_string()),
        ("rd0".to_string(), "D".to_string()),
    ];
    let mut resolvers = Vec::new();
    for (prefix, op, n) in [("sa", "W", 1), ("sb", "X", 2), ("sc", "Y", 2), ("sd", "Z", 3)] {
        resolvers.extend(named(prefix, op, n));
    }
    let all = list(&relays, &resolvers).pairs();
    // Only A-W, B-X, C-Y and D-Z are healthy.
    let wanted = |p: &Pair| {
        matches!(
            (p.relay.operator.as_str(), p.resolver.operator.as_str()),
            ("A", "W") | ("B", "X") | ("C", "Y") | ("D", "Z")
        )
    };
    let pool = PairPool::new(40, 8);
    let mut probe =
        FakeProbe::new(move |p: &Pair| if wanted(p) { Ok(Duration::from_millis(30)) } else { Err(TransportError::Timeout) });
    pool.refresh(&all, &mut probe, &mut StdRng::seed_from_u64(5));
    assert_eq!(pool.len(), 8);

    let mut rng = StdRng::seed_from_u64(11);
    let mut count: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut per_pair: HashMap<(String, String), usize> = HashMap::new();
    let n = 10_000;
    for _ in 0..n {
        let c = pool.choose(1, &mut rng);
        assert_eq!(c.len(), 1);
        *count.entry(ops(&c[0])).or_default() += 1;
        *per_pair.entry(key(&c[0])).or_default() += 1;
    }
    assert_eq!(count.len(), 4);
    for (o, c) in &count {
        let share = *c as f64 / n as f64;
        assert!((share - 0.25).abs() <= 0.03, "{o:?}: {share}");
    }
    // Uniform within the operator pair too: D-Z has three pairs of 1/12 each.
    for (k, c) in &per_pair {
        if k.1.starts_with("sd") {
            let share = *c as f64 / n as f64;
            assert!((share - 1.0 / 12.0).abs() <= 0.03, "{k:?}: {share}");
        }
    }

    // Several pairs: distinct, at most the pool size.
    let c = pool.choose(3, &mut rng);
    assert_eq!(c.len(), 3);
    assert_eq!(c.iter().map(key).collect::<HashSet<_>>().len(), 3);
    assert_eq!(pool.choose(20, &mut rng).len(), 8);
    assert!(pool.choose(0, &mut rng).is_empty());
}

#[test]
fn two_failures_evict() {
    let pairs = grid(3).pairs();
    let pool = PairPool::new(40, 3);
    let mut probe = FakeProbe::new(|p: &Pair| Ok(Duration::from_millis(10 + p.relay.name[3..].parse::<u64>().unwrap())));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(1));
    assert_eq!(pool.len(), 3);
    let mut rng = StdRng::seed_from_u64(2);
    let target = pool.choose(1, &mut rng).remove(0);

    pool.report(&target, false);
    assert_eq!(pool.len(), 3, "one failure keeps the pair");
    pool.report(&target, true);
    pool.report(&target, false);
    assert_eq!(pool.len(), 3, "a success in between resets the count");
    pool.report(&target, false);
    assert_eq!(pool.len(), 2, "two failures in a row evict");
    assert!(!contents(&pool).contains(&key(&target)));

    // A pair that is not in the pool changes nothing.
    pool.report(&target, false);
    pool.report(&target, false);
    let outside = grid(4).pairs().into_iter().find(|p| p.relay.name == "rel3").unwrap();
    pool.report(&outside, false);
    pool.report(&outside, false);
    assert_eq!(pool.len(), 2);

    // The next measurement brings it back.
    let mut probe = FakeProbe::new(|p: &Pair| Ok(Duration::from_millis(10 + p.relay.name[3..].parse::<u64>().unwrap())));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(1));
    assert!(contents(&pool).contains(&key(&target)));
}

// ---- Layer3 with a pool and a shared key cache ----

fn anchors(zones: &TestZones) -> TrustAnchors {
    TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap()
}

/// Answers from the test zones and logs the type of every query.
struct Fake {
    zones: Arc<TestZones>,
    types: Arc<Mutex<Vec<RecordType>>>,
}

impl Upstream for Fake {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = Message::from_vec(query).unwrap();
        self.types.lock().unwrap().push(msg.queries[0].query_type);
        Ok(self.zones.answer(query))
    }
}

struct Dead;
impl Upstream for Dead {
    fn exchange(&mut self, _q: &[u8]) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Timeout)
    }
}

/// A Layer3 over `list` whose transports are dead while `dead` is set, and
/// otherwise answer from the test zones. Records every pair tried.
struct Rig {
    l3: Layer3,
    tried: Arc<Mutex<Vec<Pair>>>,
    types: Arc<Mutex<Vec<RecordType>>>,
    dead: Arc<AtomicBool>,
}

fn rig(list: ServerList, opts: Layer3Opts) -> Rig {
    let zones = Arc::new(test_zones());
    let tried: Arc<Mutex<Vec<Pair>>> = Arc::default();
    let types: Arc<Mutex<Vec<RecordType>>> = Arc::default();
    let dead = Arc::new(AtomicBool::new(false));
    let (z, t, ty, d) = (zones.clone(), tried.clone(), types.clone(), dead.clone());
    let l3 = Layer3::with_transport_factory(
        list,
        anchors(&zones),
        opts,
        Box::new(move |pair: &Pair| -> Box<dyn Upstream> {
            t.lock().unwrap().push(pair.clone());
            if d.load(Ordering::SeqCst) {
                Box::new(Dead)
            } else {
                Box::new(Fake { zones: z.clone(), types: ty.clone() })
            }
        }),
    )
    .unwrap();
    Rig { l3, tried, types, dead }
}

#[test]
fn opts_default_has_no_pool_and_no_shared_cache() {
    let o = Layer3Opts::default();
    assert!(o.pool.is_none());
    assert!(o.key_cache.is_none());
    assert_eq!(o.max_pairs, 3);
}

#[test]
fn empty_pool_falls_back_to_random_choice() {
    let pool = Arc::new(PairPool::new(40, 8));
    let r = rig(grid(4), Layer3Opts { pool: Some(pool.clone()), ..Layer3Opts::default() });
    let a = r.l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(a.validated.proof, Proof::Secure);
    assert_eq!(r.tried.lock().unwrap().len(), 1);

    // All dead: still three distinct random pairs, as without a pool.
    r.dead.store(true, Ordering::SeqCst);
    r.tried.lock().unwrap().clear();
    assert!(matches!(r.l3.resolve("www.secure.blindfold.test"), Err(L3Error::AllPairsFailed)));
    let tried = r.tried.lock().unwrap();
    assert_eq!(tried.len(), 3);
    assert_eq!(tried.iter().map(key).collect::<HashSet<_>>().len(), 3);
    assert_eq!(pool.len(), 0);
}

#[test]
fn pool_pairs_come_first_then_random_pairs_without_duplicates() {
    let list = grid(4);
    let pairs = list.pairs();
    // Two healthy pairs: rel0-res0 and rel1-res1.
    let healthy = |p: &Pair| (p.relay.name == "rel0" && p.resolver.name == "res0") || (p.relay.name == "rel1" && p.resolver.name == "res1");
    let pool = Arc::new(PairPool::new(40, 8));
    let mut probe = FakeProbe::new(move |p: &Pair| if healthy(p) { Ok(Duration::from_millis(15)) } else { Err(TransportError::Timeout) });
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(4));
    assert_eq!(pool.len(), 2);
    let in_pool = contents(&pool);

    let r = rig(list, Layer3Opts { pool: Some(pool.clone()), ..Layer3Opts::default() });
    // A working lookup uses a pool pair.
    for _ in 0..20 {
        r.tried.lock().unwrap().clear();
        r.l3.resolve("www.secure.blindfold.test").unwrap();
        let tried = r.tried.lock().unwrap();
        assert_eq!(tried.len(), 1);
        assert!(in_pool.contains(&key(&tried[0])));
    }

    // Dead transports: both pool pairs first, then one random pair, all distinct.
    r.dead.store(true, Ordering::SeqCst);
    r.tried.lock().unwrap().clear();
    assert!(matches!(r.l3.resolve("www.secure.blindfold.test"), Err(L3Error::AllPairsFailed)));
    {
        let tried = r.tried.lock().unwrap();
        assert_eq!(tried.len(), 3);
        let first_two: HashSet<_> = tried[..2].iter().map(key).collect();
        assert_eq!(first_two, in_pool);
        assert!(!in_pool.contains(&key(&tried[2])));
    }
    assert_eq!(pool.len(), 2, "one failure each");
    assert!(r.l3.resolve("www.secure.blindfold.test").is_err());
    assert_eq!(pool.len(), 0, "two failures in a row evict both");
}

/// A one-pair pool over `grid(2)`, and the rig using it.
fn one_pair_rig(opts: Layer3Opts) -> (Rig, Arc<PairPool>, Pair) {
    let list = grid(2);
    let pairs = list.pairs();
    let pool = Arc::new(PairPool::new(40, 1));
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(15)));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(4));
    assert_eq!(pool.len(), 1);
    let pair = pool.choose(1, &mut StdRng::seed_from_u64(1)).remove(0);
    let r = rig(list, Layer3Opts { pool: Some(pool.clone()), ..opts });
    (r, pool, pair)
}

#[test]
fn bogus_leaves_the_count_unchanged() {
    let (r, pool, pair) = one_pair_rig(Layer3Opts::default());
    for _ in 0..3 {
        let e = r.l3.resolve("www.bogus.blindfold.test").unwrap_err();
        assert_eq!(e, L3Error::Dnssec(DnssecError::Bogus));
        let e = r.l3.resolve_rrset("www.bogus.blindfold.test", 16).unwrap_err();
        assert_eq!(e, L3Error::Dnssec(DnssecError::Bogus));
    }
    assert_eq!(pool.failures(&pair), Some(0), "Bogus does not count against the pair");

    // One timeout, then Bogus: the count stays at one, Bogus does not reset it.
    r.dead.store(true, Ordering::SeqCst);
    let _ = r.l3.resolve("www.secure.blindfold.test");
    assert_eq!(pool.failures(&pair), Some(1));
    r.dead.store(false, Ordering::SeqCst);
    assert!(r.l3.resolve("www.bogus.blindfold.test").is_err());
    // Indeterminate (no chain to the anchor) is neutral too.
    assert!(r.l3.resolve("www.unknown.invalid").is_err());
    assert_eq!(pool.failures(&pair), Some(1));
}

#[test]
fn alternating_bogus_and_timeout_evicts_after_two_timeouts() {
    let (r, pool, pair) = one_pair_rig(Layer3Opts::default());
    r.dead.store(true, Ordering::SeqCst);
    let _ = r.l3.resolve("www.secure.blindfold.test");
    r.dead.store(false, Ordering::SeqCst);
    assert!(r.l3.resolve("www.bogus.blindfold.test").is_err());
    assert_eq!(pool.failures(&pair), Some(1));
    r.dead.store(true, Ordering::SeqCst);
    let _ = r.l3.resolve("www.secure.blindfold.test");
    assert_eq!(pool.len(), 0, "two timeouts with Bogus between them evict");
}

#[test]
fn a_success_resets_the_count() {
    let (r, pool, pair) = one_pair_rig(Layer3Opts::default());
    r.dead.store(true, Ordering::SeqCst);
    let _ = r.l3.resolve("www.secure.blindfold.test");
    r.dead.store(false, Ordering::SeqCst);
    r.l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(pool.failures(&pair), Some(0));
    r.dead.store(true, Ordering::SeqCst);
    let _ = r.l3.resolve("www.secure.blindfold.test");
    assert_eq!(pool.failures(&pair), Some(1));
}

/// The question of a DNS message as (name in presentation form, type).
fn asked(q: &[u8]) -> (String, RecordType) {
    let m = Message::from_vec(q).unwrap();
    (m.queries[0].name.to_ascii(), m.queries[0].query_type)
}

/// Turns `q` into a SERVFAIL response (question echoed, QR set).
fn servfail(q: &[u8]) -> Vec<u8> {
    let mut r = q.to_vec();
    r[2] |= 0x80;
    r[3] = (r[3] & 0xf0) | 2;
    r
}

/// Answers every query with SERVFAIL and logs what was asked.
struct ServFail(Arc<Mutex<Vec<(String, RecordType)>>>);
impl Upstream for ServFail {
    fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.0.lock().unwrap().push(asked(q));
        Ok(servfail(q))
    }
}

/// A one-pair pool over `grid(2)` and a Layer3 with `anchors` whose
/// transports come from `make`.
fn pool_rig(
    anchors: TrustAnchors,
    make: impl Fn() -> Box<dyn Upstream> + Send + Sync + 'static,
) -> (Layer3, Arc<PairPool>, Pair, Arc<AtomicUsize>) {
    let list = grid(2);
    let pool = Arc::new(PairPool::new(40, 1));
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(15)));
    pool.refresh(&list.pairs(), &mut probe, &mut StdRng::seed_from_u64(4));
    let pair = pool.choose(1, &mut StdRng::seed_from_u64(1)).remove(0);
    let tried = Arc::new(AtomicUsize::new(0));
    let t = tried.clone();
    let l3 = Layer3::with_transport_factory(
        list,
        anchors,
        Layer3Opts { pool: Some(pool.clone()), ..Layer3Opts::default() },
        Box::new(move |_p: &Pair| -> Box<dyn Upstream> {
            t.fetch_add(1, Ordering::SeqCst);
            make()
        }),
    )
    .unwrap();
    (l3, pool, pair, tried)
}

#[test]
fn servfail_resolver_is_evicted_after_two_lookups() {
    // A resolver that fails everything, under the real root anchor: the first
    // query of every lookup is the client's own DNSKEY query for the root.
    let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let l = log.clone();
    let (l3, pool, pair, tried) = pool_rig(TrustAnchors::root(), move || Box::new(ServFail(l.clone())));
    let e = l3.resolve("www.secure.blindfold.test").unwrap_err();
    assert_eq!(e, L3Error::Dnssec(DnssecError::UpstreamRcode { chain_top: true }));
    assert_eq!(log.lock().unwrap().as_slice(), &[(".".to_string(), RecordType::DNSKEY)]);
    assert_eq!(tried.load(Ordering::SeqCst), 1, "not retried on another pair");
    assert_eq!(pool.failures(&pair), Some(1));
    let e = l3.resolve_rrset("secure.blindfold.test", 15).unwrap_err();
    assert_eq!(e, L3Error::Dnssec(DnssecError::UpstreamRcode { chain_top: true }));
    assert_eq!(pool.len(), 0, "two SERVFAILs on the root DNSKEY evict the pair");
    assert!(!format!("{e} {e:?}").contains("secure"));
}

/// Answers from the test zones, except SERVFAIL for A and AAAA of `www.insecure.blindfold.test.`.
struct ServFailBelowTop(Arc<TestZones>);
impl Upstream for ServFailBelowTop {
    fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
        let (name, t) = asked(q);
        if name == "www.insecure.blindfold.test." && matches!(t, RecordType::A | RecordType::AAAA) {
            Ok(servfail(q))
        } else {
            Ok(self.0.answer(q))
        }
    }
}

#[test]
fn servfail_for_a_name_below_the_top_is_neutral() {
    // The user's name decides this query, so its error code says nothing
    // certain about the pair: someone could make the user look up names
    // whose servers are broken.
    let zones = Arc::new(test_zones());
    let z = zones.clone();
    let dead = Arc::new(AtomicBool::new(false));
    let d = dead.clone();
    let (l3, pool, pair, _) = pool_rig(anchors(&zones), move || -> Box<dyn Upstream> {
        if d.load(Ordering::SeqCst) {
            Box::new(Dead)
        } else {
            Box::new(ServFailBelowTop(z.clone()))
        }
    });
    for _ in 0..3 {
        let e = l3.resolve("www.insecure.blindfold.test").unwrap_err();
        assert_eq!(e, L3Error::Dnssec(DnssecError::UpstreamRcode { chain_top: false }));
        let e = l3.resolve_rrset("www.insecure.blindfold.test", 1).unwrap_err();
        assert_eq!(e, L3Error::Dnssec(DnssecError::UpstreamRcode { chain_top: false }));
    }
    assert_eq!(pool.failures(&pair), Some(0));

    // From one failure: still one, neither counted nor reset.
    dead.store(true, Ordering::SeqCst);
    let _ = l3.resolve("www.secure.blindfold.test");
    assert_eq!(pool.failures(&pair), Some(1));
    dead.store(false, Ordering::SeqCst);
    assert!(l3.resolve("www.insecure.blindfold.test").is_err());
    assert_eq!(pool.failures(&pair), Some(1));
    // The other names still work through the pair.
    l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(pool.failures(&pair), Some(0));
}

/// Answers correctly, `delay` per query.
struct Slow {
    zones: Arc<TestZones>,
    delay: Duration,
}
impl Upstream for Slow {
    fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
        std::thread::sleep(self.delay);
        Ok(self.zones.answer(q))
    }
}

/// Fails after `delay`.
struct SlowDead(Duration);
impl Upstream for SlowDead {
    fn exchange(&mut self, _q: &[u8]) -> Result<Vec<u8>, TransportError> {
        std::thread::sleep(self.0);
        Err(TransportError::Timeout)
    }
}

/// A pool holding all three pairs of `grid(3)` that the per-operator cap
/// lets in (one per relay and resolver operator), and a Layer3 whose
/// attempts get transports from `make(attempt)`.
fn timed_rig(
    opts: Layer3Opts,
    make: impl Fn(usize, Arc<TestZones>) -> Box<dyn Upstream> + Send + Sync + 'static,
) -> (Layer3, Arc<PairPool>, Arc<Mutex<Vec<Pair>>>) {
    let list = grid(3);
    let pool = Arc::new(PairPool::new(40, 3));
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(15)));
    pool.refresh(&list.pairs(), &mut probe, &mut StdRng::seed_from_u64(4));
    assert_eq!(pool.len(), 3);
    let zones = Arc::new(test_zones());
    let tried: Arc<Mutex<Vec<Pair>>> = Arc::default();
    let (z, t) = (zones.clone(), tried.clone());
    let l3 = Layer3::with_transport_factory(
        list,
        anchors(&zones),
        Layer3Opts { pool: Some(pool.clone()), ..opts },
        Box::new(move |p: &Pair| -> Box<dyn Upstream> {
            let mut t = t.lock().unwrap();
            t.push(p.clone());
            make(t.len() - 1, z.clone())
        }),
    )
    .unwrap();
    (l3, pool, tried)
}

#[test]
fn a_pair_that_uses_up_the_budget_itself_counts_as_failed() {
    // Scaled down from 2 s per exchange and 10 s per lookup: every query
    // takes 0.7 s, so the first pair alone runs past the 2 s budget.
    let opts = Layer3Opts { timeout: Duration::from_millis(1000), total_timeout: Duration::from_millis(2000), ..Layer3Opts::default() };
    let (l3, pool, tried) = timed_rig(opts, |_, zones| Box::new(Slow { zones, delay: Duration::from_millis(700) }));
    assert!(matches!(l3.resolve("www.secure.blindfold.test"), Err(L3Error::AllPairsFailed)));
    let tried = tried.lock().unwrap();
    assert_eq!(tried.len(), 1, "the budget was gone after the first pair");
    assert_eq!(pool.failures(&tried[0]), Some(1));
}

#[test]
fn a_late_attempt_cut_off_by_the_budget_does_not_count() {
    // Two pairs fail after 0.7 s each; the third starts with about 0.6 s of
    // the 2 s budget left, less than one exchange timeout (1 s), and is cut off.
    let opts = Layer3Opts { timeout: Duration::from_millis(1000), total_timeout: Duration::from_millis(2000), ..Layer3Opts::default() };
    let (l3, pool, tried) = timed_rig(opts, |attempt, zones| -> Box<dyn Upstream> {
        if attempt < 2 {
            Box::new(SlowDead(Duration::from_millis(700)))
        } else {
            Box::new(Slow { zones, delay: Duration::from_millis(700) })
        }
    });
    assert!(matches!(l3.resolve("www.secure.blindfold.test"), Err(L3Error::AllPairsFailed)));
    let tried = tried.lock().unwrap();
    assert_eq!(tried.len(), 3);
    assert_eq!(pool.failures(&tried[0]), Some(1));
    assert_eq!(pool.failures(&tried[1]), Some(1));
    assert_eq!(pool.failures(&tried[2]), Some(0), "the late third attempt is not the pair's fault");
}

#[test]
fn pool_pairs_the_list_does_not_allow_are_never_used() {
    let relays = vec![("rel0".to_string(), "good".to_string()), ("rel1".to_string(), "evil".to_string())];
    let resolvers = vec![("res0".to_string(), "r0".to_string()), ("res1".to_string(), "r1".to_string())];
    // The pool was measured with the old list, where "evil" was allowed, and
    // its pairs are the fastest.
    let old = list(&relays, &resolvers).pairs();
    let pool = Arc::new(PairPool::new(40, 8));
    let mut probe =
        FakeProbe::new(|p: &Pair| Ok(Duration::from_millis(if p.relay.operator == "evil" { 5 } else { 50 })));
    pool.refresh(&old, &mut probe, &mut StdRng::seed_from_u64(2));
    assert!(contents(&pool).iter().any(|k| k.0 == "rel1"));

    // The new list denies "evil".
    let new = list_denying(&relays, &resolvers, "evil");
    let r = rig(new, Layer3Opts { pool: Some(pool.clone()), ..Layer3Opts::default() });
    for dead in [false, true] {
        r.dead.store(dead, Ordering::SeqCst);
        for _ in 0..30 {
            let _ = r.l3.resolve("www.secure.blindfold.test");
        }
    }
    let tried = r.tried.lock().unwrap();
    assert!(!tried.is_empty());
    assert!(tried.iter().all(|p| p.relay.operator != "evil"), "a denied pair from the pool was used");

    // A pair whose servers are in the list but under another operator name is not the list's pair either.
    let mut renamed = old.iter().find(|p| p.relay.name == "rel0").unwrap().clone();
    renamed.resolver.operator = "someone-else".into();
    let pool2 = Arc::new(PairPool::new(40, 8));
    pool2.refresh(&[renamed], &mut FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(1))), &mut StdRng::seed_from_u64(2));
    let r = rig(list_denying(&relays, &resolvers, "evil"), Layer3Opts { pool: Some(pool2), ..Layer3Opts::default() });
    for _ in 0..30 {
        r.l3.resolve("www.secure.blindfold.test").unwrap();
    }
    assert!(r.tried.lock().unwrap().iter().all(|p| p.resolver.operator != "someone-else"));
}

#[test]
fn refresh_pool_measures_only_the_lists_own_pairs() {
    let relays = vec![("rel0".to_string(), "good".to_string()), ("rel1".to_string(), "evil".to_string())];
    let resolvers = vec![("res0".to_string(), "r0".to_string()), ("res1".to_string(), "r1".to_string())];
    let pool = Arc::new(PairPool::new(40, 8));
    let r = rig(list_denying(&relays, &resolvers, "evil"), Layer3Opts { pool: Some(pool.clone()), ..Layer3Opts::default() });
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(10)));
    r.l3.refresh_pool(&mut probe, &mut StdRng::seed_from_u64(3));
    assert_eq!(probe.seen.len(), 2, "rel0 with res0 and res1");
    assert!(probe.seen.iter().all(|(p, t)| p.relay.operator == "good" && *t == PROBE_TIMEOUT));
    assert_eq!(pool.len(), 2);

    // Without a pool nothing is measured.
    let r = rig(grid(2), Layer3Opts::default());
    let mut probe = FakeProbe::new(|_p: &Pair| Ok(Duration::from_millis(10)));
    r.l3.refresh_pool(&mut probe, &mut StdRng::seed_from_u64(3));
    assert!(probe.seen.is_empty());
}

#[test]
fn pool_caps_pairs_per_operator() {
    // Ten relay operators; resolvers: five of operator F (fastest of all)
    // and five of five other operators.
    let relays: Vec<_> = (0..10).map(|i| (format!("rel{i}"), format!("lo{i}"))).collect();
    let mut resolvers = named("fres", "F", 5);
    resolvers.extend((0..5).map(|i| (format!("res{i}"), format!("ro{i}"))));
    let pairs = list(&relays, &resolvers).pairs();
    for seed in 0..10 {
        let pool = PairPool::new(40, 8);
        let mut probe = FakeProbe::new(|p: &Pair| {
            let base = if p.resolver.operator == "F" { 10 } else { 50 };
            Ok(Duration::from_millis(base + p.relay.name[3..].parse::<u64>().unwrap()))
        });
        pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(seed));
        assert!(probe.seen.iter().filter(|(p, _)| p.resolver.operator == "F").count() > 2, "seed {seed}");
        let held = pool.choose(100, &mut StdRng::seed_from_u64(1));
        assert_eq!(held.len(), 8, "seed {seed}");
        let mut per_relay: HashMap<String, usize> = HashMap::new();
        let mut per_resolver: HashMap<String, usize> = HashMap::new();
        for p in &held {
            *per_relay.entry(p.relay.operator.clone()).or_default() += 1;
            *per_resolver.entry(p.resolver.operator.clone()).or_default() += 1;
        }
        assert!(per_resolver.get("F").copied().unwrap_or(0) <= 2, "seed {seed}: {per_resolver:?}");
        assert!(per_resolver.values().all(|&c| c <= 2) && per_relay.values().all(|&c| c <= 2), "seed {seed}");
    }

    // When only one resolver operator answers, the cap gives way so the pool still fills.
    let relays: Vec<_> = (0..4).map(|i| (format!("rel{i}"), format!("lo{i}"))).collect();
    let pairs = list(&relays, &named("fres", "F", 5)).pairs();
    let pool = PairPool::new(40, 8);
    let mut probe = FakeProbe::new(|p: &Pair| Ok(Duration::from_millis(10 + p.relay.name[3..].parse::<u64>().unwrap())));
    pool.refresh(&pairs, &mut probe, &mut StdRng::seed_from_u64(1));
    assert_eq!(pool.len(), 8);
}

#[test]
fn shared_key_cache_is_used_by_resolve_and_resolve_rrset() {
    let cache = Arc::new(KeyCache::new(64));
    let r = rig(grid(2), Layer3Opts { key_cache: Some(cache.clone()), ..Layer3Opts::default() });
    let keys = |types: &[RecordType]| types.iter().filter(|t| matches!(t, RecordType::DNSKEY | RecordType::DS)).count();

    r.l3.resolve("www.secure.blindfold.test").unwrap();
    assert!(keys(&r.types.lock().unwrap()) > 0);
    assert!(!cache.is_empty(), "the lookup filled the shared cache");

    r.types.lock().unwrap().clear();
    r.l3.resolve("www.secure.blindfold.test").unwrap();
    assert_eq!(keys(&r.types.lock().unwrap()), 0, "keys come from the shared cache");

    r.types.lock().unwrap().clear();
    let (v, _, _) = r.l3.resolve_rrset("secure.blindfold.test", 15).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(keys(&r.types.lock().unwrap()), 0, "resolve_rrset uses the same cache");

    // Without a shared cache every lookup fetches the keys again.
    let r = rig(grid(2), Layer3Opts::default());
    r.l3.resolve("www.secure.blindfold.test").unwrap();
    r.types.lock().unwrap().clear();
    r.l3.resolve("www.secure.blindfold.test").unwrap();
    assert!(keys(&r.types.lock().unwrap()) > 0);
}

// ---- The real probe against fake relays on loopback ----

fn dnscrypt_pair(relay: SocketAddr) -> Pair {
    let stamp = |kind, addr, hostname: &str, pk| Stamp {
        kind,
        addr: Some(addr),
        hostname: hostname.into(),
        path: String::new(),
        provider_pk: pk,
        props: 7,
    };
    Pair {
        relay: Server { name: "r".into(), operator: "ro".into(), stamp: stamp(StampKind::DnsCryptRelay, relay, "", None), odoh_config: None },
        resolver: Server {
            name: "s".into(),
            operator: "so".into(),
            stamp: stamp(StampKind::DnsCryptResolver, "127.0.0.9:5443".parse().unwrap(), "2.dnscrypt-cert.probe.test", Some([7u8; 32])),
            odoh_config: None,
        },
        protocol: Protocol::DnsCrypt,
    }
}

fn odoh_pair(relay: SocketAddr, config: Vec<u8>) -> Pair {
    let stamp = |kind, addr, hostname: String, path: &str| Stamp { kind, addr, hostname, path: path.into(), provider_pk: None, props: 7 };
    Pair {
        relay: Server {
            name: "r".into(),
            operator: "ro".into(),
            stamp: stamp(StampKind::OdohRelay, Some(relay), relay.to_string(), "/proxy"),
            odoh_config: None,
        },
        resolver: Server {
            name: "s".into(),
            operator: "so".into(),
            stamp: stamp(StampKind::OdohTarget, None, "target.probe.test".into(), "/dns-query"),
            odoh_config: Some(config),
        },
        protocol: Protocol::Odoh,
    }
}

/// The question of a plain DNS query: (name in wire format, type, class).
fn question(q: &[u8]) -> (Vec<u8>, u16, u16) {
    let mut i = 12;
    while q[i] != 0 {
        i += 1 + q[i] as usize;
    }
    let name = q[12..=i].to_vec();
    let t = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let c = u16::from_be_bytes([q[i + 3], q[i + 4]]);
    (name, t, c)
}

fn wire(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in name.split('.').filter(|l| !l.is_empty()) {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

/// Reads one HTTP request: (request line, body).
fn read_http(c: &mut std::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = c.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let line = head.lines().next()?.to_string();
    let len: usize = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
        .unwrap_or(0);
    let mut body = buf[end..].to_vec();
    while body.len() < len {
        let n = c.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some((line, body))
}

#[test]
fn probes_carry_no_user_name() {
    let timeout = Duration::from_millis(300);
    let mut probe = NetProbe { odoh: OdohOpts { allow_plain_http_to_loopback: true } };

    // DNSCrypt: the fake relay sees one plain datagram, the certificate query.
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let pair = dnscrypt_pair(relay.local_addr().unwrap());
    let r = probe.probe(&pair, timeout);
    assert!(matches!(r, Err(TransportError::Timeout)), "{r:?}");
    let mut buf = [0u8; 4096];
    let (n, _) = relay.recv_from(&mut buf).expect("the certificate query reached the relay");
    assert_eq!(&buf[..10], &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0], "relay header");
    let dns = &buf[28..n];
    assert_eq!(question(dns), (wire("2.dnscrypt-cert.probe.test"), 16, 1));
    assert!(relay.recv_from(&mut buf).is_err(), "nothing but the certificate query was sent");

    // ODoH: a fake relay that holds the target key decrypts what the probe posts.
    use odoh_rs::*;
    let kp = ObliviousDoHKeyPair::from_parameters(0x0020, 0x0001, 0x0001, &[9u8; 32]);
    let configs = ObliviousDoHConfigs::from(vec![ObliviousDoHConfig::from(kp.public().clone())]);
    let config = compose(&configs).unwrap().to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let seen: Seen = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let (s, st, rq) = (seen.clone(), stop.clone(), requests.clone());
    let server = std::thread::spawn(move || {
        while !st.load(Ordering::SeqCst) {
            let Ok((mut c, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            rq.fetch_add(1, Ordering::SeqCst);
            c.set_nonblocking(false).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            if let Some((line, body)) = read_http(&mut c) {
                let plain = parse::<ObliviousDoHMessage, _>(&mut bytes::Bytes::from(body))
                    .ok()
                    .and_then(|m| decrypt_query(&m, &kp).ok())
                    .map(|(pt, _)| pt.into_msg().to_vec())
                    .unwrap_or_default();
                s.lock().unwrap().push((line, plain));
            }
            let _ = c.write_all(b"HTTP/1.1 502 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let r = probe.probe(&odoh_pair(addr, config), timeout);
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    assert!(r.is_err(), "the fake relay answers 502: {r:?}");
    let seen = seen.lock().unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 1, "one request");
    assert_eq!(seen.len(), 1);
    assert!(seen[0].0.starts_with("POST /proxy?targethost=target.probe.test&"), "{}", seen[0].0);
    let msg = Message::from_vec(&seen[0].1).expect("the query decrypts");
    assert_eq!(question(&seen[0].1), (vec![0], 2, 1), "the query is . NS");
    assert_eq!(msg.queries.len(), 1);
    assert!(msg.answers.is_empty() && msg.authorities.is_empty());
    assert!(msg.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok), "DO is set");
}
