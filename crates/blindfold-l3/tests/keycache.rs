//! The DNSSEC key cache shared between lookups, against the signed in-process
//! test zones. Every upstream calls `TestZones::answer` directly and counts
//! the queries; no sockets are opened.

use blindfold_l3::testzone::SIGNATURE_LIFETIME;
use blindfold_l3::*;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use std::time::{SystemTime, UNIX_EPOCH};

/// TTL of every record in the test zones.
const ZONE_TTL: u64 = 3600;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup() -> (TestZones, TrustAnchors) {
    let zones = test_zones();
    let anchors = TrustAnchors::from_ds_file(&zones.anchor_ds()).expect("anchor DS parses");
    (zones, anchors)
}

/// Passes every query to the test zones and records (name, type).
struct Counting<'a> {
    zones: &'a TestZones,
    seen: Vec<(String, RecordType)>,
}

impl<'a> Counting<'a> {
    fn new(zones: &'a TestZones) -> Self {
        Counting {
            zones,
            seen: Vec::new(),
        }
    }
}

impl Upstream for Counting<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = Message::from_vec(query).expect("validator sends valid DNS");
        let q = &msg.queries[0];
        self.seen
            .push((q.name.to_ascii().to_lowercase(), q.query_type));
        Ok(self.zones.answer(query))
    }
}

/// One lookup with the shared cache; returns the result and the queries.
fn cached(
    zones: &TestZones,
    anchors: &TrustAnchors,
    name: &str,
    t: u64,
    cache: &KeyCache,
) -> (Result<Validated, DnssecError>, Vec<(String, RecordType)>) {
    let mut up = Counting::new(zones);
    let r = resolve_validated_cached(&mut up, name, anchors, t, cache);
    (r, up.seen)
}

/// The same lookup without any cache.
fn uncached(
    zones: &TestZones,
    anchors: &TrustAnchors,
    name: &str,
    t: u64,
) -> Result<Validated, DnssecError> {
    let mut up = Counting::new(zones);
    resolve_validated(&mut up, name, anchors, t)
}

fn asked(seen: &[(String, RecordType)], name: &str, t: RecordType) -> bool {
    seen.iter().any(|(n, q)| n == name && *q == t)
}

fn only_address_queries(seen: &[(String, RecordType)], name: &str) -> bool {
    seen == [
        (name.to_string(), RecordType::A),
        (name.to_string(), RecordType::AAAA),
    ]
}

#[test]
fn second_lookup_in_same_zone_asks_only_for_the_name() {
    let (zones, anchors) = setup();
    let cache = KeyCache::new(100);
    let t = now();
    let name = "www.secure.blindfold.test.";

    let (first, seen1) = cached(&zones, &anchors, name, t, &cache);
    assert!(seen1.len() > 2, "{seen1:?}");
    let (second, seen2) = cached(&zones, &anchors, name, t + 10, &cache);
    assert!(only_address_queries(&seen2, name), "{seen2:?}");

    assert_eq!(first, uncached(&zones, &anchors, name, t));
    // The same answer, but the cached chain is 10 s older, so its TTL may be
    // up to 10 s shorter (it never outlives the chain that validated it).
    let (second, fresh) = (second.unwrap(), uncached(&zones, &anchors, name, t + 10).unwrap());
    assert_eq!(Validated { ttl: fresh.ttl, ..second.clone() }, fresh);
    assert_eq!(fresh.ttl - second.ttl, 10);
    assert_eq!(second.proof, Proof::Secure);

    // Another name in the same zone needs no DNSKEY query and no DS query
    // above its own label.
    let (other, seen3) = cached(&zones, &anchors, "nope.secure.blindfold.test.", t, &cache);
    assert_eq!(
        other,
        uncached(&zones, &anchors, "nope.secure.blindfold.test.", t)
    );
    assert!(
        !seen3.iter().any(|(_, q)| *q == RecordType::DNSKEY),
        "{seen3:?}"
    );
    assert!(
        !seen3
            .iter()
            .any(|(n, q)| n == "secure.blindfold.test." && *q == RecordType::DS),
        "{seen3:?}"
    );
}

#[test]
fn cached_keys_expire_with_rrsig_or_ttl() {
    let t0 = now();
    let (zones, anchors) = setup();
    let name = "www.secure.blindfold.test.";
    let asked_dnskey = |seen: &[(String, RecordType)]| {
        seen.iter()
            .any(|(n, q)| n == "secure.blindfold.test." && *q == RecordType::DNSKEY)
    };

    // TTL: still cached before it ends, asked again after.
    let cache = KeyCache::new(100);
    let (_, seen) = cached(&zones, &anchors, name, t0, &cache);
    assert!(asked_dnskey(&seen));
    let (_, seen) = cached(&zones, &anchors, name, t0 + ZONE_TTL / 2, &cache);
    assert!(!asked_dnskey(&seen), "{seen:?}");
    let (r, seen) = cached(&zones, &anchors, name, t0 + ZONE_TTL + 1, &cache);
    assert!(asked_dnskey(&seen), "{seen:?}");
    assert_eq!(r, uncached(&zones, &anchors, name, t0 + ZONE_TTL + 1));

    // Not used for a time before it was validated.
    let (r, seen) = cached(&zones, &anchors, name, t0 - 60, &cache);
    assert!(asked_dnskey(&seen), "{seen:?}");
    assert_eq!(r, uncached(&zones, &anchors, name, t0 - 60));

    // RRSIG expiration: filled 100 s before the signatures end, so the TTL
    // alone would keep the keys for another hour. The signatures end
    // between t + 100 and t + 100 + (seconds spent building the zones).
    let t = t0 + SIGNATURE_LIFETIME - 100;
    let cache = KeyCache::new(100);
    let (r, seen) = cached(&zones, &anchors, name, t, &cache);
    assert!(r.is_ok(), "{r:?}");
    assert!(asked_dnskey(&seen));
    let late = t + 1000;
    assert!(late < t + ZONE_TTL);
    let (r, seen) = cached(&zones, &anchors, name, late, &cache);
    // The anchor zone's keys are asked again (and now fail, as without a
    // cache), so the walk stops there.
    assert!(
        asked(&seen, "blindfold.test.", RecordType::DNSKEY),
        "{seen:?}"
    );
    assert_eq!(r, uncached(&zones, &anchors, name, late));
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn bogus_is_never_cached() {
    let (zones, anchors) = setup();
    let cache = KeyCache::new(100);
    let t = now();
    let name = "www.bogus.blindfold.test.";

    let (r1, seen1) = cached(&zones, &anchors, name, t, &cache);
    assert!(matches!(r1, Err(DnssecError::Bogus)), "{r1:?}");
    assert_eq!(cache.len(), 0);
    let (r2, seen2) = cached(&zones, &anchors, name, t, &cache);
    assert!(matches!(r2, Err(DnssecError::Bogus)), "{r2:?}");
    assert_eq!(seen1, seen2);
    assert_eq!(cache.len(), 0);

    // A warm cache for the zone (from a name that validates) does not
    // turn the tampered record into an answer.
    let (ok, _) = cached(&zones, &anchors, "nope.bogus.blindfold.test.", t, &cache);
    assert!(ok.is_ok(), "{ok:?}");
    assert!(!cache.is_empty());
    let (r3, seen3) = cached(&zones, &anchors, name, t, &cache);
    assert!(matches!(r3, Err(DnssecError::Bogus)), "{r3:?}");
    assert!(seen3.len() < seen1.len(), "{seen3:?}");
}

#[test]
fn insecure_delegation_proof_is_cached() {
    let (zones, anchors) = setup();
    let cache = KeyCache::new(100);
    let t = now();
    let name = "www.insecure.blindfold.test.";

    let (first, seen1) = cached(&zones, &anchors, name, t, &cache);
    assert!(seen1
        .iter()
        .any(|(n, q)| n == "insecure.blindfold.test." && *q == RecordType::DS));
    assert_eq!(first.as_ref().unwrap().proof, Proof::Insecure);

    let (second, seen2) = cached(&zones, &anchors, name, t, &cache);
    assert!(only_address_queries(&seen2, name), "{seen2:?}");
    assert_eq!(second, uncached(&zones, &anchors, name, t));
    assert_eq!(second.unwrap().proof, Proof::Insecure);

    // The same holds for the NSEC3 opt-out span.
    let name = "www.optout.nsec3.blindfold.test.";
    let (first, _) = cached(&zones, &anchors, name, t, &cache);
    assert_eq!(first.as_ref().unwrap().proof, Proof::Insecure);
    let (second, seen) = cached(&zones, &anchors, name, t, &cache);
    assert!(only_address_queries(&seen, name), "{seen:?}");
    assert_eq!(second, uncached(&zones, &anchors, name, t));
}

#[test]
fn cache_is_bounded() {
    let (zones, anchors) = setup();
    let cache = KeyCache::new(2);
    let t = now();
    for name in [
        "www.secure.blindfold.test.",
        "www.insecure.blindfold.test.",
        "www.nsec3.blindfold.test.",
        "www.secure.blindfold.test.",
    ] {
        let (r, _) = cached(&zones, &anchors, name, t, &cache);
        assert_eq!(r, uncached(&zones, &anchors, name, t), "{name}");
        assert!(cache.len() <= 2, "{}", cache.len());
    }
    assert!(!cache.is_empty());
    assert_eq!(KeyCache::new(0).len(), 0);
}

#[test]
fn cache_does_not_mix_anchors() {
    let (zones1, anchors1) = setup();
    let (zones2, anchors2) = setup();
    let cache = KeyCache::new(100);
    let t = now();
    let name = "www.secure.blindfold.test.";

    let (r, _) = cached(&zones1, &anchors1, name, t, &cache);
    assert!(r.is_ok(), "{r:?}");

    // Same zones, other anchor: the keys cached for the first anchor must
    // not be used, so the lookup fails exactly as it does without a cache.
    let (r, seen) = cached(&zones1, &anchors2, name, t, &cache);
    assert!(
        seen.iter()
            .any(|(n, q)| n == "blindfold.test." && *q == RecordType::DNSKEY),
        "{seen:?}"
    );
    assert_eq!(r, uncached(&zones1, &anchors2, name, t));
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");

    // The other anchor with its own zones builds its own chain.
    let (r, seen) = cached(&zones2, &anchors2, name, t, &cache);
    assert!(
        seen.iter()
            .any(|(n, q)| n == "blindfold.test." && *q == RecordType::DNSKEY),
        "{seen:?}"
    );
    assert_eq!(r, uncached(&zones2, &anchors2, name, t));
    assert!(r.is_ok());

    // And the first chain is still there for the first anchor.
    let (_, seen) = cached(&zones1, &anchors1, name, t, &cache);
    assert!(only_address_queries(&seen, name), "{seen:?}");
}

/// Names in every test zone: answers, NXDOMAIN, NODATA, CNAMEs across
/// zones, CNAME loops, the tampered record and the opt-out span.
const ALL_NAMES: [&str; 18] = [
    "www.blindfold.test.",
    "ns.blindfold.test.",
    "big.blindfold.test.",
    "nope.blindfold.test.",
    "www.secure.blindfold.test.",
    "nope.secure.blindfold.test.",
    "alias.secure.blindfold.test.",
    "self.secure.blindfold.test.",
    "www.insecure.blindfold.test.",
    "alias.insecure.blindfold.test.",
    "loop.insecure.blindfold.test.",
    "bad.insecure.blindfold.test.",
    "www.bogus.blindfold.test.",
    "nope.bogus.blindfold.test.",
    "www.nsec3.blindfold.test.",
    "nope.nsec3.blindfold.test.",
    "www.optout.nsec3.blindfold.test.",
    "nope.optout.nsec3.blindfold.test.",
];

#[test]
fn cached_and_uncached_lookups_give_the_same_answer_in_every_zone() {
    let (zones, anchors) = setup();
    let t = now();
    let expected: Vec<_> = ALL_NAMES
        .iter()
        .map(|n| uncached(&zones, &anchors, n, t))
        .collect();
    assert!(expected.iter().any(|r| r.is_ok()));
    assert!(expected.iter().any(|r| r.is_err()));

    for max in [100, 3, 1] {
        let cache = KeyCache::new(max);
        // Cold, warm, and warm in the other order.
        for pass in 0..3 {
            let order: Vec<usize> = if pass == 2 {
                (0..ALL_NAMES.len()).rev().collect()
            } else {
                (0..ALL_NAMES.len()).collect()
            };
            for i in order {
                let (r, _) = cached(&zones, &anchors, ALL_NAMES[i], t, &cache);
                assert_eq!(r, expected[i], "{} (max {max}, pass {pass})", ALL_NAMES[i]);
            }
        }
    }
}

#[test]
fn key_cache_is_send_and_sync_and_debug_has_no_names() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<KeyCache>();
    let (zones, anchors) = setup();
    let cache = KeyCache::new(10);
    let (r, _) = cached(
        &zones,
        &anchors,
        "www.secure.blindfold.test.",
        now(),
        &cache,
    );
    assert!(r.is_ok());
    let dbg = format!("{cache:?}");
    assert!(!dbg.contains("blindfold"), "{dbg}");
    assert!(!dbg.contains("secure"), "{dbg}");
}
