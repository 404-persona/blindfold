//! Validated lookups of any record type, against the signed in-process test
//! zones. Every upstream calls `TestZones::answer` directly; no sockets are
//! opened.

use blindfold_l3::*;
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use std::time::{SystemTime, UNIX_EPOCH};

const MX: u16 = 15;
const TXT: u16 = 16;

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
struct Direct<'a> {
    zones: &'a TestZones,
    seen: Vec<(String, RecordType)>,
}

impl<'a> Direct<'a> {
    fn new(zones: &'a TestZones) -> Self {
        Direct {
            zones,
            seen: Vec::new(),
        }
    }
}

impl Upstream for Direct<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let msg = Message::from_vec(query).expect("validator sends valid DNS");
        let q = &msg.queries[0];
        self.seen
            .push((q.name.to_ascii().to_lowercase(), q.query_type));
        Ok(self.zones.answer(query))
    }
}

/// Like `Direct`, but removes every NSEC and NSEC3 record (and their
/// RRSIGs) from the authority section: negative answers lose their proof.
struct StripDenial<'a>(&'a TestZones);

impl Upstream for StripDenial<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut msg = Message::from_vec(&self.0.answer(query)).unwrap();
        msg.authorities.retain(|r| {
            let t = match &r.data {
                RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(s)) => {
                    s.input().type_covered
                }
                _ => r.record_type(),
            };
            !matches!(t, RecordType::NSEC | RecordType::NSEC3)
        });
        Ok(msg.to_vec().unwrap())
    }
}

fn lookup(
    zones: &TestZones,
    anchors: &TrustAnchors,
    name: &str,
    qtype: u16,
) -> Result<ValidatedRrset, DnssecError> {
    let mut up = Direct::new(zones);
    resolve_rrset_validated(&mut up, name, qtype, anchors, now(), &KeyCache::new(0))
}

/// Each returned record decoded on its own (so it holds no compression
/// pointer into a message it is not part of).
fn decode(v: &ValidatedRrset) -> Vec<Record> {
    v.records
        .iter()
        .map(|b| Record::from_bytes(b).expect("a whole record in wire format"))
        .collect()
}

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn txt_of(r: &Record) -> String {
    match &r.data {
        RData::TXT(t) => t
            .txt_data
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
        other => panic!("not TXT: {other:?}"),
    }
}

#[test]
fn mx_in_signed_zone_is_secure() {
    let (zones, anchors) = setup();
    let v = lookup(&zones, &anchors, "secure.blindfold.test", MX).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert!(!v.nxdomain);
    assert!(v.ttl > 0 && v.ttl <= 3600, "{}", v.ttl);
    let recs = decode(&v);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].name, n("secure.blindfold.test."));
    assert_eq!(
        recs[0].ttl, v.ttl,
        "no record claims more than the validated TTL"
    );
    match &recs[0].data {
        RData::MX(mx) => {
            assert_eq!(mx.preference, 10);
            assert_eq!(mx.exchange, n("mail.secure.blindfold.test."));
        }
        other => panic!("not MX: {other:?}"),
    }

    let t = lookup(&zones, &anchors, "secure.blindfold.test", TXT).unwrap();
    assert_eq!(t.proof, Proof::Secure);
    let recs = decode(&t);
    assert_eq!(recs.len(), 1);
    assert_eq!(txt_of(&recs[0]), "v=blindfold secure");
}

#[test]
fn txt_in_unsigned_zone_is_insecure() {
    let (zones, anchors) = setup();
    let v = lookup(&zones, &anchors, "www.insecure.blindfold.test", TXT).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert!(!v.nxdomain);
    let recs = decode(&v);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].name, n("www.insecure.blindfold.test."));
    assert_eq!(txt_of(&recs[0]), "v=blindfold insecure");
}

#[test]
fn forged_txt_is_bogus() {
    let (zones, anchors) = setup();
    assert_eq!(
        lookup(&zones, &anchors, "www.bogus.blindfold.test", TXT).unwrap_err(),
        DnssecError::Bogus
    );
}

#[test]
fn cname_chain_is_included_first() {
    let (zones, anchors) = setup();
    // Signed CNAME into the unsigned zone, which has the TXT record.
    let v = lookup(&zones, &anchors, "alias.secure.blindfold.test", TXT).unwrap();
    assert_eq!(
        v.proof,
        Proof::Insecure,
        "the target is in an unsigned zone"
    );
    let recs = decode(&v);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(recs[0].name, n("alias.secure.blindfold.test."));
    match &recs[0].data {
        RData::CNAME(c) => assert_eq!(c.0, n("www.insecure.blindfold.test.")),
        other => panic!("first is not the CNAME: {other:?}"),
    }
    assert_eq!(recs[1].name, n("www.insecure.blindfold.test."));
    assert_eq!(txt_of(&recs[1]), "v=blindfold insecure");

    // No name compression: the CNAME target is written out in full, even
    // though it shares "blindfold.test" with the owner.
    let target = b"\x03www\x08insecure\x09blindfold\x04test\x00";
    assert!(
        v.records[0].windows(target.len()).any(|w| w == target),
        "uncompressed CNAME target"
    );

    // Inside the unsigned zone the chain is taken from the one response.
    let v = lookup(&zones, &anchors, "alias.insecure.blindfold.test", TXT).unwrap();
    let recs = decode(&v);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].record_type(), RecordType::CNAME);
    assert_eq!(recs[0].name, n("alias.insecure.blindfold.test."));
    assert_eq!(recs[1].record_type(), RecordType::TXT);
}

#[test]
fn nodata_for_missing_type_is_proved() {
    let (zones, anchors) = setup();
    // NSEC: www exists with A and AAAA, but has no MX.
    let v = lookup(&zones, &anchors, "www.secure.blindfold.test", MX).unwrap();
    assert!(v.records.is_empty());
    assert!(!v.nxdomain, "NODATA, not NXDOMAIN");
    assert_eq!(v.proof, Proof::Secure);
    assert!(v.ttl > 0);

    // NSEC3: the same for TXT.
    let v = lookup(&zones, &anchors, "www.nsec3.blindfold.test", TXT).unwrap();
    assert!(v.records.is_empty());
    assert!(!v.nxdomain);
    assert_eq!(v.proof, Proof::Secure);

    // Without the proof there is no answer.
    let mut up = StripDenial(&zones);
    let r = resolve_rrset_validated(
        &mut up,
        "www.secure.blindfold.test",
        MX,
        &anchors,
        now(),
        &KeyCache::new(0),
    );
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn nxdomain_is_proved() {
    let (zones, anchors) = setup();
    for name in ["nope.secure.blindfold.test", "nope.nsec3.blindfold.test"] {
        let v = lookup(&zones, &anchors, name, TXT).unwrap();
        assert!(v.records.is_empty(), "{name}");
        assert!(v.nxdomain, "{name}");
        assert_eq!(v.proof, Proof::Secure, "{name}");
    }
    let mut up = StripDenial(&zones);
    let r = resolve_rrset_validated(
        &mut up,
        "nope.secure.blindfold.test",
        TXT,
        &anchors,
        now(),
        &KeyCache::new(0),
    );
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn rrsig_records_are_not_returned() {
    let (zones, anchors) = setup();
    let cases = [
        ("secure.blindfold.test", MX),
        ("secure.blindfold.test", TXT),
        ("alias.secure.blindfold.test", TXT),
        ("www.secure.blindfold.test", MX),
        ("nope.secure.blindfold.test", TXT),
        ("www.nsec3.blindfold.test", TXT),
        ("big.blindfold.test", TXT),
        // Unsigned CNAME to a signed NODATA.
        ("tosecure.insecure.blindfold.test", MX),
    ];
    for (name, qtype) in cases {
        let v = lookup(&zones, &anchors, name, qtype).unwrap();
        for r in decode(&v) {
            assert!(
                !matches!(
                    r.record_type(),
                    RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                ),
                "{name} {qtype}: {:?}",
                r.record_type()
            );
            assert!(
                r.record_type() == RecordType::from(qtype) || r.record_type() == RecordType::CNAME,
                "{name} {qtype}: {:?}",
                r.record_type()
            );
        }
    }
}

#[test]
fn dnssec_and_meta_types_are_refused() {
    let (zones, anchors) = setup();
    // DS, DNSKEY, RRSIG, NSEC, NSEC3, ANY, AXFR, IXFR, OPT, type 0, the
    // meta range 128-255, PTR, SVCB and HTTPS.
    let mut types = vec![43u16, 48, 46, 47, 50, 255, 252, 251, 41, 0, 12, 64, 65];
    types.extend(128..=254);
    for qtype in types {
        let mut up = Direct::new(&zones);
        let r = resolve_rrset_validated(
            &mut up,
            "secure.blindfold.test",
            qtype,
            &anchors,
            now(),
            &KeyCache::new(0),
        );
        assert_eq!(r.unwrap_err(), DnssecError::Indeterminate, "type {qtype}");
        assert!(up.seen.is_empty(), "type {qtype} sent nothing");
    }
}

#[test]
fn address_types_work_too() {
    let (zones, anchors) = setup();
    let v = lookup(&zones, &anchors, "www.secure.blindfold.test", 1).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    let recs = decode(&v);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].record_type(), RecordType::A);
}

#[test]
fn ttl_is_bounded_by_cached_chain_lifetime() {
    // Every record in the test zones has TTL 3600, so the chain learned at
    // t0 lives until t0 + 3600. At t0 + 3500 a fresh answer (TTL 3600) may
    // only be kept for the 100 s the cached keys are still valid.
    let (zones, anchors) = setup();
    let t0 = now();
    let cache = KeyCache::new(64);

    let mut up = Direct::new(&zones);
    let first = resolve_rrset_validated(&mut up, "secure.blindfold.test", MX, &anchors, t0, &cache)
        .unwrap();
    assert!(first.ttl > 100, "fresh chain: {}", first.ttl);
    let mut up = Direct::new(&zones);
    resolve_validated_cached(&mut up, "www.secure.blindfold.test", &anchors, t0, &cache).unwrap();

    let later = t0 + 3500;
    let mut up = Direct::new(&zones);
    let v = resolve_rrset_validated(
        &mut up,
        "secure.blindfold.test",
        MX,
        &anchors,
        later,
        &cache,
    )
    .unwrap();
    assert!(
        !up.seen.iter().any(|(_, t)| *t == RecordType::DNSKEY),
        "the keys came from the cache: {:?}",
        up.seen
    );
    assert!(
        v.ttl <= 100,
        "ValidatedRrset.ttl {} outlives the chain",
        v.ttl
    );
    for r in decode(&v) {
        assert!(r.ttl <= 100);
    }

    let mut up = Direct::new(&zones);
    let a = resolve_validated_cached(
        &mut up,
        "www.secure.blindfold.test",
        &anchors,
        later,
        &cache,
    )
    .unwrap();
    assert!(a.ttl <= 100, "Validated.ttl {} outlives the chain", a.ttl);
}

#[test]
fn debug_output_holds_no_name() {
    let (zones, anchors) = setup();
    let v = lookup(&zones, &anchors, "alias.secure.blindfold.test", TXT).unwrap();
    let d = format!("{v:?}");
    assert!(
        !d.contains("alias") && !d.contains("insecure") && !d.contains("97, 108"),
        "{d}"
    );
}

#[test]
fn nxdomain_is_reported_with_insecure_proof_when_unsigned() {
    let (zones, anchors) = setup();
    // An unsigned zone, a name below the opt-out delegation, and a name in
    // the NSEC3 opt-out span ("gone" hashes into it): NXDOMAIN by the
    // resolver's response code, only Insecure.
    for name in [
        "nope.insecure.blindfold.test",
        "nope.optout.nsec3.blindfold.test",
        "gone.nsec3.blindfold.test",
    ] {
        let v = lookup(&zones, &anchors, name, TXT).unwrap();
        assert!(v.records.is_empty(), "{name}");
        assert!(v.nxdomain, "{name}");
        assert_eq!(v.proof, Proof::Insecure, "{name}");
    }

    // Unsigned CNAME to a signed, proven NXDOMAIN: the CNAME, then NXDOMAIN.
    let v = lookup(&zones, &anchors, "gone.insecure.blindfold.test", TXT).unwrap();
    assert!(v.nxdomain);
    assert_eq!(v.proof, Proof::Insecure, "the CNAME is unsigned");
    let recs = decode(&v);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].name, n("gone.insecure.blindfold.test."));
    match &recs[0].data {
        RData::CNAME(c) => assert_eq!(c.0, n("nope.secure.blindfold.test.")),
        other => panic!("not the CNAME: {other:?}"),
    }

    // NODATA stays NODATA: unsigned, and an unsigned CNAME to a signed NODATA.
    let v = lookup(&zones, &anchors, "www.insecure.blindfold.test", MX).unwrap();
    assert!(v.records.is_empty() && !v.nxdomain);
    assert_eq!(v.proof, Proof::Insecure);
    let v = lookup(&zones, &anchors, "tosecure.insecure.blindfold.test", MX).unwrap();
    assert!(!v.nxdomain);
    assert_eq!(decode(&v).iter().map(|r| r.record_type()).collect::<Vec<_>>(), vec![RecordType::CNAME]);
}

#[test]
fn cname_as_query_type_returns_the_cname_itself() {
    let (zones, anchors) = setup();
    for (name, proof, target) in [
        ("alias.secure.blindfold.test", Proof::Secure, "www.insecure.blindfold.test."),
        ("alias.insecure.blindfold.test", Proof::Insecure, "www.insecure.blindfold.test."),
    ] {
        let v = lookup(&zones, &anchors, name, 5).unwrap();
        assert_eq!(v.proof, proof, "{name}");
        assert!(!v.nxdomain);
        let recs = decode(&v);
        assert_eq!(recs.len(), 1, "{name}: only the CNAME, not followed");
        match &recs[0].data {
            RData::CNAME(c) => assert_eq!(c.0, n(target)),
            other => panic!("{name}: not a CNAME: {other:?}"),
        }
    }
}

/// Drops the SOA from every TXT answer under the unsigned zone.
struct NoSoa<'a>(&'a TestZones);

impl Upstream for NoSoa<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut m = Message::from_vec(&self.0.answer(query)).unwrap();
        let q = m.queries[0].clone();
        if n("insecure.blindfold.test.").zone_of(&q.name) && q.query_type == RecordType::TXT {
            m.authorities.retain(|r| r.record_type() != RecordType::SOA);
        }
        Ok(m.to_vec().unwrap())
    }
}

#[test]
fn unsigned_nodata_without_soa_lives_30_seconds() {
    let (zones, anchors) = setup();
    // The apex of the unsigned zone has no TXT.
    let v = resolve_rrset_validated(&mut NoSoa(&zones), "insecure.blindfold.test", TXT, &anchors, now(), &KeyCache::new(0))
        .unwrap();
    assert!(v.records.is_empty() && !v.nxdomain && v.proof == Proof::Insecure, "{v:?}");
    assert_eq!(v.ttl, NEG_TTL_WITHOUT_SOA);
    let n = resolve_rrset_validated(&mut NoSoa(&zones), "nope.insecure.blindfold.test", TXT, &anchors, now(), &KeyCache::new(0))
        .unwrap();
    assert!(n.nxdomain, "{n:?}");
    assert_eq!(n.ttl, 30);
    // With the SOA it stays min(SOA TTL, SOA minimum).
    let w = lookup(&zones, &anchors, "insecure.blindfold.test", TXT).unwrap();
    assert_eq!(w.ttl, 300, "{w:?}");
}
