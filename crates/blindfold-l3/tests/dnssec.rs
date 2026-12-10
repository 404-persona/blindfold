//! DNSSEC validation over an arbitrary upstream, against the signed in-process
//! test zones. Every upstream here calls `TestZones::answer` directly; no
//! sockets are opened.

use blindfold_l3::*;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Passes every query straight to the test zones and records what was asked.
struct Direct<'a> {
    zones: &'a TestZones,
    seen: Vec<(String, RecordType, bool)>,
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
        let dnssec_ok = msg
            .edns
            .as_ref()
            .map(|e| e.flags().dnssec_ok)
            .unwrap_or(false);
        self.seen
            .push((q.name.to_ascii().to_lowercase(), q.query_type, dnssec_ok));
        Ok(self.zones.answer(query))
    }
}

/// Like `Direct`, but removes every RRSIG from the answers, as a resolver
/// without DNSSEC (or an attacker) would.
struct StripSignatures<'a>(&'a TestZones);

impl Upstream for StripSignatures<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut msg = Message::from_vec(&self.0.answer(query)).unwrap();
        msg.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        msg.authorities
            .retain(|r| r.record_type() != RecordType::RRSIG);
        msg.additionals
            .retain(|r| r.record_type() != RecordType::RRSIG);
        Ok(msg.to_vec().unwrap())
    }
}

/// Always fails at the transport level.
struct Dead;

impl Upstream for Dead {
    fn exchange(&mut self, _query: &[u8]) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Timeout)
    }
}

const WWW_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn www_aaaa() -> Ipv6Addr {
    "2001:db8::53".parse().unwrap()
}

#[test]
fn secure_name_validates() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
    assert!(!v.nx);
    assert!(v.ttl > 0);
}

#[test]
fn name_in_anchor_zone_validates() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "WWW.Blindfold.Test.", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
}

#[test]
fn insecure_delegation_is_insecure_not_error() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
    assert!(!v.nx);
}

#[test]
fn tampered_record_is_bogus() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let r = resolve_validated(&mut up, "www.bogus.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn untampered_name_in_bogus_zone_still_validates() {
    // Only the A record of www was changed; the zone keys themselves are fine.
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nope.bogus.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(v.nxdomain);
    assert_eq!(v.proof, Proof::Secure);
}

#[test]
fn stripped_signatures_are_indeterminate() {
    let (zones, anchors) = setup();
    for name in [
        "www.secure.blindfold.test",
        "www.blindfold.test",
        "nope.secure.blindfold.test",
    ] {
        let mut up = StripSignatures(&zones);
        let r = resolve_validated(&mut up, name, &anchors, now());
        assert!(
            matches!(r, Err(DnssecError::Indeterminate)),
            "{name}: {r:?}"
        );
    }
}

#[test]
fn stripped_signatures_never_make_insecure() {
    // Without the signed NSEC from the parent the missing DS is not proven,
    // so an unsigned answer must not be accepted as Insecure.
    let (zones, anchors) = setup();
    let mut up = StripSignatures(&zones);
    let r = resolve_validated(&mut up, "www.insecure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
}

#[test]
fn expired_signature_is_bogus() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let later = now() + 400 * 24 * 3600;
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, later);
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn signature_not_yet_valid_is_bogus() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let earlier = now() - 400 * 24 * 3600;
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, earlier);
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn nxdomain_in_signed_zone_is_proven() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nope.secure.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(v.nxdomain, "NXDOMAIN proven by NSEC");
    assert_eq!(v.proof, Proof::Secure);
    assert!(v.a.is_empty() && v.aaaa.is_empty());
}

#[test]
fn deep_nxdomain_is_proven() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "a.b.c.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(v.nxdomain);
    assert_eq!(v.proof, Proof::Secure);
}

#[test]
fn nodata_for_one_type_is_not_nx() {
    // ns.blindfold.test has an A record but no AAAA.
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "ns.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a.len(), 1);
    assert!(v.aaaa.is_empty());
    assert!(!v.nx);
    assert!(!v.nxdomain);
}

#[test]
fn all_queries_go_to_the_given_upstream() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    let has = |name: &str, t: RecordType| up.seen.iter().any(|(n, qt, _)| n == name && *qt == t);
    assert!(has("blindfold.test.", RecordType::DNSKEY), "{:?}", up.seen);
    assert!(
        has("secure.blindfold.test.", RecordType::DS),
        "{:?}",
        up.seen
    );
    assert!(
        has("secure.blindfold.test.", RecordType::DNSKEY),
        "{:?}",
        up.seen
    );
    assert!(
        has("www.secure.blindfold.test.", RecordType::A),
        "{:?}",
        up.seen
    );
    assert!(
        has("www.secure.blindfold.test.", RecordType::AAAA),
        "{:?}",
        up.seen
    );
    assert!(
        up.seen.iter().all(|(_, _, dnssec_ok)| *dnssec_ok),
        "every query sets DO"
    );
}

#[test]
fn name_outside_every_anchor_is_indeterminate_and_sends_nothing() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let r = resolve_validated(&mut up, "www.example.com", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
    assert!(up.seen.is_empty(), "{:?}", up.seen);
}

#[test]
fn wrong_anchor_is_bogus() {
    // Anchor from one instance of the test zones, answers from another
    // (different keys): the chain must not validate.
    let (_, anchors) = setup();
    let other = test_zones();
    let mut up = Direct::new(&other);
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn transport_errors_are_passed_on() {
    let (_, anchors) = setup();
    let r = resolve_validated(&mut Dead, "www.secure.blindfold.test", &anchors, now());
    assert!(
        matches!(r, Err(DnssecError::Transport(TransportError::Timeout))),
        "{r:?}"
    );
}

#[test]
fn errors_and_debug_never_contain_the_name() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let err = resolve_validated(&mut up, "www.bogus.blindfold.test", &anchors, now()).unwrap_err();
    let ok = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    for text in [format!("{err:?}"), format!("{err}"), format!("{ok:?}")] {
        assert!(!text.to_lowercase().contains("blindfold"), "{text}");
        assert!(!text.to_lowercase().contains("www"), "{text}");
    }
}

#[test]
fn root_anchor_has_both_ksks() {
    let root = TrustAnchors::root();
    let mut tags = root.key_tags();
    tags.sort();
    assert_eq!(tags, vec![20326, 38696]);
}

#[test]
fn ds_file_parsing() {
    let text = "; comment\n\nexample.test. 3600 IN DS 12345 13 2 \
                0123456789ABCDEF0123456789ABCDEF 0123456789abcdef0123456789abcdef\n";
    let a = TrustAnchors::from_ds_file(text).unwrap();
    assert_eq!(a.key_tags(), vec![12345]);
    assert!(TrustAnchors::from_ds_file("").is_err());
    assert!(TrustAnchors::from_ds_file("example.test. IN DS 1 13 2 XYZ").is_err());
    assert!(TrustAnchors::from_ds_file("example.test. IN DNSKEY 257 3 13 AAAA").is_err());
}

#[test]
fn answer_handles_garbage() {
    let zones = test_zones();
    // Never panics; a short or broken message still gets some reply bytes.
    let _ = zones.answer(&[]);
    let _ = zones.answer(&[1, 2, 3]);
    let r = zones.answer(&[0xab, 0xcd, 0, 0, 0, 5, 0, 0]);
    assert!(r.len() >= 12 && r[0] == 0xab && r[1] == 0xcd);
}

// ---------------------------------------------------------------------------
// Fix round 1: downgrade, CNAME, resource limits (KeyTrap) and NSEC3.

use hickory_proto::dnssec::rdata::{DNSSECRData, DNSKEY, RRSIG};
use hickory_proto::dnssec::{Algorithm, PublicKeyBuf};
use hickory_proto::op::{Edns, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record};

fn fq(s: &str) -> Name {
    let mut n = Name::from_ascii(s).unwrap();
    n.set_fqdn(true);
    n
}

/// Asks the test zones directly (DO set) and parses the reply.
fn ask(zones: &TestZones, name: &str, t: RecordType) -> Message {
    let mut m = Message::new(7, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(fq(name), t));
    let mut e = Edns::new();
    e.set_dnssec_ok(true);
    m.set_edns(e);
    Message::from_vec(&zones.answer(&m.to_vec().unwrap())).unwrap()
}

fn is_query(query: &[u8], name: &str, t: RecordType) -> Option<Message> {
    let m = Message::from_vec(query).ok()?;
    (m.queries[0].name == fq(name) && m.queries[0].query_type == t).then_some(m)
}

/// An empty NOERROR reply to `q` with `authorities`.
fn reply_with_authority(q: &Message, authorities: Vec<Record>) -> Vec<u8> {
    let mut r = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
    r.add_query(q.queries[0].clone());
    let mut e = Edns::new();
    e.set_dnssec_ok(true);
    r.set_edns(e);
    r.insert_authorities(authorities);
    r.to_vec().unwrap()
}

/// The genuine, signed NSEC RRset (with its RRSIG) owned by `owner` in the
/// parent zone, taken from a reply that carries it.
fn signed_nsec(zones: &TestZones, owner: &str, via: &str, t: RecordType) -> Vec<Record> {
    let m = ask(zones, via, t);
    let recs: Vec<Record> = m
        .authorities
        .into_iter()
        .filter(|r| r.name == fq(owner))
        .filter(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(_)) => true,
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => s.input().type_covered == RecordType::NSEC,
            _ => false,
        })
        .collect();
    assert_eq!(recs.len(), 2, "NSEC and its RRSIG for {owner}");
    recs
}

/// Answers the DS query for secure.blindfold.test with NODATA and a genuine
/// signed NSEC from the parent instead of the DS RRset.
struct ReplayDelegationNsec<'a> {
    zones: &'a TestZones,
    nsec: Vec<Record>,
}

impl Upstream for ReplayDelegationNsec<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        match is_query(query, "secure.blindfold.test.", RecordType::DS) {
            Some(q) => Ok(reply_with_authority(&q, self.nsec.clone())),
            None => Ok(self.zones.answer(query)),
        }
    }
}

#[test]
fn replayed_delegation_nsec_cannot_downgrade_secure_child() {
    let (zones, anchors) = setup();
    // The parent's own NSEC at the secure delegation (types NS, DS, NSEC, RRSIG).
    let nsec = signed_nsec(
        &zones,
        "secure.blindfold.test.",
        "t.blindfold.test.",
        RecordType::A,
    );
    let mut up = ReplayDelegationNsec {
        zones: &zones,
        nsec,
    };
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn nsec_of_another_delegation_cannot_downgrade_secure_child() {
    let (zones, anchors) = setup();
    // A genuine NSEC for the unsigned delegation (types NS, NSEC, RRSIG).
    let nsec = signed_nsec(
        &zones,
        "insecure.blindfold.test.",
        "insecure.blindfold.test.",
        RecordType::DS,
    );
    let mut up = ReplayDelegationNsec {
        zones: &zones,
        nsec,
    };
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn cname_from_secure_to_insecure_zone_is_insecure() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "alias.secure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
    assert!(!v.nx);
}

#[test]
fn cname_loop_in_secure_zone_is_an_error() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let r = resolve_validated(&mut up, "self.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
}

#[test]
fn cname_loop_in_insecure_zone_is_an_error_not_nx() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let r = resolve_validated(&mut up, "loop.insecure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
}

#[test]
fn cname_from_insecure_zone_into_bogus_zone_is_bogus() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let r = resolve_validated(&mut up, "bad.insecure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

#[test]
fn cname_inside_insecure_zone_is_followed() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "alias.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(v.a, vec![WWW_A]);
}

/// Adds `extra` DNSKEYs with one shared key tag to every DNSKEY answer.
struct ExtraDnskeys<'a> {
    zones: &'a TestZones,
    extra: usize,
}

/// `n` P-256-sized keys that all have the same key tag: the key tag is a
/// 16-bit sum, so +k on one even byte and -k on another keeps it.
fn colliding_keys(n: usize) -> Vec<DNSKEY> {
    (0..n)
        .map(|k| {
            let mut b = vec![100u8; 64];
            b[0] = 100 + k as u8;
            b[2] = 100 - k as u8;
            DNSKEY::new(
                true,
                false,
                false,
                PublicKeyBuf::new(b, Algorithm::ECDSAP256SHA256),
            )
        })
        .collect()
}

#[test]
fn colliding_keys_share_a_tag() {
    let keys = colliding_keys(20);
    let t0 = keys[0].calculate_key_tag().unwrap();
    assert!(keys.iter().all(|k| k.calculate_key_tag().unwrap() == t0));
}

impl Upstream for ExtraDnskeys<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut m = Message::from_vec(&self.zones.answer(query)).unwrap();
        if m.queries[0].query_type == RecordType::DNSKEY {
            let owner = m.queries[0].name.clone();
            for k in colliding_keys(self.extra) {
                m.answers.push(Record::from_rdata(
                    owner.clone(),
                    3600,
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)),
                ));
            }
        }
        Ok(m.to_vec().unwrap())
    }
}

#[test]
fn many_dnskeys_are_indeterminate() {
    let (zones, anchors) = setup();
    let mut up = ExtraDnskeys {
        zones: &zones,
        extra: 20,
    };
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
}

#[test]
fn a_few_extra_dnskeys_break_the_signature() {
    // Below the cap the keys are checked, and the altered RRset fails.
    let (zones, anchors) = setup();
    let mut up = ExtraDnskeys {
        zones: &zones,
        extra: 3,
    };
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Bogus)), "{r:?}");
}

/// Puts `bogus` RRSIGs with the right key tag but garbage signatures in
/// front of the real RRSIG of every A answer.
struct ExtraRrsigs<'a> {
    zones: &'a TestZones,
    bogus: usize,
}

impl Upstream for ExtraRrsigs<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut m = Message::from_vec(&self.zones.answer(query)).unwrap();
        if m.queries[0].query_type == RecordType::A {
            let real = m
                .answers
                .iter()
                .find(|r| r.record_type() == RecordType::RRSIG)
                .cloned()
                .expect("signed A answer");
            let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &real.data else {
                unreachable!()
            };
            let mut fakes: Vec<Record> = (0..self.bogus)
                .map(|i| {
                    let fake = RRSIG::from_sig(sig.input().clone(), vec![i as u8 + 1; 64]);
                    Record::from_rdata(
                        real.name.clone(),
                        real.ttl,
                        RData::DNSSEC(DNSSECRData::RRSIG(fake)),
                    )
                })
                .collect();
            m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
            fakes.push(real);
            m.answers.extend(fakes);
        }
        Ok(m.to_vec().unwrap())
    }
}

#[test]
fn many_bogus_rrsigs_are_indeterminate() {
    let (zones, anchors) = setup();
    let mut up = ExtraRrsigs {
        zones: &zones,
        bogus: 9,
    };
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(matches!(r, Err(DnssecError::Indeterminate)), "{r:?}");
}

#[test]
fn a_few_bogus_rrsigs_do_not_hide_the_good_one() {
    let (zones, anchors) = setup();
    let mut up = ExtraRrsigs {
        zones: &zones,
        bogus: 3,
    };
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
}

#[test]
fn nsec3_zone_name_is_secure() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.nsec3.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
}

#[test]
fn nsec3_opt_out_delegation_is_insecure() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.optout.nsec3.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(v.a, vec![WWW_A]);
    assert_eq!(v.aaaa, vec![www_aaaa()]);
    assert!(up
        .seen
        .iter()
        .any(|(n, t, _)| n == "optout.nsec3.blindfold.test." && *t == RecordType::DS));
}

#[test]
fn nsec3_nxdomain_is_proven() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nope.nsec3.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(v.nxdomain, "NXDOMAIN proven by NSEC3");
    assert_eq!(v.proof, Proof::Secure);
    assert!(used_nsec3_zone(&up), "{:?}", up.seen);
}

/// The lookup went through the keys of the NSEC3 zone (it is not just a
/// missing name in blindfold.test).
fn used_nsec3_zone(up: &Direct) -> bool {
    up.seen
        .iter()
        .any(|(n, t, _)| n == "nsec3.blindfold.test." && *t == RecordType::DNSKEY)
}

#[test]
fn nsec3_nxdomain_in_opt_out_span_is_insecure() {
    // "gone" hashes into the opt-out span (salt ab04, 5 iterations), where an
    // unsigned delegation could hide, so the denial is only Insecure.
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "gone.nsec3.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(v.nxdomain, "NXDOMAIN, but an opt-out span does not prove it");
    assert_eq!(v.proof, Proof::Insecure);
    assert!(used_nsec3_zone(&up), "{:?}", up.seen);
}

#[test]
fn nsec3_nodata_is_proven() {
    // The apex of the NSEC3 zone has no A or AAAA: NODATA from the matching NSEC3.
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nsec3.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx);
    assert!(!v.nxdomain, "NODATA: the name exists, it only has no addresses");
    assert_eq!(v.proof, Proof::Secure);
    assert!(used_nsec3_zone(&up), "{:?}", up.seen);
}

#[test]
fn nsec3_stripped_signatures_are_never_insecure() {
    let (zones, anchors) = setup();
    for name in [
        "www.optout.nsec3.blindfold.test",
        "www.nsec3.blindfold.test",
        "nope.nsec3.blindfold.test",
        "gone.nsec3.blindfold.test",
    ] {
        let mut up = StripSignatures(&zones);
        let r = resolve_validated(&mut up, name, &anchors, now());
        assert!(
            matches!(r, Err(DnssecError::Indeterminate)),
            "{name}: {r:?}"
        );
    }
}

#[test]
fn nsec_nodata_for_both_types_is_not_nxdomain() {
    // big.blindfold.test has only a TXT set: A and AAAA are NODATA.
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "big.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert!(v.nx);
    assert!(!v.nxdomain);
}

#[test]
fn unsigned_missing_name_is_not_proven_nxdomain() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nope.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert!(v.nx);
    // NXDOMAIN by the resolver's response code, not proven: Insecure.
    assert!(v.nxdomain, "an unsigned NXDOMAIN is still NXDOMAIN");
}

#[test]
fn missing_name_below_opt_out_delegation_is_unsigned_nxdomain() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "nope.optout.nsec3.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert!(v.nx && v.nxdomain);
}

#[test]
fn unsigned_cname_to_proven_nxdomain_is_nxdomain() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "gone.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure, "the CNAME is unsigned");
    assert!(v.nx && v.nxdomain, "the target does not exist");

    // An unsigned CNAME to a signed name with addresses.
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "tosecure.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Insecure);
    assert_eq!(v.a, vec![WWW_A]);
    assert!(!v.nx && !v.nxdomain);
}

#[test]
fn existing_name_is_not_nxdomain() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    assert!(!v.nx && !v.nxdomain);
}

/// Owner and CNAME target of one wire-format record.
fn cname_of(wire: &[u8]) -> (String, String) {
    use hickory_proto::rr::{RData, Record};
    use hickory_proto::serialize::binary::BinDecodable;
    let r = Record::from_bytes(wire).unwrap();
    match &r.data {
        RData::CNAME(c) => (r.name.to_ascii(), c.0.to_ascii()),
        other => panic!("not a CNAME: {:?}", other.record_type()),
    }
}

#[test]
fn cname_chain_comes_with_the_addresses() {
    let (zones, anchors) = setup();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "alias.secure.blindfold.test", &anchors, now()).unwrap();
    let want = ("alias.secure.blindfold.test.".to_string(), "www.insecure.blindfold.test.".to_string());
    assert_eq!(v.cname_a.len(), 1);
    assert_eq!(v.cname_aaaa.len(), 1);
    assert_eq!(cname_of(&v.cname_a[0]), want);
    assert_eq!(cname_of(&v.cname_aaaa[0]), want);
    // Debug shows only how many records the chains hold.
    let d = format!("{v:?}");
    assert!(!d.contains("alias") && !d.contains("insecure"), "{d}");
    // No CNAME: empty chains.
    let w = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap();
    assert!(w.cname_a.is_empty() && w.cname_aaaa.is_empty());
}

#[test]
fn zones_can_be_moved_under_another_top() {
    let zones = test_zones_under("Blindfold.Example");
    assert!(zones.anchor_ds().starts_with("blindfold.example. "), "{}", zones.anchor_ds());
    let anchors = TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap();
    let mut up = Direct::new(&zones);
    let v = resolve_validated(&mut up, "www.secure.blindfold.example", &anchors, now()).unwrap();
    assert_eq!(v.proof, Proof::Secure);
    assert_eq!(v.a, vec![WWW_A]);
    let n = resolve_validated(&mut up, "nope.secure.blindfold.example", &anchors, now()).unwrap();
    assert!(n.nxdomain && n.proof == Proof::Secure);
    let c = resolve_validated(&mut up, "tosecure.insecure.blindfold.example", &anchors, now()).unwrap();
    assert_eq!(cname_of(&c.cname_a[0]).1, "www.secure.blindfold.example.");
    // The old names are gone, and the usual zones are unchanged.
    let r = resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now());
    assert!(r.is_err(), "{r:?}");
    let (zones, anchors) = setup();
    assert!(zones.anchor_ds().starts_with("blindfold.test. "));
    let mut up = Direct::new(&zones);
    assert_eq!(resolve_validated(&mut up, "www.secure.blindfold.test", &anchors, now()).unwrap().proof, Proof::Secure);
}

// ---------------------------------------------------------------------------
// TTL: from the parts with data; 30 s for an unsigned negative answer without
// SOA (as Mullvad's resolver answers AAAA for some names: NOERROR, no
// answers, no authority section).

/// Like `Direct`, but for A, AAAA and TXT queries under the unsigned zone
/// drops every SOA from the authority section, and answers `nodata` (name,
/// type) with no records at all.
struct NoSoa<'a> {
    zones: &'a TestZones,
    nodata: Option<(&'static str, RecordType)>,
}

impl Upstream for NoSoa<'_> {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut m = Message::from_vec(&self.zones.answer(query)).unwrap();
        let q = m.queries[0].clone();
        let unsigned = fq("insecure.blindfold.test").zone_of(&q.name);
        if unsigned && matches!(q.query_type, RecordType::A | RecordType::AAAA | RecordType::TXT) {
            m.authorities.retain(|r| r.record_type() != RecordType::SOA);
            if self.nodata.is_some_and(|(n, t)| q.name == fq(n) && q.query_type == t) {
                m.answers.clear();
            }
        }
        Ok(m.to_vec().unwrap())
    }
}

#[test]
fn ttl_comes_from_the_family_with_data() {
    let (zones, anchors) = setup();
    let full = resolve_validated(&mut Direct::new(&zones), "www.insecure.blindfold.test", &anchors, now()).unwrap();
    assert!(full.ttl > NEG_TTL_WITHOUT_SOA, "{full:?}");
    // A as usual, AAAA NODATA without SOA: the A record's TTL, not 0 or 30.
    let mut up = NoSoa { zones: &zones, nodata: Some(("www.insecure.blindfold.test", RecordType::AAAA)) };
    let v = resolve_validated(&mut up, "www.insecure.blindfold.test", &anchors, now()).unwrap();
    assert_eq!(v.a, vec![WWW_A]);
    assert!(v.aaaa.is_empty() && !v.nx && !v.nxdomain);
    assert_eq!(v.ttl, full.ttl, "{v:?}");
    // The same with A missing and AAAA present.
    let mut up = NoSoa { zones: &zones, nodata: Some(("www.insecure.blindfold.test", RecordType::A)) };
    let v = resolve_validated(&mut up, "www.insecure.blindfold.test", &anchors, now()).unwrap();
    assert!(v.a.is_empty() && v.aaaa == vec![www_aaaa()]);
    assert_eq!(v.ttl, full.ttl, "{v:?}");
    // Signed zone, AAAA proven absent: the TTL is the A part's alone (with
    // the chain's limit), the same as for the A RRset by itself.
    let s = resolve_validated(&mut Direct::new(&zones), "ns.blindfold.test", &anchors, now()).unwrap();
    assert!(!s.a.is_empty() && s.aaaa.is_empty() && s.proof == Proof::Secure, "{s:?}");
    let a_only =
        resolve_rrset_validated(&mut Direct::new(&zones), "ns.blindfold.test", 1, &anchors, now(), &KeyCache::new(0))
            .unwrap();
    assert_eq!(s.ttl, a_only.ttl, "{s:?}");
}

#[test]
fn unsigned_negative_answer_without_soa_lives_30_seconds() {
    let (zones, anchors) = setup();
    let mut up = NoSoa { zones: &zones, nodata: None };
    // The apex has neither A nor AAAA: NODATA, here without SOA.
    let v = resolve_validated(&mut up, "insecure.blindfold.test", &anchors, now()).unwrap();
    assert!(v.nx && !v.nxdomain && v.a.is_empty() && v.aaaa.is_empty(), "{v:?}");
    assert_eq!(v.ttl, NEG_TTL_WITHOUT_SOA);
    assert_eq!(NEG_TTL_WITHOUT_SOA, 30);
    // NXDOMAIN without SOA.
    let n = resolve_validated(&mut up, "nope.insecure.blindfold.test", &anchors, now()).unwrap();
    assert!(n.nxdomain, "{n:?}");
    assert_eq!(n.ttl, 30);
    // With the SOA: min(SOA TTL 3600, SOA minimum 300) as before.
    let w = resolve_validated(&mut Direct::new(&zones), "insecure.blindfold.test", &anchors, now()).unwrap();
    assert!(w.nx, "{w:?}");
    assert_eq!(w.ttl, 300, "{w:?}");
}
