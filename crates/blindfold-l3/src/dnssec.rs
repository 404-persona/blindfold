//! DNSSEC validation over an arbitrary [`Upstream`].
//!
//! This is a small, synchronous chain walker. It uses hickory-proto for the
//! wire format and for RRSIG verification (`Verifier::verify_rrsig`, which
//! builds the RFC 4034 signed data and checks it with ring), and implements
//! the chain logic itself:
//!
//! 1. Start at the deepest trust anchor above the name and validate its
//!    DNSKEY RRset against the anchor's DS records.
//! 2. Walk down one label at a time with DS queries. A validated DS RRset is
//!    a secure zone cut; a validated NSEC/NSEC3 from the signed parent proving
//!    "delegation without DS" makes the rest of the walk Insecure; a proof
//!    that the name is no cut keeps the current zone.
//! 3. Ask A and AAAA (DO bit set) and validate the answers, CNAMEs, wildcard
//!    expansions and NXDOMAIN/NODATA proofs with the keys of the zone found.
//!
//! Security rules this module keeps:
//! - `Bogus` and `Indeterminate` are errors, never an answer.
//! - Data from a signed zone without RRSIGs is `Indeterminate`, never
//!   `Insecure`. `Insecure` only follows from a validated NSEC/NSEC3 (or an
//!   NSEC3 opt-out span) from the signed parent proving that no DS exists.
//! - Validation time is the caller's `now_unix`, never the wall clock.
//! - Errors and `Debug` output never contain the queried name.

use std::cell::Cell;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::dnssec::rdata::{DNSSECRData, DNSKEY, DS, NSEC, NSEC3, RRSIG};
use hickory_proto::dnssec::{Algorithm, DigestType, Verifier};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};

use crate::keycache::{AnchorPrint, KeyCache, Learned};
use crate::rrset::wire;
use crate::upstream::{TransportError, Upstream};

/// Upper bound on queries per lookup (chain, CNAMEs and both address types).
const MAX_QUERIES: usize = 64;
/// Upper bound on CNAME hops.
const MAX_CNAME: usize = 8;
/// NSEC3 iteration limit (RFC 9276). Above it the proof is not evaluated and
/// the lookup is Indeterminate (fail closed instead of "insecure").
const MAX_NSEC3_ITERATIONS: u16 = 150;

// Resource limits against KeyTrap-style attacks (CVE-2023-50387): a hostile
// resolver must not be able to make one lookup do unbounded signature work.
// Exceeding any of them is Indeterminate. A normal lookup from the root
// needs about 10-20 verifications.
/// Signature verifications per `resolve_validated` call.
const MAX_VERIFICATIONS: usize = 64;
/// Failed signature verifications per RRset.
const MAX_FAILED_PER_RRSET: usize = 8;
/// DNSKEY records accepted in one zone's DNSKEY RRset.
const MAX_DNSKEYS: usize = 16;
/// RRSIGs considered for one RRset.
const MAX_RRSIGS_PER_RRSET: usize = 8;
/// NSEC/NSEC3 records evaluated in one response.
const MAX_DENIAL_RECORDS: usize = 16;
/// Negative TTL of an unsigned NODATA or NXDOMAIN whose response holds no
/// SOA (RFC 2308 has nothing to go by; 0 would make the answer stale at once).
pub const NEG_TTL_WITHOUT_SOA: u32 = 30;

/// How an answer was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Every RRset on the way was validated from a trust anchor.
    Secure,
    /// A validated NSEC/NSEC3 from a signed parent proved that the zone is
    /// delegated without DS; the answer itself is unsigned.
    Insecure,
}

/// A validated answer for A and AAAA.
#[derive(Clone, PartialEq, Eq)]
pub struct Validated {
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
    /// Smallest TTL of the parts that hold data (A, AAAA or both), never
    /// longer than the chain of keys and proofs that validated them. Only
    /// when neither A nor AAAA has data is it the negative TTL (the smaller
    /// of the two): the denial's TTL, min(SOA TTL, SOA minimum) for an
    /// unsigned zone, or [`NEG_TTL_WITHOUT_SOA`] when the SOA is missing.
    pub ttl: u32,
    pub proof: Proof,
    /// True when both A and AAAA are proven absent (NXDOMAIN or NODATA), or,
    /// for an Insecure zone, when the unsigned answer has no addresses.
    pub nx: bool,
    /// True when the (last) name does not exist: NXDOMAIN for both queries.
    /// `proof` says how strongly: with `Secure` DNSSEC proves it; with
    /// `Insecure` (an unsigned zone, an NSEC3 opt-out span or an unsigned
    /// CNAME on the way) it is the resolver's response code. False for
    /// NODATA (the name exists without addresses).
    pub nxdomain: bool,
    /// The CNAME chain the A query followed, in order, and the one the AAAA
    /// query followed: whole records in wire format without name
    /// compression, each owned by the name that was asked and carrying
    /// `ttl` as its TTL (as in [`crate::ValidatedRrset`]). Empty without a
    /// CNAME. The addresses are owned by the last target of the chain.
    pub cname_a: Vec<Vec<u8>>,
    pub cname_aaaa: Vec<Vec<u8>>,
}

/// The chains hold names: only their lengths are printed.
impl fmt::Debug for Validated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Validated")
            .field("a", &self.a)
            .field("aaaa", &self.aaaa)
            .field("ttl", &self.ttl)
            .field("proof", &self.proof)
            .field("nx", &self.nx)
            .field("nxdomain", &self.nxdomain)
            .field("cname_a", &self.cname_a.len())
            .field("cname_aaaa", &self.cname_aaaa.len())
            .finish()
    }
}

/// Why a lookup did not produce an answer. Never contains the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnssecError {
    /// A signature or proof is wrong (forged, tampered or expired data).
    Bogus,
    /// Validation could not be completed (missing signatures or proofs,
    /// no trust anchor, unsupported algorithms).
    Indeterminate,
    /// The resolver answered with an error RCODE (SERVFAIL, REFUSED or any
    /// other than NOERROR and NXDOMAIN), so there is no answer to validate.
    /// `chain_top` is set when the failed query was one the client builds
    /// itself at the top of the chain: DNSKEY or DS of the root or of a
    /// top-level domain (a name of at most one label). Only that says
    /// something about the pair; any other query depends on the looked-up
    /// name, whose servers may simply be broken. Never holds the name.
    UpstreamRcode { chain_top: bool },
    /// The upstream failed to carry a message.
    Transport(TransportError),
}

impl fmt::Display for DnssecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnssecError::Bogus => write!(f, "DNSSEC-kontrollen underkände svaret"),
            DnssecError::Indeterminate => write!(f, "DNSSEC-kontrollen kunde inte slutföras"),
            DnssecError::UpstreamRcode { .. } => write!(f, "resolvern svarade med en felkod"),
            DnssecError::Transport(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DnssecError {}

impl From<TransportError> for DnssecError {
    fn from(e: TransportError) -> Self {
        DnssecError::Transport(e)
    }
}

/// A trust anchor file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    /// The text holds no DS record.
    Empty,
    /// The given line (1-based) is not a valid DS record.
    BadLine(usize),
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnchorError::Empty => write!(f, "ankarfilen innehåller ingen DS-post"),
            AnchorError::BadLine(n) => write!(f, "rad {n} i ankarfilen är ingen giltig DS-post"),
        }
    }
}

impl std::error::Error for AnchorError {}

/// DS records the validation starts from.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    anchors: Vec<(Name, DS)>,
}

/// The root zone KSKs (IANA root-anchors.xml).
const ROOT_DS: [(u16, &str); 2] = [
    (
        20326,
        "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ),
    (
        38696,
        "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
    ),
];

impl TrustAnchors {
    /// The root KSKs 20326 and 38696 (RSA/SHA-256, DS digest SHA-256).
    pub fn root() -> Self {
        let anchors = ROOT_DS
            .iter()
            .map(|(tag, hex)| {
                let ds = DS::new(
                    *tag,
                    Algorithm::RSASHA256,
                    DigestType::SHA256,
                    decode_hex(hex).unwrap(),
                );
                (Name::root(), ds)
            })
            .collect();
        TrustAnchors { anchors }
    }

    /// Parses DS records in presentation format, one per line:
    /// `owner [ttl] [class] DS keytag algorithm digesttype digest...`.
    /// Empty lines and lines starting with `;` are skipped; a `;` starts a
    /// comment anywhere on a line. The argument is the file's text.
    pub fn from_ds_file(text: &str) -> Result<Self, AnchorError> {
        let mut anchors = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.split(';').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let entry = parse_ds_line(line).ok_or(AnchorError::BadLine(i + 1))?;
            anchors.push(entry);
        }
        if anchors.is_empty() {
            return Err(AnchorError::Empty);
        }
        Ok(TrustAnchors { anchors })
    }

    /// Key tags of all anchor DS records, in file order.
    pub fn key_tags(&self) -> Vec<u16> {
        self.anchors.iter().map(|(_, ds)| ds.key_tag()).collect()
    }

    /// SHA-256 over all anchor DS records (owner, key tag, algorithm, digest
    /// type and digest), independent of their order. Keys cache entries.
    pub(crate) fn fingerprint(&self) -> AnchorPrint {
        let mut items: Vec<Vec<u8>> = self
            .anchors
            .iter()
            .map(|(zone, ds)| {
                let mut b = zone.to_lowercase().to_ascii().into_bytes();
                b.push(0);
                b.extend_from_slice(&ds.key_tag().to_be_bytes());
                b.push(u8::from(ds.algorithm()));
                b.push(u8::from(ds.digest_type()));
                b.extend_from_slice(&(ds.digest().len() as u16).to_be_bytes());
                b.extend_from_slice(ds.digest());
                b
            })
            .collect();
        items.sort();
        items.dedup();
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        for item in &items {
            ctx.update(&(item.len() as u32).to_be_bytes());
            ctx.update(item);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }

    /// The deepest anchored zone at or above `name`, with all its DS records.
    fn closest(&self, name: &Name) -> Option<(Name, Vec<DS>)> {
        let best = self
            .anchors
            .iter()
            .filter(|(zone, _)| zone.zone_of(name))
            .max_by_key(|(zone, _)| label_count(zone))?
            .0
            .clone();
        let ds = self
            .anchors
            .iter()
            .filter(|(z, _)| *z == best)
            .map(|(_, d)| d.clone())
            .collect();
        Some((best, ds))
    }
}

fn parse_ds_line(line: &str) -> Option<(Name, DS)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let ds_at = tokens.iter().position(|t| t.eq_ignore_ascii_case("DS"))?;
    // owner, then optionally TTL and/or class before "DS".
    if ds_at == 0 || ds_at > 3 {
        return None;
    }
    for t in &tokens[1..ds_at] {
        if !(t.eq_ignore_ascii_case("IN") || t.parse::<u32>().is_ok()) {
            return None;
        }
    }
    let owner = fqdn(Name::from_ascii(tokens[0]).ok()?);
    let rest = &tokens[ds_at + 1..];
    if rest.len() < 4 {
        return None;
    }
    let key_tag: u16 = rest[0].parse().ok()?;
    let algorithm = Algorithm::from_u8(rest[1].parse().ok()?);
    let digest_type = DigestType::from(rest[2].parse::<u8>().ok()?);
    let digest = decode_hex(&rest[3..].concat())?;
    if digest.is_empty() {
        return None;
    }
    Some((owner, DS::new(key_tag, algorithm, digest_type, digest)))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Resolves A and AAAA for `name` through `up`, validating the DNSSEC chain
/// from `anchors` at time `now_unix` (seconds since the Unix epoch).
///
/// All queries, including the DS and DNSKEY queries of the chain, go to `up`.
pub fn resolve_validated(
    up: &mut dyn Upstream,
    name: &str,
    anchors: &TrustAnchors,
    now_unix: u64,
) -> Result<Validated, DnssecError> {
    resolve_validated_cached(up, name, anchors, now_unix, &KeyCache::new(0))
}

/// Like [`resolve_validated`], but takes validated DNSKEY and DS results
/// (and proofs of a missing DS) from `cache` and stores the ones this lookup
/// validated, once the whole lookup succeeded. The answer is the same as
/// without the cache, except that its TTL never outlives the cached chain;
/// only the chain queries already known are skipped.
/// Cached data is only used for anchors with the same fingerprint and while
/// `now_unix` is inside its validity window.
pub fn resolve_validated_cached(
    up: &mut dyn Upstream,
    name: &str,
    anchors: &TrustAnchors,
    now_unix: u64,
    cache: &KeyCache,
) -> Result<Validated, DnssecError> {
    walk(up, name, anchors, now_unix, cache, |w, qname| {
        w.resolve(qname)
    })
}

/// Runs `f` on a walker for `name` with `cache`, and stores what the walk
/// learned in the cache when `f` succeeded.
pub(crate) fn walk<T>(
    up: &mut dyn Upstream,
    name: &str,
    anchors: &TrustAnchors,
    now_unix: u64,
    cache: &KeyCache,
    f: impl FnOnce(&mut Walker<'_, '_>, &Name) -> Result<T, DnssecError>,
) -> Result<T, DnssecError> {
    let qname = Name::from_utf8(name).map_err(|_| DnssecError::Indeterminate)?;
    let mut w = Walker::new(up, anchors, now_unix).with_cache(cache);
    let r = f(&mut w, &fqdn(qname));
    if r.is_ok() {
        // Bogus, Indeterminate and transport failures store nothing.
        let learned = std::mem::take(&mut w.learned);
        cache.store(&w.print, learned);
    }
    r
}

impl Walker<'_, '_> {
    fn resolve(&mut self, qname: &Name) -> Result<Validated, DnssecError> {
        let a = self.lookup(qname, RecordType::A, 0)?;
        let aaaa = self.lookup(qname, RecordType::AAAA, 0)?;

        let proof = if a.proof == Proof::Secure && aaaa.proof == Proof::Secure {
            Proof::Secure
        } else {
            Proof::Insecure
        };
        let a_addrs: Vec<Ipv4Addr> = a
            .data
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect();
        let aaaa_addrs: Vec<Ipv6Addr> = aaaa
            .data
            .iter()
            .filter_map(|r| match &r.data {
                RData::AAAA(a) => Some(a.0),
                _ => None,
            })
            .collect();
        // A missing family says nothing about how long the other one lives.
        let ttl = match (a.data.is_empty(), aaaa.data.is_empty()) {
            (false, false) | (true, true) => a.ttl.min(aaaa.ttl),
            (false, true) => a.ttl,
            (true, false) => aaaa.ttl,
        };
        let ttl = if ttl == u32::MAX { 0 } else { ttl };
        let nx = a_addrs.is_empty() && aaaa_addrs.is_empty();
        let chain = |p: &Part| p.cnames.iter().map(|r| wire(r, ttl)).collect::<Result<Vec<_>, _>>();
        Ok(Validated {
            nxdomain: nx && a.nxdomain && aaaa.nxdomain,
            nx,
            a: a_addrs,
            aaaa: aaaa_addrs,
            ttl,
            proof,
            cname_a: chain(&a)?,
            cname_aaaa: chain(&aaaa)?,
        })
    }
}

// ---------------------------------------------------------------------------
// The walker

/// Where a name belongs. `until` is the end of life of the chain (keys and
/// proofs from the anchor down) that established it.
#[derive(Clone)]
enum ZoneState {
    Secure {
        apex: Name,
        keys: Vec<DNSKEY>,
        until: u64,
    },
    /// Below the proven unsigned delegation `cut`.
    Insecure { cut: Name, until: u64 },
}

/// Result of a DS probe one label below the current zone.
#[derive(Clone)]
pub(crate) enum Probe {
    /// Secure zone cut with these DS records.
    Cut(Vec<DS>),
    /// The name exists in the current zone and is no cut.
    NoCut,
    /// Proven delegation without DS: everything below is Insecure.
    Unsigned,
    /// The name does not exist (or is a CNAME): nothing below can be a cut.
    Stop,
}

/// One validated lookup of a single type.
pub(crate) struct Part {
    /// The RRset of the asked type, owned by the last name of the chain.
    pub(crate) data: Vec<Record>,
    /// The CNAME records followed to get there, in order, each owned by the
    /// name that was asked.
    pub(crate) cnames: Vec<Record>,
    pub(crate) ttl: u32,
    pub(crate) proof: Proof,
    /// The last name does not exist (NXDOMAIN); proven when `proof` is
    /// Secure, the resolver's response code when it is Insecure.
    pub(crate) nxdomain: bool,
}

struct Verified {
    ttl: u32,
    /// Labels field of the RRSIG when the RRset was wildcard expanded.
    wildcard: Option<u8>,
}

pub(crate) struct Walker<'u, 'a> {
    up: &'u mut dyn Upstream,
    anchors: &'a TrustAnchors,
    now: u32,
    now_unix: u64,
    sent: usize,
    /// Validated zone keys of this lookup, with the end of their lifetime.
    keys: Vec<(Name, Vec<DNSKEY>, u64)>,
    zones: Vec<(Name, ZoneState)>,
    /// Signature verifications done so far (see `MAX_VERIFICATIONS`).
    /// Verifications the cache saves are not done and not counted.
    verifications: Cell<usize>,
    /// Key cache shared between lookups, if any.
    cache: Option<&'a KeyCache>,
    /// Fingerprint of `anchors` (only computed with a cache).
    print: AnchorPrint,
    /// Validated chain results of this lookup, stored on success.
    learned: Vec<Learned>,
}

impl<'u, 'a> Walker<'u, 'a> {
    fn new(up: &'u mut dyn Upstream, anchors: &'a TrustAnchors, now_unix: u64) -> Self {
        Walker {
            up,
            anchors,
            // RRSIG times are 32-bit serial numbers (RFC 4034 3.1.5).
            now: now_unix as u32,
            now_unix,
            sent: 0,
            keys: Vec::new(),
            zones: Vec::new(),
            verifications: Cell::new(0),
            cache: None,
            print: [0; 32],
            learned: Vec::new(),
        }
    }

    fn with_cache(mut self, cache: &'a KeyCache) -> Self {
        self.print = self.anchors.fingerprint();
        self.cache = Some(cache);
        self
    }

    /// End of life for data validated now with this TTL, bounded by the
    /// lifetime of the keys that validated it.
    fn until(&self, ttl: u32, parent_until: u64) -> u64 {
        self.now_unix.saturating_add(ttl as u64).min(parent_until)
    }
}

impl Walker<'_, '_> {
    fn query(&mut self, name: &Name, qtype: RecordType) -> Result<Message, DnssecError> {
        if self.sent >= MAX_QUERIES {
            return Err(DnssecError::Indeterminate);
        }
        self.sent += 1;
        let id: u16 = rand::random();
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        // We validate ourselves; ask the resolver for the data even if it
        // considers it bogus, so the decision is ours.
        msg.metadata.checking_disabled = true;
        msg.add_query(Query::query(name.clone(), qtype));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(true);
        msg.set_edns(edns);
        let wire = msg.to_vec().map_err(|_| {
            DnssecError::Transport(TransportError::BadResponse("kunde inte bygga frågan"))
        })?;

        let reply = self.up.exchange(&wire)?;
        let bad = |why| DnssecError::Transport(TransportError::BadResponse(why));
        let resp = Message::from_vec(&reply).map_err(|_| bad("kunde inte tolka svaret"))?;
        let matches = resp.metadata.id == id
            && resp.metadata.message_type == MessageType::Response
            && resp.queries.len() == 1
            && resp.queries[0].name == *name
            && resp.queries[0].query_type == qtype
            && resp.queries[0].query_class == DNSClass::IN;
        if !matches {
            return Err(bad("svaret hör inte till frågan"));
        }
        if resp.metadata.truncation {
            return Err(bad("svaret är avkortat"));
        }
        match resp.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => Ok(resp),
            // SERVFAIL, REFUSED and the rest: no answer to validate. Not
            // retried elsewhere, so the name is not spread to more parties.
            _ => Err(DnssecError::UpstreamRcode {
                chain_top: label_count(name) <= 1 && matches!(qtype, RecordType::DNSKEY | RecordType::DS),
            }),
        }
    }

    /// Finds the zone `qname` belongs to, walking down from the anchor.
    fn find_zone(&mut self, qname: &Name) -> Result<ZoneState, DnssecError> {
        if let Some((_, z)) = self.zones.iter().find(|(n, _)| n == qname) {
            return Ok(z.clone());
        }
        let (mut apex, ds) = self
            .anchors
            .closest(qname)
            .ok_or(DnssecError::Indeterminate)?;
        // Trust anchors do not expire.
        let (mut keys, mut until) = self.zone_keys(&apex, &ds, u64::MAX)?;
        // Every key set and DS proof on the way bounds the chain.
        let mut chain = until;
        let mut state = None;
        for n in label_count(&apex) + 1..=label_count(qname) {
            let child = fqdn(qname.trim_to(n));
            let (probe, probe_until) = self.probe_ds(&apex, &keys, until, &child)?;
            chain = chain.min(probe_until);
            match probe {
                Probe::Cut(ds) => {
                    (keys, until) = self.zone_keys(&child, &ds, probe_until)?;
                    chain = chain.min(until);
                    apex = child;
                }
                Probe::NoCut => {}
                Probe::Unsigned => {
                    state = Some(ZoneState::Insecure {
                        cut: child,
                        until: chain,
                    });
                    break;
                }
                Probe::Stop => break,
            }
        }
        let state = state.unwrap_or(ZoneState::Secure {
            apex,
            keys,
            until: chain,
        });
        self.zones.push((qname.clone(), state.clone()));
        Ok(state)
    }

    /// Fetches and validates the DNSKEY RRset of `apex` against `ds`, which
    /// is trusted until `ds_until`. Returns the keys and the end of their
    /// lifetime (TTL, RRSIG expiration and `ds_until`, whichever is first).
    fn zone_keys(
        &mut self,
        apex: &Name,
        ds: &[DS],
        ds_until: u64,
    ) -> Result<(Vec<DNSKEY>, u64), DnssecError> {
        if let Some((_, k, u)) = self.keys.iter().find(|(n, _, _)| n == apex) {
            return Ok((k.clone(), (*u).min(ds_until)));
        }
        if let Some((k, u)) = self
            .cache
            .and_then(|c| c.keys(apex, &self.print, ds, self.now_unix))
        {
            let u = u.min(ds_until);
            self.keys.push((apex.clone(), k.clone(), u));
            return Ok((k, u));
        }
        let usable: Vec<&DS> = ds
            .iter()
            .filter(|d| matches!(d.digest_type(), DigestType::SHA256 | DigestType::SHA384))
            .filter(|d| allowed_algorithm(d.algorithm()))
            .collect();
        if usable.is_empty() {
            return Err(DnssecError::Indeterminate);
        }
        let resp = self.query(apex, RecordType::DNSKEY)?;
        if rrset(&resp.answers, apex, RecordType::DNSKEY).len() > MAX_DNSKEYS {
            return Err(DnssecError::Indeterminate);
        }
        let all: Vec<DNSKEY> = rrset(&resp.answers, apex, RecordType::DNSKEY)
            .into_iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
                _ => None,
            })
            .collect();
        if all.is_empty() {
            // The parent vouches for a signed zone, but it has no keys.
            return Err(DnssecError::Bogus);
        }
        let trusted: Vec<DNSKEY> = all
            .iter()
            .filter(|k| k.zone_key() && !k.revoke())
            .filter(|k| {
                let tag = k.calculate_key_tag().ok();
                usable.iter().any(|d| {
                    d.algorithm() == k.algorithm()
                        && Some(d.key_tag()) == tag
                        && d.covers(apex, k).unwrap_or(false)
                })
            })
            .cloned()
            .collect();
        if trusted.is_empty() {
            return Err(DnssecError::Bogus);
        }
        let v = self.verify_rrset(apex, RecordType::DNSKEY, &resp.answers, apex, &trusted)?;
        if v.wildcard.is_some() {
            return Err(DnssecError::Bogus);
        }
        let keys: Vec<DNSKEY> = all
            .into_iter()
            .filter(|k| k.zone_key() && !k.revoke())
            .collect();
        let until = self.until(v.ttl, ds_until);
        self.keys.push((apex.clone(), keys.clone(), until));
        if self.cache.is_some() {
            self.learned.push(Learned::Keys {
                apex: apex.clone(),
                keys: keys.clone(),
                ds: ds.to_vec(),
                from: self.now_unix,
                until,
            });
        }
        Ok((keys, until))
    }

    /// The DS status of `child` (one label below `apex`, whose `keys` are
    /// trusted until `keys_until`), from the cache or from a DS query.
    /// Returns the outcome and the end of its lifetime.
    fn probe_ds(
        &mut self,
        apex: &Name,
        keys: &[DNSKEY],
        keys_until: u64,
        child: &Name,
    ) -> Result<(Probe, u64), DnssecError> {
        if let Some((p, u)) = self
            .cache
            .and_then(|c| c.probe(child, &self.print, self.now_unix))
        {
            return Ok((p, u.min(keys_until)));
        }
        let (probe, ttl) = self.probe_ds_query(apex, keys, child)?;
        let until = self.until(ttl, keys_until);
        if self.cache.is_some() {
            self.learned.push(Learned::Probe {
                child: child.clone(),
                probe: probe.clone(),
                from: self.now_unix,
                until,
            });
        }
        Ok((probe, until))
    }

    /// Asks DS for `child` (one label below `apex`) and classifies the
    /// answer. Returns the outcome and the TTL of the validated data it
    /// rests on.
    fn probe_ds_query(
        &mut self,
        apex: &Name,
        keys: &[DNSKEY],
        child: &Name,
    ) -> Result<(Probe, u32), DnssecError> {
        let resp = self.query(child, RecordType::DS)?;
        let ds_set = rrset(&resp.answers, child, RecordType::DS);
        if !ds_set.is_empty() {
            let v = self.verify_rrset(child, RecordType::DS, &resp.answers, apex, keys)?;
            if v.wildcard.is_some() {
                return Err(DnssecError::Bogus);
            }
            let ds = ds_set
                .into_iter()
                .filter_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::DS(d)) => Some(d.clone()),
                    _ => None,
                })
                .collect();
            return Ok((Probe::Cut(ds), v.ttl));
        }
        if !rrset(&resp.answers, child, RecordType::CNAME).is_empty() {
            let v = self.verify_rrset(child, RecordType::CNAME, &resp.answers, apex, keys)?;
            return Ok((Probe::Stop, v.ttl));
        }
        let denial = self.denial(&resp.authorities, apex, keys)?;
        Ok((denial.ds_status(child, apex)?, denial.ttl))
    }

    pub(crate) fn lookup(
        &mut self,
        qname: &Name,
        qtype: RecordType,
        depth: usize,
    ) -> Result<Part, DnssecError> {
        if depth > MAX_CNAME {
            return Err(DnssecError::Indeterminate);
        }
        let zone = self.find_zone(qname)?;
        let until = match &zone {
            ZoneState::Secure { until, .. } | ZoneState::Insecure { until, .. } => *until,
        };
        // The answer may not outlive the keys and proofs it was validated with.
        let left = u32::try_from(until.saturating_sub(self.now_unix)).unwrap_or(u32::MAX);
        let part = self.lookup_in(zone, qname, qtype, depth)?;
        Ok(Part {
            ttl: part.ttl.min(left),
            ..part
        })
    }

    fn lookup_in(
        &mut self,
        zone: ZoneState,
        qname: &Name,
        qtype: RecordType,
        depth: usize,
    ) -> Result<Part, DnssecError> {
        let resp = self.query(qname, qtype)?;
        match zone {
            ZoneState::Insecure { cut, .. } => self.insecure_part(&resp, &cut, qname, qtype, depth),
            ZoneState::Secure { apex, keys, .. } => {
                let data = rrset(&resp.answers, qname, qtype);
                if !data.is_empty() {
                    let v = self.verify_rrset(qname, qtype, &resp.answers, &apex, &keys)?;
                    if let Some(labels) = v.wildcard {
                        let denial = self.denial(&resp.authorities, &apex, &keys)?;
                        denial.wildcard_answer(qname, labels, &apex)?;
                    }
                    return Ok(Part {
                        data: data.into_iter().map(|r| owned(r, qname)).collect(),
                        cnames: Vec::new(),
                        ttl: v.ttl,
                        proof: Proof::Secure,
                        nxdomain: false,
                    });
                }
                let cname = rrset(&resp.answers, qname, RecordType::CNAME);
                if let Some(c) = cname.first() {
                    let v =
                        self.verify_rrset(qname, RecordType::CNAME, &resp.answers, &apex, &keys)?;
                    if let Some(labels) = v.wildcard {
                        let denial = self.denial(&resp.authorities, &apex, &keys)?;
                        denial.wildcard_answer(qname, labels, &apex)?;
                    }
                    let target = match &c.data {
                        RData::CNAME(t) => fqdn(t.0.clone()),
                        _ => return Err(DnssecError::Bogus),
                    };
                    let rest = self.lookup(&target, qtype, depth + 1)?;
                    let mut cnames = vec![owned(c, qname)];
                    cnames.extend(rest.cnames);
                    return Ok(Part {
                        ttl: rest.ttl.min(v.ttl),
                        cnames,
                        ..rest
                    });
                }
                let denial = self.denial(&resp.authorities, &apex, &keys)?;
                let (proof, nxdomain) = if resp.metadata.response_code == ResponseCode::NXDomain {
                    // Secure, or Insecure for an NSEC3 opt-out span.
                    (denial.nxdomain(qname, &apex)?, true)
                } else {
                    denial.nodata(qname, qtype, &apex)?;
                    (Proof::Secure, false)
                };
                Ok(Part {
                    data: Vec::new(),
                    cnames: Vec::new(),
                    ttl: denial.ttl,
                    proof,
                    nxdomain,
                })
            }
        }
    }

    /// The zone below `cut` is proven unsigned: take its data as it is.
    /// CNAME targets in the response are only taken while they stay below
    /// the same unsigned cut (and no deeper trust anchor); any other target
    /// is looked up and validated on its own.
    fn insecure_part(
        &mut self,
        resp: &Message,
        cut: &Name,
        qname: &Name,
        qtype: RecordType,
        depth: usize,
    ) -> Result<Part, DnssecError> {
        let mut cur = qname.clone();
        let mut ttl = u32::MAX;
        let mut hops = 0;
        let mut cnames = Vec::new();
        loop {
            let data = rrset(&resp.answers, &cur, qtype);
            if !data.is_empty() {
                let t = data.iter().map(|r| r.ttl).min().unwrap_or(0);
                return Ok(Part {
                    data: data.into_iter().map(|r| owned(r, &cur)).collect(),
                    cnames,
                    ttl: ttl.min(t),
                    proof: Proof::Insecure,
                    nxdomain: false,
                });
            }
            let target = match rrset(&resp.answers, &cur, RecordType::CNAME).first() {
                Some(r) => match &r.data {
                    RData::CNAME(t) => {
                        ttl = ttl.min(r.ttl);
                        cnames.push(owned(r, &cur));
                        fqdn(t.0.clone())
                    }
                    _ => return Err(DnssecError::Indeterminate),
                },
                None => break,
            };
            hops += 1;
            if depth + hops > MAX_CNAME {
                // CNAME loop or overlong chain: no answer, and not "no such name".
                return Err(DnssecError::Indeterminate);
            }
            cur = target;
            if !self.same_unsigned_zone(cut, &cur) {
                break;
            }
        }
        if cur != *qname {
            // The target is elsewhere (it may be signed or bogus), or the
            // resolver did not include its data: look it up and validate it.
            let rest = self.lookup(&cur, qtype, depth + hops)?;
            cnames.extend(rest.cnames);
            return Ok(Part {
                ttl: rest.ttl.min(ttl),
                cnames,
                proof: Proof::Insecure,
                ..rest
            });
        }
        let neg_ttl = resp
            .authorities
            .iter()
            .filter_map(|r| match &r.data {
                RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            })
            .min()
            .unwrap_or(NEG_TTL_WITHOUT_SOA);
        Ok(Part {
            data: Vec::new(),
            cnames: Vec::new(),
            ttl: neg_ttl,
            proof: Proof::Insecure,
            // Unsigned: the resolver's response code for this name.
            nxdomain: resp.metadata.response_code == ResponseCode::NXDomain,
        })
    }

    /// True when `name` lies below the unsigned cut and no trust anchor at or
    /// below the cut covers it.
    fn same_unsigned_zone(&self, cut: &Name, name: &Name) -> bool {
        cut.zone_of(name)
            && !self
                .anchors
                .closest(name)
                .is_some_and(|(z, _)| cut.zone_of(&z))
    }

    /// Validates every NSEC/NSEC3 RRset in `section` with the zone keys.
    fn denial(
        &self,
        section: &[Record],
        apex: &Name,
        keys: &[DNSKEY],
    ) -> Result<Denial, DnssecError> {
        let mut nsec: Vec<(Name, NSEC)> = Vec::new();
        let mut nsec3: Vec<(Name, NSEC3)> = Vec::new();
        let mut ttl = u32::MAX;
        let count = section
            .iter()
            .filter(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3))
            .count();
        if count > MAX_DENIAL_RECORDS {
            return Err(DnssecError::Indeterminate);
        }
        for r in section.iter().filter(|r| r.dns_class == DNSClass::IN) {
            match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC(n)) if !nsec.iter().any(|(o, _)| *o == r.name) => {
                    if !apex.zone_of(&r.name) {
                        return Err(DnssecError::Bogus);
                    }
                    let v = self.verify_rrset(&r.name, RecordType::NSEC, section, apex, keys)?;
                    if v.wildcard.is_some() {
                        return Err(DnssecError::Bogus);
                    }
                    ttl = ttl.min(v.ttl);
                    nsec.push((fqdn(r.name.clone()), n.clone()));
                }
                RData::DNSSEC(DNSSECRData::NSEC3(n))
                    if !nsec3.iter().any(|(o, _)| *o == r.name) =>
                {
                    if r.name.base_name() != *apex || label_count(&r.name) != label_count(apex) + 1
                    {
                        return Err(DnssecError::Bogus);
                    }
                    if n.iterations() > MAX_NSEC3_ITERATIONS {
                        return Err(DnssecError::Indeterminate);
                    }
                    let v = self.verify_rrset(&r.name, RecordType::NSEC3, section, apex, keys)?;
                    if v.wildcard.is_some() {
                        return Err(DnssecError::Bogus);
                    }
                    ttl = ttl.min(v.ttl);
                    nsec3.push((fqdn(r.name.clone()), n.clone()));
                }
                _ => {}
            }
        }
        match (nsec.is_empty(), nsec3.is_empty()) {
            (true, true) => Err(DnssecError::Indeterminate),
            (false, true) => Ok(Denial {
                kind: DenialKind::Nsec(nsec),
                ttl,
            }),
            (true, false) => Ok(Denial {
                kind: DenialKind::Nsec3(nsec3),
                ttl,
            }),
            (false, false) => Err(DnssecError::Bogus),
        }
    }

    /// Verifies the RRset (`owner`, `rtype`) in `section` with one of `keys`,
    /// signed by `zone`. No RRSIG at all is Indeterminate; RRSIGs that do not
    /// verify (wrong signer, wrong key, out of time, altered data) are Bogus.
    fn verify_rrset(
        &self,
        owner: &Name,
        rtype: RecordType,
        section: &[Record],
        zone: &Name,
        keys: &[DNSKEY],
    ) -> Result<Verified, DnssecError> {
        let records = rrset(section, owner, rtype);
        if records.is_empty() {
            return Err(DnssecError::Bogus);
        }
        let sigs: Vec<(&Record, &RRSIG)> = section
            .iter()
            .filter(|r| r.dns_class == DNSClass::IN && r.name == *owner)
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == rtype => {
                    Some((r, s))
                }
                _ => None,
            })
            .collect();
        if sigs.is_empty() || sigs.len() > MAX_RRSIGS_PER_RRSET {
            return Err(DnssecError::Indeterminate);
        }
        let mut failed = 0;
        let now = SerialNumber::new(self.now);
        let owner_labels = owner.num_labels();
        for (sig_record, sig) in sigs {
            let input = sig.input();
            if input.signer_name != *zone
                || !allowed_algorithm(input.algorithm)
                || input.num_labels > owner_labels
                || !(now >= input.sig_inception && now <= input.sig_expiration)
            {
                continue;
            }
            for key in keys {
                if key.algorithm() != input.algorithm
                    || key.calculate_key_tag().ok() != Some(input.key_tag)
                    || !key.zone_key()
                    || key.revoke()
                {
                    continue;
                }
                if self.verifications.get() >= MAX_VERIFICATIONS {
                    return Err(DnssecError::Indeterminate);
                }
                self.verifications.set(self.verifications.get() + 1);
                let ok = key
                    .verify_rrsig(owner, DNSClass::IN, sig, records.iter().copied())
                    .is_ok();
                if !ok {
                    failed += 1;
                    if failed >= MAX_FAILED_PER_RRSET {
                        return Err(DnssecError::Indeterminate);
                    }
                    continue;
                }
                {
                    let left = input.sig_expiration.get().wrapping_sub(self.now);
                    let ttl = records
                        .iter()
                        .map(|r| r.ttl)
                        .min()
                        .unwrap_or(0)
                        .min(sig_record.ttl)
                        .min(input.original_ttl)
                        .min(left);
                    let wildcard = (input.num_labels < owner_labels).then_some(input.num_labels);
                    return Ok(Verified { ttl, wildcard });
                }
            }
        }
        Err(DnssecError::Bogus)
    }
}

/// Algorithms we validate. RSA/SHA-1 (5, 7) and anything unknown are not
/// accepted; a zone signed only with those is Indeterminate.
fn allowed_algorithm(a: Algorithm) -> bool {
    matches!(
        a,
        Algorithm::RSASHA256
            | Algorithm::RSASHA512
            | Algorithm::ECDSAP256SHA256
            | Algorithm::ECDSAP384SHA384
            | Algorithm::ED25519
    )
}

/// The records of one RRset (class IN, case-insensitive owner), duplicates
/// removed.
fn rrset<'m>(section: &'m [Record], owner: &Name, rtype: RecordType) -> Vec<&'m Record> {
    let mut out: Vec<&Record> = Vec::new();
    for r in section {
        if r.dns_class == DNSClass::IN
            && r.record_type() == rtype
            && r.name == *owner
            && !out.iter().any(|o| o.data == r.data)
        {
            out.push(r);
        }
    }
    out
}

/// A copy of `r` owned by `owner` (the name as it was asked, not as the
/// resolver spelled it).
fn owned(r: &Record, owner: &Name) -> Record {
    let mut r = r.clone();
    r.name = owner.clone();
    r
}

fn fqdn(mut name: Name) -> Name {
    name.set_fqdn(true);
    name
}

fn label_count(name: &Name) -> usize {
    name.iter().count()
}

/// True when `name` is strictly below `ancestor`.
fn strictly_below(name: &Name, ancestor: &Name) -> bool {
    ancestor.zone_of(name) && label_count(name) > label_count(ancestor)
}

fn common_ancestor(a: &Name, b: &Name) -> Name {
    let n = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
        .count();
    fqdn(a.trim_to(n))
}

fn wildcard_of(name: &Name) -> Option<Name> {
    name.prepend_label("*").ok().map(fqdn)
}

// ---------------------------------------------------------------------------
// Denial of existence (on already validated NSEC/NSEC3 records)

enum DenialKind {
    Nsec(Vec<(Name, NSEC)>),
    Nsec3(Vec<(Name, NSEC3)>),
}

struct Denial {
    kind: DenialKind,
    ttl: u32,
}

impl Denial {
    fn ds_status(&self, child: &Name, apex: &Name) -> Result<Probe, DnssecError> {
        match &self.kind {
            DenialKind::Nsec(set) => nsec_ds_status(set, child, apex),
            DenialKind::Nsec3(set) => nsec3_ds_status(set, child, apex),
        }
    }

    /// Proves NXDOMAIN for `qname`; Insecure only for an NSEC3 opt-out span.
    fn nxdomain(&self, qname: &Name, apex: &Name) -> Result<Proof, DnssecError> {
        match &self.kind {
            DenialKind::Nsec(set) => nsec_nxdomain(set, qname, apex).map(|_| Proof::Secure),
            DenialKind::Nsec3(set) => nsec3_nxdomain(set, qname, apex),
        }
    }

    fn nodata(&self, qname: &Name, qtype: RecordType, apex: &Name) -> Result<(), DnssecError> {
        match &self.kind {
            DenialKind::Nsec(set) => nsec_nodata(set, qname, qtype, apex),
            DenialKind::Nsec3(set) => nsec3_nodata(set, qname, qtype, apex),
        }
    }

    /// For a wildcard-expanded answer: the next closer name must not exist.
    fn wildcard_answer(&self, qname: &Name, labels: u8, apex: &Name) -> Result<(), DnssecError> {
        let next_closer = fqdn(qname.trim_to(labels as usize + 1));
        let ok = match &self.kind {
            DenialKind::Nsec(set) => nsec_covering(set, &next_closer, apex).is_some(),
            DenialKind::Nsec3(set) => nsec3_covering(set, &next_closer)?.is_some(),
        };
        if ok {
            Ok(())
        } else {
            Err(DnssecError::Bogus)
        }
    }
}

fn is_delegation(types: &hickory_proto::rr::RecordTypeSet) -> bool {
    types.contains(RecordType::NS) && !types.contains(RecordType::SOA)
}

/// NSEC whose span strictly covers `name` (owner < name < next, wrapping at
/// the end of the zone). Delegation NSECs above `name` are never used.
fn nsec_covering<'s>(
    set: &'s [(Name, NSEC)],
    name: &Name,
    apex: &Name,
) -> Option<&'s (Name, NSEC)> {
    if !apex.zone_of(name) {
        return None;
    }
    set.iter().find(|(owner, n)| {
        let next = n.next_domain_name();
        let inside = if owner < next {
            owner < name && name < next
        } else {
            name > owner
        };
        let blocked = strictly_below(name, owner)
            && (is_delegation(n.type_set()) || n.type_set().contains(RecordType::DNAME));
        inside && !blocked
    })
}

fn nsec_exact<'s>(set: &'s [(Name, NSEC)], name: &Name) -> Option<&'s NSEC> {
    set.iter().find(|(o, _)| o == name).map(|(_, n)| n)
}

/// Closest encloser implied by an NSEC covering `name`.
fn nsec_closest_encloser(owner: &Name, next: &Name, name: &Name, apex: &Name) -> Name {
    let a = common_ancestor(name, owner);
    let b = common_ancestor(name, next);
    let ce = if label_count(&a) >= label_count(&b) {
        a
    } else {
        b
    };
    if label_count(&ce) < label_count(apex) {
        apex.clone()
    } else {
        ce
    }
}

fn nsec_ds_status(set: &[(Name, NSEC)], child: &Name, apex: &Name) -> Result<Probe, DnssecError> {
    if let Some(n) = nsec_exact(set, child) {
        let t = n.type_set();
        if t.contains(RecordType::DS) || t.contains(RecordType::SOA) {
            return Err(DnssecError::Bogus);
        }
        if t.contains(RecordType::NS) {
            return Ok(Probe::Unsigned);
        }
        if t.contains(RecordType::CNAME) || t.contains(RecordType::DNAME) {
            return Ok(Probe::Stop);
        }
        return Ok(Probe::NoCut);
    }
    if let Some((_, n)) = nsec_covering(set, child, apex) {
        if strictly_below(n.next_domain_name(), child) {
            // Empty non-terminal: exists, holds no data, is no cut.
            return Ok(Probe::NoCut);
        }
        return Ok(Probe::Stop);
    }
    Err(DnssecError::Bogus)
}

fn nsec_nxdomain(set: &[(Name, NSEC)], qname: &Name, apex: &Name) -> Result<(), DnssecError> {
    let (owner, n) = nsec_covering(set, qname, apex).ok_or(DnssecError::Bogus)?;
    let next = n.next_domain_name();
    if strictly_below(next, qname) {
        // qname is an empty non-terminal, so it exists.
        return Err(DnssecError::Bogus);
    }
    let ce = nsec_closest_encloser(owner, next, qname, apex);
    let wc = wildcard_of(&ce).ok_or(DnssecError::Bogus)?;
    if nsec_exact(set, &wc).is_some() || nsec_covering(set, &wc, apex).is_none() {
        return Err(DnssecError::Bogus);
    }
    Ok(())
}

fn nsec_nodata(
    set: &[(Name, NSEC)],
    qname: &Name,
    qtype: RecordType,
    apex: &Name,
) -> Result<(), DnssecError> {
    if let Some(n) = nsec_exact(set, qname) {
        let t = n.type_set();
        if t.contains(qtype) || t.contains(RecordType::CNAME) || is_delegation(t) {
            return Err(DnssecError::Bogus);
        }
        return Ok(());
    }
    let (owner, n) = nsec_covering(set, qname, apex).ok_or(DnssecError::Bogus)?;
    let next = n.next_domain_name();
    if strictly_below(next, qname) {
        return Ok(()); // empty non-terminal
    }
    // Wildcard NODATA: the wildcard at the closest encloser lacks the type.
    let ce = nsec_closest_encloser(owner, next, qname, apex);
    let wc = wildcard_of(&ce).ok_or(DnssecError::Bogus)?;
    match nsec_exact(set, &wc) {
        Some(w) if !w.type_set().contains(qtype) && !w.type_set().contains(RecordType::CNAME) => {
            Ok(())
        }
        _ => Err(DnssecError::Bogus),
    }
}

// --- NSEC3 (RFC 5155) ---

const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Lowercase base32hex without padding (RFC 4648), as in NSEC3 owner names.
pub(crate) fn base32hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32HEX[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32HEX[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn nsec3_hash(n: &NSEC3, name: &Name) -> Result<String, DnssecError> {
    if n.iterations() > MAX_NSEC3_ITERATIONS {
        return Err(DnssecError::Indeterminate);
    }
    let digest = n
        .hash_algorithm()
        .hash(n.salt(), name, n.iterations())
        .map_err(|_| DnssecError::Indeterminate)?;
    Ok(base32hex(digest.as_ref()))
}

fn nsec3_owner_hash(owner: &Name) -> String {
    owner
        .iter()
        .next()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .unwrap_or_default()
}

fn nsec3_matching<'s>(
    set: &'s [(Name, NSEC3)],
    name: &Name,
) -> Result<Option<&'s NSEC3>, DnssecError> {
    for (owner, n) in set {
        if nsec3_owner_hash(owner) == nsec3_hash(n, name)? {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

fn nsec3_covering<'s>(
    set: &'s [(Name, NSEC3)],
    name: &Name,
) -> Result<Option<&'s NSEC3>, DnssecError> {
    for (owner, n) in set {
        let h = nsec3_hash(n, name)?;
        let o = nsec3_owner_hash(owner);
        let next = base32hex(n.next_hashed_owner_name());
        let inside = if o < next {
            o < h && h < next
        } else {
            h > o || h < next
        };
        if inside {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// Closest encloser proof (RFC 5155 7.2.1): the closest encloser has a
/// matching NSEC3 and the next closer name is covered. Returns the closest
/// encloser and the NSEC3 covering the next closer name.
fn nsec3_closest_encloser<'s>(
    set: &'s [(Name, NSEC3)],
    name: &Name,
    apex: &Name,
) -> Result<Option<(Name, &'s NSEC3)>, DnssecError> {
    let total = label_count(name);
    for k in (label_count(apex)..total).rev() {
        let ce = fqdn(name.trim_to(k));
        if let Some(m) = nsec3_matching(set, &ce)? {
            // Names below a delegation or DNAME are not denied by this zone.
            if (is_delegation(m.type_set()) && ce != *apex)
                || m.type_set().contains(RecordType::DNAME)
            {
                return Err(DnssecError::Bogus);
            }
            let next_closer = fqdn(name.trim_to(k + 1));
            return Ok(nsec3_covering(set, &next_closer)?.map(|c| (ce, c)));
        }
    }
    Ok(None)
}

fn nsec3_ds_status(set: &[(Name, NSEC3)], child: &Name, apex: &Name) -> Result<Probe, DnssecError> {
    if let Some(n) = nsec3_matching(set, child)? {
        let t = n.type_set();
        if t.contains(RecordType::DS) || t.contains(RecordType::SOA) {
            return Err(DnssecError::Bogus);
        }
        if t.contains(RecordType::NS) {
            return Ok(Probe::Unsigned);
        }
        if t.contains(RecordType::CNAME) || t.contains(RecordType::DNAME) {
            return Ok(Probe::Stop);
        }
        return Ok(Probe::NoCut);
    }
    match nsec3_closest_encloser(set, child, apex)? {
        // Opt-out span: an unsigned delegation may exist here (RFC 5155 6, 8.6).
        Some((_, cover)) if cover.opt_out() => Ok(Probe::Unsigned),
        Some(_) => Ok(Probe::Stop),
        None => Err(DnssecError::Bogus),
    }
}

fn nsec3_nxdomain(set: &[(Name, NSEC3)], qname: &Name, apex: &Name) -> Result<Proof, DnssecError> {
    if nsec3_matching(set, qname)?.is_some() {
        return Err(DnssecError::Bogus);
    }
    let (ce, cover) = nsec3_closest_encloser(set, qname, apex)?.ok_or(DnssecError::Bogus)?;
    let wc = wildcard_of(&ce).ok_or(DnssecError::Bogus)?;
    if nsec3_matching(set, &wc)?.is_some() || nsec3_covering(set, &wc)?.is_none() {
        return Err(DnssecError::Bogus);
    }
    Ok(if cover.opt_out() {
        Proof::Insecure
    } else {
        Proof::Secure
    })
}

fn nsec3_nodata(
    set: &[(Name, NSEC3)],
    qname: &Name,
    qtype: RecordType,
    apex: &Name,
) -> Result<(), DnssecError> {
    if let Some(n) = nsec3_matching(set, qname)? {
        let t = n.type_set();
        if t.contains(qtype)
            || t.contains(RecordType::CNAME)
            || (is_delegation(t) && qtype != RecordType::DS)
        {
            return Err(DnssecError::Bogus);
        }
        return Ok(());
    }
    // Wildcard NODATA (RFC 5155 7.2.5).
    let (ce, _) = nsec3_closest_encloser(set, qname, apex)?.ok_or(DnssecError::Bogus)?;
    let wc = wildcard_of(&ce).ok_or(DnssecError::Bogus)?;
    match nsec3_matching(set, &wc)? {
        Some(w) if !w.type_set().contains(qtype) && !w.type_set().contains(RecordType::CNAME) => {
            Ok(())
        }
        _ => Err(DnssecError::Bogus),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::{Nsec3HashAlgorithm, PublicKey, PublicKeyBuf};
    use hickory_proto::rr::RecordType as T;

    fn nsec3(
        alg: Nsec3HashAlgorithm,
        opt_out: bool,
        it: u16,
        salt: Vec<u8>,
        next: Vec<u8>,
        types: impl IntoIterator<Item = RecordType>,
    ) -> NSEC3 {
        NSEC3::try_new(alg, opt_out, it, salt, next, types).unwrap()
    }

    fn n(s: &str) -> Name {
        fqdn(Name::from_ascii(s).unwrap())
    }

    #[test]
    fn root_ds_matches_hickorys_builtin_root_keys() {
        let builtin = hickory_proto::dnssec::TrustAnchors::default();
        let root = TrustAnchors::root();
        assert_eq!(builtin.len(), 2);
        for i in 0..builtin.len() {
            let pk = builtin.get(i).unwrap();
            let key = DNSKEY::new(
                true,
                true,
                false,
                PublicKeyBuf::new(pk.public_bytes().to_vec(), pk.algorithm()),
            );
            let tag = key.calculate_key_tag().unwrap();
            let (_, ds) = root
                .anchors
                .iter()
                .find(|(_, d)| d.key_tag() == tag)
                .expect("tag in root anchors");
            assert!(ds.covers(&Name::root(), &key).unwrap(), "digest for {tag}");
        }
    }

    #[test]
    fn base32hex_known_vector() {
        // RFC 4648 test vectors (base32hex, no padding).
        assert_eq!(base32hex(b"f"), "co");
        assert_eq!(base32hex(b"foob"), "cpnmuog");
        assert_eq!(base32hex(b"fooba"), "cpnmuoj1");
        assert_eq!(base32hex(b"foobar"), "cpnmuoj1e8");
    }

    #[test]
    fn nsec3_hash_matches_rfc5155_example() {
        // RFC 5155 appendix A: salt aabbccdd, 12 iterations.
        let p = nsec3(
            Nsec3HashAlgorithm::SHA1,
            false,
            12,
            vec![0xaa, 0xbb, 0xcc, 0xdd],
            vec![0; 20],
            [],
        );
        assert_eq!(
            nsec3_hash(&p, &n("example.")).unwrap(),
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
        );
        assert_eq!(
            nsec3_hash(&p, &n("a.example.")).unwrap(),
            "35mthgpgcu1qg68fab165klnsnk3dpvl"
        );
    }

    /// Builds an NSEC3 record set over `names` in `apex` (sorted by hash),
    /// with `opt_out` and the given types per name.
    fn nsec3_chain(
        apex: &str,
        names: &[(&str, &[RecordType])],
        opt_out: bool,
    ) -> Vec<(Name, NSEC3)> {
        let params = nsec3(Nsec3HashAlgorithm::SHA1, false, 0, vec![], vec![0; 20], []);
        let mut hashed: Vec<(Vec<u8>, String, Vec<RecordType>)> = names
            .iter()
            .map(|(name, types)| {
                let raw = Nsec3HashAlgorithm::SHA1
                    .hash(&[], &n(name), 0)
                    .unwrap()
                    .as_ref()
                    .to_vec();
                (
                    raw.clone(),
                    nsec3_hash(&params, &n(name)).unwrap(),
                    types.to_vec(),
                )
            })
            .collect();
        hashed.sort_by(|a, b| a.1.cmp(&b.1));
        (0..hashed.len())
            .map(|i| {
                let next = hashed[(i + 1) % hashed.len()].0.clone();
                let owner = n(&format!("{}.{}", hashed[i].1, apex));
                (
                    owner,
                    nsec3(
                        Nsec3HashAlgorithm::SHA1,
                        opt_out,
                        0,
                        vec![],
                        next,
                        hashed[i].2.clone(),
                    ),
                )
            })
            .collect()
    }

    #[test]
    fn nsec3_nxdomain_and_nodata() {
        let apex = n("example.");
        let set = nsec3_chain(
            "example.",
            &[
                ("example.", &[T::SOA, T::NS, T::DNSKEY]),
                ("www.example.", &[T::A]),
                ("mail.example.", &[T::MX]),
            ],
            false,
        );
        assert_eq!(
            nsec3_nxdomain(&set, &n("nope.example."), &apex),
            Ok(Proof::Secure)
        );
        assert_eq!(
            nsec3_nxdomain(&set, &n("www.example."), &apex),
            Err(DnssecError::Bogus)
        );
        assert_eq!(
            nsec3_nodata(&set, &n("www.example."), T::AAAA, &apex),
            Ok(())
        );
        assert_eq!(
            nsec3_nodata(&set, &n("www.example."), T::A, &apex),
            Err(DnssecError::Bogus)
        );
        assert!(matches!(
            nsec3_ds_status(&set, &n("www.example."), &apex),
            Ok(Probe::NoCut)
        ));
        assert!(matches!(
            nsec3_ds_status(&set, &n("nope.example."), &apex),
            Ok(Probe::Stop)
        ));
    }

    #[test]
    fn nsec3_insecure_delegation_and_opt_out() {
        let apex = n("example.");
        let set = nsec3_chain(
            "example.",
            &[("example.", &[T::SOA, T::NS]), ("sub.example.", &[T::NS])],
            false,
        );
        assert!(matches!(
            nsec3_ds_status(&set, &n("sub.example."), &apex),
            Ok(Probe::Unsigned)
        ));
        let with_ds = nsec3_chain(
            "example.",
            &[
                ("example.", &[T::SOA, T::NS]),
                ("sub.example.", &[T::NS, T::DS]),
            ],
            false,
        );
        assert_eq!(
            nsec3_ds_status(&with_ds, &n("sub.example."), &apex).err(),
            Some(DnssecError::Bogus)
        );
        // Opt-out: an unlisted name inside an opt-out span is an unsigned delegation.
        let opt = nsec3_chain(
            "example.",
            &[
                ("example.", &[T::SOA, T::NS]),
                ("signed.example.", &[T::NS, T::DS]),
            ],
            true,
        );
        assert!(matches!(
            nsec3_ds_status(&opt, &n("unlisted.example."), &apex),
            Ok(Probe::Unsigned)
        ));
        // Without the closest encloser's NSEC3 the opt-out span proves nothing.
        let no_ce: Vec<_> = opt
            .iter()
            .filter(|(_, r)| !r.type_set().contains(T::SOA))
            .cloned()
            .collect();
        let r = nsec3_ds_status(&no_ce, &n("unlisted.example."), &apex);
        assert!(matches!(r, Err(DnssecError::Bogus)));
    }

    #[test]
    fn nsec3_high_iterations_are_indeterminate() {
        let p = nsec3(
            Nsec3HashAlgorithm::SHA1,
            false,
            500,
            vec![],
            vec![0; 20],
            [],
        );
        assert_eq!(
            nsec3_hash(&p, &n("example.")),
            Err(DnssecError::Indeterminate)
        );
    }

    #[test]
    fn nsec_delegation_record_does_not_deny_names_below_it() {
        let apex = n("example.");
        let set = vec![
            (
                n("example."),
                NSEC::new(
                    n("sub.example."),
                    [T::SOA, T::NS, T::DNSKEY, T::NSEC, T::RRSIG],
                ),
            ),
            (
                n("sub.example."),
                NSEC::new(n("www.example."), [T::NS, T::NSEC, T::RRSIG]),
            ),
            (
                n("www.example."),
                NSEC::new(n("example."), [T::A, T::NSEC, T::RRSIG]),
            ),
        ];
        assert!(nsec_covering(&set, &n("x.sub.example."), &apex).is_none());
        assert!(nsec_covering(&set, &n("x.example."), &apex).is_some());
        assert!(nsec_covering(&set, &n("zzz.example."), &apex).is_some());
        assert!(matches!(
            nsec_ds_status(&set, &n("sub.example."), &apex),
            Ok(Probe::Unsigned)
        ));
    }

    #[test]
    fn ds_line_variants() {
        assert!(parse_ds_line("x. DS 1 13 2 AB").is_some());
        assert!(parse_ds_line("x. 60 DS 1 13 2 AB").is_some());
        assert!(parse_ds_line("x. 60 IN DS 1 13 2 AB CD").is_some());
        assert!(parse_ds_line("x. CH DS 1 13 2 AB").is_none());
        assert!(parse_ds_line("x. DS 1 13 2").is_none());
        assert!(parse_ds_line("x. DS 70000 13 2 AB").is_none());
    }

    // --- resource limits (KeyTrap) ---

    struct NoNetwork;

    impl Upstream for NoNetwork {
        fn exchange(&mut self, _q: &[u8]) -> Result<Vec<u8>, TransportError> {
            Err(TransportError::Io("no network in unit tests".into()))
        }
    }

    const NOW: u32 = 1_800_000_000;

    /// `n` zone keys with one shared key tag (+k / -k on two even bytes).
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

    /// An A record at `owner` with `sigs` garbage RRSIGs from `zone`, all
    /// with key tag `tag` and a valid time window.
    fn signed_garbage(owner: &Name, zone: &Name, tag: u16, sigs: usize) -> Vec<Record> {
        let mut out = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
        )];
        for i in 0..sigs {
            let input = hickory_proto::dnssec::rdata::SigInput {
                type_covered: T::A,
                algorithm: Algorithm::ECDSAP256SHA256,
                num_labels: owner.num_labels(),
                original_ttl: 300,
                sig_expiration: SerialNumber::new(NOW + 3600),
                sig_inception: SerialNumber::new(NOW - 3600),
                key_tag: tag,
                signer_name: zone.clone(),
            };
            let sig = RRSIG::from_sig(input, vec![i as u8 + 1; 64]);
            out.push(Record::from_rdata(
                owner.clone(),
                300,
                RData::DNSSEC(DNSSECRData::RRSIG(sig)),
            ));
        }
        out
    }

    #[test]
    fn failed_verifications_per_rrset_are_capped() {
        let anchors = TrustAnchors::root();
        let mut up = NoNetwork;
        let w = Walker::new(&mut up, &anchors, NOW as u64);
        let (zone, owner) = (n("example."), n("www.example."));
        let keys = colliding_keys(MAX_DNSKEYS);
        let tag = keys[0].calculate_key_tag().unwrap();
        // 16 keys x 8 RRSIGs would be 128 attempts without the cap.
        let section = signed_garbage(&owner, &zone, tag, MAX_RRSIGS_PER_RRSET);
        let r = w.verify_rrset(&owner, T::A, &section, &zone, &keys);
        assert!(matches!(r, Err(DnssecError::Indeterminate)));
        assert_eq!(w.verifications.get(), MAX_FAILED_PER_RRSET);
    }

    #[test]
    fn too_many_rrsigs_are_indeterminate_without_crypto() {
        let anchors = TrustAnchors::root();
        let mut up = NoNetwork;
        let w = Walker::new(&mut up, &anchors, NOW as u64);
        let (zone, owner) = (n("example."), n("www.example."));
        let keys = colliding_keys(1);
        let tag = keys[0].calculate_key_tag().unwrap();
        let section = signed_garbage(&owner, &zone, tag, MAX_RRSIGS_PER_RRSET + 1);
        let r = w.verify_rrset(&owner, T::A, &section, &zone, &keys);
        assert!(matches!(r, Err(DnssecError::Indeterminate)));
        assert_eq!(w.verifications.get(), 0);
    }

    #[test]
    fn total_verifications_per_lookup_are_capped() {
        let anchors = TrustAnchors::root();
        let mut up = NoNetwork;
        let w = Walker::new(&mut up, &anchors, NOW as u64);
        let (zone, owner) = (n("example."), n("www.example."));
        let keys = colliding_keys(1);
        let tag = keys[0].calculate_key_tag().unwrap();
        let section = signed_garbage(&owner, &zone, tag, 1);
        // One failed verification per RRset: Bogus until the budget is gone.
        for _ in 0..MAX_VERIFICATIONS {
            let r = w.verify_rrset(&owner, T::A, &section, &zone, &keys);
            assert!(matches!(r, Err(DnssecError::Bogus)));
        }
        let r = w.verify_rrset(&owner, T::A, &section, &zone, &keys);
        assert!(matches!(r, Err(DnssecError::Indeterminate)));
        assert_eq!(w.verifications.get(), MAX_VERIFICATIONS);
    }

    #[test]
    fn too_many_denial_records_are_indeterminate_without_crypto() {
        let anchors = TrustAnchors::root();
        let mut up = NoNetwork;
        let w = Walker::new(&mut up, &anchors, NOW as u64);
        let zone = n("example.");
        let section: Vec<Record> = (0..=MAX_DENIAL_RECORDS)
            .map(|i| {
                let owner = n(&format!("n{i:02}.example."));
                let next = n(&format!("n{:02}.example.", i + 1));
                Record::from_rdata(
                    owner,
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, [T::A]))),
                )
            })
            .collect();
        let r = w.denial(&section, &zone, &colliding_keys(1));
        assert!(matches!(r, Err(DnssecError::Indeterminate)));
        assert_eq!(w.verifications.get(), 0);
    }

    #[cfg(feature = "testzone")]
    #[test]
    fn normal_lookups_stay_well_within_the_budget() {
        let zones = crate::testzone::test_zones();
        let anchors = TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap();
        struct Direct<'z>(&'z crate::testzone::TestZones);
        impl Upstream for Direct<'_> {
            fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
                Ok(self.0.answer(q))
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for name in [
            "www.secure.blindfold.test.",
            "www.optout.nsec3.blindfold.test.",
            "nope.nsec3.blindfold.test.",
            "alias.secure.blindfold.test.",
        ] {
            let mut up = Direct(&zones);
            let mut w = Walker::new(&mut up, &anchors, now);
            w.resolve(&n(name)).unwrap();
            let used = w.verifications.get();
            assert!(
                used <= MAX_VERIFICATIONS / 2,
                "{name}: {used} verifications"
            );
        }
    }
}
