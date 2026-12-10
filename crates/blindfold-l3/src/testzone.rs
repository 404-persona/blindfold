//! Signed in-process test zones (feature `testzone`).
//!
//! Six zones, signed at construction with fresh ECDSA P-256 keys
//! (algorithm 13), one combined key (flags 257) per signed zone:
//!
//! - `blindfold.test.`: signed with NSEC; the trust anchor is its DS
//!   ([`TestZones::anchor_ds`]).
//! - `secure.blindfold.test.`: signed, delegated with DS. Also has
//!   `alias` CNAME `www.insecure.blindfold.test.` and the CNAME loop
//!   `self` CNAME `self.secure.blindfold.test.`, and at the apex MX
//!   `10 mail.secure.blindfold.test.` and TXT `"v=blindfold secure"`.
//! - `insecure.blindfold.test.`: unsigned, delegated without DS; the parent's
//!   signed NSEC for the delegation proves the missing DS. Also has `alias`
//!   CNAME `www.insecure.blindfold.test.`, the loop `loop` CNAME
//!   `loop.insecure.blindfold.test.`, `bad` CNAME `www.bogus.blindfold.test.`
//!   TXT `"v=blindfold insecure"` at `www`, and the CNAMEs into the signed
//!   zone `gone` CNAME `nope.secure.blindfold.test.` (a proven NXDOMAIN) and
//!   `tosecure` CNAME `www.secure.blindfold.test.`.
//! - `bogus.blindfold.test.`: signed, delegated with DS, but the A record of
//!   `www` and its TXT record (signed as `"v=blindfold original"`, served as
//!   `"v=blindfold forged"`) were changed after signing.
//! - `nsec3.blindfold.test.`: signed with NSEC3 (SHA-1, 5 iterations, salt
//!   ab04), delegated with DS. Holds the unsigned opt-out delegation
//!   `optout.nsec3.blindfold.test.`, which has no NSEC3 record of its own;
//!   only the NSEC3 whose span covers it has the opt-out flag.
//! - `optout.nsec3.blindfold.test.`: unsigned.
//!
//! Every zone has `www` with A 192.0.2.53 and AAAA 2001:db8::53. The parent
//! also has `ns.blindfold.test.` with only an A record (for NODATA) and
//! `big.blindfold.test.` with a TXT set of about 2 KB (larger than any
//! padded UDP query, for transport tests).
//!
//! [`TestZones::answer`] answers like a recursive resolver that knows these
//! zones: each query is answered from the deepest zone holding the name,
//! except DS at a child apex, which the parent answers, and CNAMEs are
//! followed across zones (at most 8 steps). RRSIGs and NSEC/NSEC3 proofs
//! are included when the query has the DO bit. The root is no zone here,
//! except that `. NS` gets an unsigned NOERROR answer (`ns.blindfold.test.`),
//! like the fixed query a pair is measured with; anything else at the root
//! is REFUSED.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::crypto::EcdsaSigningKey;
use hickory_proto::dnssec::rdata::{DNSSECRData, SigInput, DNSKEY, DS, NSEC, NSEC3, RRSIG};
use hickory_proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm, SigningKey, TBS};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, SOA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};

/// Signatures are valid from one hour before construction ...
pub const SIGNATURE_INCEPTION_SKEW: u64 = 3600;
/// ... until 30 days after it.
pub const SIGNATURE_LIFETIME: u64 = 30 * 24 * 3600;

const ALG: Algorithm = Algorithm::ECDSAP256SHA256;
const TTL: u32 = 3600;
const NEG_TTL: u32 = 300;
/// CNAME steps `answer` follows.
const MAX_CHASE: usize = 8;
/// NSEC3 parameters of nsec3.blindfold.test (chosen so that `nope` and the
/// opt-out delegation hash into different spans).
const NSEC3_ITERATIONS: u16 = 5;
const NSEC3_SALT: [u8; 2] = [0xab, 0x04];

/// The test zones, signed with keys created in this process.
pub struct TestZones {
    zones: Vec<Zone>,
    anchor: String,
    /// `ns.` under the top zone, for the answer to `. NS`.
    ns: Name,
}

struct Zone {
    apex: Name,
    parent: Option<usize>,
    signed: bool,
    /// owner -> type -> RRset (canonical name order).
    nodes: BTreeMap<Name, BTreeMap<u16, RRset>>,
    /// Set when the zone is signed with NSEC3 instead of NSEC.
    nsec3: Option<Nsec3Chain>,
}

struct Nsec3Chain {
    iterations: u16,
    salt: Vec<u8>,
    /// (base32hex hash, NSEC3 RRset), sorted by hash.
    records: Vec<(String, RRset)>,
}

impl Nsec3Chain {
    fn hash(&self, n: &Name) -> String {
        nsec3_hash(n, &self.salt, self.iterations).1
    }

    fn matching(&self, n: &Name) -> Option<&RRset> {
        let h = self.hash(n);
        self.records.iter().find(|(o, _)| *o == h).map(|(_, s)| s)
    }

    fn covering(&self, n: &Name) -> Option<&RRset> {
        let h = self.hash(n);
        let count = self.records.len();
        (0..count)
            .find(|&i| in_span(&self.records[i].0, &self.records[(i + 1) % count].0, &h))
            .map(|i| &self.records[i].1)
    }
}

fn nsec3_hash(n: &Name, salt: &[u8], iterations: u16) -> (Vec<u8>, String) {
    let raw = Nsec3HashAlgorithm::SHA1
        .hash(salt, n, iterations)
        .expect("NSEC3 hash")
        .as_ref()
        .to_vec();
    let text = crate::dnssec::base32hex(&raw);
    (raw, text)
}

/// `h` lies strictly inside the span from `owner` to `next` (wrapping).
fn in_span(owner: &str, next: &str, h: &str) -> bool {
    if owner < next {
        owner < h && h < next
    } else {
        h > owner || h < next
    }
}

#[derive(Default)]
struct Filled {
    answers: Vec<Record>,
    authorities: Vec<Record>,
    rcode: ResponseCode,
    /// CNAME target to continue with.
    next: Option<Name>,
}

struct RRset {
    records: Vec<Record>,
    sigs: Vec<Record>,
}

struct ZoneKey {
    key: EcdsaSigningKey,
    dnskey: DNSKEY,
    tag: u16,
}

impl ZoneKey {
    fn generate() -> Self {
        let pkcs8 = EcdsaSigningKey::generate_pkcs8(ALG).expect("generate P-256 key");
        let key = EcdsaSigningKey::from_pkcs8(&pkcs8, ALG).expect("load P-256 key");
        let public = key.to_public_key().expect("public key");
        let dnskey = DNSKEY::new(true, true, false, public);
        let tag = dnskey.calculate_key_tag().expect("key tag");
        ZoneKey { key, dnskey, tag }
    }

    fn ds(&self, apex: &Name) -> DS {
        let digest = self
            .dnskey
            .to_digest(apex, DigestType::SHA256)
            .expect("DS digest");
        DS::new(self.tag, ALG, DigestType::SHA256, digest.as_ref().to_vec())
    }
}

std::thread_local! {
    /// The top zone the zones are built under while [`test_zones_under`]
    /// runs on this thread (`None`: `blindfold.test.`).
    static TOP: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// The usual top zone; every name below is written under it and moved
/// under another top by [`test_zones_under`].
const DEFAULT_TOP: &str = "blindfold.test.";

fn name(s: &str) -> Name {
    let moved = TOP.with(|t| {
        let top = t.borrow();
        let top = top.as_deref()?;
        if s.ends_with(top) {
            return None;
        }
        s.strip_suffix(DEFAULT_TOP).map(|head| format!("{head}{top}"))
    });
    let mut n = Name::from_ascii(moved.as_deref().unwrap_or(s)).expect("test zone name");
    n.set_fqdn(true);
    n
}

/// Zone contents before signing.
struct Builder {
    apex: Name,
    data: BTreeMap<Name, BTreeMap<u16, Vec<Record>>>,
    delegations: Vec<Name>,
    /// NSEC3 (iterations, salt) instead of NSEC.
    nsec3: Option<(u16, Vec<u8>)>,
}

impl Builder {
    fn new(apex: &str) -> Self {
        let mut b = Builder {
            apex: name(apex),
            data: BTreeMap::new(),
            delegations: Vec::new(),
            nsec3: None,
        };
        let soa = SOA::new(
            name("ns.blindfold.test."),
            name("hostmaster.blindfold.test."),
            1,
            3600,
            600,
            86400,
            NEG_TTL,
        );
        b.add(apex, RData::SOA(soa));
        b.add(apex, RData::NS(NS(name("ns.blindfold.test."))));
        b
    }

    fn add(&mut self, owner: &str, rdata: RData) {
        let owner = name(owner);
        let rtype = u16::from(rdata.record_type());
        let rec = Record::from_rdata(owner.clone(), TTL, rdata);
        self.data
            .entry(owner)
            .or_default()
            .entry(rtype)
            .or_default()
            .push(rec);
    }

    fn www(&mut self, a: Ipv4Addr) {
        let www = format!("www.{}", self.apex.to_ascii());
        self.add(&www, RData::A(A(a)));
        self.add(&www, RData::AAAA(AAAA(www_aaaa())));
    }

    fn cname(&mut self, owner: &str, target: &str) {
        self.add(owner, RData::CNAME(CNAME(name(target))));
    }

    fn delegate(&mut self, child: &str, ds: Option<DS>) {
        self.add(child, RData::NS(NS(name("ns.blindfold.test."))));
        if let Some(ds) = ds {
            self.add(child, RData::DNSSEC(DNSSECRData::DS(ds)));
        }
        self.delegations.push(name(child));
    }

    fn txt(&mut self, owner: &str, text: &str) {
        self.add(owner, RData::TXT(txt(text)));
    }

    /// Signs (when `key` is given) and freezes the zone. Each `tamper` entry
    /// replaces the data of one RRset after signing.
    fn finish(
        mut self,
        key: Option<&ZoneKey>,
        window: (u32, u32),
        tamper: &[(&str, RData)],
    ) -> Zone {
        let mut chain = None;
        if let Some(k) = key {
            let apex = self.apex.to_ascii();
            self.add(&apex, RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey.clone())));
        }
        if let (Some(k), Some((iterations, salt))) = (key, self.nsec3.clone()) {
            chain = Some(self.nsec3_chain(k, window, iterations, salt));
        } else if key.is_some() {
            // NSEC chain over all owner names, in canonical order.
            let owners: Vec<Name> = self.data.keys().cloned().collect();
            for (i, owner) in owners.iter().enumerate() {
                let next = owners[(i + 1) % owners.len()].clone();
                let types: Vec<RecordType> = self.data[owner]
                    .keys()
                    .map(|t| RecordType::from(*t))
                    .collect();
                let nsec = NSEC::new_cover_self(next, types);
                let rec = Record::from_rdata(
                    owner.clone(),
                    NEG_TTL,
                    RData::DNSSEC(DNSSECRData::NSEC(nsec)),
                );
                self.data
                    .get_mut(owner)
                    .unwrap()
                    .entry(u16::from(RecordType::NSEC))
                    .or_default()
                    .push(rec);
            }
        }
        let mut nodes = BTreeMap::new();
        for (owner, sets) in self.data {
            let mut out = BTreeMap::new();
            for (t, records) in sets {
                let rtype = RecordType::from(t);
                let delegation_ns = rtype == RecordType::NS && self.delegations.contains(&owner);
                let sigs = match key {
                    Some(k) if !delegation_ns => {
                        vec![sign(&owner, rtype, &records, &self.apex, k, window)]
                    }
                    _ => Vec::new(),
                };
                out.insert(t, RRset { records, sigs });
            }
            nodes.insert(owner, out);
        }
        for (owner, rdata) in tamper {
            let set = nodes
                .get_mut(&name(owner))
                .and_then(|n: &mut BTreeMap<u16, RRset>| n.get_mut(&u16::from(rdata.record_type())))
                .expect("tampered RRset exists");
            for r in &mut set.records {
                r.data = rdata.clone();
            }
        }
        Zone {
            apex: self.apex,
            parent: None,
            signed: key.is_some(),
            nodes,
            nsec3: chain,
        }
    }

    /// Signed NSEC3 chain. Delegations without DS get no NSEC3 (opt-out);
    /// the NSEC3 whose span covers such a delegation has the opt-out flag.
    fn nsec3_chain(
        &self,
        k: &ZoneKey,
        window: (u32, u32),
        iterations: u16,
        salt: Vec<u8>,
    ) -> Nsec3Chain {
        let unsigned_cut = |o: &Name| {
            self.delegations.contains(o) && !self.data[o].contains_key(&u16::from(RecordType::DS))
        };
        let mut hashed: Vec<(Vec<u8>, String, &Name)> = self
            .data
            .keys()
            .filter(|o| !unsigned_cut(o))
            .map(|o| {
                let (raw, text) = nsec3_hash(o, &salt, iterations);
                (raw, text, o)
            })
            .collect();
        hashed.sort_by(|a, b| a.1.cmp(&b.1));
        let opted_out: Vec<String> = self
            .data
            .keys()
            .filter(|o| unsigned_cut(o))
            .map(|o| nsec3_hash(o, &salt, iterations).1)
            .collect();
        let count = hashed.len();
        let mut records = Vec::new();
        for i in 0..count {
            let (_, text, owner) = &hashed[i];
            let (next_raw, next_text, _) = &hashed[(i + 1) % count];
            let opt_out = opted_out.iter().any(|h| in_span(text, next_text, h));
            let types: Vec<RecordType> = self.data[*owner]
                .keys()
                .map(|t| RecordType::from(*t))
                .chain([RecordType::RRSIG])
                .collect();
            let rdata = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                opt_out,
                iterations,
                salt.clone(),
                next_raw.clone(),
                types,
            )
            .expect("NSEC3 record");
            let owner_name = name(&format!("{}.{}", text, self.apex.to_ascii()));
            let rec = Record::from_rdata(
                owner_name.clone(),
                NEG_TTL,
                RData::DNSSEC(DNSSECRData::NSEC3(rdata)),
            );
            let sig = sign(
                &owner_name,
                RecordType::NSEC3,
                std::slice::from_ref(&rec),
                &self.apex,
                k,
                window,
            );
            records.push((
                text.clone(),
                RRset {
                    records: vec![rec],
                    sigs: vec![sig],
                },
            ));
        }
        Nsec3Chain {
            iterations,
            salt,
            records,
        }
    }
}

fn sign(
    owner: &Name,
    rtype: RecordType,
    records: &[Record],
    apex: &Name,
    k: &ZoneKey,
    window: (u32, u32),
) -> Record {
    let ttl = records[0].ttl;
    let input = SigInput {
        type_covered: rtype,
        algorithm: ALG,
        num_labels: owner.num_labels(),
        original_ttl: ttl,
        sig_expiration: SerialNumber::new(window.1),
        sig_inception: SerialNumber::new(window.0),
        key_tag: k.tag,
        signer_name: apex.clone(),
    };
    let tbs = TBS::from_input(owner, DNSClass::IN, &input, records.iter()).expect("signed data");
    let sig = k.key.sign(&tbs).expect("sign");
    Record::from_rdata(
        owner.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
    )
}

fn txt(text: &str) -> TXT {
    TXT::try_new(std::iter::once(text.as_bytes().to_vec())).expect("short TXT string")
}

fn www_a() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 53)
}

fn www_aaaa() -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)
}

/// Builds and signs the test zones with fresh keys.
pub fn test_zones() -> TestZones {
    build_zones()
}

/// Like [`test_zones`], with every zone moved from `blindfold.test.` to
/// `top` (for example `blindfold.example.`: `www.secure.blindfold.example.`
/// and so on), and the trust anchor for `top`. For front ends that answer
/// names under `.test` locally and never look them up.
pub fn test_zones_under(top: &str) -> TestZones {
    let mut top = top.to_ascii_lowercase();
    if !top.ends_with('.') {
        top.push('.');
    }
    /// Resets `TOP` also when building panics, so the thread's next
    /// `test_zones` is under `blindfold.test.` again.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TOP.with(|t| *t.borrow_mut() = None);
        }
    }
    TOP.with(|t| *t.borrow_mut() = Some(top));
    let _reset = Reset;
    build_zones()
}

fn build_zones() -> TestZones {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let window = (
        now.saturating_sub(SIGNATURE_INCEPTION_SKEW) as u32,
        (now + SIGNATURE_LIFETIME) as u32,
    );
    let top_key = ZoneKey::generate();
    let secure_key = ZoneKey::generate();
    let bogus_key = ZoneKey::generate();

    let nsec3_key = ZoneKey::generate();

    let mut secure = Builder::new("secure.blindfold.test.");
    secure.www(www_a());
    secure.cname(
        "alias.secure.blindfold.test.",
        "www.insecure.blindfold.test.",
    );
    secure.cname("self.secure.blindfold.test.", "self.secure.blindfold.test.");
    secure.add(
        "secure.blindfold.test.",
        RData::MX(MX::new(10, name("mail.secure.blindfold.test."))),
    );
    secure.txt("secure.blindfold.test.", "v=blindfold secure");
    let secure = secure.finish(Some(&secure_key), window, &[]);

    let mut insecure = Builder::new("insecure.blindfold.test.");
    insecure.www(www_a());
    insecure.cname(
        "alias.insecure.blindfold.test.",
        "www.insecure.blindfold.test.",
    );
    insecure.cname(
        "loop.insecure.blindfold.test.",
        "loop.insecure.blindfold.test.",
    );
    insecure.cname("bad.insecure.blindfold.test.", "www.bogus.blindfold.test.");
    insecure.txt("www.insecure.blindfold.test.", "v=blindfold insecure");
    insecure.cname("gone.insecure.blindfold.test.", "nope.secure.blindfold.test.");
    insecure.cname("tosecure.insecure.blindfold.test.", "www.secure.blindfold.test.");
    let insecure = insecure.finish(None, window, &[]);

    // Signed over a different address, then changed to the usual one.
    let mut bogus = Builder::new("bogus.blindfold.test.");
    bogus.www(Ipv4Addr::new(198, 51, 100, 66));
    bogus.txt("www.bogus.blindfold.test.", "v=blindfold original");
    let bogus = bogus.finish(
        Some(&bogus_key),
        window,
        &[
            ("www.bogus.blindfold.test.", RData::A(A(www_a()))),
            (
                "www.bogus.blindfold.test.",
                RData::TXT(txt("v=blindfold forged")),
            ),
        ],
    );

    let mut nsec3 = Builder::new("nsec3.blindfold.test.");
    nsec3.nsec3 = Some((NSEC3_ITERATIONS, NSEC3_SALT.to_vec()));
    nsec3.www(www_a());
    nsec3.delegate("optout.nsec3.blindfold.test.", None);
    let nsec3 = nsec3.finish(Some(&nsec3_key), window, &[]);

    let mut optout = Builder::new("optout.nsec3.blindfold.test.");
    optout.www(www_a());
    let optout = optout.finish(None, window, &[]);

    let mut top = Builder::new("blindfold.test.");
    top.www(www_a());
    top.add(
        "ns.blindfold.test.",
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    );
    top.add(
        "big.blindfold.test.",
        RData::TXT(TXT::try_new((0..8).map(|_| vec![b'x'; 255])).expect("8 strings of 255 bytes")),
    );
    top.delegate("secure.blindfold.test.", Some(secure_key.ds(&secure.apex)));
    top.delegate("insecure.blindfold.test.", None);
    top.delegate("bogus.blindfold.test.", Some(bogus_key.ds(&bogus.apex)));
    top.delegate("nsec3.blindfold.test.", Some(nsec3_key.ds(&nsec3.apex)));
    let top = top.finish(Some(&top_key), window, &[]);

    let ds = top_key.ds(&top.apex);
    let anchor = format!(
        "{} {TTL} IN DS {} {} 2 {}\n",
        top.apex.to_ascii(),
        ds.key_tag(),
        u8::from(ALG),
        ds.digest()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    );

    let mut zones = vec![top, secure, insecure, bogus, nsec3, optout];
    for z in &mut zones[1..5] {
        z.parent = Some(0);
    }
    zones[5].parent = Some(4);
    TestZones { zones, anchor, ns: name("ns.blindfold.test.") }
}

impl TestZones {
    /// The DS record of the top zone (`blindfold.test.`) in presentation format, one line,
    /// for [`crate::TrustAnchors::from_ds_file`].
    pub fn anchor_ds(&self) -> String {
        self.anchor.clone()
    }

    /// Answers one DNS query in wire format. Never panics; a message that
    /// cannot be parsed gets FORMERR.
    pub fn answer(&self, query: &[u8]) -> Vec<u8> {
        let msg = match Message::from_vec(query) {
            Ok(m) if m.metadata.message_type == MessageType::Query && m.queries.len() == 1 => m,
            _ => return formerr(query),
        };
        let q = msg.queries[0].clone();
        let dnssec_ok = msg
            .edns
            .as_ref()
            .map(|e| e.flags().dnssec_ok)
            .unwrap_or(false);

        let mut resp = Message::new(msg.metadata.id, MessageType::Response, msg.metadata.op_code);
        resp.metadata.recursion_desired = msg.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.authoritative = true;
        resp.add_query(q.clone());
        if msg.edns.is_some() {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.set_dnssec_ok(dnssec_ok);
            resp.set_edns(edns);
        }

        let mut qname = q.name.clone();
        qname.set_fqdn(true);
        if qname.is_root()
            && q.query_type == RecordType::NS
            && q.query_class == DNSClass::IN
            && msg.metadata.op_code == OpCode::Query
        {
            resp.add_answer(Record::from_rdata(Name::root(), TTL, RData::NS(NS(self.ns.clone()))));
            return resp.to_vec().unwrap_or_else(|_| formerr(query));
        }
        let zone = (msg.metadata.op_code == OpCode::Query && q.query_class == DNSClass::IN)
            .then(|| self.zone_for(&qname, q.query_type))
            .flatten();
        let Some(mut z) = zone else {
            resp.metadata.response_code = ResponseCode::Refused;
            return resp.to_vec().unwrap_or_else(|_| formerr(query));
        };
        let mut answers: Vec<Record> = Vec::new();
        let mut cur = qname;
        for step in 0..=MAX_CHASE {
            let f = self.zones[z].fill(&cur, q.query_type, dnssec_ok);
            for r in f.answers {
                if !answers.contains(&r) {
                    answers.push(r);
                }
            }
            resp.metadata.response_code = f.rcode;
            resp.authorities = f.authorities;
            let Some(next) = f.next else { break };
            match self.zone_for(&next, q.query_type) {
                Some(nz) if step < MAX_CHASE => {
                    z = nz;
                    cur = next;
                }
                _ => break,
            }
        }
        resp.insert_answers(answers);
        resp.to_vec().unwrap_or_else(|_| formerr(query))
    }

    fn zone_for(&self, qname: &Name, qtype: RecordType) -> Option<usize> {
        let best = (0..self.zones.len())
            .filter(|&i| self.zones[i].apex.zone_of(qname))
            .max_by_key(|&i| self.zones[i].apex.num_labels())?;
        if qtype == RecordType::DS && self.zones[best].apex == *qname {
            if let Some(p) = self.zones[best].parent {
                return Some(p);
            }
        }
        Some(best)
    }
}

impl Zone {
    fn push(&self, section: &mut Vec<Record>, set: &RRset, dnssec_ok: bool) {
        section.extend(set.records.iter().cloned());
        if dnssec_ok {
            section.extend(set.sigs.iter().cloned());
        }
    }

    fn set(&self, owner: &Name, rtype: RecordType) -> Option<&RRset> {
        self.nodes.get(owner)?.get(&u16::from(rtype))
    }

    fn exists(&self, n: &Name) -> bool {
        self.nodes.contains_key(n) || self.nodes.keys().any(|o| n.zone_of(o))
    }

    /// The NSEC owner whose span covers `n` (the previous name, wrapping).
    fn covering_owner(&self, n: &Name) -> Option<&Name> {
        self.nodes
            .range(..n.clone())
            .next_back()
            .map(|(o, _)| o)
            .or_else(|| self.nodes.keys().next_back())
    }

    fn push_nsec(&self, section: &mut Vec<Record>, owner: &Name, dnssec_ok: bool) {
        if !(self.signed && dnssec_ok) {
            return;
        }
        if let Some(set) = self.set(owner, RecordType::NSEC) {
            self.push_once(section, set);
        }
    }

    fn push_once(&self, section: &mut Vec<Record>, set: &RRset) {
        for r in set.records.iter().chain(&set.sigs) {
            if !section.contains(r) {
                section.push(r.clone());
            }
        }
    }

    /// Deepest ancestor of `n` (below or at the apex) with its own NSEC3.
    fn nsec3_closest_encloser(&self, chain: &Nsec3Chain, n: &Name) -> Name {
        (self.apex.iter().count()..n.iter().count())
            .rev()
            .map(|k| {
                let mut a = n.trim_to(k);
                a.set_fqdn(true);
                a
            })
            .find(|a| chain.matching(a).is_some())
            .unwrap_or_else(|| self.apex.clone())
    }

    /// NSEC3 closest encloser proof for `n`; returns the closest encloser.
    fn nsec3_ce_proof(&self, chain: &Nsec3Chain, section: &mut Vec<Record>, n: &Name) -> Name {
        let ce = self.nsec3_closest_encloser(chain, n);
        if let Some(set) = chain.matching(&ce) {
            self.push_once(section, set);
        }
        let mut next_closer = n.trim_to(ce.iter().count() + 1);
        next_closer.set_fqdn(true);
        if let Some(set) = chain.covering(&next_closer) {
            self.push_once(section, set);
        }
        ce
    }

    /// Proof that `qname` (which exists, or is an empty non-terminal) has
    /// no data of the asked type.
    fn deny_nodata(&self, section: &mut Vec<Record>, qname: &Name, dnssec_ok: bool) {
        if !(self.signed && dnssec_ok) {
            return;
        }
        match &self.nsec3 {
            Some(chain) => match chain.matching(qname) {
                Some(set) => self.push_once(section, set),
                // Opt-out delegation: closest encloser and the opt-out span.
                None => {
                    self.nsec3_ce_proof(chain, section, qname);
                }
            },
            None => {
                let owner = if self.nodes.contains_key(qname) {
                    Some(qname.clone())
                } else {
                    self.covering_owner(qname).cloned()
                };
                if let Some(o) = owner {
                    self.push_nsec(section, &o, dnssec_ok);
                }
            }
        }
    }

    fn deny_nxdomain(&self, section: &mut Vec<Record>, qname: &Name, dnssec_ok: bool) {
        if !(self.signed && dnssec_ok) {
            return;
        }
        if let Some(chain) = &self.nsec3 {
            let ce = self.nsec3_ce_proof(chain, section, qname);
            if let Ok(mut wc) = ce.prepend_label("*") {
                wc.set_fqdn(true);
                if let Some(set) = chain.covering(&wc) {
                    self.push_once(section, set);
                }
            }
            return;
        }
        if let Some(o) = self.covering_owner(qname).cloned() {
            self.push_nsec(section, &o, dnssec_ok);
        }
        // No wildcard at the closest encloser.
        let ce = (self.apex.iter().count()..qname.iter().count())
            .rev()
            .map(|k| {
                let mut n = qname.trim_to(k);
                n.set_fqdn(true);
                n
            })
            .find(|n| self.exists(n))
            .unwrap_or_else(|| self.apex.clone());
        if let Ok(mut wc) = ce.prepend_label("*") {
            wc.set_fqdn(true);
            if let Some(o) = self.covering_owner(&wc).cloned() {
                self.push_nsec(section, &o, dnssec_ok);
            }
        }
    }

    fn fill(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> Filled {
        let mut f = Filled::default();
        let soa = self.set(&self.apex, RecordType::SOA).expect("zone has SOA");

        if let Some(node) = self.nodes.get(qname) {
            if let Some(set) = node.get(&u16::from(qtype)) {
                self.push(&mut f.answers, set, dnssec_ok);
            } else if let Some(set) = node.get(&u16::from(RecordType::CNAME)) {
                self.push(&mut f.answers, set, dnssec_ok);
                if let Some(RData::CNAME(t)) = set.records.first().map(|r| &r.data) {
                    f.next = Some(t.0.clone());
                }
            } else {
                self.push(&mut f.authorities, soa, dnssec_ok);
                self.deny_nodata(&mut f.authorities, qname, dnssec_ok);
            }
        } else if self.exists(qname) {
            // Empty non-terminal: NODATA.
            self.push(&mut f.authorities, soa, dnssec_ok);
            self.deny_nodata(&mut f.authorities, qname, dnssec_ok);
        } else {
            f.rcode = ResponseCode::NXDomain;
            self.push(&mut f.authorities, soa, dnssec_ok);
            self.deny_nxdomain(&mut f.authorities, qname, dnssec_ok);
        }
        f
    }
}

fn formerr(query: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    if query.len() >= 2 {
        out[0] = query[0];
        out[1] = query[1];
    }
    out[2] = 0x80; // QR
    out[3] = 0x01; // FORMERR
    out
}
