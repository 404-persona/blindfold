//! Validated lookups of any record type (MX, TXT, SRV, CAA, NS, SOA and the
//! rest), with the same chain walk and proofs as for A and AAAA (see
//! `dnssec.rs`, which holds all the proof logic).
//!
//! Some types are refused without sending anything; the daemon answers
//! those itself (see [`refused`]).

use std::fmt;

use hickory_proto::rr::{Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};

use crate::dnssec::{walk, DnssecError, Proof, TrustAnchors};
use crate::keycache::KeyCache;
use crate::upstream::Upstream;

/// Query types that are never looked up:
/// - the ones the validator asks for itself or that are no ordinary RRset:
///   DS (43), DNSKEY (48), RRSIG (46), NSEC (47), NSEC3 (50) and OPT (41);
/// - type 0 and the meta and query types 128-255 (IXFR, AXFR, ANY and the
///   rest);
/// - PTR (12), SVCB (64) and HTTPS (65), which never leave the computer
///   (defence in depth: the daemon answers them before layer 3).
fn refused(qtype: u16) -> bool {
    matches!(qtype, 0 | 12 | 41 | 43 | 46 | 47 | 48 | 50 | 64 | 65 | 128..=255)
}

/// A validated RRset of any type.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedRrset {
    /// Whole resource records in wire format without name compression. The
    /// CNAME chain comes first, in order; then the records of the asked type.
    /// Each record is owned by the name that was asked for it (the query
    /// name, or the name in the chain for a CNAME). No RRSIG, NSEC or NSEC3
    /// record is ever included. Every record carries `ttl` as its TTL.
    pub records: Vec<Vec<u8>>,
    /// Smallest TTL of the records and proofs the answer rests on, never
    /// longer than the chain of keys and proofs that validated it.
    pub ttl: u32,
    pub proof: Proof,
    /// True when the (last) name does not exist (NXDOMAIN). `proof` says how
    /// strongly: `Secure` is a DNSSEC proof; `Insecure` (an unsigned zone,
    /// an NSEC3 opt-out span or an unsigned CNAME on the way) is the
    /// resolver's response code. Empty `records` with `nxdomain == false` is
    /// NODATA.
    pub nxdomain: bool,
}

/// No record data: it holds names.
impl fmt::Debug for ValidatedRrset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedRrset")
            .field("records", &self.records.len())
            .field("ttl", &self.ttl)
            .field("proof", &self.proof)
            .field("nxdomain", &self.nxdomain)
            .finish()
    }
}

/// Resolves the RRset of type `qtype` for `name` through `up`, validating
/// the DNSSEC chain from `anchors` at `now_unix` like
/// [`crate::resolve_validated_cached`], with the same key cache rules.
pub fn resolve_rrset_validated(
    up: &mut dyn Upstream,
    name: &str,
    qtype: u16,
    anchors: &TrustAnchors,
    now_unix: u64,
    cache: &KeyCache,
) -> Result<ValidatedRrset, DnssecError> {
    if refused(qtype) {
        return Err(DnssecError::Indeterminate);
    }
    walk(up, name, anchors, now_unix, cache, |w, qname| {
        let part = w.lookup(qname, RecordType::from(qtype), 0)?;
        let ttl = if part.ttl == u32::MAX { 0 } else { part.ttl };
        let records = part
            .cnames
            .iter()
            .chain(&part.data)
            .map(|r| wire(r, ttl))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ValidatedRrset {
            records,
            ttl,
            proof: part.proof,
            nxdomain: part.nxdomain,
        })
    })
}

/// One record in wire format, uncompressed, with TTL `ttl`.
pub(crate) fn wire(r: &Record, ttl: u32) -> Result<Vec<u8>, DnssecError> {
    let mut r = r.clone();
    r.ttl = ttl;
    let mut buf = Vec::new();
    let mut enc = BinEncoder::new(&mut buf);
    enc.set_name_encoding(NameEncoding::Uncompressed);
    r.emit(&mut enc).map_err(|_| DnssecError::Indeterminate)?;
    Ok(buf)
}
