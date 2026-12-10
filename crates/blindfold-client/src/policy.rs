//! What may leave the computer, per name and record type, and the answer
//! type the daemon builds its messages from.
//!
//! [`route`] is a pure function: no I/O, no state. [`crate::Client::resolve`]
//! runs it on the normalized name before anything else, so a local name, a
//! reverse lookup or an HTTPS/SVCB query never reaches the cache, the
//! Blindfold server or layer 3.

use crate::{DnssecStatus, Layer};
use hickory_proto::rr::Record;
use std::fmt;

/// Where a query goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// A and AAAA: cache, layer 1, layer 2, layer 3, in that order.
    Layers,
    /// HTTPS and SVCB: NOERROR without records, so that the browser falls
    /// back to A and AAAA. Sending them to layer 3 would give away every
    /// name visited, also those in layers 1 and 2.
    LocalEmpty,
    /// Local names and reverse names (every type) and PTR: NXDOMAIN.
    LocalNxdomain,
    /// `localhost` and names under `.localhost` (RFC 6761 section 6.3): A
    /// gives 127.0.0.1, AAAA gives ::1, every other type an empty NOERROR.
    /// Answered on the computer, like the other local names.
    Loopback,
    /// Every other type (MX, TXT, SRV, CAA, NS, SOA and the rest): layer 3
    /// only, never layer 2 or the Blindfold server.
    Layer3Only,
    /// Types that are no ordinary RRset or that the validator asks for
    /// itself (DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, OPT), type 0 and
    /// the meta and query types 128-255 (IXFR, AXFR, ANY and the rest):
    /// NOTIMP.
    NotImplemented,
}

const A: u16 = 1;
const AAAA: u16 = 28;
const PTR: u16 = 12;
const SVCB: u16 = 64;
const HTTPS: u16 = 65;

/// Names under these (and the names themselves) are local.
const LOCAL_SUFFIXES: [&str; 12] = [
    "localhost",
    "local",
    "localdomain",
    "lan",
    "home.arpa",
    "internal",
    "invalid",
    "test",
    "onion",
    // RFC 9476: names outside the DNS.
    "alt",
    // Reverse lookups would give away which addresses are visited.
    "in-addr.arpa",
    "ip6.arpa",
];

/// The longest label DNS allows.
const MAX_LABEL: usize = 63;

/// True for a name that is answered locally whatever the type: a name of
/// one label (or none), a name that cannot exist in DNS or is spelled with
/// an escape (an empty label, one longer than 63 bytes, a `\\`),
/// `localhost`, and everything under `.local`, `.localdomain`, `.lan`,
/// `.home.arpa`, `.internal`, `.localhost`, `.invalid`, `.test`, `.onion`,
/// `.alt`, `.in-addr.arpa` and `.ip6.arpa` (and those names themselves).
/// Ignores case and one trailing dot, so it holds for any input, not only
/// for a normalized name (which already has no empty label and no `\\`).
pub fn is_local_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut labels = 0usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL || label.contains('\\') {
            return true;
        }
        labels += 1;
    }
    if labels <= 1 {
        return true;
    }
    // Bytes, not str slices: any input is fine, also one that is not ASCII.
    let n = name.as_bytes();
    LOCAL_SUFFIXES.iter().any(|s| {
        let s = s.as_bytes();
        n.eq_ignore_ascii_case(s)
            || (n.len() > s.len() && n[n.len() - s.len() - 1] == b'.' && n[n.len() - s.len()..].eq_ignore_ascii_case(s))
    })
}

/// True for `localhost` and every name under `.localhost`, ignoring case
/// and one trailing dot. Such a name is also [`is_local_name`].
pub fn is_localhost(name: &str) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name).as_bytes();
    let s = b"localhost";
    n.eq_ignore_ascii_case(s)
        || (n.len() > s.len() && n[n.len() - s.len() - 1] == b'.' && n[n.len() - s.len()..].eq_ignore_ascii_case(s))
}

/// Where a query for `name` and `qtype` goes. Pure: no I/O. Local names come
/// first: `localhost` and names under it get the loopback addresses, every
/// other local name NXDOMAIN for every type.
pub fn route(name: &str, qtype: u16) -> Route {
    if is_localhost(name) {
        return Route::Loopback;
    }
    if is_local_name(name) {
        return Route::LocalNxdomain;
    }
    match qtype {
        A | AAAA => Route::Layers,
        SVCB | HTTPS => Route::LocalEmpty,
        PTR => Route::LocalNxdomain,
        // DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, OPT, type 0 and the
        // meta and query types (the types `resolve_rrset` refuses, PTR,
        // SVCB and HTTPS aside, plus NSEC3PARAM).
        0 | 41 | 43 | 46 | 47 | 48 | 50 | 51 | 128..=255 => Route::NotImplemented,
        _ => Route::Layer3Only,
    }
}

/// The response code of an [`Answer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    NoError,
    NxDomain,
    /// Not produced by [`crate::Client::resolve`], which returns an error
    /// instead; for front ends that turn an error into a message.
    ServFail,
    NotImp,
}

/// An answer to one query, ready to be put in a DNS message.
#[derive(Clone, PartialEq)]
pub struct Answer {
    /// The answer section. Every record carries `os_ttl` as its TTL. From
    /// layers 1 and 2: the A or AAAA records, owned by the (normalized)
    /// query name. From layer 3: the CNAME chain first, in order, then the
    /// records of the asked type, owned by the last name of the chain.
    pub records: Vec<Record>,
    pub rcode: Rcode,
    /// The layer the answer came from (also for a cache hit); `None` for a
    /// local answer.
    pub layer: Option<Layer>,
    pub dnssec: Option<DnssecStatus>,
    /// TTL to hand to the operating system.
    pub os_ttl: u32,
    /// The answer did not come from layer 3: layers 1 and 2 (also from the
    /// cache) and local answers. False for layer 3, also for a layer 3
    /// answer from the cache (positive or negative), and for the fallback.
    pub protected: bool,
    /// Served from the in-memory cache (the address cache or the negative
    /// cache for other types), with nothing sent for this query.
    pub from_cache: bool,
}

impl Answer {
    pub(crate) fn local(rcode: Rcode, os_ttl: u32) -> Answer {
        Answer { records: Vec::new(), rcode, layer: None, dnssec: None, os_ttl, protected: true, from_cache: false }
    }
}

/// Redacting: the records hold names and addresses, only their number is
/// printed.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("records", &self.records.len())
            .field("rcode", &self.rcode)
            .field("layer", &self.layer)
            .field("dnssec", &self.dnssec)
            .field("os_ttl", &self.os_ttl)
            .field("protected", &self.protected)
            .field("from_cache", &self.from_cache)
            .finish()
    }
}
