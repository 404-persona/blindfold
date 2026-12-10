//! Blindfold layer 3: lookups through an outside relay and resolver.
//!
//! This module holds the server list, DNS stamp parsing, the rules for
//! choosing a relay/resolver pair and DNSSEC validation over any transport
//! (`Upstream`). Network code lives in later modules.

mod addr;
mod cloudflare;
mod dnscrypt;
mod dnssec;
mod keycache;
mod layer3;
mod list;
mod odoh;
mod pool;
mod rrset;
mod stamp;
#[cfg(feature = "testzone")]
pub mod testzone;
mod upstream;

pub use addr::{canonical_ip, is_loopback_ip, is_non_global};
pub use cloudflare::{check_host, is_cloudflare};
pub use list::{choose_pairs, ListError, Pair, Protocol, Server, ServerList};
pub use stamp::{parse_stamp, Stamp, StampKind};
pub use dnscrypt::DnsCryptUpstream;
pub use odoh::{OdohOpts, OdohUpstream};
pub use pool::{NetProbe, PairPool, Probe, PROBE_TIMEOUT};
pub use dnssec::{
    resolve_validated, resolve_validated_cached, AnchorError, DnssecError, Proof, TrustAnchors, Validated,
    NEG_TTL_WITHOUT_SOA,
};
pub use keycache::KeyCache;
pub use rrset::{resolve_rrset_validated, ValidatedRrset};
#[cfg(feature = "testzone")]
pub use testzone::{test_zones, test_zones_under, TestZones};
pub use layer3::{L3Answer, L3Error, Layer3, Layer3Opts};
pub use upstream::{TransportError, Upstream};
