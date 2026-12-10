//! Blindfold lookup flow, shared by the `blindfold` CLI and the daemon.
//!
//! A lookup of a name's addresses tries, strictly in order and one at a time:
//! the in-memory cache, layer 1 (the signed local copy), layer 2 (a blind PIR
//! query to the Blindfold server) and, only after layer 2 said "not here" (or
//! without a server), layer 3 (an outside resolver via a relay). There is no
//! fallback to plain DNS: this crate has no code that sends a name in clear.
//!
//! [`Client::resolve`] answers one query of any type for the daemon. [`route`]
//! decides first what may leave the computer: local names, PTR, HTTPS and
//! SVCB are answered locally, and record types other than A and AAAA go to
//! layer 3 only, never to layer 2 or the Blindfold server.
//!
//! Privacy:
//! - The name is normalized before anything else; an invalid name sends
//!   nothing.
//! - Errors, `Debug` output and traces never contain the name.
//! - Nothing about lookups is written to disk; the cache lives in memory only.
//!
//! [`Client`] is `Send + Sync` and is meant to be shared by many threads. The
//! cache, layer 1 and the layer 2 core each sit behind their own lock, and no
//! lock is held during a network request, so lookups do not wait for each
//! other.

mod flow;
mod layer1;
pub mod layer2;
mod policy;
pub mod platform;
pub mod second;
pub mod serverhost;
pub mod stats;

pub use blindfold_core::{DnssecStatus, Layer, SplitView};
/// The DNS types of [`Answer::records`], at the version this crate uses.
pub use hickory_proto;
pub use policy::{is_local_name, is_localhost, route, Answer, Rcode, Route};
pub use flow::{read_witness, system_clock, Client, Clock, StaleHook, Trace, Witness};
pub use layer1::{parse_pubkey, resolve_pubkey, set_aside_copy, sync_layer1, sync_layer1_within, Fetched, SyncReport, SYNC_LIMIT};
pub use layer2::{http_agent, http_agent_with, Http, Timing};
pub use second::SecondChannel;
pub use serverhost::{HostResolver, HostStatus};

use blindfold_l3::{L3Error, Layer3};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// TTL handed to the system for answers from layers 1 and 2 (at most), for a
/// stale answer and for NXDOMAIN or empty answers.
pub const OS_TTL_SHORT: u32 = blindfold_core::OS_TTL_STALE;

/// Highest TTL handed to the system for a layer 3 answer.
pub const OS_TTL_LAYER3_MAX: u32 = 300;

/// What the client works with. Nothing here is fetched or checked until
/// [`Client::new`] (local files) or the first lookup that needs it (network).
pub struct ClientConfig {
    /// Base URL of the Blindfold server (layer 2 and sync). `None`: a layer 1
    /// miss goes straight to layer 3.
    pub server: Option<String>,
    /// Directory of the signed local copy (layer 1). Needs `pubkey`.
    pub state: Option<PathBuf>,
    /// The publisher's public key for the local copy.
    pub pubkey: Option<[u8; 32]>,
    /// Witness: an `https://` URL (fetched only when layer 2 is needed) or a file.
    pub witness: Option<String>,
    /// The second channel ([`SecondChannel`]): a version is used only when
    /// it is listed there too. `None`: off, and the split-view check rests
    /// on `witness` alone.
    pub witness2: Option<std::sync::Arc<SecondChannel>>,
    /// Layer 3, off when `None`.
    pub lager3: Option<Layer3>,
    /// Size of the in-memory answer cache (0: no cache).
    pub cache_entries: usize,
    /// Resolves the host names of `server` and a URL `witness` through
    /// this client's layer 1 and layer 3, never through the system (see
    /// [`serverhost`]). The client attaches itself to it when it is built;
    /// a sync given the same resolver uses that client's layers. `None`:
    /// the system's resolver, as in the CLI.
    pub hosts: Option<std::sync::Arc<HostResolver>>,
}

/// An answer to an address lookup. Carries no name.
#[derive(Clone, PartialEq, Eq)]
pub struct AddrAnswer {
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
    /// The name does not exist (layer 3, or a local name). An existing name
    /// without addresses has empty lists and `nxdomain == false`.
    pub nxdomain: bool,
    /// The layer the answer came from (also for a cache hit); `None` for a
    /// local name, answered with NXDOMAIN without sending anything.
    pub layer: Option<Layer>,
    /// `None` for a local name.
    pub dnssec: Option<DnssecStatus>,
    /// TTL to hand to the operating system.
    pub os_ttl: u32,
    pub from_cache: bool,
    /// A layer 2 answer past its TTL, served from the cache while a fresh
    /// copy is fetched from layer 2 in the background.
    pub stale: bool,
    /// Layer 3: the pair that carried the answer, as (name, operator).
    pub relay: Option<(String, String)>,
    pub resolver: Option<(String, String)>,
}

/// Redacting: never prints addresses.
impl fmt::Debug for AddrAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AddrAnswer {{ layer: {:?}, dnssec: {:?}, nxdomain: {}, os_ttl: {}, from_cache: {}, stale: {}, .. }}",
            self.layer, self.dnssec, self.nxdomain, self.os_ttl, self.from_cache, self.stale
        )
    }
}

/// Why a lookup (or setup) failed. The text is Swedish and never contains
/// the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The name is not a valid DNS name. Nothing was sent.
    InvalidName,
    /// The split-view check failed: the witness lacks the version, could not
    /// be read, or the header does not match the local copy's manifest.
    NotWitnessed(String),
    /// The local copy (or its setup: key, files, sync) could not be used.
    Layer1(String),
    /// The Blindfold server or its header could not be used.
    Layer2(String),
    /// Layer 3 failed. Never followed by plain DNS.
    Layer3(L3Error),
    /// Not in layer 2, and layer 3 is off.
    NoLayer3,
    /// The version is in the server's witness but not (yet) in the second
    /// channel, or the channel could not be checked. The old copy of layer 1
    /// is kept; layer 2 sends a lookup on to layer 3 instead.
    AwaitingSecondChannel(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::InvalidName => f.write_str("ogiltigt namn"),
            ClientError::NotWitnessed(m)
            | ClientError::Layer1(m)
            | ClientError::Layer2(m)
            | ClientError::AwaitingSecondChannel(m) => f.write_str(m),
            ClientError::Layer3(e) => write!(f, "lager 3 kunde inte svara: {e}"),
            ClientError::NoLayer3 => f.write_str("inte i lager 2 (lager 3 är inte påslaget)"),
        }
    }
}

impl std::error::Error for ClientError {}

#[allow(dead_code)]
fn assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<Client>();
}
