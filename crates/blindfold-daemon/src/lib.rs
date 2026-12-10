//! Blindfold's local DNS service: answers DNS over UDP and TCP on loopback
//! with [`blindfold_client::Client::resolve`].
//!
//! - [`wire`] turns one DNS message into one answer (or none).
//! - [`server`] listens, hands UDP queries to a pool of workers and serves
//!   TCP with one thread per connection.
//! - [`jobs`] runs the background jobs: sync of layer 1, the server's
//!   header, the measurement of the layer 3 pair pool and the statistics.
//! - [`platform`] holds what differs between Unix and Windows: the stop
//!   (signals, Ctrl-C, the service manager) and where the statistics key
//!   lives.
//!
//! Privacy: the daemon logs to stderr (the journal) only events without a
//! name: start with addresses and layers, stop, and errors in listening.
//! Nothing about a query is logged or written to disk.

pub mod jobs;
pub mod platform;
pub mod server;
pub mod wire;

use blindfold_l3::{KeyCache, Layer3Opts, NetProbe, OdohOpts, PairPool};
use std::sync::Arc;

/// Zones whose DNSKEY and DS results the layer 3 key cache keeps.
pub const KEY_CACHE_ZONES: usize = 10_000;
/// Pairs the pool measures per round, and the fastest healthy pairs it keeps.
pub const POOL_SAMPLE: usize = 40;
pub const POOL_KEEP: usize = 8;

/// One line to stderr. Callers pass text without a name. Som Windows-tjänst
/// går raden också till händelseloggen (se [`platform::log_to_event_log`]).
pub fn log(msg: &str) {
    eprintln!("blindfold-daemon: {msg}");
    #[cfg(not(unix))]
    platform::write_event(msg);
}

/// ODoH as layer 3 and its pool measurement use it: plain http only to a
/// relay whose stamp address is loopback (the test environment).
const ODOH: OdohOpts = OdohOpts { allow_plain_http_to_loopback: true };

/// The measurement of the pair pool, with the same ODoH options as the
/// lookups. It carries no looked-up name.
pub fn pool_probe() -> NetProbe {
    NetProbe { odoh: ODOH }
}

/// The daemon's layer 3 options: a key cache shared by all lookups, and an
/// (initially empty) pair pool. With an empty pool every lookup uses the
/// random pair choice; the pool is filled by its measurement. Plain http
/// only to a relay whose stamp address is loopback (the test environment).
pub fn layer3_opts() -> (Layer3Opts, Arc<PairPool>) {
    let pool = Arc::new(PairPool::new(POOL_SAMPLE, POOL_KEEP));
    let opts = Layer3Opts {
        odoh: ODOH,
        key_cache: Some(Arc::new(KeyCache::new(KEY_CACHE_ZONES))),
        pool: Some(pool.clone()),
        ..Layer3Opts::default()
    };
    (opts, pool)
}

/// The host of a URL the daemon fetches (`--server`, a `--witness` URL):
/// `None` for an IP literal, the name for a host name. The daemon resolves a
/// name itself and never asks the operating system, whose DNS may be the
/// daemon itself (port 53): `localhost` is 127.0.0.1 and ::1 without a
/// lookup, any other name goes through layer 1 and layer 3. Another local
/// name (`.lan`, `.local`, `.localhost` and the rest) is refused: it is in
/// no layer and would be sent to outsiders in layer 3. A public name needs
/// `https://`: the address it resolves to may come unsigned from layer 3,
/// and only TLS checked against the name shows that the answers come from
/// the server with that name. `what` names the flag in the message.
pub fn url_host_name(url: &str, what: &str) -> Result<Option<String>, String> {
    let u = url::Url::parse(url).map_err(|_| format!("{what} är ingen giltig URL"))?;
    match u.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => Ok(None),
        Some(url::Host::Domain(d)) => {
            let name = d.trim_end_matches('.');
            let localhost = blindfold_client::serverhost::is_localhost(d);
            if !localhost && blindfold_client::is_local_name(name) {
                return Err(format!(
                    "{what}: {d} är ett lokalt namn, som daemonen inte kan lösa upp själv. \
                     Ange servern med IP-adress (till exempel http://127.0.0.1:8080), som localhost eller med ett publikt värdnamn"
                ));
            }
            if !localhost && u.scheme() != "https" {
                return Err(format!(
                    "{what}: ett publikt värdnamn ({d}) kräver https://. Adressen till namnet kan komma osignerad ur lager 3, \
                     och bara TLS mot namnet visar att svaren kommer från rätt server. Skriv https://{name} i stället, \
                     eller ange servern med IP-adress"
                ));
            }
            Ok(Some(name.to_string()))
        }
        None => Err(format!("{what} saknar värd")),
    }
}
