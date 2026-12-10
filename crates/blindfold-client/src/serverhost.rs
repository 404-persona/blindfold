//! Host names in the server and witness URLs, resolved by the client
//! itself, never by the operating system.
//!
//! A daemon on port 53 is the computer's own DNS, so asking the system for
//! the address of its server would ask the daemon itself. A
//! [`HostResolver`] goes through the client's own layers instead, in order:
//! layer 1 (the signed local copy) when the name is there, else layer 3
//! with its DNSSEC validation. Layer 2 is never used for these names: it
//! needs the server whose address is being looked up. A name outside layer
//! 1 therefore needs layer 3; the daemon refuses to start without it, and
//! with it layer 3 is on for ordinary lookups too.
//!
//! - An IP literal is returned as it is and nothing is looked up.
//! - `localhost` (also `localhost.`, any case) is 127.0.0.1 and ::1, without
//!   asking anything (RFC 6761), as the system's resolver would give it.
//! - An answer is kept as long as its TTL says, at least
//!   [`MIN_KEEP`] and at most [`MAX_KEEP`].
//! - After a failed connection ([`HostResolver::connection_failed`]) the
//!   name is resolved again, at most once per [`RETRY_AFTER`]. A failed
//!   resolution is not tried again before that either, except while the
//!   name has never been resolved: then the wait is [`startup_retry_after`]
//!   (2, 4, 8, 16 s, then `RETRY_AFTER`), so that a first start whose
//!   layer 3 is not ready yet does not wait half a minute.
//! - When the name cannot be resolved again, the last addresses that were
//!   found are still tried. With no addresses at all the request fails, as
//!   when the server is down. There is no fallback to the system's DNS.
//! - All addresses are handed to the HTTP agent, A before AAAA, and it tries
//!   them in turn. TLS is checked against the host name of the URL (SNI and
//!   `Host` stay the name), with the agent's usual roots.
//!
//! The names here are the configured server and witness, never a name a
//! user looked up.

use blindfold_core::{DnssecStatus, Layer};
use blindfold_proto::normalize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// An answer is kept at least this long, also with a shorter TTL.
pub const MIN_KEEP: Duration = Duration::from_secs(60);
/// An answer is kept at most this long, also with a longer TTL.
pub const MAX_KEEP: Duration = Duration::from_secs(3600);
/// A new resolution after a failed connection or a failed resolution waits
/// at least this long after the last one.
pub const RETRY_AFTER: Duration = Duration::from_secs(30);

/// The wait before try `failures + 1` while nothing has succeeded yet:
/// 2 s after the first failure, doubling, at most [`RETRY_AFTER`].
pub fn startup_retry_after(failures: u32) -> Duration {
    Duration::from_secs(2u64 << failures.saturating_sub(1).min(4)).min(RETRY_AFTER)
}

/// How long an answer with `ttl` seconds is kept.
pub fn keep_for(ttl: u32) -> Duration {
    Duration::from_secs(u64::from(ttl)).clamp(MIN_KEEP, MAX_KEEP)
}

/// The addresses of a host name and where they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// A before AAAA.
    pub addrs: Vec<IpAddr>,
    pub ttl: u32,
    pub layer: Layer,
    pub dnssec: DnssecStatus,
}

/// Where a [`HostResolver`] looks a name up: the client's layer 1 and
/// layer 3. There is no way to reach layer 2 or the system from here.
pub trait AddrSource: Send + Sync {
    /// Layer 1 only, without the network. `None` when the name is not there
    /// or has no address there.
    fn layer1(&self, host: &str) -> Option<Found>;
    /// Layer 3, with DNSSEC validation. A name without addresses is an error.
    fn layer3(&self, host: &str) -> Result<Found, String>;
}

/// What is known of one host name, for `blindfold status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStatus {
    pub host: String,
    /// The addresses in use (possibly from an earlier resolution, see
    /// `error`). Empty when none was ever found.
    pub addrs: Vec<IpAddr>,
    pub layer: Option<Layer>,
    pub dnssec: Option<DnssecStatus>,
    /// When the addresses in use were found (Unix seconds).
    pub resolved_unix: Option<u64>,
    /// Until when they are kept before a new resolution (Unix seconds).
    pub keep_until_unix: Option<u64>,
    /// Why the last resolution failed, when it did.
    pub error: Option<String>,
}

/// Called after every resolution, successful or not. It runs outside the
/// lock of the cache entries but while the resolution lock (`busy`) is
/// still held, so a lookup that needs a new resolution also waits for the
/// observer. Keep it short (it writes `server.json` and a journal line).
pub type Observer = Arc<dyn Fn(&HostStatus) + Send + Sync>;

/// The time for the cache, replaceable in tests.
pub type Now = Arc<dyn Fn() -> Instant + Send + Sync>;

struct Entry {
    found: Option<Found>,
    resolved_unix: Option<u64>,
    /// The addresses are used without a new resolution until then.
    until: Instant,
    /// The last resolution, successful or not.
    attempted: Instant,
    /// A connection to the addresses failed after they were found.
    conn_failed: bool,
    error: Option<String>,
    /// Failed resolutions in a row.
    failures: u32,
}

enum Decision {
    Use(Vec<IpAddr>),
    Fail(String),
    Resolve,
}

const MSG_NO_SOURCE: &str = "namnet kan inte lösas upp: klientens lager är inte uppsatta";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// An IP literal, also in brackets.
fn literal(host: &str) -> Option<IpAddr> {
    let h = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    h.parse().ok()
}

/// `localhost` and `localhost.`, in any case: answered without a lookup.
pub fn is_localhost(host: &str) -> bool {
    host.strip_suffix('.').unwrap_or(host).eq_ignore_ascii_case("localhost")
}

/// The addresses of `localhost`: 127.0.0.1, then ::1.
pub const LOCALHOST: [IpAddr; 2] = [IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)];

/// Resolves host names through the client's layers 1 and 3 (see the module
/// documentation). Shared by the client's HTTP agent and the sync of
/// layer 1.
pub struct HostResolver {
    source: RwLock<Option<Weak<dyn AddrSource>>>,
    entries: Mutex<HashMap<String, Entry>>,
    /// Held during a resolution: one at a time, and a lookup that waited
    /// for it uses its result.
    busy: Mutex<()>,
    observer: RwLock<Option<Observer>>,
    now: Now,
}

impl HostResolver {
    pub fn new() -> Arc<HostResolver> {
        Self::with_clock(Arc::new(Instant::now))
    }

    pub fn with_clock(now: Now) -> Arc<HostResolver> {
        Arc::new(HostResolver {
            source: RwLock::new(None),
            entries: Mutex::new(HashMap::new()),
            busy: Mutex::new(()),
            observer: RwLock::new(None),
            now,
        })
    }

    /// Where names are looked up. The client attaches itself when it is
    /// built; a weak reference, since the client holds the resolver.
    pub fn attach(&self, source: Weak<dyn AddrSource>) {
        *self.source.write().unwrap_or_else(|e| e.into_inner()) = Some(source);
    }

    pub fn set_observer(&self, observer: Observer) {
        *self.observer.write().unwrap_or_else(|e| e.into_inner()) = Some(observer);
    }

    /// What is known of `host` now, without looking anything up. `None` for
    /// an IP literal, `localhost`, an invalid name and a name never asked for.
    pub fn status(&self, host: &str) -> Option<HostStatus> {
        let host = normalize(host).ok()?;
        let entries = lock(&self.entries);
        entries.get(&host).map(|e| self.status_of(&host, e))
    }

    fn status_of(&self, host: &str, e: &Entry) -> HostStatus {
        let now = (self.now)();
        let left = e.until.saturating_duration_since(now).as_secs();
        HostStatus {
            host: host.to_string(),
            addrs: e.found.as_ref().map(|f| f.addrs.clone()).unwrap_or_default(),
            layer: e.found.as_ref().map(|f| f.layer),
            dnssec: e.found.as_ref().map(|f| f.dnssec),
            resolved_unix: e.resolved_unix,
            keep_until_unix: e.found.as_ref().map(|_| unix_now() + left),
            error: e.error.clone(),
        }
    }

    /// A connection to `host` failed: the next lookup resolves it again,
    /// unless the last resolution was less than [`RETRY_AFTER`] ago.
    pub fn connection_failed(&self, host: &str) {
        if literal(host).is_some() || is_localhost(host) {
            return;
        }
        let Ok(host) = normalize(host) else { return };
        if let Some(e) = lock(&self.entries).get_mut(&host) {
            e.conn_failed = true;
        }
    }

    fn decide(&self, host: &str, now: Instant) -> Decision {
        let entries = lock(&self.entries);
        let Some(e) = entries.get(host) else { return Decision::Resolve };
        let addrs = e.found.as_ref().map(|f| f.addrs.clone());
        let wait = if e.found.is_none() { startup_retry_after(e.failures) } else { RETRY_AFTER };
        let may_retry = now.saturating_duration_since(e.attempted) >= wait;
        match addrs {
            Some(a) if now < e.until && !e.conn_failed => Decision::Use(a),
            // The last resolution (or connection) failed a moment ago: the
            // addresses there are are tried again, or the error is given.
            Some(a) if !may_retry && (e.error.is_some() || e.conn_failed) => Decision::Use(a),
            None if !may_retry => Decision::Fail(e.error.clone().unwrap_or_else(|| MSG_NO_SOURCE.to_string())),
            _ => Decision::Resolve,
        }
    }

    /// The addresses of `host`: an IP literal as it is, a name through
    /// layer 1 and layer 3. Never asks the system.
    pub fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Some(ip) = literal(host) {
            return Ok(vec![ip]);
        }
        if is_localhost(host) {
            return Ok(LOCALHOST.to_vec());
        }
        let host = normalize(host).map_err(|_| "värdnamnet är inget giltigt namn".to_string())?;
        match self.decide(&host, (self.now)()) {
            Decision::Use(a) => return Ok(a),
            Decision::Fail(m) => return Err(m),
            Decision::Resolve => {}
        }
        let _busy = lock(&self.busy);
        // Another lookup may have resolved it while this one waited.
        match self.decide(&host, (self.now)()) {
            Decision::Use(a) => return Ok(a),
            Decision::Fail(m) => return Err(m),
            Decision::Resolve => {}
        }
        let result = self.resolve_now(&host);
        let now = (self.now)();
        let (status, out) = {
            let mut entries = lock(&self.entries);
            let e = entries.entry(host.clone()).or_insert_with(|| Entry {
                found: None,
                resolved_unix: None,
                until: now,
                attempted: now,
                conn_failed: false,
                error: None,
                failures: 0,
            });
            e.attempted = now;
            let out = match result {
                Ok(found) => {
                    e.until = now + keep_for(found.ttl);
                    e.conn_failed = false;
                    e.error = None;
                    e.failures = 0;
                    e.resolved_unix = Some(unix_now());
                    let a = found.addrs.clone();
                    e.found = Some(found);
                    Ok(a)
                }
                Err(m) => {
                    e.error = Some(m.clone());
                    e.failures = e.failures.saturating_add(1);
                    match &e.found {
                        Some(f) => Ok(f.addrs.clone()),
                        None => Err(m),
                    }
                }
            };
            (self.status_of(&host, e), out)
        };
        let observer = self.observer.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(o) = observer {
            o(&status);
        }
        out
    }

    fn resolve_now(&self, host: &str) -> Result<Found, String> {
        let source = self.source.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(Weak::upgrade);
        let Some(source) = source else { return Err(MSG_NO_SOURCE.to_string()) };
        if let Some(f) = source.layer1(host).filter(|f| !f.addrs.is_empty()) {
            return Ok(f);
        }
        source.layer3(host).and_then(|f| {
            if f.addrs.is_empty() {
                Err("namnet har ingen adress".to_string())
            } else {
                Ok(f)
            }
        })
    }
}

/// The resolver as the HTTP agent's: `netloc` is `host:port`, an IPv6
/// literal in brackets.
pub(crate) struct AgentResolver(pub Arc<HostResolver>);

impl ureq::Resolver for AgentResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "ingen port i adressen");
        let (host, port) = netloc.rsplit_once(':').ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        self.0
            .lookup(host)
            .map(|a| a.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
            .map_err(|m| std::io::Error::new(std::io::ErrorKind::NotFound, m))
    }
}

/// The host of a URL, when it is a name (not an IP literal).
pub fn host_name_of(url: &str) -> Option<String> {
    match url::Url::parse(url).ok()?.host()? {
        url::Host::Domain(d) => Some(d.to_string()),
        _ => None,
    }
}

// ---- server.json: what `blindfold status` shows ----

/// The daemon's file in its state directory with what is known of the
/// server's host name. Holds no looked-up name.
pub const SERVER_FILE: &str = "server.json";
const SERVER_FILE_FORMAT: u64 = 1;

fn layer_key(l: Layer) -> &'static str {
    match l {
        Layer::Layer1 => "lager1",
        Layer::Layer2 => "lager2",
        Layer::Layer3 => "lager3",
    }
}

fn dnssec_key(d: DnssecStatus) -> &'static str {
    match d {
        DnssecStatus::Validated => "validerad",
        DnssecStatus::BuilderChecked => "kontrollerad-av-byggaren",
        DnssecStatus::Unsigned => "osignerad",
    }
}

/// Writes [`SERVER_FILE`] in `state` atomically (as `stats.json`).
pub fn write_server_file(state: &std::path::Path, server: &str, s: &HostStatus) -> Result<(), String> {
    let v = serde_json::json!({
        "format": SERVER_FILE_FORMAT,
        "server": server,
        "host": s.host,
        "addrs": s.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "layer": s.layer.map(layer_key),
        "dnssec": s.dnssec.map(dnssec_key),
        "resolved_unix": s.resolved_unix,
        "keep_until_unix": s.keep_until_unix,
        "error": s.error,
        "updated_unix": unix_now(),
    });
    crate::stats::write_atomic(state, SERVER_FILE, format!("{v}\n").as_bytes())
}

/// [`SERVER_FILE`] as `blindfold status` reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFile {
    pub server: String,
    pub status: HostStatus,
    pub updated_unix: u64,
}

/// Reads [`SERVER_FILE`]. Local only.
pub fn read_server_file(path: &std::path::Path) -> Result<ServerFile, String> {
    let bad = || format!("{} går inte att läsa som serverns status", path.display());
    let bytes = crate::stats::read_limited(path)?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if v["format"].as_u64() != Some(SERVER_FILE_FORMAT) {
        return Err(bad());
    }
    let text = |k: &str| v[k].as_str().map(str::to_string);
    let layer = match v["layer"].as_str() {
        None => None,
        Some("lager1") => Some(Layer::Layer1),
        Some("lager2") => Some(Layer::Layer2),
        Some("lager3") => Some(Layer::Layer3),
        Some(_) => return Err(bad()),
    };
    let dnssec = match v["dnssec"].as_str() {
        None => None,
        Some("validerad") => Some(DnssecStatus::Validated),
        Some("kontrollerad-av-byggaren") => Some(DnssecStatus::BuilderChecked),
        Some("osignerad") => Some(DnssecStatus::Unsigned),
        Some(_) => return Err(bad()),
    };
    let addrs = v["addrs"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|a| a.as_str().and_then(|a| a.parse().ok()).ok_or_else(bad))
        .collect::<Result<Vec<IpAddr>, String>>()?;
    Ok(ServerFile {
        server: text("server").ok_or_else(bad)?,
        status: HostStatus {
            host: text("host").ok_or_else(bad)?,
            addrs,
            layer,
            dnssec,
            resolved_unix: v["resolved_unix"].as_u64(),
            keep_until_unix: v["keep_until_unix"].as_u64(),
            error: text("error"),
        },
        updated_unix: v["updated_unix"].as_u64().unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_retries_grow_to_the_usual_wait() {
        let s: Vec<u64> = (0..8).map(|n| startup_retry_after(n).as_secs()).collect();
        assert_eq!(s, [2, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn keep_is_clamped() {
        assert_eq!(keep_for(0), MIN_KEEP);
        assert_eq!(keep_for(59), MIN_KEEP);
        assert_eq!(keep_for(300), Duration::from_secs(300));
        assert_eq!(keep_for(3600), MAX_KEEP);
        assert_eq!(keep_for(u32::MAX), MAX_KEEP);
    }

    #[test]
    fn literals_and_netloc() {
        assert_eq!(literal("[::1]"), Some("::1".parse().unwrap()));
        assert_eq!(literal("127.0.0.1"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(literal("blindfold.404haven.se"), None);
        assert!(is_localhost("localhost") && is_localhost("LocalHost.") && !is_localhost("x.localhost"));
        let r = AgentResolver(HostResolver::new());
        use ureq::Resolver;
        assert_eq!(r.resolve("[::1]:443").unwrap(), vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(r.resolve("10.0.0.1:80").unwrap(), vec!["10.0.0.1:80".parse::<SocketAddr>().unwrap()]);
        // No source attached: a name fails, it never goes to the system.
        assert!(r.resolve("server.example:80").is_err());
        // localhost needs no source.
        assert_eq!(r.resolve("localhost:80").unwrap().len(), 2);
        assert_eq!(host_name_of("https://Blindfold.404haven.se/v1"), Some("blindfold.404haven.se".into()));
        assert_eq!(host_name_of("http://127.0.0.1:8080"), None);
        assert_eq!(host_name_of("http://[::1]:8080"), None);
    }

    #[test]
    fn server_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("bf-serverfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = HostStatus {
            host: "blindfold.404haven.se".into(),
            addrs: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            layer: Some(Layer::Layer3),
            dnssec: Some(DnssecStatus::Unsigned),
            resolved_unix: Some(10),
            keep_until_unix: Some(70),
            error: Some("fel".into()),
        };
        write_server_file(&dir, "https://blindfold.404haven.se", &s).unwrap();
        let r = read_server_file(&dir.join(SERVER_FILE)).unwrap();
        assert_eq!(r.server, "https://blindfold.404haven.se");
        assert_eq!(r.status, s);
        let none = HostStatus { addrs: vec![], layer: None, dnssec: None, resolved_unix: None, keep_until_unix: None, ..s };
        write_server_file(&dir, "https://x.example", &none).unwrap();
        assert_eq!(read_server_file(&dir.join(SERVER_FILE)).unwrap().status, none);
        std::fs::write(dir.join(SERVER_FILE), b"{}").unwrap();
        assert!(read_server_file(&dir.join(SERVER_FILE)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
