//! The layer-3 server list and the rules for relay/resolver pairs.

use crate::addr::{canonical_ip, is_loopback_ip, is_non_global};
use crate::cloudflare::is_cloudflare;
use crate::stamp::{parse_stamp, Stamp, StampKind, PROP_DNSSEC, PROP_NOFILTER, PROP_NOLOG};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListError {
    StampNotSdns,
    StampBadBase64,
    StampTruncated,
    StampTrailing,
    StampBadText,
    StampBadAddress,
    StampBadKey,
    BadHost,
    StampUnsupportedType(u8),
    BadJson(String),
    UnsupportedFormat(u64),
    BadRole(String),
    RoleMismatch(String),
    /// The pinned ODoH configuration of this server is missing its place, not base64, or not usable.
    BadOdohConfig(String),
    Stamp { server: String, source: Box<ListError> },
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ListError::StampNotSdns => write!(f, "stämpeln börjar inte med sdns://"),
            ListError::StampBadBase64 => write!(f, "stämpeln är inte giltig base64"),
            ListError::StampTruncated => write!(f, "stämpeln är för kort"),
            ListError::StampTrailing => write!(f, "stämpeln har överflödiga byte"),
            ListError::StampBadText => write!(f, "stämpeln har ett ogiltigt textfält"),
            ListError::StampBadAddress => write!(f, "stämpeln har en ogiltig adress"),
            ListError::StampBadKey => write!(f, "stämpeln har en nyckel av fel längd"),
            ListError::BadHost => write!(f, "värdnamnet är ogiltigt"),
            ListError::StampUnsupportedType(t) => write!(f, "stämpeltyp 0x{t:02x} stöds inte"),
            ListError::BadJson(e) => write!(f, "serverlistan är ogiltig: {e}"),
            ListError::UnsupportedFormat(v) => write!(f, "serverlistans format {v} stöds inte"),
            ListError::BadRole(r) => write!(f, "okänd roll i serverlistan: {r}"),
            ListError::RoleMismatch(n) => write!(f, "rollen stämmer inte med stämpeln för {n}"),
            ListError::BadOdohConfig(n) => write!(f, "ODoH-konfigurationen för {n} är ogiltig eller sitter på fel server"),
            ListError::Stamp { server, source } => write!(f, "{server}: {source}"),
        }
    }
}

impl std::error::Error for ListError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    DnsCrypt,
    Odoh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub operator: String,
    pub stamp: Stamp,
    /// ODoH targets only: the target's HPKE configuration (the bytes of
    /// `ObliviousDoHConfigs`), pinned in the reviewed list. It is never fetched
    /// from the target or the relay, so a relay cannot swap the key.
    pub odoh_config: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub relay: Server,
    pub resolver: Server,
    pub protocol: Protocol,
}

#[derive(Deserialize)]
struct RawList {
    format: u64,
    #[serde(default)]
    deny_operators: Vec<String>,
    servers: Vec<RawServer>,
}

#[derive(Deserialize)]
struct RawServer {
    name: String,
    role: String,
    operator: String,
    stamp: String,
    /// Base64 (standard or URL-safe) of the ObliviousDoHConfigs bytes; ODoH targets only.
    #[serde(default)]
    odoh_config: Option<String>,
}

/// Decodes and checks a pinned ODoH configuration: it must parse and hold at
/// least one config of a supported version.
fn parse_odoh_config(b64: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let t = b64.trim();
    let bytes = STANDARD.decode(t).or_else(|_| URL_SAFE.decode(t)).or_else(|_| URL_SAFE_NO_PAD.decode(t)).ok()?;
    let configs: odoh_rs::ObliviousDoHConfigs = odoh_rs::parse(&mut bytes::Bytes::from(bytes.clone())).ok()?;
    if configs.supported().is_empty() {
        return None;
    }
    Some(bytes)
}

#[derive(Debug, Clone)]
pub struct ServerList {
    deny_operators: Vec<String>,
    relays: Vec<Server>,
    resolvers: Vec<Server>,
}

fn protocol_of(k: StampKind) -> Protocol {
    match k {
        StampKind::DnsCryptResolver | StampKind::DnsCryptRelay => Protocol::DnsCrypt,
        StampKind::OdohTarget | StampKind::OdohRelay => Protocol::Odoh,
    }
}

pub(crate) fn norm(s: &str) -> String {
    s.trim().to_lowercase()
}

fn server_is_cloudflare(s: &Server) -> bool {
    let op = norm(&s.operator);
    if op.contains("cloudflare") {
        return true;
    }
    let ip = s.stamp.addr.map(|a| a.ip());
    match s.stamp.kind {
        // ODoH host names are connect hosts: strict check, malformed fails closed.
        StampKind::OdohTarget | StampKind::OdohRelay => is_cloudflare(&s.stamp.hostname, ip),
        // DNSCrypt provider names are labels in the protocol, never looked up.
        StampKind::DnsCryptResolver | StampKind::DnsCryptRelay => {
            ip.map_or(false, crate::cloudflare::ip_in_cloudflare) || crate::cloudflare::suffix_match(&s.stamp.hostname)
        }
    }
}

/// True if both stamp addresses lie in one network: the same IPv4 /24 or the
/// same IPv6 /48 (so also the same IP). Operator names are free text from the
/// list; a party that names itself twice still cannot see both sides from one
/// network. Without an address on one side (ODoH targets) nothing is compared.
/// Loopback is not a network operator and is left out, so the local test
/// environment can run both servers on 127.0.0.x or ::1.
fn same_network(a: Option<SocketAddr>, b: Option<SocketAddr>) -> bool {
    let (Some(a), Some(b)) = (a, b) else { return false };
    match (canonical_ip(a.ip()), canonical_ip(b.ip())) {
        (x, y) if is_loopback_ip(x) && is_loopback_ip(y) => false,
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.segments()[..3] == y.segments()[..3],
        _ => false,
    }
}

/// The address a resolver is reached at, as far as the stamp tells: the
/// DNSCrypt address, or an ODoH target host written as an IP literal.
fn resolver_ip(s: &Server) -> Option<IpAddr> {
    match s.stamp.kind {
        StampKind::OdohTarget => crate::cloudflare::host_ip(&s.stamp.hostname),
        _ => s.stamp.addr.map(|a| a.ip()),
    }
}

/// Address classes a pair may use. Public addresses always; loopback only
/// when both sides are loopback (the local test environment). Any other
/// non-global address is refused: a relay on the user's own network hides
/// nothing, since the resolver sees the user's public address behind the
/// NAT. A loopback relay in front of a public resolver (or the other way
/// round) would do the same, so that mix is refused too.
fn addresses_usable(relay: IpAddr, resolver: Option<IpAddr>) -> bool {
    let ok = |ip: IpAddr| !is_non_global(ip) || is_loopback_ip(ip);
    match resolver {
        None => ok(relay),
        Some(r) => ok(relay) && ok(r) && is_loopback_ip(relay) == is_loopback_ip(r),
    }
}

impl ServerList {
    pub fn from_json(bytes: &[u8]) -> Result<ServerList, ListError> {
        let raw: RawList = serde_json::from_slice(bytes).map_err(|e| ListError::BadJson(e.to_string()))?;
        if raw.format != 1 {
            return Err(ListError::UnsupportedFormat(raw.format));
        }
        let mut relays = Vec::new();
        let mut resolvers = Vec::new();
        for s in raw.servers {
            let stamp = parse_stamp(&s.stamp)
                .map_err(|e| ListError::Stamp { server: s.name.clone(), source: Box::new(e) })?;
            let is_relay = matches!(stamp.kind, StampKind::DnsCryptRelay | StampKind::OdohRelay);
            match (s.role.as_str(), is_relay) {
                ("relay", true) | ("resolver", false) => {}
                ("relay", false) | ("resolver", true) => return Err(ListError::RoleMismatch(s.name)),
                (other, _) => return Err(ListError::BadRole(other.to_string())),
            }
            let odoh_config = match s.odoh_config {
                None => None,
                Some(c) if stamp.kind == StampKind::OdohTarget => {
                    Some(parse_odoh_config(&c).ok_or_else(|| ListError::BadOdohConfig(s.name.clone()))?)
                }
                Some(_) => return Err(ListError::BadOdohConfig(s.name)),
            };
            let server = Server { name: s.name, operator: s.operator, stamp, odoh_config };
            if is_relay { relays.push(server) } else { resolvers.push(server) }
        }
        Ok(ServerList {
            deny_operators: raw.deny_operators.iter().map(|d| norm(d)).collect(),
            relays,
            resolvers,
        })
    }

    pub fn relays(&self) -> &[Server] {
        &self.relays
    }

    pub fn resolvers(&self) -> &[Server] {
        &self.resolvers
    }

    fn allowed(&self, s: &Server) -> bool {
        !server_is_cloudflare(s) && !self.deny_operators.contains(&norm(&s.operator))
    }

    /// All usable pairs: same protocol, different operator (case-insensitive),
    /// not in one network (IPv4 /24, IPv6 /48), only public addresses (or
    /// loopback on both sides), no Cloudflare, no denied operator, resolver
    /// with DNSSEC, no logs and no filter. Each combination of servers comes
    /// once: entries with the same stamps (and pinned config) under other
    /// names are the same servers, and the first entry wins.
    pub fn pairs(&self) -> Vec<Pair> {
        self.pair_indices().into_iter().map(|i| self.pair_at(i)).collect()
    }

    /// The usable pairs as positions in `relays()` and `resolvers()`, in the
    /// order `pairs()` lists them. Nothing is cloned, so a list with tens of
    /// thousands of pairs costs a few milliseconds.
    pub(crate) fn pair_indices(&self) -> Vec<PairIndex> {
        // Per server once: whether it can be used at all, its operator in
        // comparison form and an id shared by every entry with the same stamp.
        let mut relay_ids: HashMap<&Stamp, u32> = HashMap::new();
        let relays: Vec<Option<(String, u32)>> = self
            .relays
            .iter()
            .map(|r| {
                let usable = self.allowed(r) && r.stamp.addr.is_some(); // no system lookups: an IP is needed
                let next = relay_ids.len() as u32;
                let id = *relay_ids.entry(&r.stamp).or_insert(next);
                usable.then(|| (norm(&r.operator), id))
            })
            .collect();
        let mut resolver_ids: HashMap<(&Stamp, Option<&[u8]>), u32> = HashMap::new();
        let mut seen: HashSet<(u32, u32)> = HashSet::new();
        let mut out = Vec::new();
        for (ri, resolver) in self.resolvers.iter().enumerate() {
            let next = resolver_ids.len() as u32;
            let res_id = *resolver_ids.entry((&resolver.stamp, resolver.odoh_config.as_deref())).or_insert(next);
            let p = resolver.stamp.props;
            if p & PROP_DNSSEC == 0 || p & PROP_NOLOG == 0 || p & PROP_NOFILTER == 0 || !self.allowed(resolver) {
                continue;
            }
            // An ODoH target without a pinned key cannot be used safely.
            if resolver.stamp.kind == StampKind::OdohTarget && resolver.odoh_config.is_none() {
                continue;
            }
            let protocol = protocol_of(resolver.stamp.kind);
            let res_op = norm(&resolver.operator);
            let res_ip = resolver_ip(resolver);
            for (li, relay) in self.relays.iter().enumerate() {
                let Some((rel_op, rel_id)) = &relays[li] else { continue };
                let Some(relay_addr) = relay.stamp.addr else { continue };
                if protocol_of(relay.stamp.kind) != protocol
                    || *rel_op == res_op
                    || !addresses_usable(relay_addr.ip(), res_ip)
                    || same_network(relay.stamp.addr, resolver.stamp.addr)
                    || !seen.insert((*rel_id, res_id))
                {
                    continue;
                }
                out.push(PairIndex { relay: li as u32, resolver: ri as u32, protocol });
            }
        }
        out
    }

    /// The pair at `i`, with its two servers cloned.
    pub(crate) fn pair_at(&self, i: PairIndex) -> Pair {
        Pair {
            relay: self.relays[i.relay as usize].clone(),
            resolver: self.resolvers[i.resolver as usize].clone(),
            protocol: i.protocol,
        }
    }
}

/// A usable pair as positions in a `ServerList`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PairIndex {
    pub relay: u32,
    pub resolver: u32,
    pub protocol: Protocol,
}

/// The order in which pairs are tried: up to `n` positions drawn without
/// replacement, first among the `dnscrypt` DNSCrypt pairs, then, if there are
/// fewer than `n`, among the `odoh` ODoH pairs. Costs O(n), whatever the
/// number of pairs: nothing is shuffled or cloned.
pub(crate) fn draw(dnscrypt: usize, odoh: usize, n: usize, rng: &mut impl rand::RngCore) -> Vec<(Protocol, usize)> {
    use rand::seq::index::sample;
    let from_dnscrypt = n.min(dnscrypt);
    let from_odoh = (n - from_dnscrypt).min(odoh);
    let mut out: Vec<(Protocol, usize)> =
        sample(rng, dnscrypt, from_dnscrypt).into_iter().map(|i| (Protocol::DnsCrypt, i)).collect();
    out.extend(sample(rng, odoh, from_odoh).into_iter().map(|i| (Protocol::Odoh, i)));
    out
}

/// Up to `n` of `pairs` in random order, DNSCrypt pairs before ODoH pairs.
/// `pairs` is taken as `ServerList::pairs` gives it, so every pair is
/// distinct and no pair is chosen twice.
pub fn choose_pairs(pairs: &[Pair], n: usize, rng: &mut impl rand::RngCore) -> Vec<Pair> {
    let (dnscrypt, odoh): (Vec<usize>, Vec<usize>) = (0..pairs.len()).partition(|&i| pairs[i].protocol == Protocol::DnsCrypt);
    draw(dnscrypt.len(), odoh.len(), n, rng)
        .into_iter()
        .map(|(p, i)| pairs[if p == Protocol::DnsCrypt { dnscrypt[i] } else { odoh[i] }].clone())
        .collect()
}
