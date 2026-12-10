//! `lager3-list`: the curated layer 3 list from the DNSCrypt project's signed lists.
//!
//! Input: the four v3 lists (`public-resolvers.md`, `relays.md`,
//! `odoh-servers.md`, `odoh-relays.md`), each with a minisign signature next
//! to it. Every signature must verify against the given key, or nothing is
//! written. Output: `lager3.json` in the format `blindfold_l3::ServerList`
//! reads, with only entries the client's strict pair rules accept.
//!
//! Every entry the client would refuse is skipped with a short reason
//! instead of failing the build. The output is loaded with
//! `ServerList::from_json` before it is written, and servers that are part of
//! no pair are dropped, so the client never gets a list it rejects.
//!
//! Entries are refused when a resolver lacks the DNSSEC, no-log or no-filter
//! bit, or when an address (in the stamp or looked up) is not public.
//!
//! Network: only the build machine's ordinary lookup of ODoH relay and target
//! host names (server names from the lists, never a user's name), and the
//! HTTPS fetch of each ODoH target's `/.well-known/odohconfigs` directly from
//! the target with certificate checks. Both go through [`Net`], so tests
//! inject them and make no network traffic.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use blindfold_l3::{
    check_host, is_cloudflare, is_non_global, parse_stamp, ListError, Protocol, ServerList, Stamp, StampKind,
};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Stamp props bit 0: DNSSEC validation.
const PROP_DNSSEC: u64 = 1;
/// Stamp props bit 1: no logs.
const PROP_NOLOG: u64 = 2;
/// Stamp props bit 2: no filter.
const PROP_NOFILTER: u64 = 4;

/// The only HPKE suite odoh-rs supports: X25519-HKDF-SHA256, HKDF-SHA256, AES-128-GCM.
const ODOH_VERSION: u16 = 0x0001;
const ODOH_KEM: u16 = 0x0020;
const ODOH_KDF: u16 = 0x0001;
const ODOH_AEAD: u16 = 0x0001;
const ODOH_PK_LEN: usize = 32;
/// Upper bound on a fetched odohconfigs body.
const ODOH_CONFIGS_MAX: u64 = 64 * 1024;

/// The network steps of the build, injectable for tests.
pub trait Net {
    /// Addresses of a server host name (no port).
    fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String>;
    /// The body of `https://<host>/.well-known/odohconfigs`, `host` as in the stamp (may carry `:port`).
    fn odoh_configs(&self, host: &str) -> Result<Vec<u8>, String>;
}

/// The build machine's ordinary lookup and an HTTPS client with certificate checks.
pub struct SystemNet;

impl Net for SystemNet {
    fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut out: Vec<IpAddr> = Vec::new();
        for sa in (host, 0u16).to_socket_addrs().map_err(|e| e.to_string())? {
            if !out.contains(&sa.ip()) {
                out.push(sa.ip());
            }
        }
        Ok(out)
    }

    fn odoh_configs(&self, host: &str) -> Result<Vec<u8>, String> {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build();
        let resp = agent
            .get(&format!("https://{host}/.well-known/odohconfigs"))
            .call()
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        resp.into_reader().take(ODOH_CONFIGS_MAX + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
        if body.len() as u64 > ODOH_CONFIGS_MAX {
            return Err("svaret är för stort".into());
        }
        Ok(body)
    }
}

/// Lookups and odohconfigs from a JSON file, for tests:
/// `{"lookup": {"host": ["192.0.2.1"]}, "odohconfigs": {"host": "<base64>"}}`.
/// Anything missing fails like an unreachable server.
pub struct FixtureNet {
    lookup: HashMap<String, Vec<IpAddr>>,
    configs: HashMap<String, Vec<u8>>,
}

impl FixtureNet {
    pub fn from_json(bytes: &[u8]) -> Result<FixtureNet, String> {
        let bad = |what: &str| format!("testfilen för nätet är ogiltig: {what}");
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| bad(&e.to_string()))?;
        let empty = serde_json::Map::new();
        let section = |k: &str| v.get(k).map_or(Ok(&empty), |x| x.as_object().ok_or_else(|| bad(k)));
        let mut lookup = HashMap::new();
        for (h, ips) in section("lookup")? {
            let ips = ips
                .as_array()
                .ok_or_else(|| bad(h))?
                .iter()
                .map(|i| i.as_str().and_then(|i| i.parse().ok()).ok_or_else(|| bad(h)))
                .collect::<Result<Vec<IpAddr>, String>>()?;
            lookup.insert(h.to_ascii_lowercase(), ips);
        }
        let mut configs = HashMap::new();
        for (h, b) in section("odohconfigs")? {
            let bytes = b.as_str().and_then(|b| STANDARD.decode(b.trim()).ok()).ok_or_else(|| bad(h))?;
            configs.insert(h.to_ascii_lowercase(), bytes);
        }
        Ok(FixtureNet { lookup, configs })
    }
}

impl Net for FixtureNet {
    fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.lookup.get(&host.to_ascii_lowercase()).cloned().ok_or_else(|| "finns inte i testfilen".into())
    }

    fn odoh_configs(&self, host: &str) -> Result<Vec<u8>, String> {
        self.configs.get(&host.to_ascii_lowercase()).cloned().ok_or_else(|| "finns inte i testfilen".into())
    }
}

/// Which list a file is, and so which stamp type its entries must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Resolvers,
    Relays,
    OdohServers,
    OdohRelays,
}

impl Source {
    fn kind(self) -> StampKind {
        match self {
            Source::Resolvers => StampKind::DnsCryptResolver,
            Source::Relays => StampKind::DnsCryptRelay,
            Source::OdohServers => StampKind::OdohTarget,
            Source::OdohRelays => StampKind::OdohRelay,
        }
    }
}

pub struct Lager3ListConfig {
    /// The four lists. Each needs `<file>.minisig` next to it.
    pub lists: Vec<(Source, PathBuf)>,
    /// A minisign public key: the base64 key itself or a path to a `.pub` file.
    pub minisign_key: String,
    pub deny_operators: Vec<String>,
    pub out: PathBuf,
}

/// What a build kept and skipped. Names are server names from the lists, never user data.
#[derive(Debug, Default)]
pub struct Lager3ListReport {
    /// `(list file/entry name, reason)` in input order.
    pub skipped: Vec<(String, String)>,
    pub dnscrypt_resolvers: usize,
    pub dnscrypt_relays: usize,
    pub odoh_targets: usize,
    pub odoh_relays: usize,
    pub pairs_dnscrypt: usize,
    pub pairs_odoh: usize,
    pub built: String,
    /// Kept servers per operator: `(spellings, [DNSCrypt resolvers, DNSCrypt
    /// relays, ODoH targets, ODoH relays])`, keyed and sorted by the client's
    /// comparison form (trimmed, lower case).
    pub operators: Vec<(String, [usize; 4])>,
    /// `--deny-operator` values that match no entry's operator.
    pub deny_unmatched: Vec<String>,
}

impl Lager3ListReport {
    /// Skips per reason (the part before any `: detail`), sorted by reason.
    pub fn skip_counts(&self) -> Vec<(String, usize)> {
        let mut m: std::collections::BTreeMap<String, usize> = Default::default();
        for (_, r) in &self.skipped {
            let key = r.split_once(": ").map_or(r.as_str(), |(k, _)| k).to_string();
            *m.entry(key).or_default() += 1;
        }
        m.into_iter().collect()
    }
}

// ---------------------------------------------------------------- operator

fn word_boundary_before(s: &str, i: usize) -> bool {
    i == 0 || !s.as_bytes()[i - 1].is_ascii_alphanumeric()
}

/// The operator named in an entry's description: the text after
/// `Operated by` or `maintained by` (any case) on the first line that names
/// one, cut at the end of the name. `None` if no line names an operator.
pub fn operator_from_description(desc: &str) -> Option<String> {
    for line in desc.lines() {
        let lower = line.to_ascii_lowercase();
        let mut starts = Vec::new();
        for kw in ["operated by ", "maintained by "] {
            let mut from = 0;
            while let Some(i) = lower[from..].find(kw) {
                let at = from + i;
                if word_boundary_before(&lower, at) {
                    starts.push(at + kw.len());
                    break;
                }
                from = at + kw.len();
            }
        }
        if let Some(&start) = starts.iter().min() {
            if let Some(op) = clean_operator(&line[start..]) {
                return Some(op);
            }
        }
    }
    None
}

/// True if the next two words both start with an upper case letter ("Foundation for Applied Privacy"): then " for " is part of the name.
fn capitalized_phrase_follows(s: &str) -> bool {
    let mut words = s.split_whitespace();
    let cap = |w: Option<&str>| w.and_then(|w| w.chars().next()).is_some_and(|c| c.is_uppercase());
    cap(words.next()) && cap(words.next())
}

fn clean_operator(s: &str) -> Option<String> {
    let mut t = s.trim();
    // Markdown link: [Name](url)
    if let Some(rest) = t.strip_prefix('[') {
        if let Some(end) = rest.find("](") {
            t = &rest[..end];
        }
    }
    let lower = t.to_ascii_lowercase();
    let mut cut = t.len();
    for d in [". ", ",", ";", "(", "<", " / ", " - ", " and ", " with ", " in ", " on ", " via ", " at "] {
        if let Some(i) = lower.find(d) {
            cut = cut.min(i);
        }
    }
    let mut from = 0;
    while let Some(i) = lower[from..].find(" for ") {
        let at = from + i;
        if !capitalized_phrase_follows(&t[at + 5..]) {
            cut = cut.min(at);
            break;
        }
        from = at + 5;
    }
    let mut t = &t[..cut];
    // "the DNS4EU consortium led by Whalebone": the leader is the operator.
    if let Some(i) = t.to_ascii_lowercase().find(" led by ") {
        return clean_operator(&t[i + " led by ".len()..]);
    }
    t = t.trim().trim_end_matches(|c: char| c == '.' || c == ':' || c.is_whitespace());
    for p in ["https://", "http://"] {
        if t.get(..p.len()).is_some_and(|x| x.eq_ignore_ascii_case(p)) {
            t = &t[p.len()..];
        }
    }
    if t.get(..4).is_some_and(|x| x.eq_ignore_ascii_case("www.")) {
        t = &t[4..];
    }
    t = t.trim_end_matches('/');
    for a in ["the ", "a ", "an "] {
        if t.len() > a.len() && t.get(..a.len()).is_some_and(|x| x.eq_ignore_ascii_case(a)) {
            t = &t[a.len()..];
            break;
        }
    }
    let name = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.chars().any(|c| c.is_alphanumeric()) {
        Some(name)
    } else {
        None
    }
}

// ---------------------------------------------------------------- signatures

fn read_key(key: &str) -> Result<(minisign_verify::PublicKey, String), String> {
    if let Ok(k) = minisign_verify::PublicKey::from_base64(key.trim()) {
        return Ok((k, key.trim().to_string()));
    }
    let text = std::fs::read_to_string(key).map_err(|e| format!("minisign-nyckeln {key} går inte att läsa: {e}"))?;
    let k = minisign_verify::PublicKey::decode(&text).map_err(|e| format!("minisign-nyckeln i {key} är ogiltig: {e}"))?;
    let b64 = text.lines().nth(1).unwrap_or_default().trim().to_string();
    Ok((k, b64))
}

/// Reads a list and checks `<file>.minisig` against the key. Returns the text
/// and the signature timestamp from the trusted comment, if it has one.
fn read_signed(path: &Path, key: &minisign_verify::PublicKey) -> Result<(String, Option<u64>), String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut sig_path = path.as_os_str().to_owned();
    sig_path.push(".minisig");
    let sig_path = PathBuf::from(sig_path);
    let sig_text = std::fs::read_to_string(&sig_path).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let sig = minisign_verify::Signature::decode(&sig_text)
        .map_err(|e| format!("{}: signaturfilen är ogiltig: {e}", sig_path.display()))?;
    // The DNSCrypt lists carry legacy (not prehashed) Ed25519 signatures.
    key.verify(&data, &sig, true)
        .map_err(|e| format!("{}: signaturen stämmer inte med nyckeln: {e}", path.display()))?;
    let trusted = sig.trusted_comment();
    let field = |k: &str| trusted.split('\t').find_map(|f| f.strip_prefix(k)).map(str::trim);
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if let Some(f) = field("file:") {
        if f != base {
            return Err(format!("{}: signaturen gäller {f}, inte {base}", path.display()));
        }
    }
    let ts = field("timestamp:").and_then(|t| t.parse().ok());
    let text = String::from_utf8(data).map_err(|_| format!("{}: listan är inte UTF-8", path.display()))?;
    Ok((text, ts))
}

// ---------------------------------------------------------------- lists

struct Entry {
    name: String,
    desc: String,
    stamps: Vec<String>,
}

/// The `## name` sections of a DNSCrypt v3 list: description lines and `sdns://` stamps.
fn parse_md(text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("## ") {
            out.push(Entry { name: name.trim().to_string(), desc: String::new(), stamps: Vec::new() });
            continue;
        }
        let Some(e) = out.last_mut() else { continue };
        let l = line.trim();
        if l.starts_with("sdns://") {
            e.stamps.push(l.to_string());
        } else if !l.is_empty() {
            if !e.desc.is_empty() {
                e.desc.push('\n');
            }
            e.desc.push_str(l);
        }
    }
    out
}

fn norm(s: &str) -> String {
    s.trim().to_lowercase()
}

fn host_and_port(host: &str) -> (&str, u16) {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(443);
            return (h, port);
        }
    }
    match host.split_once(':') {
        Some((h, p)) if !p.contains(':') => (h, p.parse().unwrap_or(443)),
        _ => (host, 443),
    }
}

/// The ODoH relay stamp with `addr` in its address field, the rest unchanged.
fn odoh_relay_with_addr(stamp: &str, addr: SocketAddr) -> Result<String, String> {
    let body = stamp.trim().strip_prefix("sdns://").ok_or("ingen sdns-stämpel")?;
    let raw = URL_SAFE_NO_PAD.decode(body.trim_end_matches('=')).map_err(|_| "ogiltig base64")?;
    if raw.len() < 10 || raw[0] != 0x85 {
        return Err("inte ett ODoH-ombud".into());
    }
    let alen = raw[9] as usize;
    let rest = raw.get(10 + alen..).ok_or("stämpeln är för kort")?;
    let a = addr.to_string();
    let mut out = raw[..9].to_vec();
    out.push(u8::try_from(a.len()).map_err(|_| "adressen är för lång")?);
    out.extend_from_slice(a.as_bytes());
    out.extend_from_slice(rest);
    Ok(format!("sdns://{}", URL_SAFE_NO_PAD.encode(out)))
}

/// Keeps only the configs odoh-rs can use (version 1, its single HPKE suite).
/// odoh-rs rejects a whole `ObliviousDoHConfigs` if one config has another
/// suite, so the others are removed. Fails if nothing usable is left.
pub fn usable_odoh_configs(raw: &[u8]) -> Result<Vec<u8>, String> {
    let u16_at = |b: &[u8], i: usize| -> Option<u16> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])) };
    let total = u16_at(raw, 0).ok_or("konfigurationen är för kort")? as usize;
    if raw.len() != 2 + total {
        return Err("konfigurationen har fel längd".into());
    }
    let mut kept = Vec::new();
    let mut i = 2;
    while i < raw.len() {
        let version = u16_at(raw, i).ok_or("konfigurationen är avkortad")?;
        let len = u16_at(raw, i + 2).ok_or("konfigurationen är avkortad")? as usize;
        let c = raw.get(i + 4..i + 4 + len).ok_or("konfigurationen är avkortad")?;
        let ok = version == ODOH_VERSION
            && c.len() == 8 + ODOH_PK_LEN
            && u16_at(c, 0) == Some(ODOH_KEM)
            && u16_at(c, 2) == Some(ODOH_KDF)
            && u16_at(c, 4) == Some(ODOH_AEAD)
            && u16_at(c, 6) == Some(ODOH_PK_LEN as u16);
        if ok {
            kept.extend_from_slice(&raw[i..i + 4 + len]);
        }
        i += 4 + len;
    }
    if kept.is_empty() {
        return Err("ingen post med sviten X25519, HKDF-SHA256, AES-128-GCM".into());
    }
    let mut out = (kept.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&kept);
    let parsed: odoh_rs::ObliviousDoHConfigs =
        odoh_rs::parse(&mut bytes::Bytes::from(out.clone())).map_err(|e| format!("odoh-rs vägrar konfigurationen: {e}"))?;
    if parsed.supported().is_empty() {
        return Err("odoh-rs stöder ingen post".into());
    }
    Ok(out)
}

struct Candidate {
    name: String,
    file: String,
    role: &'static str,
    operator: String,
    stamp_text: String,
    stamp: Stamp,
    odoh_config: Option<Vec<u8>>,
}

const CF_OPERATOR: &str = "Cloudflare (operatör)";
const CF_MENTION: &str = "Cloudflare (nämns i beskrivningen)";
const CF_HOST: &str = "Cloudflare (värdnamn eller adress)";
const NON_GLOBAL_STAMP: &str = "adressen i stämpeln är inte publik";
const NON_GLOBAL_LOOKUP: &str = "värdnamnet pekar på en adress som inte är publik";

/// Static Cloudflare test of a stamp's host and address, at least as strict
/// as the client's.
fn stamp_is_cloudflare(st: &Stamp) -> bool {
    let ip = st.addr.map(|a| a.ip());
    if let Some(ip) = ip {
        if is_cloudflare(&ip.to_string(), Some(ip)) {
            return true;
        }
    }
    if st.hostname.is_empty() {
        return false;
    }
    if check_host(&st.hostname).is_ok() {
        is_cloudflare(&st.hostname, ip)
    } else {
        // DNSCrypt provider names are labels, not host names; the client
        // checks them by suffix only. A plain substring test is stricter.
        st.hostname.to_ascii_lowercase().contains("cloudflare")
    }
}

/// Checks one stamp of one entry. `Err` is the skip reason.
fn check_entry(
    source: Source,
    entry: &Entry,
    stamp_text: &str,
    deny: &[String],
    net: &dyn Net,
) -> Result<Candidate, String> {
    let stamp = parse_stamp(stamp_text).map_err(|e| match e {
        ListError::StampUnsupportedType(t) => format!("protokollet stöds inte (stämpeltyp 0x{t:02x})"),
        e => format!("ogiltig stämpel: {e}"),
    })?;
    if stamp.kind != source.kind() {
        return Err("fel stämpeltyp för listan".into());
    }
    let operator = operator_from_description(&entry.desc).ok_or("ingen operatör i beskrivningen")?;
    if norm(&operator).contains("cloudflare") {
        return Err(CF_OPERATOR.into());
    }
    if norm(&entry.name).contains("cloudflare") || norm(&entry.desc).contains("cloudflare") {
        return Err(CF_MENTION.into());
    }
    if deny.contains(&norm(&operator)) {
        return Err("nekad operatör".into());
    }
    let is_resolver = matches!(stamp.kind, StampKind::DnsCryptResolver | StampKind::OdohTarget);
    if is_resolver && stamp.props & PROP_DNSSEC == 0 {
        return Err("saknar DNSSEC-biten".into());
    }
    if is_resolver && stamp.props & PROP_NOLOG == 0 {
        return Err("saknar biten för inga loggar".into());
    }
    if is_resolver && stamp.props & PROP_NOFILTER == 0 {
        return Err("saknar biten för ingen filtrering".into());
    }
    // Only public addresses: a relay or resolver on loopback or in a private
    // network hides nothing (the client does allow loopback, for its tests).
    if stamp.addr.is_some_and(|a| is_non_global(a.ip())) {
        return Err(NON_GLOBAL_STAMP.into());
    }
    if stamp_is_cloudflare(&stamp) {
        return Err(CF_HOST.into());
    }
    let (host, port) = host_and_port(&stamp.hostname);
    let host = host.to_string();
    let lookup = |host: &str| -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if is_non_global(ip) { Err(NON_GLOBAL_STAMP.into()) } else { Ok(vec![ip]) };
        }
        match net.lookup(host) {
            // A split horizon, a captive portal or DNS rebinding can answer the
            // build machine with a private address: one such address refuses the entry.
            Ok(ips) if ips.iter().any(|ip| is_non_global(*ip)) => Err(NON_GLOBAL_LOOKUP.into()),
            Ok(ips) if !ips.is_empty() => Ok(ips),
            Ok(_) => Err("värdnamnet gick inte att slå upp: inga adresser".into()),
            Err(e) => Err(format!("värdnamnet gick inte att slå upp: {e}")),
        }
    };
    let mut stamp_text = stamp_text.trim().to_string();
    let mut stamp = stamp;
    let mut odoh_config = None;
    match stamp.kind {
        StampKind::OdohRelay if stamp.addr.is_none() => {
            let ips = lookup(&host)?;
            if ips.iter().any(|ip| is_cloudflare(&stamp.hostname, Some(*ip))) {
                return Err(CF_HOST.into());
            }
            let ip = ips.iter().find(|i| i.is_ipv4()).or_else(|| ips.first()).copied().expect("not empty");
            stamp_text = odoh_relay_with_addr(&stamp_text, SocketAddr::new(ip, port)).map_err(|e| format!("ogiltig stämpel: {e}"))?;
            stamp = parse_stamp(&stamp_text).map_err(|e| format!("ogiltig stämpel: {e}"))?;
        }
        StampKind::OdohTarget => {
            let ips = lookup(&host)?;
            if ips.iter().any(|ip| is_cloudflare(&stamp.hostname, Some(*ip))) {
                return Err(CF_HOST.into());
            }
            let raw = net
                .odoh_configs(&stamp.hostname)
                .map_err(|e| format!("ingen användbar ODoH-konfiguration: {e}"))?;
            odoh_config =
                Some(usable_odoh_configs(&raw).map_err(|e| format!("ingen användbar ODoH-konfiguration: {e}"))?);
        }
        _ => {}
    }
    let role = if is_resolver { "resolver" } else { "relay" };
    Ok(Candidate {
        name: entry.name.clone(),
        file: String::new(),
        role,
        operator,
        stamp_text,
        stamp,
        odoh_config,
    })
}

fn server_json(c: &Candidate) -> String {
    let q = |s: &str| serde_json::to_string(s).expect("string");
    let mut s = format!(
        "{{\"name\": {}, \"role\": {}, \"operator\": {}, \"stamp\": {}",
        q(&c.name),
        q(c.role),
        q(&c.operator),
        q(&c.stamp_text)
    );
    if let Some(cfg) = &c.odoh_config {
        s.push_str(&format!(", \"odoh_config\": {}", q(&STANDARD.encode(cfg))));
    }
    s.push('}');
    s
}

fn list_json(built: &str, key_b64: &str, files: &[(String, Option<u64>)], deny: &[String], servers: &[&Candidate]) -> String {
    let q = |s: &str| serde_json::to_string(s).expect("string");
    let files: Vec<String> = files
        .iter()
        .map(|(f, ts)| match ts {
            Some(t) => format!("{{\"file\": {}, \"signed\": {t}}}", q(f)),
            None => format!("{{\"file\": {}}}", q(f)),
        })
        .collect();
    let deny: Vec<String> = deny.iter().map(|d| q(d)).collect();
    let servers: Vec<String> = servers.iter().map(|c| format!("  {}", server_json(c))).collect();
    format!(
        "{{\"format\": 1,\n \"built\": {},\n \"source\": {{\"lists\": {}, \"minisign_key\": {}, \"files\": [{}]}},\n \"deny_operators\": [{}],\n \"servers\": [\n{}\n ]}}\n",
        q(built),
        q("https://github.com/DNSCrypt/dnscrypt-resolvers/tree/master/v3"),
        q(key_b64),
        files.join(", "),
        deny.join(", "),
        servers.join(",\n")
    )
}

/// UTC date and time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339_utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// Builds the list text. Nothing is written; errors mean no list.
pub fn build_lager3_list(cfg: &Lager3ListConfig, net: &dyn Net, now_unix: u64) -> Result<(String, Lager3ListReport), String> {
    let (key, key_b64) = read_key(&cfg.minisign_key)?;
    // All signatures first: one bad list means no list at all.
    let mut texts = Vec::new();
    let mut files = Vec::new();
    for (source, path) in &cfg.lists {
        let (text, ts) = read_signed(path, &key)?;
        let base = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        files.push((base.clone(), ts));
        texts.push((*source, base, text));
    }

    let mut deny: Vec<String> = Vec::new();
    for d in &cfg.deny_operators {
        if !d.trim().is_empty() && !deny.iter().any(|x| norm(x) == norm(d)) {
            deny.push(d.trim().to_string());
        }
    }
    let deny_norm: Vec<String> = deny.iter().map(|d| norm(d)).collect();

    let mut report = Lager3ListReport { built: rfc3339_utc(now_unix), ..Default::default() };
    let mut cands: Vec<Candidate> = Vec::new();
    let mut seen_operators: std::collections::HashSet<String> = Default::default();
    for (source, base, text) in &texts {
        for entry in parse_md(text) {
            if let Some(op) = operator_from_description(&entry.desc) {
                seen_operators.insert(norm(&op));
            }
            let label = format!("{base}/{}", entry.name);
            if entry.stamps.is_empty() {
                report.skipped.push((label, "ingen stämpel".into()));
                continue;
            }
            for st in &entry.stamps {
                match check_entry(*source, &entry, st, &deny_norm, net) {
                    Ok(mut c) => {
                        if cands.iter().any(|o| o.stamp == c.stamp && o.odoh_config == c.odoh_config) {
                            report.skipped.push((label.clone(), "dubblett".into()));
                            continue;
                        }
                        c.file = base.clone();
                        cands.push(c);
                    }
                    Err(reason) => report.skipped.push((label.clone(), reason)),
                }
            }
        }
    }

    // Load the candidates as the client would and keep only servers in a pair.
    let all: Vec<&Candidate> = cands.iter().collect();
    let text = list_json(&report.built, &key_b64, &files, &deny, &all);
    let list = ServerList::from_json(text.as_bytes()).map_err(|e| format!("den byggda listan laddas inte: {e}"))?;
    let pairs = list.pairs();
    let paired: std::collections::HashSet<(&str, &Stamp)> = pairs
        .iter()
        .flat_map(|p| [(p.relay.name.as_str(), &p.relay.stamp), (p.resolver.name.as_str(), &p.resolver.stamp)])
        .collect();
    let in_pair = |c: &Candidate| paired.contains(&(c.name.as_str(), &c.stamp));
    let mut kept: Vec<&Candidate> = Vec::new();
    for c in &cands {
        if in_pair(c) {
            kept.push(c);
        } else {
            report.skipped.push((format!("{}/{}", c.file, c.name), "ingen partner med annan operatör och annat nät".into()));
        }
    }
    let text = list_json(&report.built, &key_b64, &files, &deny, &kept);
    let list = ServerList::from_json(text.as_bytes()).map_err(|e| format!("den byggda listan laddas inte: {e}"))?;
    let pairs = list.pairs();
    report.pairs_dnscrypt = pairs.iter().filter(|p| p.protocol == Protocol::DnsCrypt).count();
    report.pairs_odoh = pairs.iter().filter(|p| p.protocol == Protocol::Odoh).count();
    if pairs.is_empty() {
        return Err("listan får inga användbara par, ingen lista skrivs".into());
    }
    let mut ops: std::collections::BTreeMap<String, (Vec<String>, [usize; 4])> = Default::default();
    for c in &kept {
        let i = match c.stamp.kind {
            StampKind::DnsCryptResolver => 0,
            StampKind::DnsCryptRelay => 1,
            StampKind::OdohTarget => 2,
            StampKind::OdohRelay => 3,
        };
        let e = ops.entry(norm(&c.operator)).or_default();
        if !e.0.contains(&c.operator) {
            e.0.push(c.operator.clone());
        }
        e.1[i] += 1;
    }
    report.dnscrypt_resolvers = ops.values().map(|v| v.1[0]).sum();
    report.dnscrypt_relays = ops.values().map(|v| v.1[1]).sum();
    report.odoh_targets = ops.values().map(|v| v.1[2]).sum();
    report.odoh_relays = ops.values().map(|v| v.1[3]).sum();
    report.operators = ops.into_values().map(|(names, n)| (names.join(" | "), n)).collect();
    report.deny_unmatched = deny.iter().filter(|d| !seen_operators.contains(&norm(d))).cloned().collect();
    Ok((text, report))
}

/// Builds the list and writes it to `cfg.out` (via a temporary file and a
/// rename, so a failed build never leaves a partial or replaced file).
pub fn run_lager3_list(cfg: &Lager3ListConfig, net: &dyn Net) -> Result<Lager3ListReport, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let (text, report) = build_lager3_list(cfg, net, now)?;
    let mut tmp = cfg.out.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    if let Err(e) = std::fs::write(&tmp, text) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    std::fs::rename(&tmp, &cfg.out).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", cfg.out.display())
    })?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_795_000_000), "2026-11-18T11:06:40Z");
    }
}
