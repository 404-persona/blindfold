//! Oblivious DoH transport (RFC 9230).
//!
//! The client sends HPKE-encrypted queries to the relay's proxy path:
//! `POST {relay path}?targethost=H&targetpath=P` with the content type
//! `application/oblivious-dns-message`. The relay forwards them to the target
//! (the resolver in the pair), which is the only party that can decrypt them;
//! the relay never sees a name and the target never sees the client's address.
//!
//! - Trust basis: the relay cannot read names because the target's HPKE key is
//!   pinned in the reviewed server list (`Server::odoh_config`). The client
//!   never fetches the configuration, neither from the target (which would
//!   reveal its address) nor through the relay (which could swap the key and
//!   read every query). It also never opens a connection to the target. A
//!   pinned key that is not the target's real key gives no answer at all.
//! - HTTP is done with `ureq` and a resolver that always answers with the
//!   address in the relay stamp, so the OS resolver is never asked for the
//!   relay's name. TLS (SNI and certificate) uses the relay's host name.
//!   Plain http is used only when `OdohOpts::allow_plain_http_to_loopback` is
//!   set and the relay address is a loopback address (test environment).
//! - Every query gets a fresh HPKE context and response key (odoh-rs). A
//!   response that does not decrypt, or that does not answer the question
//!   asked (QR bit, ID, question section), is rejected before any DNS parsing.
//! - Everything is bounded: one deadline for the whole exchange, at most 64 KiB read per response, no redirects, and
//!   only `application/oblivious-dns-message` is accepted as the answer.
//!
//! Errors never contain the queried name or a URL.

use crate::addr::is_loopback_ip;
use crate::dnscrypt::{answers, Question};
use crate::list::{Pair, Protocol};
use crate::stamp::StampKind;
use crate::upstream::{TransportError, Upstream};
use bytes::Bytes;
use odoh_rs::{
    compose, decrypt_response, encrypt_query, parse, ObliviousDoHConfigContents, ObliviousDoHConfigs,
    ObliviousDoHMessage, ObliviousDoHMessagePlaintext, ODOH_HTTP_HEADER,
};
use std::io::Read;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Largest response body read from the relay.
const MAX_BODY: u64 = 64 * 1024;
/// Queries are padded to a multiple of this many bytes inside the encryption.
const PAD_BLOCK: usize = 128;

/// Options that only tests use.
#[derive(Debug, Clone, Copy, Default)]
pub struct OdohOpts {
    /// Talk plain http to a relay whose address is loopback. Ignored for any other address.
    pub allow_plain_http_to_loopback: bool,
}

struct Route {
    /// `scheme://relay-host[:port]/proxy-path`
    relay_url: String,
    relay_addr: SocketAddr,
    /// Percent-encoded query string selecting the target and its query path.
    query_target: String,
}

pub struct OdohUpstream {
    route: Option<Route>,
    agent: ureq::Agent,
    timeout: Duration,
    /// The pinned configurations of the target.
    configs: Vec<ObliviousDoHConfigContents>,
}

/// Always answers with the relay address from the stamp.
struct FixedAddr(SocketAddr);

impl ureq::Resolver for FixedAddr {
    fn resolve(&self, _netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

/// Percent-encodes everything except unreserved characters.
fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn route_of(pair: &Pair, opts: OdohOpts) -> Option<Route> {
    if pair.protocol != Protocol::Odoh {
        return None;
    }
    let (relay, target) = (&pair.relay.stamp, &pair.resolver.stamp);
    if relay.kind != StampKind::OdohRelay || target.kind != StampKind::OdohTarget {
        return None;
    }
    let relay_addr = relay.addr?;
    if relay.hostname.is_empty()
        || !relay.path.starts_with('/')
        || target.hostname.is_empty()
        || !target.path.starts_with('/')
        || relay.hostname.contains(|c: char| c == '/' || c == '@' || c == '?' || c == '#' || c.is_whitespace())
    {
        return None;
    }
    let scheme = if opts.allow_plain_http_to_loopback && is_loopback_ip(relay_addr.ip()) { "http" } else { "https" };
    let host = pct(&target.hostname);
    Some(Route {
        relay_url: format!("{scheme}://{}{}", relay.hostname, relay.path),
        relay_addr,
        query_target: format!("targethost={host}&targetpath={}", pct(&target.path)),
    })
}

impl OdohUpstream {
    /// A client for an ODoH pair. A pair that is not an ODoH pair, whose relay
    /// stamp has no address or whose target has no usable pinned config, gives an upstream whose every exchange fails.
    pub fn new(pair: &Pair, timeout: Duration, opts: OdohOpts) -> Self {
        let timeout = timeout.max(Duration::from_millis(1));
        let configs = pinned_configs(pair);
        // Without a usable pinned key nothing is ever sent.
        let route = if configs.is_empty() { None } else { route_of(pair, opts) };
        let addr = route.as_ref().map(|r| r.relay_addr).unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
        let agent = ureq::AgentBuilder::new()
            .resolver(FixedAddr(addr))
            .redirects(0)
            .try_proxy_from_env(false)
            .user_agent("blindfold")
            .timeout_connect(timeout)
            .build();
        OdohUpstream { route, agent, timeout, configs }
    }

    /// Sends the query `. NS` (with DO) through the relay and returns how
    /// long the exchange took. The query is fixed and carries no name anyone
    /// looked up. The answer must decrypt, answer the question and have
    /// RCODE NOERROR: a resolver that refuses or fails even this query is
    /// not healthy.
    pub fn measure_root_ns(&mut self) -> Result<Duration, TransportError> {
        let query = root_ns_query(rand::random::<u16>());
        let start = Instant::now();
        let resp = self.exchange(&query)?;
        let took = start.elapsed();
        if !is_noerror(&resp) {
            return Err(TransportError::BadResponse("resolvern svarade med en felkod"));
        }
        Ok(took)
    }
}

/// RCODE NOERROR: the header's four RCODE bits are 0 and, if the response
/// has an OPT record, so is its extended RCODE. A response that does not
/// parse is not NOERROR.
fn is_noerror(resp: &[u8]) -> bool {
    if resp.len() < 12 || resp[3] & 0x0f != 0 {
        return false;
    }
    match hickory_proto::op::Message::from_vec(resp) {
        Ok(m) => m.edns.as_ref().is_none_or(|e| e.rcode_high() == 0),
        Err(_) => false,
    }
}

/// `. IN NS` with RD and an EDNS(0) OPT record (payload 1232, DO set).
fn root_ns_query(id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    q.extend_from_slice(&[0, 0, 2, 0, 1]);
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    q
}

/// The configs of the pair's target pinned in the list, if they parse.
fn pinned_configs(pair: &Pair) -> Vec<ObliviousDoHConfigContents> {
    let Some(bytes) = pair.resolver.odoh_config.as_ref() else { return Vec::new() };
    let parsed: Result<ObliviousDoHConfigs, _> = parse(&mut Bytes::from(bytes.clone()));
    match parsed {
        Ok(c) => c.supported().into_iter().map(Into::into).collect(),
        Err(_) => Vec::new(),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, TransportError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(TransportError::Timeout)
    } else {
        Ok(left)
    }
}

fn map_err(e: ureq::Error) -> TransportError {
    match e {
        ureq::Error::Status(code, _) => TransportError::Io(format!("ombudet svarade HTTP {code}")),
        ureq::Error::Transport(t) => {
            let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&t);
            while let Some(e) = src {
                if let Some(io) = e.downcast_ref::<std::io::Error>() {
                    if matches!(io.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                        return TransportError::Timeout;
                    }
                }
                src = e.source();
            }
            // Only the kind: the message would repeat the URL.
            TransportError::Io(format!("{:?}", t.kind()))
        }
    }
}

fn read_capped(resp: ureq::Response) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    resp.into_reader().take(MAX_BODY + 1).read_to_end(&mut body).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => TransportError::Timeout,
        k => TransportError::Io(format!("{k:?}")),
    })?;
    if body.len() as u64 > MAX_BODY {
        return Err(TransportError::BadResponse("för stort svar"));
    }
    Ok(body)
}

impl Upstream for OdohUpstream {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let deadline = Instant::now() + self.timeout;
        let route = self.route.as_ref().ok_or(TransportError::Io("inte ett användbart ODoH-par".into()))?;
        let question = Question::of(query).ok_or(TransportError::BadResponse("ogiltig fråga"))?;

        let padding = (PAD_BLOCK - query.len() % PAD_BLOCK) % PAD_BLOCK;
        let plain = ObliviousDoHMessagePlaintext::new(query, padding);
        // A fresh HPKE context (and so a fresh response key) for every query.
        let mut rng = rand10::rng();
        let (msg, secret) = self
            .configs
            .iter()
            .find_map(|c| encrypt_query(&plain, c, &mut rng).ok())
            .ok_or(TransportError::BadResponse("ODoH-konfigurationen går inte att använda"))?;
        let body = compose(&msg).map_err(|_| TransportError::BadResponse("kunde inte bygga frågan"))?;

        let url = format!("{}?{}", route.relay_url, route.query_target);
        let sent = self
            .agent
            .post(&url)
            .set("Content-Type", ODOH_HTTP_HEADER)
            .set("Accept", ODOH_HTTP_HEADER)
            // Fixed whatever ureq features other crates enable: ureq adds its own
            // gzip header only when none is set, and a compressed body must never
            // get past the size cap.
            .set("Accept-Encoding", "identity")
            .timeout(remaining(deadline)?)
            .send_bytes(&body);
        let resp = sent.map_err(map_err)?;
        if resp.status() != 200 {
            return Err(TransportError::BadResponse("oväntad HTTP-status"));
        }
        if !resp.content_type().eq_ignore_ascii_case(ODOH_HTTP_HEADER) {
            return Err(TransportError::BadResponse("fel innehållstyp"));
        }
        let raw = read_capped(resp)?;
        let reply: ObliviousDoHMessage =
            parse(&mut Bytes::from(raw)).map_err(|_| TransportError::BadResponse("ogiltigt ODoH-meddelande"))?;
        let dns = decrypt_response(&plain, &reply, secret)
            .map_err(|_| TransportError::BadResponse("svaret gick inte att dekryptera"))?
            .into_msg();
        if !answers(&dns, &question) {
            return Err(TransportError::BadResponse("svaret passar inte frågan"));
        }
        Ok(dns.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list::Server;
    use crate::stamp::Stamp;

    fn stamp(kind: StampKind, addr: Option<SocketAddr>, host: &str, path: &str) -> Stamp {
        Stamp { kind, addr, hostname: host.into(), path: path.into(), provider_pk: None, props: 0 }
    }

    fn pair(relay_addr: Option<SocketAddr>) -> Pair {
        let s = |stamp| Server { name: "n".into(), operator: "o".into(), stamp, odoh_config: None };
        Pair {
            relay: s(stamp(StampKind::OdohRelay, relay_addr, "relay.example:8443", "/proxy")),
            resolver: s(stamp(StampKind::OdohTarget, None, "target.example", "/dns-query")),
            protocol: Protocol::Odoh,
        }
    }

    #[test]
    fn https_unless_loopback_and_opted_in() {
        let lo: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let far: SocketAddr = "192.0.2.1:8443".parse().unwrap();
        let plain = OdohOpts { allow_plain_http_to_loopback: true };
        assert!(route_of(&pair(Some(lo)), plain).unwrap().relay_url.starts_with("http://relay.example:8443/proxy"));
        assert!(route_of(&pair(Some(lo)), OdohOpts::default()).unwrap().relay_url.starts_with("https://"));
        assert!(route_of(&pair(Some(far)), plain).unwrap().relay_url.starts_with("https://"));
        assert!(route_of(&pair(None), plain).is_none());
        // The pair rules and this check agree on what loopback is.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:8443".parse().unwrap();
        assert!(route_of(&pair(Some(mapped)), plain).unwrap().relay_url.starts_with("http://"));
        let mapped_far: SocketAddr = "[::ffff:192.0.2.1]:8443".parse().unwrap();
        assert!(route_of(&pair(Some(mapped_far)), plain).unwrap().relay_url.starts_with("https://"));
    }

    #[test]
    fn root_ns_query_and_rcode_check() {
        let q = root_ns_query(0x1234);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        let question = Question::of(&q).unwrap();
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert!(answers(&resp, &question));
        assert!(is_noerror(&resp));
        for rcode in [2u8, 3, 5] {
            resp[3] = rcode;
            assert!(!is_noerror(&resp), "rcode {rcode}");
        }
        assert!(!is_noerror(&resp[..11]));

        // An extended RCODE in OPT (here BADVERS, 16: high bits 1, header 0) is not NOERROR.
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert_eq!(&resp[17..20], &[0, 0, 41], "OPT follows the question");
        resp[22] = 1;
        assert!(!is_noerror(&resp));
        // A response that does not parse is not NOERROR either.
        let mut cut = q.clone();
        cut[2] |= 0x80;
        cut.truncate(20);
        assert!(!is_noerror(&cut));
    }

    #[test]
    fn target_is_percent_encoded() {
        let r = route_of(&pair(Some("192.0.2.1:8443".parse().unwrap())), OdohOpts::default()).unwrap();
        assert_eq!(r.query_target, "targethost=target.example&targetpath=%2Fdns-query");
    }
}
