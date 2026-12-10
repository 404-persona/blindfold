//! One DNS message in, one answer out.
//!
//! The answer is built from the query's own bytes where the query decides
//! it: the ID and the question section are copied byte for byte (so a
//! 0x20-mixed name comes back exactly as asked), RD is echoed and RA set.
//! AA and AD are never set: programs should not trust the local service's
//! AD flag. The lookup itself uses the name as [`Client::resolve`]
//! normalizes it.
//!
//! - A message shorter than a header, or a response, is dropped (`None`).
//! - Another opcode than QUERY, or another class than IN: NOTIMP.
//! - Not exactly one question, a question or OPT record that does not parse,
//!   or a name the client refuses: FORMERR.
//! - The root name: REFUSED.
//! - Layer 2 and layer 3 failures and a miss without layer 3: SERVFAIL. Only
//!   a layer 3 transport failure (every pair failed, or no pair) goes to the
//!   plain DNS fallback when one is configured; a DNSSEC failure never does.
//!
//! [`handle_local`] answers what needs no network (the local rules, the
//! cache and layer 1) and says when the network is needed, so that a server
//! can keep those queries apart from slow ones.
//!
//! Size: over UDP the answer fits the client's EDNS size, at most
//! [`EDNS_PAYLOAD`] and at least 512 (512 without EDNS); a larger answer is
//! sent with TC and empty sections, so the client asks again over TCP. Over
//! TCP an answer that does not fit in one message is SERVFAIL. A query with
//! EDNS gets an OPT record with the size [`EDNS_PAYLOAD`].
//!
//! Statistics: with [`QueryOpts::stats`] every answered query is counted
//! once, by the function that answers it and only after its answer is built
//! (so a panic while building is counted once, as an error, by the server):
//! the client's answer under its layer, a local answer to HTTPS or SVCB
//! under `https-lokalt`, a query sent to the fallback under `vanlig-dns`
//! (answered or not), a layer 3 failure as an unprotected error, other
//! SERVFAIL and FORMERR under `fel`, NOTIMP and REFUSED made here under
//! `lokalt`. A dropped message is not counted. See `blindfold_client::stats`.
//!
//! Privacy: nothing here logs or keeps the query; the statistics keep no name.

use blindfold_client::hickory_proto::op::Message;
use blindfold_client::hickory_proto::rr::Record;
use blindfold_client::hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use blindfold_client::stats::Stats;
use blindfold_client::{Answer, Client, ClientError, Rcode};
use blindfold_l3::L3Error;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The UDP payload size the service offers, and the most it sends over UDP.
pub const EDNS_PAYLOAD: u16 = 1232;
/// The least a client can receive over UDP (RFC 1035).
pub const MIN_UDP: usize = 512;
/// The most one message over TCP can hold.
pub const MAX_TCP: usize = 65535;
/// How long the plain DNS fallback may take to answer.
pub const FALLBACK_TIMEOUT: Duration = Duration::from_secs(2);

const HEADER: usize = 12;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

const SVCB: u16 = 64;
const HTTPS: u16 = 65;

const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;
const REFUSED: u8 = 5;

/// How a query is answered beyond the client.
#[derive(Debug, Clone, Default)]
pub struct QueryOpts {
    /// Plain DNS server for layer 3 transport failures. `None`: off.
    pub fallback: Option<SocketAddr>,
    /// Where answered queries are counted. `None`: not counted.
    pub stats: Option<Arc<Stats>>,
}

/// What [`handle_local`] could do without the network.
#[derive(Debug, PartialEq, Eq)]
pub enum Local {
    /// Answered (or dropped, `None`) without the network.
    Done(Option<Vec<u8>>),
    /// The answer needs layer 2 or layer 3: hand the message to
    /// [`handle_query_with`].
    Network,
}

/// The answer to one DNS message, or `None` when it is dropped. `max_udp`:
/// `Some(n)` when the message came over UDP and the answer may be at most
/// `n` bytes (further limited by the client's EDNS size); `None` over TCP.
/// No plain DNS fallback.
pub fn handle_query(client: &Client, msg: &[u8], max_udp: Option<usize>) -> Option<Vec<u8>> {
    handle_query_with(client, msg, max_udp, &QueryOpts::default())
}

/// Like [`handle_query`], with the fallback of `opts`. Tries the way of
/// [`handle_local`] first, then the network.
pub fn handle_query_with(client: &Client, msg: &[u8], max_udp: Option<usize>, opts: &QueryOpts) -> Option<Vec<u8>> {
    let (reply, q, limit) = match prepare(msg, max_udp) {
        Prepared::Done(r) => return count_prepared(r, opts),
        Prepared::Ask { reply, q, limit } => (reply, q, limit),
    };
    let name = q.name.as_deref().unwrap_or_default();
    let result = match client.resolve_local(name, q.qtype) {
        Some(r) => r,
        None => client.resolve(name, q.qtype),
    };
    Some(finish(result, name, q.qtype, msg, &reply, limit, opts))
}

/// The answer if it needs no network (the local rules, the cache, layer 1,
/// and every malformed or refused message), else [`Local::Network`]. Never
/// waits for a network request.
pub fn handle_local(client: &Client, msg: &[u8], max_udp: Option<usize>) -> Local {
    handle_local_with(client, msg, max_udp, &QueryOpts::default())
}

/// Like [`handle_local`], counting in the statistics of `opts` what it
/// answers. The fallback of `opts` is not used: a local result never fails
/// in a way that needs it.
pub fn handle_local_with(client: &Client, msg: &[u8], max_udp: Option<usize>, opts: &QueryOpts) -> Local {
    let (reply, q, limit) = match prepare(msg, max_udp) {
        Prepared::Done(r) => return Local::Done(count_prepared(r, opts)),
        Prepared::Ask { reply, q, limit } => (reply, q, limit),
    };
    let name = q.name.as_deref().unwrap_or_default();
    match client.resolve_local(name, q.qtype) {
        Some(r) => {
            let local = QueryOpts { fallback: None, stats: opts.stats.clone() };
            Local::Done(Some(finish(r, name, q.qtype, msg, &reply, limit, &local)))
        }
        None => Local::Network,
    }
}

/// Counts an answer made without the client: FORMERR as an error, NOTIMP
/// and REFUSED as local. The query has no name worth counting here (none
/// that parsed, the root name, or another opcode).
fn count_prepared(resp: Option<Vec<u8>>, opts: &QueryOpts) -> Option<Vec<u8>> {
    if let (Some(stats), Some(r)) = (&opts.stats, &resp) {
        match r[3] & 0x0f {
            FORMERR | SERVFAIL => stats.record_error(None),
            _ => stats.record_local(None),
        }
    }
    resp
}

/// SERVFAIL for `msg` (with its ID and question when they parse), for a
/// query whose handling failed inside the service. `None` when the message
/// would be dropped anyway.
pub fn servfail(msg: &[u8], max_udp: Option<usize>) -> Option<Vec<u8>> {
    match prepare(msg, max_udp) {
        Prepared::Done(r) => r,
        Prepared::Ask { reply, limit, .. } => Some(reply.build(SERVFAIL, &[], limit)),
    }
}

/// A message checked and parsed as far as an answer can be given without
/// the client.
enum Prepared<'a> {
    /// The answer (or nothing) is already known.
    Done(Option<Vec<u8>>),
    /// A well-formed query for a name: ask the client.
    Ask { reply: Reply<'a>, q: Question, limit: usize },
}

fn prepare(msg: &[u8], max_udp: Option<usize>) -> Prepared<'_> {
    if msg.len() < HEADER {
        return Prepared::Done(None);
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        // A response: never answered, so two services cannot loop.
        return Prepared::Done(None);
    }
    let mut reply = Reply {
        id: [msg[0], msg[1]],
        opcode: ((flags >> 11) & 0x0f) as u8,
        rd: flags & 0x0100 != 0,
        question: None,
        edns: None,
    };
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let parsed = if qdcount == 1 { parse_question(msg) } else { None };
    if let Some(q) = &parsed {
        reply.question = Some(&msg[HEADER..q.end]);
        match parse_edns(msg, q.end) {
            Ok(e) => reply.edns = e,
            Err(()) => return Prepared::Done(Some(reply.build(FORMERR, &[], MIN_UDP))),
        }
    }
    let limit = limit(max_udp, reply.edns);
    let done = |reply: Reply<'_>, rcode| Prepared::Done(Some(reply.build(rcode, &[], limit)));
    if reply.opcode != 0 {
        return done(reply, NOTIMP);
    }
    let Some(q) = parsed else {
        return done(reply, FORMERR);
    };
    if q.qclass != CLASS_IN {
        return done(reply, NOTIMP);
    }
    match q.name.as_deref() {
        None => done(reply, FORMERR),
        // The root name: nothing to look up here.
        Some(".") => done(reply, REFUSED),
        Some(_) => Prepared::Ask { reply, q, limit },
    }
}

/// The message for the client's result for `name` and `qtype`, counted in
/// the statistics of `opts` once it is built. Only a layer 3 transport
/// failure goes to the fallback.
fn finish(
    result: Result<Answer, ClientError>,
    name: &str,
    qtype: u16,
    msg: &[u8],
    reply: &Reply<'_>,
    limit: usize,
    opts: &QueryOpts,
) -> Vec<u8> {
    /// What to count, decided while answering and counted after.
    enum Count {
        Answer(Answer),
        HttpsLocal,
        Fallback,
        Error { with_name: bool },
        UnprotectedError,
    }
    let servfail = || reply.build(SERVFAIL, &[], limit);
    let (resp, count) = match result {
        Ok(a) => {
            let resp = reply.build(rcode(a.rcode), &a.records, limit);
            let c = if a.layer.is_none() && matches!(qtype, SVCB | HTTPS) { Count::HttpsLocal } else { Count::Answer(a) };
            (resp, c)
        }
        Err(ClientError::InvalidName) => (reply.build(FORMERR, &[], limit), Count::Error { with_name: false }),
        Err(ClientError::Layer3(L3Error::AllPairsFailed | L3Error::NoPairs)) => match opts.fallback {
            Some(addr) => {
                let (sent, resp) = fallback(addr, msg, reply, limit);
                let c = if sent { Count::Fallback } else { Count::UnprotectedError };
                (resp.unwrap_or_else(servfail), c)
            }
            None => (servfail(), Count::UnprotectedError),
        },
        // The query may have gone out to layer 3.
        Err(ClientError::Layer3(_)) => (servfail(), Count::UnprotectedError),
        Err(_) => (servfail(), Count::Error { with_name: true }),
    };
    if let Some(s) = opts.stats.as_deref() {
        match count {
            Count::Answer(a) => s.record(name, &a),
            Count::HttpsLocal => s.record_https_local(),
            Count::Fallback => s.record_fallback(name),
            Count::UnprotectedError => s.record_unprotected_error(name),
            Count::Error { with_name } => s.record_error(with_name.then_some(name)),
        }
    }
    resp
}

fn rcode(r: Rcode) -> u8 {
    match r {
        Rcode::NoError => NOERROR,
        Rcode::NxDomain => NXDOMAIN,
        Rcode::ServFail => SERVFAIL,
        Rcode::NotImp => NOTIMP,
    }
}

/// The most bytes the answer may have.
fn limit(max_udp: Option<usize>, edns: Option<Edns>) -> usize {
    match max_udp {
        None => MAX_TCP,
        Some(transport) => {
            let client = edns.map_or(MIN_UDP, |e| usize::from(e.payload).clamp(MIN_UDP, usize::from(EDNS_PAYLOAD)));
            client.min(transport.max(MIN_UDP))
        }
    }
}

/// The query's OPT record.
#[derive(Clone, Copy)]
struct Edns {
    payload: u16,
    dnssec_ok: bool,
}

/// The one question of a query.
struct Question {
    /// End of the question section in the message.
    end: usize,
    /// The name as text, or `None` when it cannot be one (a label with a
    /// dot, or a byte that is not printable ASCII).
    name: Option<String>,
    qtype: u16,
    qclass: u16,
}

fn be16(msg: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(i..i + 2)?.try_into().ok()?))
}

/// The question right after the header. No compression: the first name of
/// a message has nothing to point back to.
fn parse_question(msg: &[u8]) -> Option<Question> {
    let mut i = HEADER;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut wire_len = 1usize;
    loop {
        let len = usize::from(*msg.get(i)?);
        if len == 0 {
            i += 1;
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(msg.get(i + 1..i + 1 + len)?);
        wire_len += len + 1;
        if wire_len > 255 {
            return None;
        }
        i += 1 + len;
    }
    let qtype = be16(msg, i)?;
    let qclass = be16(msg, i + 2)?;
    let printable = |l: &&[u8]| l.iter().all(|b| b.is_ascii_graphic() && *b != b'.');
    let name = if labels.is_empty() {
        Some(".".to_string())
    } else if labels.iter().all(printable) {
        let mut s = String::with_capacity(wire_len);
        for l in &labels {
            // Printable ASCII, checked above.
            s.push_str(std::str::from_utf8(l).ok()?);
            s.push('.');
        }
        Some(s)
    } else {
        None
    };
    Some(Question { end: i + 4, name, qtype, qclass })
}

/// Skips a name anywhere in the message (compression allowed).
fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *msg.get(i)?;
        match len & 0xc0 {
            0x00 if len == 0 => return Some(i + 1),
            0x00 => i += 1 + usize::from(len),
            0xc0 => {
                msg.get(i + 1)?;
                return Some(i + 2);
            }
            _ => return None,
        }
    }
}

/// The OPT record of the additional section, if any. Every record after the
/// question must parse; more than one OPT, or one not owned by the root, is
/// an error (FORMERR).
fn parse_edns(msg: &[u8], start: usize) -> Result<Option<Edns>, ()> {
    let counts = |k: usize| u16::from_be_bytes([msg[6 + 2 * k], msg[7 + 2 * k]]) as usize;
    let (an, ns, ar) = (counts(0), counts(1), counts(2));
    let mut i = start;
    let mut edns = None;
    for n in 0..an + ns + ar {
        let owner = i;
        i = skip_name(msg, i).ok_or(())?;
        let rtype = be16(msg, i).ok_or(())?;
        let class = be16(msg, i + 2).ok_or(())?;
        let flags = be16(msg, i + 6).ok_or(())?;
        let rdlen = usize::from(be16(msg, i + 8).ok_or(())?);
        i += 10;
        msg.get(i..i + rdlen).ok_or(())?;
        i += rdlen;
        if rtype == TYPE_OPT {
            if n < an + ns || edns.is_some() || msg[owner] != 0 {
                return Err(());
            }
            edns = Some(Edns { payload: class, dnssec_ok: flags & 0x8000 != 0 });
        }
    }
    Ok(edns)
}

/// What an answer copies from its query.
struct Reply<'a> {
    id: [u8; 2],
    opcode: u8,
    rd: bool,
    /// The question section as received, or `None` when it did not parse.
    question: Option<&'a [u8]>,
    edns: Option<Edns>,
}

impl Reply<'_> {
    fn header(&self, rcode: u8, tc: bool, ancount: u16) -> [u8; HEADER] {
        // QR, the opcode, TC and RD; RA and the response code. AA, AD and
        // CD stay clear.
        let hi = 0x80 | (self.opcode << 3) | if tc { 0x02 } else { 0 } | u8::from(self.rd);
        let lo = 0x80 | (rcode & 0x0f);
        let qd = u16::from(self.question.is_some()).to_be_bytes();
        let an = ancount.to_be_bytes();
        let ar = u16::from(self.edns.is_some()).to_be_bytes();
        [self.id[0], self.id[1], hi, lo, qd[0], qd[1], an[0], an[1], 0, 0, ar[0], ar[1]]
    }

    /// The OPT record of the answer: owner root, size [`EDNS_PAYLOAD`],
    /// version 0, the DO bit copied (RFC 3225), no options.
    fn opt(&self) -> Option<[u8; 11]> {
        let e = self.edns?;
        let size = EDNS_PAYLOAD.to_be_bytes();
        let flags = if e.dnssec_ok { 0x80 } else { 0 };
        Some([0, 0, TYPE_OPT as u8, size[0], size[1], 0, 0, flags, 0, 0, 0])
    }

    /// The answer with `records`, or with TC and empty sections when it is
    /// larger than `limit`.
    fn build(&self, rcode: u8, records: &[Record], limit: usize) -> Vec<u8> {
        match self.encode(rcode, records) {
            Some(v) if v.len() <= limit => v,
            // Over TCP a larger answer cannot be sent at all; TC would not help.
            _ if limit >= MAX_TCP => self.empty(SERVFAIL, false),
            _ => self.empty(rcode, true),
        }
    }

    fn encode(&self, rcode: u8, records: &[Record]) -> Option<Vec<u8>> {
        let ancount = u16::try_from(records.len()).ok()?;
        let mut buf = Vec::with_capacity(512);
        {
            let mut enc = BinEncoder::new(&mut buf);
            enc.emit_vec(&self.header(rcode, false, ancount)).ok()?;
            if let Some(q) = self.question {
                enc.emit_vec(q).ok()?;
            }
            for r in records {
                r.emit(&mut enc).ok()?;
            }
            if let Some(o) = self.opt() {
                enc.emit_vec(&o).ok()?;
            }
        }
        Some(buf)
    }

    /// Header (with TC if `tc`), the question and the OPT record; nothing else.
    fn empty(&self, rcode: u8, tc: bool) -> Vec<u8> {
        let mut v = self.header(rcode, tc, 0).to_vec();
        if let Some(q) = self.question {
            v.extend_from_slice(q);
        }
        if let Some(o) = self.opt() {
            v.extend_from_slice(&o);
        }
        v
    }
}

/// Plain DNS for a layer 3 transport failure: the query as received with a
/// new ID, over UDP to `addr`, within [`FALLBACK_TIMEOUT`]. The answer is
/// used only if it has that ID, is a response and has the question exactly
/// as asked, byte for byte. It is then rebuilt like every other answer: the
/// client's ID and question, the fallback's answer section and response
/// code, empty authority and additional sections, our own OPT, and neither
/// AA nor AD. A cut answer (TC) gives TC over UDP and SERVFAIL over TCP.
/// Gives whether the query was sent, and the answer: `None` for no usable
/// answer (SERVFAIL).
fn fallback(addr: SocketAddr, msg: &[u8], reply: &Reply<'_>, limit: usize) -> (bool, Option<Vec<u8>>) {
    match send_fallback(addr, msg, reply) {
        Some((sock, id, asked)) => (true, receive_fallback(&sock, id, asked, reply, limit)),
        None => (false, None),
    }
}

/// Sends the query to the fallback; `None` when it could not be sent.
fn send_fallback<'a>(addr: SocketAddr, msg: &[u8], reply: &Reply<'a>) -> Option<(UdpSocket, [u8; 2], &'a [u8])> {
    let asked = reply.question?;
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).ok()?;
    let mut out = msg.to_vec();
    out[..2].copy_from_slice(&id);
    let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().ok()? } else { "[::]:0".parse().ok()? };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(addr).ok()?;
    sock.send(&out).ok()?;
    Some((sock, id, asked))
}

fn receive_fallback(sock: &UdpSocket, id: [u8; 2], asked: &[u8], reply: &Reply<'_>, limit: usize) -> Option<Vec<u8>> {
    let deadline = Instant::now() + FALLBACK_TIMEOUT;
    let mut buf = vec![0u8; 65535];
    loop {
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        sock.set_read_timeout(Some(left)).ok()?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // Timeout, or the port is closed.
            Err(_) => return None,
        };
        let r = &buf[..n];
        if r.len() < HEADER || r[..2] != id || r[2] & 0x80 == 0 || u16::from_be_bytes([r[4], r[5]]) != 1 {
            continue;
        }
        if r.get(HEADER..HEADER + asked.len()) != Some(asked) {
            continue;
        }
        // A cut answer is never passed on as if it were whole (a stub could
        // cache it as NODATA): over UDP the client gets TC and asks again
        // over TCP; over TCP, where nothing better can come from a fallback
        // asked over UDP, SERVFAIL.
        if r[2] & 0x02 != 0 {
            return Some(if limit >= MAX_TCP { reply.build(SERVFAIL, &[], limit) } else { reply.empty(r[3] & 0x0f, true) });
        }
        // An answer from this server that does not decode is not used.
        let decoded = Message::from_vec(r).ok()?;
        return Some(reply.build(r[3] & 0x0f, &decoded.answers, limit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(name: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name {
            m.push(l.len() as u8);
            m.extend_from_slice(l);
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    #[test]
    fn question_parses_with_case_kept() {
        let m = q(&[b"WwW", b"ExAmPle", b"SE"], 1);
        let p = parse_question(&m).unwrap();
        assert_eq!(p.name.as_deref(), Some("WwW.ExAmPle.SE."));
        assert_eq!((p.qtype, p.qclass, p.end), (1, 1, m.len()));
    }

    #[test]
    fn unrepresentable_labels_have_no_name() {
        for l in [&b"a.b"[..], b"a b", b"r\xc3\xa4k", b"\x00"] {
            let m = q(&[l, b"se"], 1);
            assert!(parse_question(&m).unwrap().name.is_none(), "{l:?}");
        }
    }

    #[test]
    fn broken_questions_do_not_parse() {
        let mut m = q(&[b"www", b"se"], 1);
        m.truncate(m.len() - 1);
        assert!(parse_question(&m).is_none());
        // A pointer, and a label over 63 bytes.
        assert!(parse_question(&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1]).is_none());
        let long = vec![b'x'; 64];
        assert!(parse_question(&q(&[&long, b"se"], 1)).is_none());
    }

    #[test]
    fn udp_limit_follows_edns_within_512_and_1232() {
        let e = |payload| Some(Edns { payload, dnssec_ok: false });
        assert_eq!(limit(None, e(512)), MAX_TCP);
        assert_eq!(limit(Some(1232), None), 512);
        assert_eq!(limit(Some(1232), e(100)), 512);
        assert_eq!(limit(Some(1232), e(1000)), 1000);
        assert_eq!(limit(Some(1232), e(4096)), 1232);
        assert_eq!(limit(Some(1232), e(65535)), 1232);
    }

    #[test]
    fn root_name_is_a_name_of_its_own() {
        let m = q(&[], 1);
        assert_eq!(parse_question(&m).unwrap().name.as_deref(), Some("."));
    }

    fn stats_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("bf-wire-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn fallback_queries_count_as_plain_dns_and_layer3_failures_as_unprotected_errors() {
        let dir = stats_dir("fallback");
        let stats = Arc::new(Stats::open(&dir.join("state"), &dir.join("run")).unwrap());
        // A stand-in plain DNS server on loopback: answers one query with
        // NOERROR and no records, then is gone.
        let fake = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = fake.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = fake.recv_from(&mut buf).unwrap();
            let mut r = buf[..n].to_vec();
            r[2] |= 0x80;
            r[3] = 0x80;
            fake.send_to(&r, from).unwrap();
        });
        let m = q(&[b"www", b"exempel", b"se"], 1);
        let reply = Reply { id: [0x12, 0x34], opcode: 0, rd: true, question: Some(&m[HEADER..]), edns: None };
        let opts = QueryOpts { fallback: Some(addr), stats: Some(stats.clone()) };
        let transport = || Err(ClientError::Layer3(L3Error::NoPairs));
        let r = finish(transport(), "www.exempel.se.", 1, &m, &reply, 512, &opts);
        assert_eq!(r[3] & 0x0f, NOERROR);
        t.join().unwrap();
        // The stand-in is gone: the query was still sent in clear, so it
        // counts as plain DNS (and unprotected) although the answer is SERVFAIL.
        let r = finish(transport(), "www.exempel.se.", 1, &m, &reply, 512, &opts);
        assert_eq!(r[3] & 0x0f, SERVFAIL);
        // Without a fallback, a layer 3 failure is an unprotected error.
        let none = QueryOpts { fallback: None, stats: Some(stats.clone()) };
        finish(transport(), "www.exempel.se.", 1, &m, &reply, 512, &none);
        // Not layer 3 (no layer can answer): an error, not unprotected.
        finish(Err(ClientError::NoLayer3), "www.exempel.se.", 1, &m, &reply, 512, &none);
        let v = stats.snapshot();
        assert_eq!(v.per_layer["vanlig-dns"].lookups, 2);
        assert_eq!(v.per_layer["fel"].lookups, 2);
        assert_eq!(v.unprotected, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn https_and_svcb_answered_locally_count_apart() {
        let dir = stats_dir("https");
        let stats = Arc::new(Stats::open(&dir.join("state"), &dir.join("run")).unwrap());
        let m = q(&[b"www", b"exempel", b"se"], 65);
        let reply = Reply { id: [0x12, 0x34], opcode: 0, rd: true, question: Some(&m[HEADER..]), edns: None };
        let opts = QueryOpts { fallback: None, stats: Some(stats.clone()) };
        let local = |rcode| {
            Ok(Answer { records: Vec::new(), rcode, layer: None, dnssec: None, os_ttl: 30, protected: true, from_cache: false })
        };
        finish(local(Rcode::NoError), "www.exempel.se.", 65, &m, &reply, 512, &opts);
        finish(local(Rcode::NoError), "www.exempel.se.", 64, &m, &reply, 512, &opts);
        // A local name asked for HTTPS is still an HTTPS follow-up.
        finish(local(Rcode::NxDomain), "skrivare.lan.", 65, &m, &reply, 512, &opts);
        finish(local(Rcode::NxDomain), "skrivare.lan.", 1, &m, &reply, 512, &opts);
        let v = stats.snapshot();
        assert_eq!(v.per_layer["https-lokalt"].lookups, 3);
        assert_eq!(v.per_layer["lokalt"].lookups, 1);
        assert_eq!((v.protected, v.lookups_total()), (1, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_large_for_tcp_is_servfail_without_tc() {
        use blindfold_client::hickory_proto::rr::rdata::TXT;
        use blindfold_client::hickory_proto::rr::{Name, RData};
        let m = q(&[b"big", b"se"], 16);
        let reply = Reply { id: [1, 2], opcode: 0, rd: true, question: Some(&m[HEADER..]), edns: None };
        let name = Name::from_ascii("big.se.").unwrap();
        let txt = || RData::TXT(TXT::try_new((0..4).map(|_| vec![b'x'; 255])).unwrap());
        let records: Vec<Record> = (0..80).map(|_| Record::from_rdata(name.clone(), 60, txt())).collect();
        let tcp = reply.build(NOERROR, &records, MAX_TCP);
        assert_eq!(tcp[3] & 0x0f, SERVFAIL);
        assert_eq!(tcp[2] & 0x02, 0, "TC over TCP");
        assert_eq!(u16::from_be_bytes([tcp[6], tcp[7]]), 0);
        let udp = reply.build(NOERROR, &records[..1], 512);
        assert_eq!(udp[2] & 0x02, 0x02, "TC over UDP");
        assert_eq!(udp[3] & 0x0f, NOERROR);
    }
}
