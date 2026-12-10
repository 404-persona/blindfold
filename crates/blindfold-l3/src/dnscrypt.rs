//! Anonymized DNSCrypt transport (DNSCrypt v2, es-version 2).
//!
//! Protocol as in dnscrypt-proxy and encrypted-dns
//! (https://dnscrypt.info/protocol, https://github.com/DNSCrypt/dnscrypt-protocol):
//!
//! - The certificate is fetched with the TXT query `2.dnscrypt-cert.<provider>`
//!   and verified with Ed25519 under the provider key from the stamp. Only
//!   es-version 2 (X25519-XChaCha20-Poly1305) is used; a certificate offering
//!   anything else is skipped. The validity window is checked.
//! - Query: client magic (8) | client public key (32) | client nonce (12) |
//!   secretbox(padded query). The full nonce is the client nonce followed by
//!   12 zero bytes. Padding is ISO/IEC 7816-4 (0x80, then zeros) to a multiple
//!   of 64 (at least 256 bytes). Over UDP every query is padded to the same
//!   size, so every datagram to the relay is 1184 bytes (see
//!   `UDP_PADDED_LEN`); a TCP retry is padded to about 4 KB.
//! - Response: resolver magic (8) | nonce (24, starting with the client nonce)
//!   | secretbox(padded response).
//! - Anonymization: every packet goes to the relay, prefixed with 0xff * 8,
//!   0x00 0x00, the resolver's IPv6 (or IPv4-mapped) address and its port.
//!   Nothing is ever sent to the resolver's address directly.
//!
//! The secretbox is libsodium's `crypto_box_curve25519xchacha20poly1305`:
//! the key is HChaCha20(X25519(sk, pk), 0^16) and the box is the
//! XChaCha20-Poly1305 secretbox with the tag in front.
//!
//! One `DnsCryptUpstream` is used for one lookup. It owns a fresh X25519 key
//! that is never stored anywhere. UDP is tried once; a truncated answer is
//! asked again over TCP (through the relay). There are no UDP retries. A
//! truncated answer may have any ID or lack its question (see
//! `reply_kind`); a complete one must carry our ID and exactly the question.

use crate::list::{Pair, Protocol};
use crate::stamp::StampKind;
use crate::upstream::{TransportError, Upstream};
use chacha20::cipher::consts::U10;
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::XChaCha20Poly1305;
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use rand::RngCore;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const CERT_MAGIC: [u8; 4] = *b"DNSC";
const ES_VERSION_XCHACHA20: [u8; 2] = [0x00, 0x02];
/// magic 4 | es-version 2 | minor 2 | signature 64 | resolver pk 32 |
/// client magic 8 | serial 4 | ts-start 4 | ts-end 4 (| extensions)
const CERT_MIN_LEN: usize = 124;
const CERT_SIGNED_START: usize = 72;
const CERT_PREFIX: &str = "2.dnscrypt-cert.";

const RESOLVER_MAGIC: [u8; 8] = [0x72, 0x36, 0x66, 0x6e, 0x76, 0x57, 0x6a, 0x38];
const RELAY_MAGIC: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00];
const RELAY_HEADER_LEN: usize = 10 + 16 + 2;

const HALF_NONCE: usize = 12;
const MAC_LEN: usize = 16;
const QUERY_HEADER_LEN: usize = 8 + 32 + HALF_NONCE;
const RESPONSE_HEADER_LEN: usize = 8 + 2 * HALF_NONCE;

/// Every UDP datagram the client sends to the relay has the same size, so
/// query sizes are hidden and almost every DNSSEC answer fits without TCP.
/// The ceiling is 1232 bytes, the EDNS buffer size commonly used to avoid IP
/// fragmentation. A datagram is relay header (28) + query header (52) + tag
/// (16) + padded plaintext; 1232 - 96 = 1136, and the largest multiple of 64
/// not above that is 1088. The datagram is then 28 + 52 + 16 + 1088 = 1184
/// bytes, and the resolver may answer with up to 1156 bytes (the datagram
/// without the relay header), that is about 1100 bytes of DNS.
const UDP_MAX_DATAGRAM: usize = 1232;
const UDP_PADDED_LEN: usize = (UDP_MAX_DATAGRAM - RELAY_HEADER_LEN - QUERY_HEADER_LEN - MAC_LEN) & !63;
const UDP_DATAGRAM_LEN: usize = RELAY_HEADER_LEN + QUERY_HEADER_LEN + MAC_LEN + UDP_PADDED_LEN;
const _: () = assert!(UDP_PADDED_LEN == 1088 && UDP_DATAGRAM_LEN == 1184 && UDP_DATAGRAM_LEN <= UDP_MAX_DATAGRAM);
/// Padded plaintext over TCP. The relay forwards TCP queries to the resolver
/// over UDP, and neither relay nor resolver returns more bytes than the query
/// had, so a TCP query is padded to (nearly) 4096 bytes in total, as
/// dnscrypt-proxy does for relayed TCP queries.
const TCP_PADDED_LEN: usize = (4096 - QUERY_HEADER_LEN - MAC_LEN) & !63;
const _: () = assert!(QUERY_HEADER_LEN + TCP_PADDED_LEN + MAC_LEN <= 4096 && TCP_PADDED_LEN.is_multiple_of(64));
/// Total size of the plain certificate query (EDNS padding, RFC 7830), chosen
/// so that the relayed datagram has the same size as every other one. The
/// relay drops answers larger than the query, so this also leaves room for
/// the certificate answer.
const CERT_QUERY_LEN: usize = UDP_DATAGRAM_LEN - RELAY_HEADER_LEN;
/// Largest DNS query accepted from the caller: one that still pads to
/// exactly `UDP_PADDED_LEN` (at least the 0x80 byte is needed).
const MAX_QUERY_LEN: usize = UDP_PADDED_LEN - 1;
/// Shortest possible encrypted response: header, tag and one padding byte.
const MIN_RESPONSE_LEN: usize = RESPONSE_HEADER_LEN + MAC_LEN + 1;

/// The relay and resolver of one pair, as taken from their stamps.
#[derive(Clone)]
struct Target {
    relay: SocketAddr,
    resolver: SocketAddr,
    /// `2.dnscrypt-cert.<provider>`, in wire format.
    cert_qname: Vec<u8>,
    provider_pk: [u8; 32],
}

/// Keys agreed with the resolver from its certificate.
struct Session {
    client_magic: [u8; 8],
    key: [u8; 32],
}

/// Anonymized DNSCrypt to the resolver of a pair, always through its relay.
pub struct DnsCryptUpstream {
    target: Result<Target, &'static str>,
    timeout: Duration,
    secret: [u8; 32],
    public: [u8; 32],
    session: Option<Session>,
}

impl DnsCryptUpstream {
    /// A new client with a fresh X25519 key. A pair that is not an Anonymized
    /// DNSCrypt pair gives an upstream whose every exchange fails.
    pub fn new(pair: &Pair, timeout: Duration) -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        let public = x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        DnsCryptUpstream {
            target: target_of(pair),
            timeout: timeout.max(Duration::from_millis(1)),
            secret,
            public,
            session: None,
        }
    }

    /// Fetches and checks the resolver certificate through the relay, and
    /// nothing else, and returns how long that took. The only query is the
    /// fixed `2.dnscrypt-cert.<provider>` TXT query, so it carries no name
    /// anyone looked up. Used to measure a pair. The session agreed from the
    /// certificate is not kept: a measurement never prepares this upstream
    /// for queries, and the next `exchange` fetches the certificate itself.
    pub fn measure_certificate(&mut self) -> Result<Duration, TransportError> {
        let t = self.target.clone().map_err(|e| TransportError::Io(e.to_string()))?;
        let start = Instant::now();
        let mut session = self.fetch_certificate(&t)?;
        let took = start.elapsed();
        session.key.zeroize();
        Ok(took)
    }

    fn fetch_certificate(&self, t: &Target) -> Result<Session, TransportError> {
        let id = rand::rng().next_u32() as u16;
        let q = cert_query(id, &t.cert_qname);
        let question = Question::of(&q).ok_or(TransportError::BadResponse("ogiltig certifikatfråga"))?;
        let mut packet = relay_header(t.resolver).to_vec();
        packet.extend_from_slice(&q);
        let resp = udp_exchange(t.relay, &packet, self.timeout)?;
        if !answers(&resp, &question) {
            return Err(TransportError::BadResponse("svaret på certifikatfrågan passar inte"));
        }
        let msg = Message::from_vec(&resp).map_err(|_| TransportError::BadResponse("ogiltigt certifikatsvar"))?;
        let certs: Vec<Vec<u8>> = msg
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::TXT(txt) => Some(txt.txt_data.iter().flat_map(|s| s.iter().copied()).collect()),
                _ => None,
            })
            .collect();
        let cert = select_cert(certs.iter().map(Vec::as_slice), &t.provider_pk, unix_now())
            .ok_or(TransportError::BadResponse("inget giltigt certifikat"))?;
        let key = shared_key(&self.secret, &cert.resolver_pk)
            .ok_or(TransportError::BadResponse("ogiltig resolvernyckel"))?;
        Ok(Session { client_magic: cert.client_magic, key })
    }

    /// One encrypted exchange over UDP or TCP. Returns the decrypted DNS
    /// response and what it is to the question (see `reply_kind`).
    fn encrypted_exchange(
        &self,
        t: &Target,
        session: &Session,
        query: &[u8],
        question: &Question,
        tcp: bool,
    ) -> Result<(Vec<u8>, Reply), TransportError> {
        let mut client_nonce = [0u8; HALF_NONCE];
        rand::rng().fill_bytes(&mut client_nonce);
        let padded_len = if tcp { TCP_PADDED_LEN } else { UDP_PADDED_LEN };
        let packet = query_packet(t.resolver, session, &self.public, &client_nonce, query, padded_len);

        let resp = if tcp {
            tcp_exchange(t.relay, &packet, self.timeout)?
        } else {
            udp_exchange(t.relay, &packet, self.timeout)?
        };
        let dns = open_response(&session.key, &client_nonce, &resp).map_err(TransportError::BadResponse)?;
        let kind = reply_kind(&dns, question).ok_or(TransportError::BadResponse("svaret passar inte frågan"))?;
        Ok((dns, kind))
    }
}

impl Drop for DnsCryptUpstream {
    fn drop(&mut self) {
        self.secret.zeroize();
        if let Some(s) = self.session.as_mut() {
            s.key.zeroize();
        }
    }
}

impl Upstream for DnsCryptUpstream {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let t = self.target.clone().map_err(|e| TransportError::Io(e.to_string()))?;
        if query.len() > MAX_QUERY_LEN {
            return Err(TransportError::Io("frågan är för stor".into()));
        }
        let question = Question::of(query).ok_or_else(|| TransportError::Io("ogiltig fråga".into()))?;
        if self.session.is_none() {
            self.session = Some(self.fetch_certificate(&t)?);
        }
        let session = self.session.as_ref().expect("session set above");
        let (resp, kind) = self.encrypted_exchange(&t, session, query, &question, false)?;
        if kind == Reply::Answer {
            return Ok(resp);
        }
        let (resp, kind) = self.encrypted_exchange(&t, session, query, &question, true)?;
        if kind == Reply::Truncated {
            return Err(TransportError::BadResponse("avkortat svar över TCP"));
        }
        Ok(resp)
    }
}

fn target_of(pair: &Pair) -> Result<Target, &'static str> {
    if pair.protocol != Protocol::DnsCrypt
        || pair.relay.stamp.kind != StampKind::DnsCryptRelay
        || pair.resolver.stamp.kind != StampKind::DnsCryptResolver
    {
        return Err("paret är inte Anonymized DNSCrypt");
    }
    let relay = pair.relay.stamp.addr.ok_or("ombudet saknar adress")?;
    let resolver = pair.resolver.stamp.addr.ok_or("resolvern saknar adress")?;
    let provider_pk = pair.resolver.stamp.provider_pk.ok_or("resolvern saknar nyckel")?;
    let cert_qname = cert_qname(&pair.resolver.stamp.hostname).ok_or("ogiltigt leverantörsnamn")?;
    Ok(Target { relay, resolver, cert_qname, provider_pk })
}

/// `2.dnscrypt-cert.<provider>` in wire format. Stamps normally carry the
/// full name already; a bare provider name gets the prefix.
fn cert_qname(provider: &str) -> Option<Vec<u8>> {
    let p = provider.trim_end_matches('.');
    let name = if p.to_ascii_lowercase().starts_with(CERT_PREFIX) {
        p.to_string()
    } else {
        format!("{CERT_PREFIX}{p}")
    };
    let mut wire = Vec::new();
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    (wire.len() <= 255).then_some(wire)
}

/// Plain TXT query for the certificate, padded with EDNS(0) padding to
/// `CERT_QUERY_LEN` bytes.
fn cert_query(id: u16, qname: &[u8]) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    q.extend_from_slice(qname);
    q.extend_from_slice(&[0, 16, 0, 1]);
    // OPT: root, type 41, payload 1232, ttl 0, rdlen, option 12 (padding).
    let fixed = q.len() + 11 + 4;
    let pad = CERT_QUERY_LEN.saturating_sub(fixed);
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    q.extend_from_slice(&((4 + pad) as u16).to_be_bytes());
    q.extend_from_slice(&12u16.to_be_bytes());
    q.extend_from_slice(&(pad as u16).to_be_bytes());
    q.resize(q.len() + pad, 0);
    q
}

/// Relay header | client magic | client key | client nonce | box(padded query).
fn query_packet(
    resolver: SocketAddr,
    session: &Session,
    public: &[u8; 32],
    client_nonce: &[u8; HALF_NONCE],
    query: &[u8],
    padded_len: usize,
) -> Vec<u8> {
    let mut nonce = [0u8; 2 * HALF_NONCE];
    nonce[..HALF_NONCE].copy_from_slice(client_nonce);
    let sealed = seal(&session.key, &nonce, &pad(query, padded_len));
    let mut packet = Vec::with_capacity(RELAY_HEADER_LEN + QUERY_HEADER_LEN + sealed.len());
    packet.extend_from_slice(&relay_header(resolver));
    packet.extend_from_slice(&session.client_magic);
    packet.extend_from_slice(public);
    packet.extend_from_slice(client_nonce);
    packet.extend_from_slice(&sealed);
    packet
}

fn relay_header(resolver: SocketAddr) -> [u8; RELAY_HEADER_LEN] {
    let mut h = [0u8; RELAY_HEADER_LEN];
    h[..10].copy_from_slice(&RELAY_MAGIC);
    let ip = match resolver.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    h[10..26].copy_from_slice(&ip.octets());
    h[26..28].copy_from_slice(&resolver.port().to_be_bytes());
    h
}

/// ISO/IEC 7816-4 padding to a multiple of 64, at least `min_len` bytes
/// (`min_len` is a multiple of 64). There is always at least the 0x80 byte.
fn pad(msg: &[u8], min_len: usize) -> Vec<u8> {
    let len = ((msg.len() + 1 + 63) & !63).max(min_len);
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(msg);
    v.push(0x80);
    v.resize(len, 0);
    v
}

fn unpad(v: &mut Vec<u8>) -> bool {
    while v.last() == Some(&0) {
        v.pop();
    }
    if v.last() == Some(&0x80) {
        v.pop();
        true
    } else {
        false
    }
}

/// HChaCha20(X25519(sk, pk), 0^16), as libsodium's
/// `crypto_box_curve25519xchacha20poly1305_beforenm`. None for a low order
/// public key (all-zero shared secret).
fn shared_key(sk: &[u8; 32], pk: &[u8; 32]) -> Option<[u8; 32]> {
    let mut s = x25519_dalek::x25519(*sk, *pk);
    if s == [0u8; 32] {
        return None;
    }
    let k = chacha20::hchacha::<U10>(&s.into(), &[0u8; 16].into());
    s.zeroize();
    Some(k.into())
}

fn seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), plaintext)
        .expect("secretbox encryption does not fail")
}

/// Checks and opens an encrypted response. Nothing in it is parsed as DNS
/// before the magic, the echoed client nonce and the tag have been checked.
fn open_response(key: &[u8; 32], client_nonce: &[u8; HALF_NONCE], resp: &[u8]) -> Result<Vec<u8>, &'static str> {
    if resp.len() < 8 || resp[..8] != RESOLVER_MAGIC {
        return Err("fel resolvermagi");
    }
    if resp.len() < MIN_RESPONSE_LEN {
        return Err("för kort svar");
    }
    if resp[8..8 + HALF_NONCE] != client_nonce[..] {
        return Err("fel nonce i svaret");
    }
    let nonce: [u8; 24] = resp[8..RESPONSE_HEADER_LEN].try_into().expect("24 bytes");
    let mut plain = XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce.into(), &resp[RESPONSE_HEADER_LEN..])
        .map_err(|_| "dekrypteringen misslyckades")?;
    if !unpad(&mut plain) {
        return Err("fel utfyllnad i svaret");
    }
    Ok(plain)
}

/// The usable part of a verified certificate.
#[derive(Debug, PartialEq, Eq)]
struct Cert {
    resolver_pk: [u8; 32],
    client_magic: [u8; 8],
    serial: u32,
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().expect("4 bytes"))
}

/// A certificate that is es-version 2, signed by `provider_pk` and valid at
/// `now`; None otherwise.
fn parse_cert(c: &[u8], provider_pk: &[u8; 32], now: u64) -> Option<Cert> {
    if c.len() < CERT_MIN_LEN || c[..4] != CERT_MAGIC || c[4..6] != ES_VERSION_XCHACHA20 {
        return None;
    }
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, provider_pk);
    key.verify(&c[CERT_SIGNED_START..], &c[8..CERT_SIGNED_START]).ok()?;
    let resolver_pk: [u8; 32] = c[72..104].try_into().expect("32 bytes");
    let client_magic: [u8; 8] = c[104..112].try_into().expect("8 bytes");
    let serial = be32(&c[112..116]);
    let ts_start = be32(&c[116..120]) as u64;
    let ts_end = be32(&c[120..124]) as u64;
    if now < ts_start || now > ts_end {
        return None;
    }
    // A client magic that looks like the relay magic would make the query
    // look like a relayed packet.
    if client_magic[..] == RELAY_MAGIC[..8] {
        return None;
    }
    Some(Cert { resolver_pk, client_magic, serial })
}

/// The valid certificate with the highest serial.
fn select_cert<'a>(certs: impl Iterator<Item = &'a [u8]>, provider_pk: &[u8; 32], now: u64) -> Option<Cert> {
    certs.filter_map(|c| parse_cert(c, provider_pk, now)).max_by_key(|c| c.serial)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The question of a DNS message: ID, name (lower case, wire format) and
/// type/class. Exactly one question, no compression.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Question {
    pub(crate) id: [u8; 2],
    name: Vec<u8>,
    type_class: [u8; 4],
}

impl Question {
    pub(crate) fn of(msg: &[u8]) -> Option<Question> {
        if msg.len() < 12 || msg[4..6] != [0, 1] {
            return None;
        }
        let mut i = 12;
        loop {
            let l = *msg.get(i)? as usize;
            if l == 0 {
                break;
            }
            if l > 63 {
                return None;
            }
            i += 1 + l;
        }
        let name = msg.get(12..=i)?.to_ascii_lowercase();
        let type_class = msg.get(i + 1..i + 5)?.try_into().ok()?;
        Some(Question { id: [msg[0], msg[1]], name, type_class })
    }

    /// Same name (already lower case), type and class; the ID is not compared.
    fn same_question(&self, other: &Question) -> bool {
        self.name == other.name && self.type_class == other.type_class
    }
}

/// True if `resp` is a response (QR set) to exactly `question`.
pub(crate) fn answers(resp: &[u8], question: &Question) -> bool {
    resp.len() >= 12 && resp[2] & 0x80 != 0 && Question::of(resp).as_ref() == Some(question)
}

fn is_truncated(resp: &[u8]) -> bool {
    resp[2] & 0x02 != 0
}

/// What a decrypted DNSCrypt response is to the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    /// A complete answer to exactly the question.
    Answer,
    /// A truncated answer (TC): ask again over TCP.
    Truncated,
}

/// None for a response that is neither an answer to `question` nor a
/// truncation of one.
///
/// A complete answer (no TC) must carry our ID and exactly the question
/// (`answers`). A truncated one is accepted more loosely: QR and TC set, and
/// either the same question (name ignoring case, type and class) or no
/// question at all (qdcount 0). The ID is not checked: real resolvers
/// (dnscry.pt, CryptoStorm) send their truncation with the ID 0 or with
/// their own upstream ID, and the question kept. That is safe here because
/// `open_response` has already required the first half of the response
/// nonce to be the fresh client nonce of this very query and opened the
/// response with the session key (AEAD), so the reply comes from the
/// resolver and belongs to this query. A truncation is also never
/// returned, only asked again over TCP.
fn reply_kind(resp: &[u8], question: &Question) -> Option<Reply> {
    if resp.len() < 12 || resp[2] & 0x80 == 0 {
        return None;
    }
    if is_truncated(resp) {
        let no_question = resp[4..6] == [0, 0];
        let same_question = Question::of(resp).is_some_and(|r| r.same_question(question));
        return (no_question || same_question).then_some(Reply::Truncated);
    }
    answers(resp, question).then_some(Reply::Answer)
}

fn io_error(e: std::io::Error) -> TransportError {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => TransportError::Timeout,
        _ => TransportError::Io(e.to_string()),
    }
}

/// One UDP datagram to the relay and its answer. The socket is connected,
/// so only datagrams from the relay are received.
fn udp_exchange(relay: SocketAddr, packet: &[u8], timeout: Duration) -> Result<Vec<u8>, TransportError> {
    let bind: SocketAddr = if relay.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let sock = UdpSocket::bind(bind).map_err(io_error)?;
    sock.connect(relay).map_err(io_error)?;
    sock.set_read_timeout(Some(timeout)).map_err(io_error)?;
    sock.send(packet).map_err(io_error)?;
    let mut buf = vec![0u8; 65536];
    let n = sock.recv(&mut buf).map_err(io_error)?;
    buf.truncate(n);
    Ok(buf)
}

fn remaining(deadline: Instant) -> Result<Duration, TransportError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(TransportError::Timeout)
    } else {
        Ok(left)
    }
}

/// Writes all of `buf`, renewing the socket timeout before every write so
/// that the whole write ends by `deadline`.
fn write_by(s: &mut TcpStream, buf: &[u8], deadline: Instant) -> Result<(), TransportError> {
    let mut done = 0;
    while done < buf.len() {
        s.set_write_timeout(Some(remaining(deadline)?)).map_err(io_error)?;
        match s.write(&buf[done..]) {
            Ok(0) => return Err(TransportError::Io("anslutningen stängdes".into())),
            Ok(n) => done += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(())
}

/// Fills `buf`, renewing the socket timeout before every read. A socket
/// timeout applies to each read on its own, so without this a peer sending
/// one byte at a time could stretch the attempt far beyond `deadline`.
fn read_by(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Result<(), TransportError> {
    let mut done = 0;
    while done < buf.len() {
        s.set_read_timeout(Some(remaining(deadline)?)).map_err(io_error)?;
        match s.read(&mut buf[done..]) {
            Ok(0) => return Err(TransportError::Io("anslutningen stängdes".into())),
            Ok(n) => done += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(())
}

/// One length-prefixed message to the relay over TCP and its answer, all
/// within `timeout` (connect, write and every read share one deadline).
fn tcp_exchange(relay: SocketAddr, packet: &[u8], timeout: Duration) -> Result<Vec<u8>, TransportError> {
    let deadline = Instant::now() + timeout;
    let len = u16::try_from(packet.len()).map_err(|_| TransportError::Io("frågan är för stor".into()))?;
    let mut s = TcpStream::connect_timeout(&relay, timeout).map_err(io_error)?;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(packet);
    write_by(&mut s, &framed, deadline)?;
    let mut l = [0u8; 2];
    read_by(&mut s, &mut l, deadline)?;
    let n = u16::from_be_bytes(l) as usize;
    if n < MIN_RESPONSE_LEN {
        return Err(TransportError::BadResponse("för kort svar"));
    }
    let mut resp = vec![0u8; n];
    read_by(&mut s, &mut resp, deadline)?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const NOW: u64 = 1_800_000_000;

    fn provider() -> (Ed25519KeyPair, [u8; 32]) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    fn cert(kp: &Ed25519KeyPair, es: [u8; 2], serial: u32, start: u64, end: u64) -> Vec<u8> {
        let mut signed = vec![0x11u8; 32];
        signed.extend_from_slice(b"cmagic01");
        signed.extend_from_slice(&serial.to_be_bytes());
        signed.extend_from_slice(&(start as u32).to_be_bytes());
        signed.extend_from_slice(&(end as u32).to_be_bytes());
        let mut c = CERT_MAGIC.to_vec();
        c.extend_from_slice(&es);
        c.extend_from_slice(&[0, 0]);
        c.extend_from_slice(kp.sign(&signed).as_ref());
        c.extend_from_slice(&signed);
        c
    }

    #[test]
    fn valid_cert_is_accepted() {
        let (kp, pk) = provider();
        let c = cert(&kp, ES_VERSION_XCHACHA20, 5, NOW - 10, NOW + 10);
        let got = parse_cert(&c, &pk, NOW).expect("valid");
        assert_eq!(got, Cert { resolver_pk: [0x11; 32], client_magic: *b"cmagic01", serial: 5 });
    }

    #[test]
    fn cert_outside_its_validity_is_rejected() {
        let (kp, pk) = provider();
        assert!(parse_cert(&cert(&kp, ES_VERSION_XCHACHA20, 1, NOW - 20, NOW - 1), &pk, NOW).is_none());
        assert!(parse_cert(&cert(&kp, ES_VERSION_XCHACHA20, 1, NOW + 1, NOW + 20), &pk, NOW).is_none());
    }

    #[test]
    fn es_version_1_is_skipped() {
        let (kp, pk) = provider();
        let v1 = cert(&kp, [0, 1], 9, NOW - 10, NOW + 10);
        assert!(parse_cert(&v1, &pk, NOW).is_none());
        let v2 = cert(&kp, ES_VERSION_XCHACHA20, 3, NOW - 10, NOW + 10);
        let got = select_cert([v1.as_slice(), v2.as_slice()].into_iter(), &pk, NOW).unwrap();
        assert_eq!(got.serial, 3);
        assert!(select_cert([v1.as_slice()].into_iter(), &pk, NOW).is_none());
    }

    #[test]
    fn bad_signature_or_wrong_key_is_rejected() {
        let (kp, pk) = provider();
        let mut c = cert(&kp, ES_VERSION_XCHACHA20, 1, NOW - 10, NOW + 10);
        let mut other = pk;
        other[0] ^= 1;
        assert!(parse_cert(&c, &other, NOW).is_none());
        c[8] ^= 1;
        assert!(parse_cert(&c, &pk, NOW).is_none());
        let mut c = cert(&kp, ES_VERSION_XCHACHA20, 1, NOW - 10, NOW + 10);
        c[100] ^= 1; // signed part
        assert!(parse_cert(&c, &pk, NOW).is_none());
        assert!(parse_cert(&c[..CERT_MIN_LEN - 1], &pk, NOW).is_none());
    }

    #[test]
    fn highest_serial_wins() {
        let (kp, pk) = provider();
        let a = cert(&kp, ES_VERSION_XCHACHA20, 2, NOW - 10, NOW + 10);
        let b = cert(&kp, ES_VERSION_XCHACHA20, 7, NOW - 10, NOW + 10);
        let got = select_cert([a.as_slice(), b.as_slice()].into_iter(), &pk, NOW).unwrap();
        assert_eq!(got.serial, 7);
    }

    #[test]
    fn padding_is_iso7816_multiple_of_64_at_least_256() {
        for (n, want) in [(0, 256), (10, 256), (255, 256), (256, 320), (300, 320), (319, 320), (320, 384)] {
            let p = pad(&vec![0xaa; n], 256);
            assert_eq!(p.len(), want, "len {n}");
            assert_eq!(p[n], 0x80);
            assert!(p[n + 1..].iter().all(|&b| b == 0));
            let mut u = p.clone();
            assert!(unpad(&mut u));
            assert_eq!(u, vec![0xaa; n]);
        }
        assert_eq!(pad(&[1; 100], TCP_PADDED_LEN).len(), TCP_PADDED_LEN);
        assert_eq!(pad(&[1; MAX_QUERY_LEN], UDP_PADDED_LEN).len(), UDP_PADDED_LEN);
        let mut bad = vec![1, 2, 3, 0, 0];
        assert!(!unpad(&mut bad));
    }

    #[test]
    fn relay_header_carries_mapped_address_and_port() {
        let h = relay_header("127.0.0.1:5443".parse().unwrap());
        assert_eq!(&h[..10], &RELAY_MAGIC);
        assert_eq!(&h[10..26], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        assert_eq!(&h[26..], &[0x15, 0x43]);
        let h = relay_header("[2001:db8::1]:443".parse().unwrap());
        assert_eq!(h[10], 0x20);
        assert_eq!(h[25], 1);
        assert_eq!(&h[26..], &[0x01, 0xbb]);
    }

    #[test]
    fn cert_qname_gets_the_prefix_once() {
        let want = b"\x012\x0ddnscrypt-cert\x07example\x00".to_vec();
        assert_eq!(cert_qname("2.dnscrypt-cert.example").unwrap(), want);
        assert_eq!(cert_qname("2.DNSCrypt-Cert.example.").unwrap(), b"\x012\x0dDNSCrypt-Cert\x07example\x00".to_vec());
        assert_eq!(cert_qname("example").unwrap(), want);
        assert!(cert_qname("a..b").is_none());
        let q = cert_query(0x1234, &want);
        assert_eq!(q.len(), CERT_QUERY_LEN);
        assert_eq!(RELAY_HEADER_LEN + q.len(), UDP_DATAGRAM_LEN, "same size as every encrypted query");
        assert_eq!(Question::of(&q).unwrap().type_class, [0, 16, 0, 1]);
    }

    /// The resolver side, as encrypted-dns does it, against our client side.
    #[test]
    fn response_roundtrip_and_checks() {
        let client_sk = [3u8; 32];
        let server_sk = [9u8; 32];
        let client_pk = x25519_dalek::x25519(client_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
        let server_pk = x25519_dalek::x25519(server_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
        let ck = shared_key(&client_sk, &server_pk).unwrap();
        let sk = shared_key(&server_sk, &client_pk).unwrap();
        assert_eq!(ck, sk);
        assert!(shared_key(&client_sk, &[0u8; 32]).is_none());

        let client_nonce = [5u8; 12];
        let mut nonce = [0u8; 24];
        nonce[..12].copy_from_slice(&client_nonce);
        nonce[12..].copy_from_slice(&[6u8; 12]);
        let dns = b"\x12\x34\x81\x80response".to_vec();
        let mut resp = RESOLVER_MAGIC.to_vec();
        resp.extend_from_slice(&nonce);
        resp.extend_from_slice(&seal(&sk, &nonce, &pad(&dns, 64)));
        assert_eq!(open_response(&ck, &client_nonce, &resp).unwrap(), dns);

        let mut m = resp.clone();
        m[0] ^= 1;
        assert_eq!(open_response(&ck, &client_nonce, &m), Err("fel resolvermagi"));
        let mut n = resp.clone();
        n[8] ^= 1;
        assert_eq!(open_response(&ck, &client_nonce, &n), Err("fel nonce i svaret"));
        let mut c = resp.clone();
        let last = c.len() - 1;
        c[last] ^= 1;
        assert_eq!(open_response(&ck, &client_nonce, &c), Err("dekrypteringen misslyckades"));
        let mut s = resp.clone();
        s[25] ^= 1; // server half of the nonce
        assert_eq!(open_response(&ck, &client_nonce, &s), Err("dekrypteringen misslyckades"));
    }

    #[test]
    fn answer_must_match_question() {
        let q = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03WwW\x00\x00\x01\x00\x01".to_vec();
        let question = Question::of(&q).unwrap();
        let mut r = q.clone();
        r[2] |= 0x80;
        r[13..16].copy_from_slice(b"www");
        assert!(answers(&r, &question));
        assert!(!answers(&q, &question), "not a response");
        let mut id = r.clone();
        id[0] ^= 1;
        assert!(!answers(&id, &question));
        let mut ty = r.clone();
        ty[18] = 0x41; // type 65 must not equal type 97 by case folding
        let mut ty2 = q.clone();
        ty2[18] = 0x61;
        assert!(!answers(&ty, &Question::of(&ty2).unwrap()));
    }

    /// A relay that sends the length and then drips one byte at a time,
    /// each well within the timeout.
    fn dripping_relay(len: u16, every: Duration, bytes: usize) -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut q = [0u8; 2];
            let _ = c.read_exact(&mut q);
            if c.write_all(&len.to_be_bytes()).is_err() {
                return;
            }
            for _ in 0..bytes {
                std::thread::sleep(every);
                if c.write_all(&[0x72]).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(3));
        });
        addr
    }

    #[test]
    fn tcp_attempt_is_bounded_by_the_timeout() {
        let relay = dripping_relay(4096, Duration::from_millis(150), 40);
        let t = Instant::now();
        let got = tcp_exchange(relay, &[0u8; 100], Duration::from_secs(1));
        let took = t.elapsed();
        assert_eq!(got, Err(TransportError::Timeout));
        assert!(took < Duration::from_millis(1600), "the attempt took {took:?}");
    }

    #[test]
    fn tcp_answer_shorter_than_a_dnscrypt_response_is_rejected() {
        let short = (RESPONSE_HEADER_LEN + MAC_LEN) as u16;
        let relay = dripping_relay(short, Duration::from_millis(1), short as usize);
        assert_eq!(
            tcp_exchange(relay, &[0u8; 100], Duration::from_secs(1)),
            Err(TransportError::BadResponse("för kort svar"))
        );
    }

    #[test]
    fn every_udp_query_has_the_same_size() {
        let session = Session { client_magic: *b"cmagic01", key: [4u8; 32] };
        let resolver: SocketAddr = "127.0.0.1:5443".parse().unwrap();
        for n in [12, 40, 300, MAX_QUERY_LEN] {
            let p = query_packet(resolver, &session, &[1u8; 32], &[2u8; 12], &vec![0u8; n], UDP_PADDED_LEN);
            assert_eq!(p.len(), UDP_DATAGRAM_LEN, "query of {n} bytes");
        }
        let p = query_packet(resolver, &session, &[1u8; 32], &[2u8; 12], &[0u8; 40], TCP_PADDED_LEN);
        assert!(p.len() > UDP_DATAGRAM_LEN && p.len() <= RELAY_HEADER_LEN + 4096);
    }

    #[test]
    fn answers_must_match_id_and_question() {
        let q = |id: u8, name: &[u8]| {
            let mut m = vec![id, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            m.extend_from_slice(name);
            m.extend_from_slice(&[0, 1, 0, 1]);
            m
        };
        let asked = q(7, b"\x03www\x07example\x00");
        let question = Question::of(&asked).unwrap();
        let mut good = q(7, b"\x03WWW\x07example\x00");
        good[2] |= 0x80;
        assert!(answers(&good, &question));
        let mut other_id = good.clone();
        other_id[0] = 8;
        assert!(Question::of(&other_id).unwrap() != question && !answers(&other_id, &question));
        let mut other_name = q(7, b"\x03www\x07example\x03org\x00");
        other_name[2] |= 0x80;
        assert!(!answers(&other_name, &question));
        assert!(!answers(&asked, &question), "a query is not an answer");
    }

    /// A query for www.example A with ID 0x4242, no EDNS.
    fn www_query() -> Vec<u8> {
        let mut m = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(b"\x03www\x07example\x00");
        m.extend_from_slice(&[0, 1, 0, 1]);
        m
    }

    /// The whole query echoed back as a response (QR set).
    fn full_answer(q: &[u8]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] |= 0x80;
        r
    }

    /// TC with header and question kept, as encrypted-dns does.
    fn tc_with_question(q: &[u8]) -> Vec<u8> {
        let mut r = full_answer(q);
        r[2] |= 0x02;
        r
    }

    /// TC with only the header and every count set to 0 (qdcount 0).
    fn tc_no_question(q: &[u8]) -> Vec<u8> {
        let mut r = q[..12].to_vec();
        r[2] |= 0x82;
        r[4..12].fill(0);
        r
    }

    /// TC with only the header, the counts left as in the query (qdcount 1
    /// but no question bytes).
    fn tc_header_only(q: &[u8]) -> Vec<u8> {
        let mut r = q[..12].to_vec();
        r[2] |= 0x82;
        r
    }

    fn tc_no_question_wrong_id(q: &[u8]) -> Vec<u8> {
        let mut r = tc_no_question(q);
        r[1] ^= 0x01;
        r
    }

    /// TC with the question kept but the ID set to 0, as dnscry.pt does.
    fn tc_zero_id(q: &[u8]) -> Vec<u8> {
        let mut r = tc_with_question(q);
        r[..2].fill(0);
        r
    }

    fn tc_no_question_zero_id(q: &[u8]) -> Vec<u8> {
        let mut r = tc_no_question(q);
        r[..2].fill(0);
        r
    }

    /// TC with the question kept and an ID that is neither ours nor 0, as
    /// CryptoStorm and dnscry.pt resolvers do (their own upstream ID).
    fn tc_other_id(q: &[u8]) -> Vec<u8> {
        let mut r = tc_with_question(q);
        r[..2].copy_from_slice(&[0x95, 0xba]);
        r
    }

    /// A complete answer (no TC) with another ID.
    fn answer_other_id(q: &[u8]) -> Vec<u8> {
        let mut r = full_answer(q);
        r[..2].copy_from_slice(&[0x95, 0xba]);
        r
    }

    /// No TC, no question: not an answer to anything.
    fn no_tc_no_question(q: &[u8]) -> Vec<u8> {
        let mut r = tc_no_question(q);
        r[2] &= !0x02;
        r
    }

    #[test]
    fn question_less_truncation_is_truncation() {
        let q = www_query();
        let question = Question::of(&q).unwrap();
        assert_eq!(reply_kind(&tc_no_question(&q), &question), Some(Reply::Truncated), "TC, qdcount 0, same ID");
        assert_eq!(reply_kind(&tc_with_question(&q), &question), Some(Reply::Truncated), "TC with the question");
        assert_eq!(reply_kind(&tc_zero_id(&q), &question), Some(Reply::Truncated), "TC, ID 0, with the question");
        assert_eq!(reply_kind(&tc_no_question_zero_id(&q), &question), Some(Reply::Truncated), "TC, ID 0, qdcount 0");
        assert_eq!(reply_kind(&full_answer(&q), &question), Some(Reply::Answer));
        // qdcount 1 but no question bytes: neither the question nor qdcount 0.
        assert_eq!(reply_kind(&tc_header_only(&q), &question), None, "TC, header only, qdcount 1");
    }

    /// Decrypted TC replies logged from real resolvers (dnscry.pt and
    /// CryptoStorm, through Anonymized DNSCrypt relays) to DNSKEY for the
    /// root with DO, asked with ID 0x1234: an ID that is 0 or the
    /// resolver's own, flags QR TC RD (RA), qdcount 1, the question
    /// unchanged, no OPT and no other sections, 17 bytes.
    const REAL_TC_REPLIES: [&str; 5] = [
        "0000838000010000000000000000300001",
        "95ba839000010000000000000000300001",
        "4099839000010000000000000000300001",
        "6019839000010000000000000000300001",
        "cff2839000010000000000000000300001",
    ];

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn real_truncation_replies_are_truncation_whatever_their_id() {
        // Our query: ID 0x1234, RD, the root DNSKEY IN, OPT with payload 1232 and DO.
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 0x00, 0x00, 0x30, 0x00, 0x01];
        q.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]);
        let question = Question::of(&q).unwrap();
        for h in REAL_TC_REPLIES {
            let real = unhex(h);
            assert_eq!(real.len(), 17, "{h}");
            assert_eq!(reply_kind(&real, &question), Some(Reply::Truncated), "{h}");
            assert!(!answers(&real, &question), "{h}: answers() still requires our ID");
            // The same reply without TC is not an answer: the ID must be ours.
            let mut no_tc = real.clone();
            no_tc[2] &= !0x02;
            assert_eq!(reply_kind(&no_tc, &question), None, "{h} without TC");
            // Another question (type 1) with TC is refused.
            let mut other = real.clone();
            other[14] = 0x01;
            assert_eq!(reply_kind(&other, &question), None, "{h} with type 1");
        }
    }

    #[test]
    fn truncation_needs_qr_and_tc_but_not_our_id() {
        let q = www_query();
        let question = Question::of(&q).unwrap();
        // The ID is not checked for a truncation: the reply is bound to our
        // query by the client nonce and the AEAD tag (`open_response`).
        assert_eq!(reply_kind(&tc_no_question_wrong_id(&q), &question), Some(Reply::Truncated), "qdcount 0, other ID");
        assert_eq!(reply_kind(&tc_other_id(&q), &question), Some(Reply::Truncated), "other ID with the question");
        let mut not_qr = tc_no_question(&q);
        not_qr[2] &= !0x80;
        assert_eq!(reply_kind(&not_qr, &question), None, "a query, not a response");
        assert_eq!(reply_kind(&q[..11], &question), None, "shorter than a header");
        // A truncated answer that carries another question is still refused.
        let mut other = q.clone();
        other[13..16].copy_from_slice(b"wwx");
        assert_eq!(reply_kind(&tc_with_question(&other), &question), None, "TC with another question");
    }

    #[test]
    fn an_answer_without_tc_must_match_the_question() {
        let q = www_query();
        let question = Question::of(&q).unwrap();
        assert_eq!(reply_kind(&no_tc_no_question(&q), &question), None, "no TC, qdcount 0");
        let mut header_only = tc_header_only(&q);
        header_only[2] &= !0x02;
        assert_eq!(reply_kind(&header_only, &question), None, "no TC, header only");
        let mut other = q.clone();
        other[13..16].copy_from_slice(b"wwx");
        assert_eq!(reply_kind(&full_answer(&other), &question), None, "no TC, another question");
        let mut other_id = full_answer(&q);
        other_id[1] ^= 0x01;
        assert_eq!(reply_kind(&other_id, &question), None, "no TC, another ID");
        assert_eq!(reply_kind(&answer_other_id(&q), &question), None, "no TC, a resolver's own ID");
        let mut zero_id = full_answer(&q);
        zero_id[..2].fill(0);
        assert_eq!(reply_kind(&zero_id, &question), None, "no TC, ID 0");
    }

    const FAKE_SERVER_SK: [u8; 32] = [9u8; 32];

    /// An in-process DNSCrypt resolver behind a relay address on loopback,
    /// for the flow from UDP to TCP. It opens every query with its own key,
    /// answers UDP with `udp(query)` and TCP with `tcp(query)`, and counts
    /// both. Nothing leaves 127.0.0.1.
    struct FakeRelay {
        addr: SocketAddr,
        udp: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tcp: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        threads: Vec<std::thread::JoinHandle<()>>,
    }

    impl Drop for FakeRelay {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
        }
    }

    /// Opens a relayed query and seals `answer(dns)` as the resolver would.
    fn fake_resolve(packet: &[u8], answer: fn(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
        let p = packet.get(RELAY_HEADER_LEN..)?;
        let client_pk: [u8; 32] = p.get(8..40)?.try_into().ok()?;
        let client_nonce: [u8; HALF_NONCE] = p.get(40..52)?.try_into().ok()?;
        let key = shared_key(&FAKE_SERVER_SK, &client_pk)?;
        let mut qn = [0u8; 24];
        qn[..HALF_NONCE].copy_from_slice(&client_nonce);
        let mut dns = XChaCha20Poly1305::new((&key).into()).decrypt((&qn).into(), &p[52..]).ok()?;
        if !unpad(&mut dns) {
            return None;
        }
        let mut nonce = qn;
        nonce[HALF_NONCE..].copy_from_slice(&[6u8; HALF_NONCE]);
        let mut resp = RESOLVER_MAGIC.to_vec();
        resp.extend_from_slice(&nonce);
        resp.extend_from_slice(&seal(&key, &nonce, &pad(&answer(&dns), 64)));
        Some(resp)
    }

    impl FakeRelay {
        fn start(udp_answer: fn(&[u8]) -> Vec<u8>, tcp_answer: fn(&[u8]) -> Vec<u8>) -> FakeRelay {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use std::sync::Arc;
            let (sock, listener) = (0..50)
                .find_map(|_| {
                    let s = UdpSocket::bind("127.0.0.1:0").ok()?;
                    let l = std::net::TcpListener::bind(s.local_addr().ok()?).ok()?;
                    Some((s, l))
                })
                .expect("a free loopback port for UDP and TCP");
            let addr = sock.local_addr().unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let udp = Arc::new(AtomicUsize::new(0));
            let tcp = Arc::new(AtomicUsize::new(0));
            let mut threads = Vec::new();
            let (st, n) = (stop.clone(), udp.clone());
            threads.push(std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                while !st.load(Ordering::SeqCst) {
                    let Ok((len, from)) = sock.recv_from(&mut buf) else { continue };
                    n.fetch_add(1, Ordering::SeqCst);
                    if let Some(r) = fake_resolve(&buf[..len], udp_answer) {
                        let _ = sock.send_to(&r, from);
                    }
                }
            }));
            let (st, n) = (stop.clone(), tcp.clone());
            threads.push(std::thread::spawn(move || {
                while !st.load(Ordering::SeqCst) {
                    let Ok((mut c, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    };
                    n.fetch_add(1, Ordering::SeqCst);
                    c.set_nonblocking(false).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut l = [0u8; 2];
                    if c.read_exact(&mut l).is_err() {
                        continue;
                    }
                    let mut packet = vec![0u8; u16::from_be_bytes(l) as usize];
                    if c.read_exact(&mut packet).is_err() {
                        continue;
                    }
                    if let Some(r) = fake_resolve(&packet, tcp_answer) {
                        let mut framed = (r.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&r);
                        let _ = c.write_all(&framed);
                    }
                }
            }));
            FakeRelay { addr, udp, tcp, stop, threads }
        }

        fn udp(&self) -> usize {
            self.udp.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn tcp(&self) -> usize {
            self.tcp.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// A client with its session already agreed, so no certificate is
        /// fetched. The resolver address is only written into the relay
        /// header and never contacted.
        fn client(&self) -> DnsCryptUpstream {
            let secret = [3u8; 32];
            let public = x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES);
            let server_pk = x25519_dalek::x25519(FAKE_SERVER_SK, x25519_dalek::X25519_BASEPOINT_BYTES);
            let key = shared_key(&secret, &server_pk).unwrap();
            DnsCryptUpstream {
                target: Ok(Target {
                    relay: self.addr,
                    resolver: "192.0.2.1:443".parse().unwrap(),
                    cert_qname: cert_qname("example").unwrap(),
                    provider_pk: [0u8; 32],
                }),
                timeout: Duration::from_secs(2),
                secret,
                public,
                session: Some(Session { client_magic: *b"cmagic01", key }),
            }
        }
    }

    #[test]
    fn question_less_truncation_retries_over_tcp() {
        let q = www_query();
        for (name, udp_answer) in [
            ("qdcount 0", tc_no_question as fn(&[u8]) -> Vec<u8>),
            ("ID 0 with the question", tc_zero_id),
            ("ID 0, qdcount 0", tc_no_question_zero_id),
            ("other ID with the question", tc_other_id),
            ("other ID, qdcount 0", tc_no_question_wrong_id),
        ] {
            let relay = FakeRelay::start(udp_answer, full_answer);
            let got = relay.client().exchange(&q);
            assert_eq!(got, Ok(full_answer(&q)), "{name}: the TCP answer");
            assert_eq!((relay.udp(), relay.tcp()), (1, 1), "{name}: one UDP attempt, one TCP retry");
        }
    }

    #[test]
    fn refused_udp_replies_do_not_reach_tcp() {
        let q = www_query();
        for (name, udp_answer) in [
            ("no TC, other ID", answer_other_id as fn(&[u8]) -> Vec<u8>),
            ("no TC, qdcount 0", no_tc_no_question),
            ("TC, header only, qdcount 1", tc_header_only),
        ] {
            let relay = FakeRelay::start(udp_answer, full_answer);
            let got = relay.client().exchange(&q);
            assert_eq!(got, Err(TransportError::BadResponse("svaret passar inte frågan")), "{name}");
            assert_eq!((relay.udp(), relay.tcp()), (1, 0), "{name}: no TCP retry");
        }
    }

    #[test]
    fn truncation_over_tcp_is_an_error() {
        let q = www_query();
        for (name, tcp_answer) in [
            ("qdcount 0", tc_no_question as fn(&[u8]) -> Vec<u8>),
            ("ID 0", tc_zero_id),
            ("other ID", tc_other_id),
            ("with the question", tc_with_question),
        ] {
            let relay = FakeRelay::start(tc_no_question, tcp_answer);
            let got = relay.client().exchange(&q);
            assert_eq!(got, Err(TransportError::BadResponse("avkortat svar över TCP")), "{name}");
            assert_eq!((relay.udp(), relay.tcp()), (1, 1), "{name}");
        }
    }
}
