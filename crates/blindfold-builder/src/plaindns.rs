//! Plain DNS to one fixed resolver address, for the builder only.
//!
//! The builder looks up names from a public list (Tranco), never a user's
//! names, so plain DNS is acceptable here. This transport lives in
//! `blindfold-builder` on purpose: the client crates have no code that can
//! send a name in clear text.
//!
//! - The resolver is a `SocketAddr`: no system resolver is ever used.
//! - Each query goes out over UDP from a fresh socket (an OS-chosen random
//!   source port) with a fresh random ID. A datagram that does not carry
//!   that ID, the QR bit and the question of the query is ignored, so a
//!   stray or spoofed packet cannot end the wait. The socket is connected,
//!   so only datagrams from the resolver's address are read at all.
//! - A UDP attempt that times out is repeated, at most [`UDP_ATTEMPTS`]
//!   attempts in all, each with a new ID, a new source port and a new token.
//! - An answer with TC is asked again over TCP.
//! - Every attempt has a limit of [`TIMEOUT`]; for TCP it covers connecting,
//!   writing and reading the whole answer.
//! - Every query sent (each UDP attempt and the TCP retry) takes a token from
//!   the shared [`Pacer`] first.
//!
//! Errors never contain the name.

use crate::tranco::Pacer;
use blindfold_l3::{TransportError, Upstream};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Time limit of one UDP or TCP attempt.
pub const TIMEOUT: Duration = Duration::from_secs(3);
/// UDP attempts per query when the earlier ones time out.
pub const UDP_ATTEMPTS: usize = 3;

/// Plain DNS over UDP, with TCP when the answer is truncated.
pub struct PlainUpstream {
    addr: SocketAddr,
    pacer: Arc<Pacer>,
    timeout: Duration,
}

impl PlainUpstream {
    pub fn new(addr: SocketAddr, pacer: Arc<Pacer>) -> PlainUpstream {
        PlainUpstream { addr, pacer, timeout: TIMEOUT }
    }

    /// Another limit per attempt than [`TIMEOUT`] (for tests).
    pub fn with_timeout(mut self, timeout: Duration) -> PlainUpstream {
        self.timeout = timeout;
        self
    }
}

fn bad(why: &'static str) -> TransportError {
    TransportError::BadResponse(why)
}

fn io(e: std::io::Error) -> TransportError {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => TransportError::Timeout,
        _ => TransportError::Io(e.kind().to_string()),
    }
}

/// End of the (single) question of a query: after QNAME, QTYPE and QCLASS.
fn question_end(q: &[u8]) -> Option<usize> {
    if q.len() < 12 || q[4..6] != [0, 1] {
        return None;
    }
    let mut i = 12;
    loop {
        let l = *q.get(i)? as usize;
        if l == 0 {
            break;
        }
        // No compression in a query we build ourselves.
        if l & 0xc0 != 0 {
            return None;
        }
        i += 1 + l;
    }
    let end = i + 1 + 4;
    (end <= q.len()).then_some(end)
}

/// The reply belongs to `wire`: same ID, a response, one question equal to
/// the query's. QNAME is compared without regard to ASCII case (0x20
/// mixing), QTYPE and QCLASS exactly.
fn matches(wire: &[u8], qend: usize, r: &[u8]) -> bool {
    let name_end = qend - 4;
    r.len() >= qend
        && r[..2] == wire[..2]
        && r[2] & 0x80 != 0
        && r[4..6] == [0, 1]
        && r[12..name_end].eq_ignore_ascii_case(&wire[12..name_end])
        && r[name_end..qend] == wire[name_end..qend]
}

/// Fills `buf` from `s`, with the time left until `end` set before every read.
fn read_full(s: &mut TcpStream, buf: &mut [u8], end: Instant) -> Result<(), TransportError> {
    let mut got = 0;
    while got < buf.len() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(TransportError::Timeout);
        }
        s.set_read_timeout(Some(left)).map_err(io)?;
        match s.read(&mut buf[got..]) {
            Ok(0) => return Err(bad("anslutningen stängdes mitt i svaret")),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
    Ok(())
}

fn random_id() -> Result<[u8; 2], TransportError> {
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).map_err(|_| TransportError::Io("slumpkällan svarade inte".into()))?;
    Ok(id)
}

impl PlainUpstream {
    fn udp(&self, wire: &[u8], qend: usize) -> Result<Vec<u8>, TransportError> {
        let local: SocketAddr = match self.addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = UdpSocket::bind(local).map_err(io)?;
        sock.connect(self.addr).map_err(io)?;
        self.pacer.take();
        sock.send(wire).map_err(io)?;
        let end = Instant::now() + self.timeout;
        let mut buf = vec![0u8; 65535];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(TransportError::Timeout);
            }
            sock.set_read_timeout(Some(left)).map_err(io)?;
            let n = sock.recv(&mut buf).map_err(io)?;
            if matches(wire, qend, &buf[..n]) {
                return Ok(buf[..n].to_vec());
            }
        }
    }

    fn tcp(&self, wire: &[u8], qend: usize) -> Result<Vec<u8>, TransportError> {
        let end = Instant::now() + self.timeout;
        let left = || {
            let d = end.saturating_duration_since(Instant::now());
            if d.is_zero() {
                Err(TransportError::Timeout)
            } else {
                Ok(d)
            }
        };
        self.pacer.take();
        let mut s = TcpStream::connect_timeout(&self.addr, left()?).map_err(io)?;
        s.set_write_timeout(Some(left()?)).map_err(io)?;
        let mut msg = (wire.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(wire);
        s.write_all(&msg).map_err(io)?;
        let mut l = [0u8; 2];
        read_full(&mut s, &mut l, end)?;
        let mut r = vec![0u8; u16::from_be_bytes(l) as usize];
        read_full(&mut s, &mut r, end)?;
        if !matches(wire, qend, &r) {
            return Err(bad("svaret hör inte till frågan"));
        }
        Ok(r)
    }
}

impl Upstream for PlainUpstream {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        let qend = question_end(query).ok_or(bad("frågan går inte att tolka"))?;
        if query.len() > u16::MAX as usize {
            return Err(bad("frågan är för stor"));
        }
        let mut wire = query.to_vec();
        let mut attempt = 1;
        let mut r = loop {
            wire[..2].copy_from_slice(&random_id()?);
            match self.udp(&wire, qend) {
                Err(TransportError::Timeout) if attempt < UDP_ATTEMPTS => attempt += 1,
                other => break other?,
            }
        };
        if r[2] & 0x02 != 0 {
            r = self.tcp(&wire, qend)?;
        }
        // The caller checks its own ID.
        r[..2].copy_from_slice(&query[..2]);
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
        q
    }

    #[test]
    fn question_end_finds_the_question() {
        let q = query();
        assert_eq!(question_end(&q), Some(q.len()));
        assert_eq!(question_end(&q[..q.len() - 1]), None);
        let mut two = q.clone();
        two[5] = 2;
        assert_eq!(question_end(&two), None);
    }

    #[test]
    fn reply_must_match_id_flag_and_question() {
        let q = query();
        let end = question_end(&q).unwrap();
        let mut r = q.clone();
        r[2] |= 0x80;
        assert!(matches(&q, end, &r));
        // 0x20 case mixing in the echoed question is fine.
        let mut mixed = r.clone();
        mixed[13] = b'W';
        assert!(matches(&q, end, &mixed));
        let mut other_id = r.clone();
        other_id[1] ^= 1;
        assert!(!matches(&q, end, &other_id));
        let mut not_response = r.clone();
        not_response[2] &= 0x7f;
        assert!(!matches(&q, end, &not_response));
        let mut other_name = r.clone();
        other_name[14] = b'x';
        assert!(!matches(&q, end, &other_name));
        let mut other_type = r.clone();
        other_type[end - 3] = 28;
        assert!(!matches(&q, end, &other_type));
        // QTYPE and QCLASS are exact: no case folding of bytes that happen
        // to be ASCII letters (0x41 'A' against 0x61 'a').
        let mut q41 = q.clone();
        q41[end - 3] = 0x41;
        let mut r61 = q41.clone();
        r61[2] |= 0x80;
        r61[end - 3] = 0x61;
        assert!(!matches(&q41, end, &r61));
        let mut other_class = r.clone();
        other_class[end - 1] = 3;
        assert!(!matches(&q, end, &other_class));
        assert!(!matches(&q, end, &r[..end - 1]));
    }
}
