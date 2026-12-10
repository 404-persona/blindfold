//! DNS stamp parsing (https://dnscrypt.info/stamps-specifications/).
//!
//! A stamp is `sdns://` followed by base64url without padding. The first byte
//! is the type, then type specific fields. Strings are length prefixed (LP).

use crate::list::ListError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StampKind {
    /// 0x01
    DnsCryptResolver,
    /// 0x05
    OdohTarget,
    /// 0x81
    DnsCryptRelay,
    /// 0x85
    OdohRelay,
}

/// Props bit 0: DNSSEC validation.
pub const PROP_DNSSEC: u64 = 1;
/// Props bit 1: no logs.
pub const PROP_NOLOG: u64 = 2;
/// Props bit 2: no filter (the resolver does not block or rewrite answers).
pub const PROP_NOFILTER: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stamp {
    pub kind: StampKind,
    /// IP and port. Always set for DNSCrypt stamps; for ODoH stamps only when given.
    pub addr: Option<SocketAddr>,
    /// DNSCrypt: provider name. ODoH: host name (may carry `:port`). Empty for DNSCrypt relays.
    pub hostname: String,
    /// ODoH path. Empty for DNSCrypt stamps.
    pub path: String,
    /// DNSCrypt resolver public key.
    pub provider_pk: Option<[u8; 32]>,
    pub props: u64,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, ListError> {
        let v = *self.b.get(self.pos).ok_or(ListError::StampTruncated)?;
        self.pos += 1;
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ListError> {
        let end = self.pos.checked_add(n).ok_or(ListError::StampTruncated)?;
        let s = self.b.get(self.pos..end).ok_or(ListError::StampTruncated)?;
        self.pos = end;
        Ok(s)
    }
    fn lp(&mut self) -> Result<&'a [u8], ListError> {
        let n = self.byte()? as usize;
        self.take(n)
    }
    fn lp_str(&mut self) -> Result<String, ListError> {
        let s = self.lp()?;
        String::from_utf8(s.to_vec()).map_err(|_| ListError::StampBadText)
    }
    /// Variable length set (certificate hashes): each item is length prefixed,
    /// bit 7 of the length byte means another item follows. Skipped.
    fn vlp_skip(&mut self) -> Result<(), ListError> {
        loop {
            let l = self.byte()?;
            self.take((l & 0x7f) as usize)?;
            if l & 0x80 == 0 {
                return Ok(());
            }
        }
    }
    fn props(&mut self) -> Result<u64, ListError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    fn done(&self) -> Result<(), ListError> {
        if self.pos == self.b.len() {
            Ok(())
        } else {
            Err(ListError::StampTrailing)
        }
    }
}

fn parse_addr(s: &str) -> Result<SocketAddr, ListError> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // No port: 443 is the default in the stamp specification.
    let bare = s.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 443))
        .map_err(|_| ListError::StampBadAddress)
}

pub fn parse_stamp(s: &str) -> Result<Stamp, ListError> {
    let body = s.trim().strip_prefix("sdns://").ok_or(ListError::StampNotSdns)?;
    let raw = URL_SAFE_NO_PAD
        .decode(body.trim_end_matches('='))
        .map_err(|_| ListError::StampBadBase64)?;
    let mut r = Reader { b: &raw, pos: 0 };
    let kind = match r.byte()? {
        0x01 => StampKind::DnsCryptResolver,
        0x05 => StampKind::OdohTarget,
        0x81 => StampKind::DnsCryptRelay,
        0x85 => StampKind::OdohRelay,
        t => return Err(ListError::StampUnsupportedType(t)),
    };
    let stamp = match kind {
        StampKind::DnsCryptResolver => {
            let props = r.props()?;
            let addr = parse_addr(&r.lp_str()?)?;
            let pk: [u8; 32] = r.lp()?.try_into().map_err(|_| ListError::StampBadKey)?;
            let hostname = r.lp_str()?;
            Stamp { kind, addr: Some(addr), hostname, path: String::new(), provider_pk: Some(pk), props }
        }
        StampKind::DnsCryptRelay => {
            let addr = parse_addr(&r.lp_str()?)?;
            Stamp { kind, addr: Some(addr), hostname: String::new(), path: String::new(), provider_pk: None, props: 0 }
        }
        StampKind::OdohTarget => {
            let props = r.props()?;
            let hostname = r.lp_str()?;
            let path = r.lp_str()?;
            Stamp { kind, addr: None, hostname, path, provider_pk: None, props }
        }
        StampKind::OdohRelay => {
            let props = r.props()?;
            let a = r.lp_str()?;
            let addr = if a.is_empty() { None } else { Some(parse_addr(&a)?) };
            r.vlp_skip()?;
            let hostname = r.lp_str()?;
            let path = r.lp_str()?;
            Stamp { kind, addr, hostname, path, provider_pk: None, props }
        }
    };
    r.done()?;
    if matches!(kind, StampKind::OdohTarget | StampKind::OdohRelay) && (stamp.hostname.is_empty() || !stamp.path.starts_with('/')) {
        return Err(ListError::StampBadText);
    }
    if matches!(kind, StampKind::OdohTarget | StampKind::OdohRelay) {
        crate::cloudflare::check_host(&stamp.hostname)?;
    }
    Ok(stamp)
}
