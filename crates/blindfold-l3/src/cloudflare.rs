//! Cloudflare exclusion: layer 3 never uses a relay or resolver run by Cloudflare.

use crate::addr::embedded_v4;
use crate::list::ListError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Cloudflare's published address ranges, fetched 2026-11-27 from
// https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
const V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(173, 245, 48, 0), 20),
    (Ipv4Addr::new(103, 21, 244, 0), 22),
    (Ipv4Addr::new(103, 22, 200, 0), 22),
    (Ipv4Addr::new(103, 31, 4, 0), 22),
    (Ipv4Addr::new(141, 101, 64, 0), 18),
    (Ipv4Addr::new(108, 162, 192, 0), 18),
    (Ipv4Addr::new(190, 93, 240, 0), 20),
    (Ipv4Addr::new(188, 114, 96, 0), 20),
    (Ipv4Addr::new(197, 234, 240, 0), 22),
    (Ipv4Addr::new(198, 41, 128, 0), 17),
    (Ipv4Addr::new(162, 158, 0, 0), 15),
    (Ipv4Addr::new(104, 16, 0, 0), 13),
    (Ipv4Addr::new(104, 24, 0, 0), 14),
    (Ipv4Addr::new(172, 64, 0, 0), 13),
    (Ipv4Addr::new(131, 0, 72, 0), 22),
    // Cloudflare's public resolver addresses (1.1.1.1, 1.0.0.1). They are not
    // in the published ips-v4 list. The IPv6 resolver 2606:4700:4700::/48 is
    // already covered by 2606:4700::/32 below.
    (Ipv4Addr::new(1, 1, 1, 0), 24),
    (Ipv4Addr::new(1, 0, 0, 0), 24),
];

const V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2400, 0xcb00, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2803, 0xf800, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2405, 0xb500, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2405, 0x8100, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0), 29),
    (Ipv6Addr::new(0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0), 32),
];

/// Host name suffixes (matched on label boundaries) that belong to Cloudflare.
const HOST_SUFFIXES: &[&str] = &["cloudflare-dns.com", "cloudflare.com", "workers.dev", "pages.dev"];

fn v4_in(ip: Ipv4Addr, net: Ipv4Addr, bits: u8) -> bool {
    let mask = u32::MAX << (32 - bits as u32);
    u32::from(ip) & mask == u32::from(net) & mask
}

fn v6_in(ip: Ipv6Addr, net: Ipv6Addr, bits: u8) -> bool {
    let mask = u128::MAX << (128 - bits as u32);
    u128::from(ip) & mask == u128::from(net) & mask
}

pub(crate) fn ip_in_cloudflare(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => V4.iter().any(|&(n, b)| v4_in(a, n, b)),
        IpAddr::V6(a) => {
            V6.iter().any(|&(n, b)| v6_in(a, n, b))
                || embedded_v4(a).into_iter().any(|m| V4.iter().any(|&(n, b)| v4_in(m, n, b)))
        }
    }
}

enum Host {
    Ip(IpAddr),
    Name,
}

fn bad_host() -> ListError {
    ListError::BadHost
}

fn valid_port(p: &str) -> bool {
    (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
}

fn numeric_label(l: &str) -> bool {
    if let Some(hex) = l.strip_prefix("0x").or_else(|| l.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())
}

fn strict_ldh(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    for l in &labels {
        let b = l.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return false;
        }
    }
    // Names made only of numbers (1745879041, 0x68.0x10.0.1, 1.2.3) are read as
    // addresses by some resolvers (inet_aton), so they are not host names.
    !labels.iter().all(|l| numeric_label(l))
}

/// Strict host or authority parsing: an IPv6 literal in brackets (optionally
/// with a port), an IP literal, or an LDH host name, each optionally with `:port`.
fn parse_host(host: &str) -> Result<Host, ListError> {
    if let Some(rest) = host.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or_else(bad_host)?;
        let ip: Ipv6Addr = inner.parse().map_err(|_| bad_host())?;
        if !after.is_empty() {
            let port = after.strip_prefix(':').ok_or_else(bad_host)?;
            if !valid_port(port) {
                return Err(bad_host());
            }
        }
        return Ok(Host::Ip(IpAddr::V6(ip)));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    let name = match host.matches(':').count() {
        0 => host,
        1 => {
            let (n, p) = host.split_once(':').expect("one colon");
            if !valid_port(p) {
                return Err(bad_host());
            }
            n
        }
        _ => return Err(bad_host()),
    };
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return Ok(Host::Ip(IpAddr::V4(ip)));
    }
    if strict_ldh(name) {
        Ok(Host::Name)
    } else {
        Err(bad_host())
    }
}

/// The IP of a host or authority that is an IP literal (`192.0.2.1:443`,
/// `[2001:db8::1]:443`), `None` for a host name or a malformed host.
pub(crate) fn host_ip(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    match parse_host(host).ok()? {
        Host::Name => None,
        Host::Ip(IpAddr::V6(a)) => Some(IpAddr::V6(a)),
        Host::Ip(_) => host.split(':').next()?.parse().ok(),
    }
}

/// Validates a host as used in a stamp. Servers whose host is malformed are
/// rejected at load time (parse_stamp and ServerList::from_json fail), so a
/// host that merely looks odd can never slip past the Cloudflare check.
pub fn check_host(host: &str) -> Result<(), ListError> {
    parse_host(host).map(|_| ())
}

/// True if the host name ends in a Cloudflare domain or the address lies in
/// Cloudflare's ranges (including IPv4 embedded in IPv6 forms). A host that is
/// malformed fails closed: it counts as Cloudflare.
pub fn is_cloudflare(host: &str, ip: Option<IpAddr>) -> bool {
    if let Some(ip) = ip {
        if ip_in_cloudflare(ip) {
            return true;
        }
    }
    match parse_host(host.trim()) {
        Err(_) => true,
        Ok(Host::Ip(lit)) => ip_in_cloudflare(lit),
        Ok(Host::Name) => {
            let name = host.trim();
            let name = if name.matches(':').count() == 1 { name.split_once(':').expect("colon").0 } else { name };
            suffix_match(name)
        }
    }
}

/// Lenient suffix test for names that are not connect hosts (DNSCrypt provider names).
pub(crate) fn suffix_match(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    HOST_SUFFIXES.iter().any(|s| name == *s || name.ends_with(&format!(".{s}")))
}
