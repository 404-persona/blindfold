//! Address classes shared by the pair rules (`list.rs`), the ODoH transport
//! (`odoh.rs`), the Cloudflare test (`cloudflare.rs`) and the list builder.
//! One definition, so the places cannot disagree on what loopback is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) as IPv4, everything else unchanged.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
        v4 => v4,
    }
}

/// Loopback, also written as an IPv4-mapped IPv6 address (`::ffff:127.0.0.1`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

/// IPv4 addresses embedded in an IPv6 address by the usual transition forms:
/// IPv4-mapped, IPv4-compatible, SIIT (`::ffff:0:a.b.c.d`), NAT64
/// (64:ff9b::/96 and 64:ff9b:1::/48, both the trailing-32-bits and the
/// RFC 6052 /48 layout) and 6to4 (2002::/16).
pub(crate) fn embedded_v4(a: Ipv6Addr) -> Vec<Ipv4Addr> {
    let seg = a.segments();
    let low = Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
    let mut out = Vec::new();
    if let Some(m) = a.to_ipv4_mapped() {
        out.push(m);
    }
    if seg[..6].iter().all(|&x| x == 0) {
        out.push(low); // ::a.b.c.d (IPv4-compatible)
    }
    if seg[..4].iter().all(|&x| x == 0) && seg[4] == 0xffff && seg[5] == 0 {
        out.push(low); // ::ffff:0:a.b.c.d (SIIT, RFC 7915)
    }
    if seg[0] == 0x64 && seg[1] == 0xff9b {
        if seg[2..6].iter().all(|&x| x == 0) {
            out.push(low); // 64:ff9b::/96
        }
        if seg[2] == 1 {
            out.push(low); // 64:ff9b:1::/48, trailing 32 bits
            // RFC 6052 /48 layout: v4[0..16) at bits 48-63, u octet, v4[16..32) at bits 72-87
            out.push(Ipv4Addr::new((seg[3] >> 8) as u8, seg[3] as u8, seg[4] as u8, (seg[5] >> 8) as u8));
        }
    }
    if seg[0] == 0x2002 {
        out.push(Ipv4Addr::new((seg[1] >> 8) as u8, seg[1] as u8, (seg[2] >> 8) as u8, seg[2] as u8));
    }
    out
}

fn v4_non_global(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 0 // 0.0.0.0/8, "this network" (includes the unspecified address)
        || a.is_loopback() // 127.0.0.0/8
        || a.is_private() // 10/8, 172.16/12, 192.168/16
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10, shared address space (CGNAT)
        || a.is_link_local() // 169.254/16
        || a.is_multicast() // 224/4
        || a.is_broadcast()
}

fn v6_non_global(a: Ipv6Addr) -> bool {
    let s0 = a.segments()[0];
    (s0 & 0xff00) == 0 // ::/8: unspecified, loopback, IPv4-compatible, mapped and SIIT forms
        || (s0 & 0xfe00) == 0xfc00 // fc00::/7, unique local
        || (s0 & 0xffc0) == 0xfe80 // fe80::/10, link local
        || (s0 & 0xff00) == 0xff00 // ff00::/8, multicast
}

/// True for addresses that do not reach a server on the public internet:
/// loopback, unspecified and 0.0.0.0/8, RFC 1918, 100.64.0.0/10, link local,
/// multicast and broadcast, fc00::/7 and ::/8, also when the IPv4 address is
/// written in an IPv6 form (mapped, compatible, SIIT, NAT64, 6to4).
/// Documentation ranges count as global, so tests can stand in for real servers.
pub fn is_non_global(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(a) => v4_non_global(a),
        IpAddr::V6(a) => v6_non_global(a) || embedded_v4(a).into_iter().any(v4_non_global),
    }
}
