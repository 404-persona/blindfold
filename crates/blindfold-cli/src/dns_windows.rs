//! Windows: DNS-servrarna som datorns nätgränssnitt använder, för
//! varningen i `blindfold status` (på Linux läses `/etc/resolv.conf`).
//!
//! Bara lokala uppgifter läses (`GetAdaptersAddresses`); inget skickas.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
    IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

use crate::IfaceDns;

/// Alla nätgränssnitt som är uppe, utom loopback, med sina DNS-servrar.
pub fn interface_dns_servers() -> Result<Vec<IfaceDns>, String> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        // u64 ger strukturerna rätt justering.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `buf` rymmer `size` byte och lever under anropet.
        let r = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, std::ptr::null(), first, &mut size) };
        match r {
            ERROR_BUFFER_OVERFLOW => continue,
            ERROR_NO_DATA => return Ok(Vec::new()),
            NO_ERROR => {}
            other => return Err(format!("nätgränssnitten kunde inte läsas (fel {other})")),
        }
        let mut out = Vec::new();
        let mut a = first.cast_const();
        // SAFETY: Windows har fyllt `buf` med en länkad lista som slutar med
        // en nollpekare; alla pekare i den pekar in i `buf`.
        unsafe {
            while !a.is_null() {
                let ad = &*a;
                if ad.OperStatus == IfOperStatusUp && ad.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                    let mut servers = Vec::new();
                    let mut d = ad.FirstDnsServerAddress.cast_const();
                    while !d.is_null() {
                        let sa = (*d).Address;
                        if !sa.lpSockaddr.is_null() && sa.iSockaddrLength > 0 {
                            let bytes = std::slice::from_raw_parts(sa.lpSockaddr.cast::<u8>(), sa.iSockaddrLength as usize);
                            if let Some(ip) = sockaddr_ip(bytes) {
                                servers.push(ip);
                            }
                        }
                        d = (*d).Next.cast_const();
                    }
                    out.push(IfaceDns { name: wide(ad.FriendlyName), description: wide(ad.Description), servers });
                }
                a = ad.Next.cast_const();
            }
        }
        return Ok(out);
    }
    Err("nätgränssnitten kunde inte läsas (listan växte medan den lästes)".into())
}

/// En nollterminerad UTF-16-sträng från Windows, eller en tom sträng.
///
/// # Safety
/// `p` är en nollpekare eller pekar på en nollterminerad sträng.
unsafe fn wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Adressen i en `SOCKADDR_IN` (familj, port, 4 byte) eller
/// `SOCKADDR_IN6` (familj, port, flödesetikett, 16 byte).
fn sockaddr_ip(b: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes([*b.first()?, *b.get(1)?]);
    if family == AF_INET {
        let a: [u8; 4] = b.get(4..8)?.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(a)))
    } else if family == AF_INET6 {
        let a: [u8; 16] = b.get(8..24)?.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(a)))
    } else {
        None
    }
}
