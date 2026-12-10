//! Local layer 3 test environment (test tool, loopback only).
//!
//! Holds a small DNS stamp encoder and the shared helpers of the binaries.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

/// Props: DNSSEC validation, no logs, no filter (bits 0, 1 and 2), as layer 3 requires of a resolver.
pub const PROPS_RESOLVER: u64 = 7;

fn lp(out: &mut Vec<u8>, s: &[u8]) {
    assert!(s.len() < 128, "stamp field too long");
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn finish(raw: Vec<u8>) -> String {
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(raw))
}

/// DNSCrypt resolver stamp (type 0x01).
pub fn dnscrypt_resolver_stamp(props: u64, addr: &str, pk: &[u8; 32], provider: &str) -> String {
    let mut r = vec![0x01];
    r.extend_from_slice(&props.to_le_bytes());
    lp(&mut r, addr.as_bytes());
    lp(&mut r, pk);
    lp(&mut r, provider.as_bytes());
    finish(r)
}

/// DNSCrypt relay stamp (type 0x81).
pub fn dnscrypt_relay_stamp(addr: &str) -> String {
    let mut r = vec![0x81];
    lp(&mut r, addr.as_bytes());
    finish(r)
}

/// ODoH target stamp (type 0x05).
pub fn odoh_target_stamp(props: u64, hostname: &str, path: &str) -> String {
    let mut r = vec![0x05];
    r.extend_from_slice(&props.to_le_bytes());
    lp(&mut r, hostname.as_bytes());
    lp(&mut r, path.as_bytes());
    finish(r)
}

/// ODoH relay stamp (type 0x85), no certificate hashes.
pub fn odoh_relay_stamp(props: u64, addr: &str, hostname: &str, path: &str) -> String {
    let mut r = vec![0x85];
    r.extend_from_slice(&props.to_le_bytes());
    lp(&mut r, addr.as_bytes());
    r.push(0); // empty hash set, no continuation bit
    lp(&mut r, hostname.as_bytes());
    lp(&mut r, path.as_bytes());
    finish(r)
}

/// A `lager3.json` with one resolver and one relay.
pub fn lager3_json(relay_stamp: &str, resolver_stamp: &str) -> String {
    lager3_json_pinned(relay_stamp, resolver_stamp, None)
}

/// Like `lager3_json`; an ODoH target's configuration (base64 of the
/// ObliviousDoHConfigs bytes) is pinned in the resolver entry.
pub fn lager3_json_pinned(relay_stamp: &str, resolver_stamp: &str, odoh_config_b64: Option<&str>) -> String {
    let mut resolver =
        serde_json::json!({"name": "test-resolver", "role": "resolver", "operator": "test-resolver", "stamp": resolver_stamp});
    if let Some(c) = odoh_config_b64 {
        resolver["odoh_config"] = serde_json::Value::String(c.to_string());
    }
    let v = serde_json::json!({
        "format": 1,
        "deny_operators": [],
        "servers": [
            {"name": "test-relay", "role": "relay", "operator": "test-relay", "stamp": relay_stamp},
            resolver,
        ]
    });
    serde_json::to_string_pretty(&v).expect("json")
}

/// Sends one DNS query to a loopback upstream over UDP, falling back to TCP
/// when the answer is truncated.
pub fn forward_dns(upstream: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let s = UdpSocket::bind("127.0.0.1:0")?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.send_to(query, upstream)?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = s.recv_from(&mut buf)?;
    buf.truncate(n);
    if n >= 4 && buf[2] & 0x02 != 0 {
        let mut t = TcpStream::connect_timeout(&upstream, Duration::from_secs(5))?;
        t.set_read_timeout(Some(Duration::from_secs(5)))?;
        t.write_all(&(query.len() as u16).to_be_bytes())?;
        t.write_all(query)?;
        let mut l = [0u8; 2];
        t.read_exact(&mut l)?;
        let mut r = vec![0u8; u16::from_be_bytes(l) as usize];
        t.read_exact(&mut r)?;
        return Ok(r);
    }
    Ok(buf)
}

/// Value of a `--name value` option.
pub fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

pub fn need(args: &[String], name: &str) -> String {
    opt(args, name).unwrap_or_else(|| {
        eprintln!("saknar {name}");
        std::process::exit(2)
    })
}
