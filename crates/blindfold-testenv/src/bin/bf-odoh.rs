//! ODoH target and relay for the local test environment (RFC 9230).
//!
//!   bf-odoh target --listen 127.0.0.1:P --upstream 127.0.0.1:DNSPORT --config-out FILE [--odoh-config-out FILE]
//!   bf-odoh relay  --listen 127.0.0.1:P [--allow-plain-target 127.0.0.1] [--stamp-out FILE]
//!
//! Test tool only. The relay forwards only to targets whose host is a
//! loopback IP literal; any other target (a host name, a public or private
//! address) is refused with 400 before anything is connected or looked up, so
//! a test can never make it send traffic off the machine or ask the system
//! resolver. `--allow-plain-target` lets the relay reach a target over plain
//! http when the target host is that IP address, so no certificates are
//! needed on loopback; other loopback targets get https.
//! The relay only forwards POSTs. The target's configuration is not served through
//! it: clients pin it in their server list (`--odoh-config-out` writes it as base64
//! for that). Nothing is logged about queries.

use blindfold_testenv::{forward_dns, need, odoh_relay_stamp, odoh_target_stamp, opt, PROPS_RESOLVER};
use odoh_rs::{
    compose, decrypt_query, encrypt_response, parse, ObliviousDoHConfig, ObliviousDoHConfigs, ObliviousDoHKeyPair,
    ObliviousDoHMessage, ObliviousDoHMessagePlaintext, ODOH_HTTP_HEADER,
};
use base64::Engine;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use tiny_http::{Header, Method, Request, Response, Server};

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("header")
}

fn content_type(req: &Request) -> String {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("Content-Type"))
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_default()
}

fn read_body(req: &mut Request) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    req.as_reader().take(70_000).read_to_end(&mut body).ok()?;
    Some(body)
}

fn reply(req: Request, code: u16, ctype: &str, body: Vec<u8>) {
    let _ = req.respond(Response::from_data(body).with_status_code(code).with_header(header("Content-Type", ctype)));
}

fn urandom<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("urandom");
    b
}

fn target(args: &[String]) {
    let listen: SocketAddr = need(args, "--listen").parse().expect("--listen");
    assert!(listen.ip().is_loopback(), "bf-odoh only listens on loopback");
    let upstream: SocketAddr = need(args, "--upstream").parse().expect("--upstream");
    let config_out = need(args, "--config-out");
    let kp = ObliviousDoHKeyPair::from_parameters(0x0020, 0x0001, 0x0001, &urandom::<32>());
    let configs = ObliviousDoHConfigs::from(vec![ObliviousDoHConfig::from(kp.public().clone())]);
    let configs_wire = compose(&configs).expect("compose configs").to_vec();

    let server = Server::http(listen).expect("bind");
    if let Some(out) = opt(args, "--odoh-config-out") {
        // Standard base64 of the ObliviousDoHConfigs bytes, as pinned in lager3.json.
        let b64 = base64::engine::general_purpose::STANDARD.encode(&configs_wire);
        std::fs::write(out, format!("{b64}\n")).expect("write odoh config");
    }
    let stamp = odoh_target_stamp(PROPS_RESOLVER, &listen.to_string(), "/dns-query");
    std::fs::write(&config_out, format!("{stamp}\n")).expect("write stamp");

    for mut req in server.incoming_requests() {
        let path = req.url().split('?').next().unwrap_or("").to_string();
        match (req.method().clone(), path.as_str()) {
            (Method::Get, "/.well-known/odohconfigs") => reply(req, 200, "application/octet-stream", configs_wire.clone()),
            (Method::Post, "/dns-query") => {
                if content_type(&req) != ODOH_HTTP_HEADER {
                    reply(req, 415, "text/plain", b"unsupported media type".to_vec());
                    continue;
                }
                let Some(body) = read_body(&mut req) else {
                    reply(req, 400, "text/plain", b"bad request".to_vec());
                    continue;
                };
                let out = (|| {
                    let msg: ObliviousDoHMessage = parse(&mut bytes::Bytes::from(body)).ok()?;
                    let (query_pt, secret) = decrypt_query(&msg, &kp).ok()?;
                    let dns = forward_dns(upstream, &query_pt.clone().into_msg()).ok()?;
                    let resp_pt = ObliviousDoHMessagePlaintext::new(dns, 0);
                    let enc = encrypt_response(&query_pt, &resp_pt, secret, urandom::<16>()).ok()?;
                    Some(compose(&enc).ok()?.to_vec())
                })();
                match out {
                    Some(b) => reply(req, 200, ODOH_HTTP_HEADER, b),
                    None => reply(req, 400, "text/plain", b"bad request".to_vec()),
                }
            }
            _ => reply(req, 404, "text/plain", b"not found".to_vec()),
        }
    }
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| pct_decode(v))
    })?
}

/// Percent-decoding that rejects malformed escapes and invalid UTF-8.
fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3)?;
            let v = u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The IP of a `host[:port]` target host, if it is one (IPv4 or bracketed IPv6).
fn host_ip(h: &str) -> Option<IpAddr> {
    if let Ok(sa) = h.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    h.trim_matches(|c| c == '[' || c == ']').parse().ok()
}

fn relay(args: &[String]) {
    let listen: SocketAddr = need(args, "--listen").parse().expect("--listen");
    assert!(listen.ip().is_loopback(), "bf-odoh only listens on loopback");
    let plain_ok: Option<IpAddr> = opt(args, "--allow-plain-target").map(|s| {
        let ip: IpAddr = s.parse().expect("--allow-plain-target must be an IP address");
        assert!(ip.is_loopback(), "--allow-plain-target must be a loopback address");
        ip
    });
    let server = Server::http(listen).expect("bind");
    if let Some(out) = opt(args, "--stamp-out") {
        let stamp = odoh_relay_stamp(PROPS_RESOLVER, &listen.to_string(), &listen.to_string(), "/proxy");
        std::fs::write(out, format!("{stamp}\n")).expect("write stamp");
    }
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).build();

    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        if req.method() != &Method::Post || url.split('?').next() != Some("/proxy") {
            reply(req, 404, "text/plain", b"not found".to_vec());
            continue;
        }
        if content_type(&req) != ODOH_HTTP_HEADER {
            reply(req, 415, "text/plain", b"unsupported media type".to_vec());
            continue;
        }
        let (Some(host), Some(path)) = (query_param(&url, "targethost"), query_param(&url, "targetpath")) else {
            reply(req, 400, "text/plain", b"missing or malformed targethost or targetpath".to_vec());
            continue;
        };
        if host.is_empty() || host.contains(|c: char| c == '/' || c == '@' || c == '?' || c == '#') || !path.starts_with('/') {
            reply(req, 400, "text/plain", b"bad target".to_vec());
            continue;
        }
        // Loopback only, whatever the scheme: no host names (no system
        // lookup) and no addresses off this machine.
        if !host_ip(&host).is_some_and(|ip| ip.is_loopback()) {
            reply(req, 400, "text/plain", b"target is not a loopback address".to_vec());
            continue;
        }
        let scheme = match &plain_ok {
            Some(ip) if host_ip(&host) == Some(*ip) => "http",
            _ => "https",
        };
        let Some(body) = read_body(&mut req) else {
            reply(req, 400, "text/plain", b"bad request".to_vec());
            continue;
        };
        let res = agent
            .post(&format!("{scheme}://{host}{path}"))
            .set("Content-Type", ODOH_HTTP_HEADER)
            .set("Accept", ODOH_HTTP_HEADER)
            .send_bytes(&body);
        match res {
            Ok(r) => {
                let mut out = Vec::new();
                if r.into_reader().take(70_000).read_to_end(&mut out).is_ok() {
                    reply(req, 200, ODOH_HTTP_HEADER, out);
                } else {
                    reply(req, 502, "text/plain", b"bad gateway".to_vec());
                }
            }
            Err(_) => reply(req, 502, "text/plain", b"bad gateway".to_vec()),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("target") => target(&args),
        Some("relay") => relay(&args),
        _ => {
            eprintln!("användning: bf-odoh target|relay ...");
            std::process::exit(2);
        }
    }
}
