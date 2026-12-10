use blindfold_l3::*;
use rand::{rngs::StdRng, SeedableRng};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

// --- a small stamp encoder, so tests can build any stamp they need ---

fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn lp(v: &mut Vec<u8>, s: &[u8]) {
    v.push(s.len() as u8);
    v.extend_from_slice(s);
}

fn dnscrypt_resolver(addr: &str, props: u64) -> String {
    let mut v = vec![0x01];
    v.extend_from_slice(&props.to_le_bytes());
    lp(&mut v, addr.as_bytes());
    lp(&mut v, &[7u8; 32]);
    lp(&mut v, b"2.dnscrypt-cert.test");
    format!("sdns://{}", b64(&v))
}

fn dnscrypt_relay(addr: &str) -> String {
    let mut v = vec![0x81];
    lp(&mut v, addr.as_bytes());
    format!("sdns://{}", b64(&v))
}

fn odoh_target(host: &str, props: u64) -> String {
    let mut v = vec![0x05];
    v.extend_from_slice(&props.to_le_bytes());
    lp(&mut v, host.as_bytes());
    lp(&mut v, b"/dns-query");
    format!("sdns://{}", b64(&v))
}

fn odoh_relay(host: &str) -> String {
    odoh_relay_at(host, "192.0.2.77:443")
}

fn odoh_relay_at(host: &str, addr: &str) -> String {
    let mut v = vec![0x85];
    v.extend_from_slice(&7u64.to_le_bytes());
    lp(&mut v, addr.as_bytes());
    v.push(0); // empty hash set
    lp(&mut v, host.as_bytes());
    lp(&mut v, b"/proxy");
    format!("sdns://{}", b64(&v))
}

/// A valid pinned ODoH configuration (base64 of the ObliviousDoHConfigs bytes).
fn odoh_config_b64() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use odoh_rs::*;
    let kp = ObliviousDoHKeyPair::from_parameters(0x0020, 0x0001, 0x0001, &[9u8; 32]);
    let configs = ObliviousDoHConfigs::from(vec![ObliviousDoHConfig::from(kp.public().clone())]);
    STANDARD.encode(compose(&configs).unwrap())
}

/// A list entry. ODoH targets get a valid pinned configuration.
fn entry(name: &str, role: &str, op: &str, stamp: &str) -> String {
    let odoh_target = parse_stamp(stamp).map_or(false, |s| s.kind == StampKind::OdohTarget);
    if odoh_target {
        entry_cfg(name, role, op, stamp, &odoh_config_b64())
    } else {
        format!(r#"{{"name":"{name}","role":"{role}","operator":"{op}","stamp":"{stamp}"}}"#)
    }
}

fn entry_cfg(name: &str, role: &str, op: &str, stamp: &str, cfg: &str) -> String {
    format!(r#"{{"name":"{name}","role":"{role}","operator":"{op}","stamp":"{stamp}","odoh_config":"{cfg}"}}"#)
}

fn entry_no_cfg(name: &str, role: &str, op: &str, stamp: &str) -> String {
    format!(r#"{{"name":"{name}","role":"{role}","operator":"{op}","stamp":"{stamp}"}}"#)
}

fn list_json(servers: &[String]) -> Vec<u8> {
    format!(r#"{{"format":1,"servers":[{}]}}"#, servers.join(",")).into_bytes()
}

fn list(deny: &[&str], servers: &[String]) -> ServerList {
    let deny: Vec<String> = deny.iter().map(|d| format!("\"{d}\"")).collect();
    let json = format!(
        r#"{{"format":1,"deny_operators":[{}],"servers":[{}]}}"#,
        deny.join(","),
        servers.join(",")
    );
    ServerList::from_json(json.as_bytes()).unwrap()
}

const GOOD: u64 = 7; // DNSSEC + no logs + no filter

#[test]
fn parses_dnscrypt_resolver_and_relay_stamps() {
    // Real stamps from the DNSCrypt public lists.
    let s = parse_stamp("sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20").unwrap();
    assert_eq!(s.kind, StampKind::DnsCryptResolver);
    assert_eq!(s.addr.unwrap().to_string(), "94.140.14.14:5443");
    assert_eq!(s.hostname, "2.dnscrypt.default.ns1.adguard.com");
    assert_eq!(s.props, 3);
    assert_eq!(s.props & 1, 1, "DNSSEC");
    assert_eq!(s.props & 2, 2, "no logs");
    assert_eq!(s.props & 4, 0, "filtering");
    let pk = s.provider_pk.unwrap();
    assert_eq!(pk[0], 0xd1);
    assert_eq!(pk[31], 0x73);

    let r = parse_stamp("sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0Mw").unwrap();
    assert_eq!(r.kind, StampKind::DnsCryptRelay);
    assert_eq!(r.addr.unwrap().to_string(), "75.119.144.0:8443");
    assert!(r.provider_pk.is_none());

    let r6 = parse_stamp("sdns://gR1bMmEwMjpjMjA3OjMwMTg6OTEwMTo6MV06ODQ0Mw").unwrap();
    assert_eq!(r6.addr.unwrap().to_string(), "[2a02:c207:3018:9101::1]:8443");

    // Port defaults to 443, and built stamps round trip.
    let s = parse_stamp(&dnscrypt_resolver("192.0.2.9", 7)).unwrap();
    assert_eq!(s.addr.unwrap().port(), 443);
    assert_eq!(s.props, 7);
    assert_eq!(s.provider_pk, Some([7u8; 32]));
}

#[test]
fn parses_odoh_target_and_relay_stamps() {
    let t = parse_stamp("sdns://BQcAAAAAAAAAD2FkbDAxLmRuc2NyeS5wdAovZG5zLXF1ZXJ5").unwrap();
    assert_eq!(t.kind, StampKind::OdohTarget);
    assert_eq!(t.hostname, "adl01.dnscry.pt");
    assert_eq!(t.path, "/dns-query");
    assert_eq!(t.props, 7);
    assert!(t.addr.is_none());

    let r = parse_stamp("sdns://hQcAAAAAAAAAAAASb2RvaC1yZWxheS5udW1hLnJzBi9yZWxheQ").unwrap();
    assert_eq!(r.kind, StampKind::OdohRelay);
    assert_eq!(r.hostname, "odoh-relay.numa.rs");
    assert_eq!(r.path, "/relay");
    assert!(r.addr.is_none());

    let r = parse_stamp("sdns://hQcAAAAAAAAAAAAab2RvaC1yZWxheS5lZGdlY29tcHV0ZS5hcHABLw").unwrap();
    assert_eq!(r.hostname, "odoh-relay.edgecompute.app");
    assert_eq!(r.path, "/");
}

#[test]
fn rejects_garbage_stamp() {
    for bad in [
        "",
        "hello",
        "sdns://",
        "sdns://!!!!",
        "sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0M", // truncated
        "sdns://Ag",                         // DoH type, unsupported
        "https://example.com",
    ] {
        assert!(parse_stamp(bad).is_err(), "{bad:?} must be rejected");
    }
    // trailing bytes
    let mut s = dnscrypt_relay("198.51.100.1:443");
    s.push_str("AAAA");
    assert!(parse_stamp(&s).is_err());
    // error text is Swedish
    assert!(parse_stamp("hello").unwrap_err().to_string().contains("stämpeln"));
}

#[test]
fn pairs_require_same_protocol_and_different_operator() {
    let l = list(
        &[],
        &[
            entry("res-dc", "resolver", "CryptoStorm", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
            entry("res-odoh", "resolver", "OdohRes", &odoh_target("odoh.example.org", GOOD)),
            entry("rel-same-op", "relay", "cryptostorm", &dnscrypt_relay("198.51.100.2:443")),
            entry("rel-dc", "relay", "Other", &dnscrypt_relay("198.51.100.3:443")),
            entry("rel-odoh", "relay", "OdohRel", &odoh_relay("relay.example.net")),
        ],
    );
    let p = l.pairs();
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p.iter().all(|x| x.relay.name != "rel-same-op"));
    let dc = p.iter().find(|x| x.protocol == Protocol::DnsCrypt).unwrap();
    assert_eq!((dc.relay.name.as_str(), dc.resolver.name.as_str()), ("rel-dc", "res-dc"));
    let od = p.iter().find(|x| x.protocol == Protocol::Odoh).unwrap();
    assert_eq!((od.relay.name.as_str(), od.resolver.name.as_str()), ("rel-odoh", "res-odoh"));

    // Only same-operator relay available: no pair at all.
    let l = list(
        &[],
        &[
            entry("res", "resolver", "CryptoStorm", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
            entry("rel", "relay", "cryptostorm", &dnscrypt_relay("198.51.100.2:443")),
        ],
    );
    assert!(l.pairs().is_empty());
}

#[test]
fn pairs_exclude_cloudflare_by_operator_host_and_ip() {
    let good_relay = entry("rel", "relay", "Fine Relay", &dnscrypt_relay("198.51.100.2:443"));
    let good_res = entry("res", "resolver", "Fine Res", &dnscrypt_resolver("192.0.2.1:443", GOOD));
    let base = list(&[], &[good_relay.clone(), good_res.clone()]);
    assert_eq!(base.pairs().len(), 1);

    let cases: Vec<(&str, Vec<String>)> = vec![
        // relay by IP in 104.16.0.0/13
        ("relay ip", vec![entry("rel", "relay", "Fine Relay", &dnscrypt_relay("104.17.5.5:443")), good_res.clone()]),
        // resolver by IP
        ("resolver ip", vec![good_relay.clone(), entry("res", "resolver", "Fine Res", &dnscrypt_resolver("172.64.1.1:443", GOOD))]),
        // by operator name
        ("operator", vec![entry("rel", "relay", "Cloudflare Inc", &dnscrypt_relay("198.51.100.2:443")), good_res.clone()]),
    ];
    for (what, servers) in cases {
        assert!(list(&[], &servers).pairs().is_empty(), "{what}");
    }
    for host in ["odoh.cloudflare-dns.com", "x.cloudflare.com", "foo.workers.dev", "bar.pages.dev", "ODOH.Cloudflare-DNS.com:443"] {
        let l = list(
            &[],
            &[
                entry("res", "resolver", "Fine Res", &odoh_target(host, GOOD)),
                entry("rel", "relay", "Fine Relay", &odoh_relay("relay.example.net")),
            ],
        );
        assert!(l.pairs().is_empty(), "target host {host}");
        let l = list(
            &[],
            &[
                entry("res", "resolver", "Fine Res", &odoh_target("odoh.example.org", GOOD)),
                entry("rel", "relay", "Fine Relay", &odoh_relay(host)),
            ],
        );
        assert!(l.pairs().is_empty(), "relay host {host}");
    }
    // not a Cloudflare name on a label boundary
    assert!(!is_cloudflare("notcloudflare.com", None));
    assert!(!is_cloudflare("example.org", Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))));
    assert!(is_cloudflare("example.org", Some(IpAddr::V4(Ipv4Addr::new(104, 16, 0, 1)))));
    assert!(is_cloudflare("example.org", Some("2606:4700::1111".parse().unwrap())));
    assert!(is_cloudflare("1.1.1.1", None));
    assert!(is_cloudflare("x.example", Some("1.0.0.1".parse().unwrap())));
    assert!(is_cloudflare("x.example", Some("1.1.1.200".parse().unwrap())));
    assert!(is_cloudflare("x.example", Some("2606:4700:4700::1111".parse().unwrap())));
    assert!(!is_cloudflare("1.1.2.1", None));
    assert!(!is_cloudflare("1.2.3.4", None));
    assert!(is_cloudflare("104.19.1.1", None));
    assert!(!is_cloudflare("104.32.0.1", None), "just outside 104.24.0.0/14");
}

#[test]
fn pairs_exclude_deny_operators() {
    let servers = [
        entry("res", "resolver", "Fine Res", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
        entry("rel", "relay", "Denied Org", &dnscrypt_relay("198.51.100.2:443")),
    ];
    assert!(list(&["denied org"], &servers).pairs().is_empty());
    assert_eq!(list(&[], &servers).pairs().len(), 1);
    let servers = [
        entry("res", "resolver", "DENIED ORG", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
        entry("rel", "relay", "Fine", &dnscrypt_relay("198.51.100.2:443")),
    ];
    assert!(list(&["Denied Org"], &servers).pairs().is_empty());
}

#[test]
fn resolver_without_dnssec_or_with_logs_or_filter_is_excluded() {
    // A filtering resolver (props bit 2 clear) answers some names with a
    // blocking answer: the same name would get different answers depending
    // on the pair drawn, and a forged answer in a signed zone fails DNSSEC.
    let rel = entry("rel", "relay", "Fine Relay", &dnscrypt_relay("198.51.100.2:443"));
    let orel = entry("orel", "relay", "Fine Relay", &odoh_relay("relay.example.net"));
    for (props, ok) in [(7u64, true), (15, true), (3, false), (5, false), (6, false), (1, false), (2, false), (0, false), (4, false)] {
        let l = list(&[], &[rel.clone(), entry("res", "resolver", "Fine Res", &dnscrypt_resolver("192.0.2.1:443", props))]);
        assert_eq!(!l.pairs().is_empty(), ok, "DNSCrypt props {props}");
        let l = list(&[], &[orel.clone(), entry("res", "resolver", "Fine Res", &odoh_target("odoh.example.org", props))]);
        assert_eq!(!l.pairs().is_empty(), ok, "ODoH props {props}");
    }
}

#[test]
fn choose_pairs_returns_distinct_pairs_dnscrypt_first() {
    let mut servers = Vec::new();
    for i in 0..4 {
        servers.push(entry(&format!("dres{i}"), "resolver", &format!("DR{i}"), &dnscrypt_resolver(&format!("192.0.2.{}:443", 10 + i), GOOD)));
        servers.push(entry(&format!("drel{i}"), "relay", &format!("DL{i}"), &dnscrypt_relay(&format!("198.51.100.{}:443", 50 + i))));
    }
    for i in 0..3 {
        servers.push(entry(&format!("ores{i}"), "resolver", &format!("OR{i}"), &odoh_target(&format!("t{i}.example.org"), GOOD)));
        servers.push(entry(&format!("orel{i}"), "relay", &format!("OL{i}"), &odoh_relay(&format!("r{i}.example.net"))));
    }
    let pairs = list(&[], &servers).pairs();
    assert_eq!(pairs.len(), 16 + 9);

    for seed in 0..20u64 {
        let mut rng = StdRng::seed_from_u64(seed);
        let c = choose_pairs(&pairs, 20, &mut rng);
        assert_eq!(c.len(), 20);
        for (i, a) in c.iter().enumerate() {
            assert!(!c[i + 1..].contains(a), "duplicate pair");
        }
        // all 16 DNSCrypt pairs precede every ODoH pair
        assert!(c[..16].iter().all(|p| p.protocol == Protocol::DnsCrypt));
        assert!(c[16..].iter().all(|p| p.protocol == Protocol::Odoh));
    }
    let mut rng = StdRng::seed_from_u64(1);
    assert_eq!(choose_pairs(&pairs, 3, &mut rng).len(), 3);
    assert_eq!(choose_pairs(&pairs, 100, &mut rng).len(), 25, "capped at what exists");
    assert!(choose_pairs(&[], 3, &mut rng).is_empty());
    // order is random: different seeds give different first picks somewhere
    let firsts: Vec<_> = (0..20u64).map(|s| choose_pairs(&pairs, 1, &mut StdRng::seed_from_u64(s))[0].clone()).collect();
    assert!(firsts.iter().any(|p| p != &firsts[0]));
}

#[test]
fn loads_fixture_file() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/lager3-test.json")).unwrap();
    let l = ServerList::from_json(&bytes).unwrap();
    let p = l.pairs();
    // adguard-dnscrypt-unfiltered (DNSCrypt) with two relays. adguard-dnscrypt
    // filters (props 3), so it gets none; Numa has no address in its stamp,
    // so there is no ODoH pair.
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p.iter().all(|x| x.protocol == Protocol::DnsCrypt));
    assert!(p.iter().all(|x| x.resolver.name == "adguard-dnscrypt-unfiltered"), "{p:?}");
}

#[test]
fn list_rejects_bad_format_role_and_stamp() {
    assert!(ServerList::from_json(b"not json").is_err());
    assert!(ServerList::from_json(br#"{"format":2,"servers":[]}"#).is_err());
    let s = dnscrypt_relay("198.51.100.2:443");
    let j = format!(r#"{{"format":1,"servers":[{}]}}"#, entry("x", "resolver", "o", &s));
    assert!(ServerList::from_json(j.as_bytes()).is_err(), "role must match stamp");
    let j = format!(r#"{{"format":1,"servers":[{}]}}"#, entry("x", "relay", "o", "sdns://zzz"));
    assert!(ServerList::from_json(j.as_bytes()).is_err());
}

#[test]
fn is_cloudflare_handles_bracketed_ipv6_with_port() {
    assert!(is_cloudflare("[2606:4700::1111]:443", None));
    assert!(is_cloudflare("[2606:4700::1111]", None));
    assert!(is_cloudflare("2606:4700::1111", None));
    assert!(is_cloudflare("1.1.1.1:443", None));
    assert!(!is_cloudflare("[2001:db8::1]:443", None));
    assert!(!is_cloudflare("[2001:db8::1]", None));
}

#[test]
fn pairs_exclude_odoh_relay_without_address() {
    let target = entry("res", "resolver", "Fine Res", &odoh_target("odoh.example.org", GOOD));
    let l = list(&[], &[target.clone(), entry("rel", "relay", "Fine Relay", &odoh_relay_at("relay.example.net", ""))]);
    assert!(l.pairs().is_empty(), "relay without IP cannot be used");
    let l = list(&[], &[target, entry("rel", "relay", "Fine Relay", &odoh_relay_at("relay.example.net", "192.0.2.5:443"))]);
    assert_eq!(l.pairs().len(), 1);
}

#[test]
fn cloudflare_162_159_is_covered() {
    assert!(is_cloudflare("x.example", Some("162.159.1.1".parse().unwrap())));
    assert!(is_cloudflare("162.159.200.9", None));
    assert!(is_cloudflare("x.example", Some("162.158.0.1".parse().unwrap())));
    assert!(!is_cloudflare("x.example", Some("162.160.0.1".parse().unwrap())));
}

#[test]
fn cloudflare_ipv4_embedded_in_ipv6_forms_is_detected() {
    for (what, addr) in [
        ("mapped", "::ffff:104.16.0.1"),
        ("ipv4-compatible", "::6810:1"),
        ("nat64 /96", "64:ff9b::6810:1"),
        ("nat64 local-use /48, trailing 32 bits", "64:ff9b:1::6810:1"),
        ("nat64 local-use /48, RFC 6052 layout", "64:ff9b:1:6810:0:100::"),
        ("6to4", "2002:6810:1::1"),
        ("siit ::ffff:0:a.b.c.d", "::ffff:0:104.16.0.1"),
    ] {
        let ip: IpAddr = addr.parse().unwrap();
        assert!(is_cloudflare("x.example", Some(ip)), "{what} as ip");
        assert!(is_cloudflare(&format!("[{addr}]:443"), None), "{what} as host");
    }
    // the same forms around a non-Cloudflare IPv4 are not Cloudflare
    for addr in ["::ffff:192.0.2.1", "::c000:201", "64:ff9b::c000:201", "2002:c000:201::1", "::ffff:0:192.0.2.1"] {
        assert!(!is_cloudflare("x.example", Some(addr.parse().unwrap())), "{addr}");
    }
}

#[test]
fn is_cloudflare_fails_closed_on_malformed_hosts() {
    for bad in [
        "[2606:4700::1111]x",
        "[2606:4700::1111]:",
        "[2606:4700::1111]:123456",
        "[2606:4700::1111]:44a",
        "[not-ip]:443",
        "[2001:db8::1",
        "exa mple.com",
        "bad_host.example",
        "-a.example",
        "a-.example",
        "a..example",
        "",
        "host:port",
        "host:1:2",
        "0x68.0x10.0.1",
        "1745879041",
        "1.2.3",
        "0x68100001",
        "01.02.03.04.05",
    ] {
        assert!(is_cloudflare(bad, None), "{bad:?} must fail closed");
        assert!(check_host(bad).is_err(), "{bad:?} must be an error");
    }
    let long_label = format!("{}.example", "a".repeat(64));
    assert!(check_host(&long_label).is_err());
    let long_name = format!("{}.example", vec!["a".repeat(60); 5].join("."));
    assert!(check_host(&long_name).is_err());
    for ok in ["example.org", "example.org.", "a-b.c1.example:8443", "[2001:db8::1]:443", "[2001:db8::1]", "1.2.3.4", "1.2.3.4:443", "2001:db8::1", "xn--80ak6aa92e.example", "a1.example"] {
        assert!(check_host(ok).is_ok(), "{ok:?}");
    }
    assert!(!is_cloudflare("example.org.", None));
}

#[test]
fn stamps_and_lists_with_malformed_hosts_are_rejected() {
    for host in ["bad_host.example", "0x68.0x10.0.1", "1745879041", "a b.example", "[::1]x"] {
        assert!(parse_stamp(&odoh_target(host, GOOD)).is_err(), "target {host}");
        assert!(parse_stamp(&odoh_relay(host)).is_err(), "relay {host}");
        let j = format!(r#"{{"format":1,"servers":[{}]}}"#, entry("x", "resolver", "o", &odoh_target(host, GOOD)));
        assert!(ServerList::from_json(j.as_bytes()).is_err(), "list {host}");
    }
}

#[test]
fn odoh_pair_needs_a_pinned_config() {
    let relay = entry("rel", "relay", "Fine Relay", &odoh_relay("relay.example.net"));
    let bare = entry_no_cfg("res", "resolver", "Fine Res", &odoh_target("odoh.example.org", GOOD));
    let l = ServerList::from_json(&list_json(&[bare, relay.clone()])).unwrap();
    assert!(l.pairs().is_empty(), "an ODoH target without a pinned config must not be paired");
    let pinned = entry("res", "resolver", "Fine Res", &odoh_target("odoh.example.org", GOOD));
    let l = ServerList::from_json(&list_json(&[pinned, relay])).unwrap();
    let p = l.pairs();
    assert_eq!(p.len(), 1);
    assert!(p[0].resolver.odoh_config.as_ref().is_some_and(|c| !c.is_empty()));
    assert!(p[0].relay.odoh_config.is_none());
}

#[test]
fn garbage_or_misplaced_odoh_config_is_a_load_error() {
    let t = odoh_target("odoh.example.org", GOOD);
    for bad in ["", "!!!not base64!!!", "AAAA", "AAAAAAAAAAAA"] {
        let e = entry_cfg("res", "resolver", "Op", &t, bad);
        assert!(ServerList::from_json(&list_json(&[e])).is_err(), "{bad:?}");
    }
    // A config whose only entry has an unsupported version has no usable config.
    let e = entry_cfg("res", "resolver", "Op", &t, "AAYAAgAAAAA=");
    assert!(ServerList::from_json(&list_json(&[e])).is_err());
    // A pinned config on something that is not an ODoH target.
    let e = entry_cfg("res", "resolver", "Op", &dnscrypt_resolver("192.0.2.1:443", GOOD), &odoh_config_b64());
    assert!(ServerList::from_json(&list_json(&[e])).is_err());
    let e = entry_cfg("rel", "relay", "Op", &odoh_relay("relay.example.net"), &odoh_config_b64());
    assert!(ServerList::from_json(&list_json(&[e])).is_err());
}

/// Relay and resolver whose stamp addresses share one network count as one
/// party, whatever operator names the list gives them.
fn dnscrypt_pairs(relay_addr: &str, resolver_addr: &str) -> usize {
    list(
        &[],
        &[
            entry("res", "resolver", "Res Org", &dnscrypt_resolver(resolver_addr, GOOD)),
            entry("rel", "relay", "Rel Org", &dnscrypt_relay(relay_addr)),
        ],
    )
    .pairs()
    .len()
}

#[test]
fn pairs_exclude_relay_and_resolver_on_the_same_ip() {
    assert_eq!(dnscrypt_pairs("203.0.113.5:8443", "203.0.113.5:443"), 0);
    assert_eq!(dnscrypt_pairs("[2001:db8:aa::1]:443", "[2001:db8:aa::1]:5443"), 0);
}

#[test]
fn pairs_exclude_relay_and_resolver_in_the_same_ipv4_24() {
    assert_eq!(dnscrypt_pairs("203.0.113.200:443", "203.0.113.5:443"), 0);
    assert_eq!(dnscrypt_pairs("203.0.113.0:443", "203.0.113.255:443"), 0);
    // The next /24 is another network.
    assert_eq!(dnscrypt_pairs("203.0.114.5:443", "203.0.113.5:443"), 1);
}

#[test]
fn pairs_exclude_relay_and_resolver_in_the_same_ipv6_48() {
    assert_eq!(dnscrypt_pairs("[2001:db8:aa:ffff::2]:443", "[2001:db8:aa::1]:443"), 0);
    assert_eq!(dnscrypt_pairs("[2001:db8:aa:1:2:3:4:5]:443", "[2001:db8:aa::]:443"), 0);
    // The next /48 is another network.
    assert_eq!(dnscrypt_pairs("[2001:db8:ab::1]:443", "[2001:db8:aa::1]:443"), 1);
}

#[test]
fn pairs_compare_ipv4_mapped_ipv6_as_ipv4() {
    assert_eq!(dnscrypt_pairs("[::ffff:203.0.113.9]:443", "203.0.113.5:443"), 0);
    assert_eq!(dnscrypt_pairs("203.0.113.9:443", "[::ffff:203.0.113.5]:443"), 0);
    assert_eq!(dnscrypt_pairs("[::ffff:198.51.100.9]:443", "203.0.113.5:443"), 1);
}

#[test]
fn pairs_on_different_networks_are_kept() {
    assert_eq!(dnscrypt_pairs("198.51.100.2:443", "203.0.113.5:443"), 1);
    assert_eq!(dnscrypt_pairs("[2001:db8:1::1]:443", "203.0.113.5:443"), 1);
    // An ODoH target has no address in its stamp: no network comparison.
    let l = list(
        &[],
        &[
            entry("res", "resolver", "Res Org", &odoh_target("odoh.example.org", GOOD)),
            entry("rel", "relay", "Rel Org", &odoh_relay_at("relay.example.net", "203.0.113.5:443")),
        ],
    );
    assert_eq!(l.pairs().len(), 1);
}

#[test]
fn loopback_relay_and_resolver_are_not_compared() {
    // The local test environment runs both on loopback (127.0.0.x, ::1).
    assert_eq!(dnscrypt_pairs("127.0.0.1:5444", "127.0.0.1:5443"), 1);
    assert_eq!(dnscrypt_pairs("[::1]:5444", "[::1]:5443"), 1);
}

/// Relays and resolvers whose stamp address does not reach a server on the
/// public internet are never paired: a relay on the user's own network hides
/// nothing, the resolver sees the user's public address behind the NAT.
#[test]
fn pairs_refuse_non_global_addresses() {
    for bad in [
        "0.0.0.0:443",
        "0.1.2.3:443",
        "10.0.0.1:443",
        "172.16.5.5:443",
        "172.31.255.1:443",
        "192.168.1.1:443",
        "100.64.0.1:443",
        "100.127.255.254:443",
        "169.254.1.1:443",
        "224.0.0.1:443",
        "239.255.255.250:443",
        "255.255.255.255:443",
        "[::]:443",
        "[fd00::1]:443",
        "[fc00::1]:443",
        "[fe80::1]:443",
        "[ff02::1]:443",
        "[::ffff:10.0.0.1]:443",
        "[::ffff:0:10.0.0.1]:443",
        "[::a00:1]:443",
        "[::1:2:3]:443",
        "[64:ff9b::a00:1]:443",
        "[2002:a00:1::1]:443",
    ] {
        assert_eq!(dnscrypt_pairs(bad, "203.0.113.5:443"), 0, "relay {bad}");
        assert_eq!(dnscrypt_pairs("198.51.100.2:443", bad), 0, "resolver {bad}");
        let l = list(
            &[],
            &[
                entry("res", "resolver", "Res Org", &odoh_target("odoh.example.org", GOOD)),
                entry("rel", "relay", "Rel Org", &odoh_relay_at("relay.example.net", bad)),
            ],
        );
        assert!(l.pairs().is_empty(), "ODoH relay {bad}");
    }
    // Public addresses (documentation ranges stand in for them) are kept.
    for good in ["198.51.100.2:443", "[2001:db8:1::1]:443", "[::ffff:198.51.100.9]:443", "100.128.0.1:443", "172.32.0.1:443"] {
        assert_eq!(dnscrypt_pairs(good, "203.0.113.5:443"), 1, "relay {good}");
    }
}

#[test]
fn loopback_is_only_paired_with_loopback() {
    // The test environment runs relay and resolver on loopback. A loopback
    // relay in front of a public resolver (or the other way round) would give
    // the resolver the user's own address, so the mix is refused.
    assert_eq!(dnscrypt_pairs("127.0.0.1:5444", "203.0.113.5:443"), 0);
    assert_eq!(dnscrypt_pairs("198.51.100.2:443", "127.0.0.1:5443"), 0);
    assert_eq!(dnscrypt_pairs("[::1]:5444", "[2001:db8:1::1]:443"), 0);
    assert_eq!(dnscrypt_pairs("127.0.0.3:5444", "127.0.0.2:5443"), 1);
    assert_eq!(dnscrypt_pairs("[::1]:5444", "127.0.0.1:5443"), 1);
}

#[test]
fn ipv4_mapped_loopback_counts_as_loopback() {
    assert_eq!(dnscrypt_pairs("[::ffff:127.0.0.1]:5444", "127.0.0.1:5443"), 1);
    assert_eq!(dnscrypt_pairs("[::ffff:127.0.0.1]:5444", "203.0.113.5:443"), 0);
    assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_loopback_ip("127.0.0.9".parse().unwrap()));
    assert!(is_loopback_ip("::1".parse().unwrap()));
    assert!(!is_loopback_ip("203.0.113.5".parse().unwrap()));
    assert!(!is_loopback_ip("::ffff:203.0.113.5".parse().unwrap()));
}

#[test]
fn non_global_address_classes() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.1.2.3", "::ffff:192.168.0.1", "100.100.0.1", "fe80::1", "fdff::1", "ff05::2", "0.0.0.0", "::"] {
        assert!(is_non_global(ip.parse().unwrap()), "{ip}");
    }
    // NAT64 (64:ff9b::/96) lies in ::/8 and is refused: it only works behind a local translator.
    assert!(is_non_global("64:ff9b::808:808".parse().unwrap()));
    for ip in ["8.8.8.8", "203.0.113.5", "2001:db8::1", "2a01:4f8::1", "::ffff:8.8.8.8", "2002:808:808::1"] {
        assert!(!is_non_global(ip.parse().unwrap()), "{ip}");
    }
}

/// The pair choice on the checked in standard list (tens of thousands of
/// pairs) is cheap. Best of five runs, so a busy machine does not make the
/// test flaky; 50 ms is far above the real cost (choosing 3 of the pairs) even
/// in a debug build, and far below the 11 s the old quadratic choice took.
#[test]
fn choosing_pairs_from_the_standard_list_is_fast() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/lager3-standard.json")).unwrap();
    let pairs = ServerList::from_json(&bytes).unwrap().pairs();
    assert!(pairs.len() > 10_000, "{}", pairs.len());
    let mut rng = StdRng::seed_from_u64(11);
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        let c = choose_pairs(&pairs, 3, &mut rng);
        best = best.min(t.elapsed());
        assert_eq!(c.len(), 3);
        assert!(c.iter().all(|p| p.protocol == Protocol::DnsCrypt));
    }
    assert!(best < Duration::from_millis(50), "choose_pairs took {best:?}");
}

#[test]
fn pairs_are_listed_once_per_server_combination() {
    // Same stamps under different names are the same servers: one pair.
    let l = list(
        &[],
        &[
            entry("res-a", "resolver", "Res", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
            entry("res-b", "resolver", "Res", &dnscrypt_resolver("192.0.2.1:443", GOOD)),
            entry("rel-a", "relay", "Rel", &dnscrypt_relay("198.51.100.2:443")),
            entry("rel-b", "relay", "Rel", &dnscrypt_relay("198.51.100.2:443")),
        ],
    );
    let pairs = l.pairs();
    assert_eq!(pairs.len(), 1, "{pairs:?}");
    assert_eq!((pairs[0].relay.name.as_str(), pairs[0].resolver.name.as_str()), ("rel-a", "res-a"), "the first entry wins");
}
