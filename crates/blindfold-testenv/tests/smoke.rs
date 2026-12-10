//! Smoke tests for the local layer 3 test environment. Everything on loopback.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("bf-testenv-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A-query for `name` with EDNS and DO, id 0x1234.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    // OPT: root name, type 41, payload 1232, ext rcode/version 0, flags DO, rdlen 0
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    q
}

fn start_testdns(port: u16, dir: &std::path::Path) -> (Proc, std::path::PathBuf) {
    let anchor = dir.join("anchor.ds");
    let child = Command::new(env!("CARGO_BIN_EXE_bf-testdns"))
        .args(["--listen", &format!("127.0.0.1:{port}"), "--anchor-out"])
        .arg(&anchor)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bf-testdns");
    let p = Proc(child);
    let t = Instant::now();
    while !anchor.exists() {
        assert!(t.elapsed() < Duration::from_secs(20), "bf-testdns did not write the anchor");
        std::thread::sleep(Duration::from_millis(50));
    }
    (p, anchor)
}

/// True if a response in wire format has an RRSIG (type 46) anywhere in its
/// answer section. Parsed by walking the records.
fn has_rrsig_in_answer(resp: &[u8]) -> bool {
    fn skip_name(b: &[u8], mut i: usize) -> usize {
        loop {
            let l = b[i] as usize;
            if l == 0 {
                return i + 1;
            }
            if l & 0xc0 == 0xc0 {
                return i + 2;
            }
            i += 1 + l;
        }
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(resp, i) + 4;
    }
    let mut found = false;
    for _ in 0..an {
        i = skip_name(resp, i);
        let t = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let rdlen = u16::from_be_bytes([resp[i + 8], resp[i + 9]]) as usize;
        if t == 46 {
            found = true;
        }
        i += 10 + rdlen;
    }
    found
}

#[test]
fn testdns_answers_signed_www() {
    let dir = scratch("dns");
    let port = free_port();
    let (_p, anchor) = start_testdns(port, &dir);
    let ds = std::fs::read_to_string(&anchor).unwrap();
    assert!(ds.contains("blindfold.test"), "anchor: {ds}");

    let q = query("www.secure.blindfold.test", 1);
    // UDP
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    u.send_to(&q, format!("127.0.0.1:{port}")).unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = u.recv_from(&mut buf).unwrap();
    let resp = &buf[..n];
    assert_eq!(&resp[..2], &[0x12, 0x34]);
    assert!(has_rrsig_in_answer(resp), "UDP answer has no RRSIG");

    // TCP: two queries on one connection
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for _ in 0..2 {
        s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&q).unwrap();
        let mut l = [0u8; 2];
        s.read_exact(&mut l).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(l) as usize];
        s.read_exact(&mut r).unwrap();
        assert!(has_rrsig_in_answer(&r), "TCP answer has no RRSIG");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn wait_file(p: &std::path::Path) {
    let t = Instant::now();
    while !p.exists() {
        assert!(t.elapsed() < Duration::from_secs(20), "{} never appeared", p.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn odoh_target_and_relay_roundtrip() {
    use odoh_rs::*;
    let dir = scratch("odoh");
    let dns_port = free_port();
    let (_dns, _anchor) = start_testdns(dns_port, &dir);

    let target_port = free_port();
    let target_stamp = dir.join("target.stamp");
    let _target = Proc(
        Command::new(env!("CARGO_BIN_EXE_bf-odoh"))
            .args(["target", "--listen", &format!("127.0.0.1:{target_port}")])
            .args(["--upstream", &format!("127.0.0.1:{dns_port}")])
            .arg("--config-out")
            .arg(&target_stamp)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let relay_port = free_port();
    let relay_stamp = dir.join("relay.stamp");
    let _relay = Proc(
        Command::new(env!("CARGO_BIN_EXE_bf-odoh"))
            .args(["relay", "--listen", &format!("127.0.0.1:{relay_port}")])
            .args(["--allow-plain-target", "127.0.0.1"])
            .arg("--stamp-out")
            .arg(&relay_stamp)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_file(&target_stamp);
    wait_file(&relay_stamp);

    // The stamps parse with the real parser and carry loopback addresses.
    let t = blindfold_l3::parse_stamp(std::fs::read_to_string(&target_stamp).unwrap().trim()).unwrap();
    assert_eq!(t.kind, blindfold_l3::StampKind::OdohTarget);
    assert_eq!(t.hostname, format!("127.0.0.1:{target_port}"));
    let r = blindfold_l3::parse_stamp(std::fs::read_to_string(&relay_stamp).unwrap().trim()).unwrap();
    assert_eq!(r.kind, blindfold_l3::StampKind::OdohRelay);
    assert!(r.addr.unwrap().ip().is_loopback());

    // Client: fetch configs, encrypt, go through the relay, decrypt.
    let cfg_bytes = {
        let mut v = Vec::new();
        ureq::get(&format!("http://127.0.0.1:{target_port}/.well-known/odohconfigs"))
            .call()
            .unwrap()
            .into_reader()
            .read_to_end(&mut v)
            .unwrap();
        v
    };
    let configs: ObliviousDoHConfigs = parse(&mut bytes::Bytes::from(cfg_bytes)).unwrap();
    let config = configs.supported().into_iter().next().expect("a supported config");
    let contents: ObliviousDoHConfigContents = config.into();

    let q = query("www.secure.blindfold.test", 1);
    let qpt = ObliviousDoHMessagePlaintext::new(&q, 0);
    let (enc, secret) = encrypt_query(&qpt, &contents, &mut rand::rng()).unwrap();
    let body = compose(&enc).unwrap().to_vec();
    let resp = ureq::post(&format!(
        "http://127.0.0.1:{relay_port}/proxy?targethost=127.0.0.1%3A{target_port}&targetpath=%2Fdns-query"
    ))
    .set("Content-Type", ODOH_HTTP_HEADER)
    .send_bytes(&body)
    .unwrap();
    let mut rb = Vec::new();
    resp.into_reader().read_to_end(&mut rb).unwrap();
    let msg: ObliviousDoHMessage = parse(&mut bytes::Bytes::from(rb)).unwrap();
    let dec = decrypt_response(&qpt, &msg, secret).unwrap().into_msg();
    assert_eq!(&dec[..2], &[0x12, 0x34]);
    assert!(has_rrsig_in_answer(&dec), "ODoH answer has no RRSIG");

    // A target host that is not allowed for plain http is not reached over http.
    let bad = ureq::post(&format!(
        "http://127.0.0.1:{relay_port}/proxy?targethost=127.0.0.2%3A{target_port}&targetpath=%2Fdns-query"
    ))
    .set("Content-Type", ODOH_HTTP_HEADER)
    .send_bytes(&body);
    assert!(bad.is_err(), "relay must not forward plain http to other hosts");
    // The relay forwards POSTs only: the target's configuration cannot be fetched through it.
    let get = ureq::get(&format!(
        "http://127.0.0.1:{relay_port}/proxy?targethost=127.0.0.1%3A{target_port}&targetpath=%2F.well-known%2Fodohconfigs"
    ))
    .call();
    assert!(get.is_err(), "the relay proxied a GET");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stamps_roundtrip_and_list_has_a_pair() {
    use blindfold_l3::{parse_stamp, ServerList, StampKind};
    use base64::Engine;
    use blindfold_testenv::*;
    let pk = [7u8; 32];
    let rs = dnscrypt_resolver_stamp(7, "127.0.0.1:5443", &pk, "2.dnscrypt-cert.test-resolver");
    let s = parse_stamp(&rs).unwrap();
    assert_eq!(s.kind, StampKind::DnsCryptResolver);
    assert_eq!(s.addr.unwrap().to_string(), "127.0.0.1:5443");
    assert_eq!(s.provider_pk, Some(pk));
    assert_eq!(s.hostname, "2.dnscrypt-cert.test-resolver");
    assert_eq!(s.props & 3, 3);

    let rl = dnscrypt_relay_stamp("127.0.0.1:5444");
    let s = parse_stamp(&rl).unwrap();
    assert_eq!(s.kind, StampKind::DnsCryptRelay);
    assert_eq!(s.addr.unwrap().to_string(), "127.0.0.1:5444");

    let ot = parse_stamp(&odoh_target_stamp(PROPS_RESOLVER, "127.0.0.1:8443", "/dns-query")).unwrap();
    assert_eq!((ot.kind, ot.hostname.as_str(), ot.path.as_str()), (StampKind::OdohTarget, "127.0.0.1:8443", "/dns-query"));
    let or = parse_stamp(&odoh_relay_stamp(PROPS_RESOLVER, "127.0.0.1:8444", "127.0.0.1:8444", "/proxy")).unwrap();
    assert_eq!(or.kind, StampKind::OdohRelay);
    assert_eq!(or.addr.unwrap().to_string(), "127.0.0.1:8444");

    let list = ServerList::from_json(lager3_json(&rl, &rs).as_bytes()).unwrap();
    assert!(!list.pairs().is_empty(), "the generated list must yield a pair");
    let (relay, target) = (
        odoh_relay_stamp(PROPS_RESOLVER, "127.0.0.1:8444", "127.0.0.1:8444", "/proxy"),
        odoh_target_stamp(PROPS_RESOLVER, "127.0.0.1:8443", "/dns-query"),
    );
    // An ODoH target without a pinned config is not paired; with one it is.
    let unpinned = ServerList::from_json(lager3_json(&relay, &target).as_bytes()).unwrap();
    assert!(unpinned.pairs().is_empty());
    let kp = odoh_rs::ObliviousDoHKeyPair::from_parameters(0x0020, 1, 1, &[3u8; 32]);
    let configs = odoh_rs::ObliviousDoHConfigs::from(vec![odoh_rs::ObliviousDoHConfig::from(kp.public().clone())]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(odoh_rs::compose(&configs).unwrap());
    let both = ServerList::from_json(lager3_json_pinned(&relay, &target, Some(&b64)).as_bytes()).unwrap();
    assert!(!both.pairs().is_empty());
}

fn exits_nonzero_quickly(args: &[&str]) -> bool {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bf-odoh"))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            return !st.success();
        }
        if t.elapsed() > Duration::from_secs(5) {
            let _ = c.kill();
            let _ = c.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn relay_refuses_non_loopback_plain_target() {
    let p = free_port();
    assert!(exits_nonzero_quickly(&["relay", "--listen", &format!("127.0.0.1:{p}"), "--allow-plain-target", "8.8.8.8"]));
    assert!(exits_nonzero_quickly(&["relay", "--listen", &format!("127.0.0.1:{p}"), "--allow-plain-target", "not-an-ip"]));
}

#[test]
fn odoh_refuses_non_loopback_listen() {
    let p = free_port();
    assert!(exits_nonzero_quickly(&["relay", "--listen", &format!("0.0.0.0:{p}")]));
    assert!(exits_nonzero_quickly(&["target", "--listen", &format!("0.0.0.0:{p}"), "--upstream", "127.0.0.1:9", "--config-out", "/dev/null"]));
}

#[test]
fn relay_survives_malformed_percent_escapes() {
    let dir = scratch("pct");
    let port = free_port();
    let stamp = dir.join("r.stamp");
    let _relay = Proc(
        Command::new(env!("CARGO_BIN_EXE_bf-odoh"))
            .args(["relay", "--listen", &format!("127.0.0.1:{port}")])
            .args(["--allow-plain-target", "127.0.0.1", "--stamp-out"])
            .arg(&stamp)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_file(&stamp);
    // Malformed escapes, and well-formed targets that are not a loopback
    // address: all are refused with 4xx before the relay connects anywhere
    // or asks the system resolver (%C3%A9 decodes to the host name "é").
    for tail in [
        "targethost=%é1&targetpath=%2Fx",
        "targethost=a%&targetpath=%",
        "targethost=%a\u{e9}&targetpath=%2Fx",
        "targethost=%C3%A9&targetpath=%2Fx",
        "targethost=odoh.example.org&targetpath=%2Fdns-query",
        "targethost=localhost%3A443&targetpath=%2Fdns-query",
        "targethost=192.0.2.1%3A443&targetpath=%2Fdns-query",
        "targethost=%5B2001%3Adb8%3A%3A1%5D%3A443&targetpath=%2Fdns-query",
    ] {
        let r = ureq::post(&format!("http://127.0.0.1:{port}/proxy?{tail}"))
            .set("Content-Type", "application/oblivious-dns-message")
            .send_bytes(b"x");
        match r {
            Err(ureq::Error::Status(c, _)) => assert!((400..500).contains(&c), "{tail}: status {c}"),
            other => panic!("{tail}: unexpected {other:?}"),
        }
    }
    // Still alive afterwards.
    assert!(ureq::get(&format!("http://127.0.0.1:{port}/x")).call().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
