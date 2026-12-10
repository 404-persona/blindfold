//! Signed-zone test DNS server. UDP and TCP on loopback.
//!
//!   bf-testdns --listen 127.0.0.1:PORT --anchor-out FILE [--top ZONE]
//!
//! One `TestZones` instance (fresh keys) is created at start; its DS record is
//! written to FILE once the sockets are bound. No logging of queries. With
//! `--top` the zones lie under ZONE instead of `blindfold.test.` (for
//! clients that answer names under `.test` locally, such as `blindfold`).

use blindfold_l3::testzone::{test_zones, test_zones_under};
use blindfold_testenv::{need, opt};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// Replaces an oversize UDP answer with header + question and the TC bit.
fn truncate(resp: &[u8]) -> Vec<u8> {
    let mut i = 12;
    while i < resp.len() && resp[i] != 0 {
        i += 1 + resp[i] as usize;
    }
    let end = (i + 5).min(resp.len());
    let mut t = resp[..end].to_vec();
    t[2] |= 0x02;
    t[6..12].copy_from_slice(&[0; 6]);
    t
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let listen: SocketAddr = need(&args, "--listen").parse().expect("--listen ADDR:PORT");
    let anchor_out = need(&args, "--anchor-out");
    assert!(listen.ip().is_loopback(), "bf-testdns only listens on loopback");

    let zones = Arc::new(match opt(&args, "--top") {
        Some(top) => test_zones_under(&top),
        None => test_zones(),
    });
    let udp = UdpSocket::bind(listen).expect("bind udp");
    let tcp = TcpListener::bind(listen).expect("bind tcp");
    std::fs::write(&anchor_out, format!("{}\n", zones.anchor_ds())).expect("write anchor");

    let z = zones.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
            let resp = z.answer(&buf[..n]);
            let resp = if resp.len() > 1232 && resp.len() >= 12 { truncate(&resp) } else { resp };
            let _ = udp.send_to(&resp, from);
        }
    });

    for conn in tcp.incoming() {
        let Ok(mut s) = conn else { continue };
        let z = zones.clone();
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            loop {
                let mut l = [0u8; 2];
                if s.read_exact(&mut l).is_err() {
                    return;
                }
                let mut q = vec![0u8; u16::from_be_bytes(l) as usize];
                if s.read_exact(&mut q).is_err() {
                    return;
                }
                let r = z.answer(&q);
                if s.write_all(&(r.len() as u16).to_be_bytes()).is_err() || s.write_all(&r).is_err() {
                    return;
                }
            }
        });
    }
}
