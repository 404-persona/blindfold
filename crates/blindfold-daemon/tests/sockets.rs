//! Serving on sockets bound by someone else, as launchd hands them over on
//! macOS (`--launchd`): `pair_sockets` and `serve_sockets`. Loopback only,
//! with a client without server or layer 3, so nothing leaves the computer.
#![cfg(unix)]

use blindfold_client::{Client, ClientConfig};
use blindfold_daemon::platform::pair_sockets;
use blindfold_daemon::server::{serve_sockets, ServeOpts};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn offline_client() -> Arc<Client> {
    Arc::new(
        Client::new(ClientConfig { server: None, state: None, pubkey: None, witness: None, witness2: None, lager3: None, cache_entries: 0, hosts: None })
            .unwrap(),
    )
}

/// A query for `name` (type A) under `.invalid`, which the daemon answers
/// NXDOMAIN itself.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

#[test]
fn serves_udp_and_tcp_on_handed_over_nonblocking_sockets_and_stops() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    // Handed over as they might be: non-blocking. serve_sockets makes them
    // blocking, or the readers would spin.
    udp.set_nonblocking(true).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let fds: Vec<OwnedFd> = vec![tcp.into(), udp.into()];
    let pairs = pair_sockets(fds).unwrap();
    let h = serve_sockets(offline_client(), pairs, ServeOpts::default()).unwrap();
    assert_eq!(h.local_addrs(), &[addr]);

    let q = query(0x4242, "bf-prov.Blindfold-Prov.invalid");
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.send_to(&q, addr).unwrap();
    let mut buf = [0u8; 1500];
    let n = c.recv(&mut buf).unwrap();
    assert!(n >= 12);
    assert_eq!(&buf[..2], &[0x42, 0x42]);
    assert_eq!(buf[3] & 0x0f, 3, "NXDOMAIN över UDP");

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    s.write_all(&msg).unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).unwrap();
    let mut ans = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut ans).unwrap();
    assert_eq!(ans[3] & 0x0f, 3, "NXDOMAIN över TCP");
    drop(s);

    let t = Instant::now();
    h.stop();
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
fn refuses_udp_and_tcp_on_different_addresses() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let e = serve_sockets(offline_client(), vec![(udp, tcp)], ServeOpts::default()).err().unwrap();
    assert!(e.contains("inte samma adress"), "{e}");
}
