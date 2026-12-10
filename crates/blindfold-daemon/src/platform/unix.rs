//! Linux och Mac: SIGTERM och SIGINT, statistiken i runtime-katalogen (eller
//! i minnet), och uttag som någon annan har bundit (launchd på macOS).

use super::{request_stop, wait_for_request};
use blindfold_client::stats::Stats;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

/// SIGTERM and SIGINT.
fn shutdown_signals() -> libc::sigset_t {
    // SAFETY: sigemptyset and sigaddset initialize and fill a local set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        set
    }
}

fn signal_name(sig: i32) -> &'static str {
    if sig == libc::SIGINT {
        "SIGINT"
    } else {
        "SIGTERM"
    }
}

/// Blocks SIGTERM and SIGINT in the calling thread and so in every thread
/// started from it afterwards. Called first in `main`, before any thread
/// exists, so that only the signal thread takes them.
pub fn prepare_stop() -> Result<(), String> {
    let set = shutdown_signals();
    // SAFETY: `set` is an initialized signal set; the old mask is not wanted.
    let r = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if r == 0 {
        Ok(())
    } else {
        Err("signalerna för stopp kunde inte blockeras".into())
    }
}

/// Waits for SIGTERM or SIGINT, taken by `sigwait` in a thread of its own,
/// or for another [`request_stop`]. The thread keeps listening: a second
/// signal ends the process at once with exit code 0.
pub fn wait_for_stop() -> Result<&'static str, String> {
    std::thread::Builder::new()
        .name("bf-signal".into())
        .spawn(move || {
            let set = shutdown_signals();
            loop {
                let mut sig = 0;
                // SAFETY: `set` is initialized and `sig` is a valid out pointer.
                let r = unsafe { libc::sigwait(&set, &mut sig) };
                if r != 0 || (sig != libc::SIGTERM && sig != libc::SIGINT) {
                    continue;
                }
                request_stop(signal_name(sig));
            }
        })
        .map_err(|e| format!("kunde inte starta en tråd: {e}"))?;
    Ok(wait_for_request())
}

/// The statistics with the key and the registers in `runtime` (a tmpfs,
/// `0600`), see [`Stats::open`]. Without a runtime directory (the default on
/// macOS, which has no tmpfs) the key and the registers stay in memory, as
/// on Windows ([`Stats::open_in_memory`]).
pub fn open_stats(state: &Path, runtime: Option<&Path>) -> Result<Stats, String> {
    match runtime {
        Some(r) => Stats::open(state, r),
        None => Stats::open_in_memory(state),
    }
}

/// The socket type (`SO_TYPE`) of `fd`.
fn sock_type(fd: &OwnedFd) -> Result<libc::c_int, String> {
    sockopt(fd, libc::SO_TYPE).map_err(|e| format!("ett överlämnat uttag kunde inte läsas: {e}"))
}

fn sockopt(fd: &OwnedFd, opt: libc::c_int) -> std::io::Result<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open descriptor, `v` and `len` are valid out
    // pointers for an int option.
    let r = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, opt, (&mut v as *mut libc::c_int).cast(), &mut len)
    };
    if r == 0 {
        Ok(v)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Whether the stream socket `fd` listens. macOS has no `SO_ACCEPTCONN` for
/// `getsockopt` (ENOPROTOOPT): there `listen` is called, which keeps a
/// listening socket as it is apart from the backlog and makes a bound one
/// listen. The address is checked against loopback afterwards either way.
fn listening(fd: &OwnedFd) -> Result<bool, String> {
    match sockopt(fd, libc::SO_ACCEPTCONN) {
        Ok(v) => Ok(v != 0),
        Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => {
            // SAFETY: `fd` is an open stream socket descriptor.
            if unsafe { libc::listen(fd.as_raw_fd(), libc::SOMAXCONN) } == 0 {
                Ok(true)
            } else {
                Err(format!("ett överlämnat TCP-uttag kan inte lyssna: {}", std::io::Error::last_os_error()))
            }
        }
        Err(e) => Err(format!("ett överlämnat TCP-uttag kunde inte läsas: {e}")),
    }
}

/// Sockets bound by someone else (launchd on macOS) as pairs of one UDP
/// socket and one listening TCP socket on the same address. Every address
/// must be loopback, have both and appear once: the daemon must never answer
/// another computer, whatever the service's configuration says.
pub fn pair_sockets(fds: Vec<OwnedFd>) -> Result<Vec<(UdpSocket, TcpListener)>, String> {
    let mut udp: Vec<(SocketAddr, UdpSocket)> = Vec::new();
    let mut tcp: Vec<(SocketAddr, TcpListener)> = Vec::new();
    for fd in fds {
        let ty = sock_type(&fd)?;
        if ty == libc::SOCK_DGRAM {
            let s = UdpSocket::from(fd);
            let a = s.local_addr().map_err(|e| format!("ett överlämnat UDP-uttag har ingen IP-adress: {e}"))?;
            udp.push((a, s));
        } else if ty == libc::SOCK_STREAM {
            if !listening(&fd)? {
                return Err("ett överlämnat TCP-uttag lyssnar inte".into());
            }
            let s = TcpListener::from(fd);
            let a = s.local_addr().map_err(|e| format!("ett överlämnat TCP-uttag har ingen IP-adress: {e}"))?;
            tcp.push((a, s));
        } else {
            return Err("ett överlämnat uttag är varken UDP eller TCP".into());
        }
    }
    if udp.is_empty() {
        return Err("inga uttag överlämnades".into());
    }
    let mut pairs = Vec::new();
    for (a, u) in udp {
        if !a.ip().is_loopback() {
            return Err(format!("ett överlämnat uttag är bundet till {a}, som inte är loopback"));
        }
        if pairs.iter().any(|(p, _): &(SocketAddr, _)| *p == a) {
            return Err(format!("{a} överlämnades två gånger (UDP)"));
        }
        let i = tcp.iter().position(|(t, _)| *t == a).ok_or_else(|| format!("{a} har UDP men inte TCP"))?;
        let (_, t) = tcp.swap_remove(i);
        pairs.push((a, (u, t)));
    }
    if let Some((a, _)) = tcp.first() {
        return Err(format!("{a} har TCP men inte UDP, eller TCP två gånger"));
    }
    Ok(pairs.into_iter().map(|(_, p)| p).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    fn fd<T: Into<OwnedFd>>(s: T) -> OwnedFd {
        s.into()
    }

    #[test]
    fn pairs_udp_and_tcp_on_the_same_loopback_address() {
        let u4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let a4 = u4.local_addr().unwrap();
        let t4 = TcpListener::bind(a4).unwrap();
        let u6 = UdpSocket::bind("[::1]:0");
        let mut fds = vec![fd(t4), fd(u4)];
        let mut want = vec![a4];
        if let Ok(u6) = u6 {
            let a6 = u6.local_addr().unwrap();
            if let Ok(t6) = TcpListener::bind(a6) {
                fds.insert(0, fd(u6));
                fds.push(fd(t6));
                want.insert(0, a6);
            }
        }
        let pairs = pair_sockets(fds).unwrap();
        let got: Vec<SocketAddr> = pairs.iter().map(|(u, _)| u.local_addr().unwrap()).collect();
        assert_eq!(got, want);
        for (u, t) in &pairs {
            assert_eq!(u.local_addr().unwrap(), t.local_addr().unwrap());
        }
    }

    #[test]
    fn refuses_a_missing_half_and_other_addresses() {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let e = pair_sockets(vec![fd(u)]).err().unwrap();
        assert!(e.contains("inte TCP"), "{e}");

        let t = TcpListener::bind("127.0.0.1:0").unwrap();
        let e = pair_sockets(vec![fd(t)]).err().unwrap();
        assert!(e.contains("inga uttag"), "{e}");

        let u = UdpSocket::bind("0.0.0.0:0").unwrap();
        let t = TcpListener::bind(u.local_addr().unwrap()).unwrap();
        let e = pair_sockets(vec![fd(u), fd(t)]).err().unwrap();
        assert!(e.contains("inte är loopback"), "{e}");

        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let t = TcpListener::bind(u.local_addr().unwrap()).unwrap();
        let t2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let e = pair_sockets(vec![fd(u), fd(t), fd(t2)]).err().unwrap();
        assert!(e.contains("TCP men inte UDP"), "{e}");
    }

    #[test]
    fn refuses_a_tcp_socket_that_does_not_listen_and_a_unix_socket() {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        // SAFETY: socket(2) returns a new descriptor or -1.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(raw >= 0);
        // SAFETY: `raw` is a new descriptor that nothing else owns.
        let not_listening = unsafe { OwnedFd::from_raw_fd(raw) };
        let e = pair_sockets(vec![fd(u), not_listening]).err().unwrap();
        assert!(e.contains("lyssnar inte"), "{e}");

        let (a, _b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let e = pair_sockets(vec![fd(a)]).err().unwrap();
        assert!(e.contains("ingen IP-adress"), "{e}");
    }
}
