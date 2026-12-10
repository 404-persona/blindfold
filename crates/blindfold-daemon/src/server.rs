//! Listening: UDP and TCP on each address.
//!
//! - UDP: one reader thread per address puts each datagram in the fast
//!   queue. A few fast workers (4 by default) answer what needs no network
//!   at once: the local rules, the cache and layer 1 (`wire::handle_local`).
//!   Only a query that needs the network goes on to the network queue and
//!   its pool of workers (32 by default), so slow lookups in layer 2 or 3
//!   never hold up names that can be answered locally, nor each other. A
//!   full fast queue drops the datagram, as a lost datagram would be; a full
//!   network queue answers SERVFAIL at once, and a query that waited more
//!   than 4 s for a network worker is dropped, since its client has given
//!   up. Both are counted in [`ServerStats`].
//! - TCP: one acceptor per address and one thread per connection, at most 64
//!   connections at once (a connection beyond that is closed at once). A
//!   connection is closed after 10 s without the start of a query, when one
//!   message has not fully arrived 10 s after its first byte, and after 2
//!   minutes in all. The connection's thread answers the same way: locally
//!   first, then the network.
//!
//! A panic while a query is handled answers SERVFAIL and logs a line
//! without anything from the query; the thread goes on.
//!
//! [`Handle::stop`] stops it all: readers and acceptors end, open
//! connections are shut down, queued queries are dropped and the workers
//! finish the query they are on.
//!
//! Statistics: with [`ServeOpts::stats`] every query is counted (see
//! [`crate::wire`]); a full network queue, a query that waited too long and
//! an internal error count as errors. [`Handle::stop`] writes `stats.json`
//! once more when everything else has stopped; while running, the
//! statistics job ([`crate::jobs`]) writes it. A failed write never stops
//! the service: it is logged once, and once more when writing works again.
//!
//! Privacy: errors in listening are logged without anything from a query.

use crate::log;
use crate::wire::{handle_local_with, handle_query_with, servfail, Local, QueryOpts, EDNS_PAYLOAD};
use blindfold_client::stats::Stats;
use blindfold_client::Client;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often a UDP reader looks at the stop flag.
const POLL: Duration = Duration::from_millis(200);
/// Most time [`Handle::stop`] waits for open TCP connections to end.
const STOP_WAIT: Duration = Duration::from_secs(15);
/// The most an answer over UDP may be.
const MAX_UDP: Option<usize> = Some(EDNS_PAYLOAD as usize);

/// How the service runs.
#[derive(Debug, Clone)]
pub struct ServeOpts {
    /// Plain DNS server for layer 3 transport failures. Off (`None`) by default.
    pub fallback: Option<SocketAddr>,
    /// Workers answering UDP queries that need no network.
    pub fast_workers: usize,
    /// Workers answering UDP queries that need the network.
    pub workers: usize,
    /// Most open TCP connections.
    pub max_tcp: usize,
    /// A TCP connection without the start of a query for this long is closed.
    pub tcp_idle: Duration,
    /// Most time for one TCP message, from the first byte of its length.
    pub tcp_message: Duration,
    /// Most time one TCP connection may stay open.
    pub tcp_lifetime: Duration,
    /// Most UDP queries waiting for a fast worker.
    pub queue: usize,
    /// Most UDP queries waiting for a network worker.
    pub net_queue: usize,
    /// A UDP query that waited longer than this for a network worker is
    /// dropped: its client has given up.
    pub net_max_wait: Duration,
    /// Where queries are counted, written to its `stats.json` by
    /// [`Handle::stop`] (and while running by the statistics job). `None`:
    /// not counted.
    pub stats: Option<Arc<Stats>>,
}

impl Default for ServeOpts {
    fn default() -> Self {
        ServeOpts {
            fallback: None,
            fast_workers: 4,
            workers: 32,
            max_tcp: 64,
            tcp_idle: Duration::from_secs(10),
            tcp_message: Duration::from_secs(10),
            tcp_lifetime: Duration::from_secs(120),
            queue: 1024,
            net_queue: 1024,
            net_max_wait: Duration::from_secs(4),
            stats: None,
        }
    }
}

/// A UDP query waiting for a worker.
struct Job {
    msg: Vec<u8>,
    from: SocketAddr,
    sock: Arc<UdpSocket>,
    /// When the datagram arrived.
    received: Instant,
}

/// Counters of queries the service could not take, for the statistics.
/// Carry no query.
#[derive(Debug, Default)]
pub struct ServerStats {
    full: AtomicU64,
    stale: AtomicU64,
}

impl ServerStats {
    /// UDP queries answered SERVFAIL at once because the network queue was full.
    pub fn net_queue_full(&self) -> u64 {
        self.full.load(Ordering::Relaxed)
    }

    /// UDP queries dropped because they waited too long for a network worker.
    pub fn net_queue_stale(&self) -> u64 {
        self.stale.load(Ordering::Relaxed)
    }
}

/// Open TCP connections, so that [`Handle::stop`] can shut them down.
#[derive(Default)]
struct Conns {
    open: Mutex<HashMap<u64, TcpStream>>,
    ended: Condvar,
    next: AtomicU64,
}

/// A connection's place among the open ones, given back on drop (also when
/// its thread panics or never starts).
struct Slot {
    conns: Arc<Conns>,
    key: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.conns.open).remove(&self.key);
        self.conns.ended.notify_all();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs `f`; a panic gives SERVFAIL for `msg`, a log line without
/// anything from the query, and an error in the statistics.
fn guarded(msg: &[u8], max_udp: Option<usize>, qopts: &QueryOpts, f: impl FnOnce() -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| internal_error(msg, max_udp, qopts))
}

fn internal_error(msg: &[u8], max_udp: Option<usize>, qopts: &QueryOpts) -> Option<Vec<u8>> {
    log("ett uppslag fick ett internt fel, svarar SERVFAIL");
    count_error(qopts);
    servfail(msg, max_udp)
}

fn count_error(qopts: &QueryOpts) {
    if let Some(s) = &qopts.stats {
        s.record_error(None);
    }
}

/// Writes the statistics. A failure is logged (without anything from a
/// query) when `failing` was false; a success after failures is logged too.
/// Gives whether the write failed.
pub(crate) fn write_stats(stats: &Stats, failing: bool) -> bool {
    match stats.flush() {
        Ok(()) => {
            if failing {
                log("statistiken skrivs igen");
            }
            false
        }
        Err(e) => {
            if !failing {
                log(&format!("statistiken kunde inte skrivas, försöker igen varje intervall: {e}"));
            }
            true
        }
    }
}

/// A running service.
pub struct Handle {
    addrs: Vec<SocketAddr>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    conns: Arc<Conns>,
    stats: Arc<ServerStats>,
    /// Written once more by [`stop`](Self::stop).
    counts: Option<Arc<Stats>>,
}

impl Handle {
    /// The service's counters.
    pub fn stats(&self) -> Arc<ServerStats> {
        self.stats.clone()
    }

    /// The addresses listened on (with the port chosen for port 0), UDP and
    /// TCP alike.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Stops listening, shuts down open connections, drops queued queries
    /// and waits for every thread. A worker in the middle of a lookup
    /// finishes it first.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the acceptors, which block in accept().
        for a in &self.addrs {
            let _ = TcpStream::connect_timeout(&wake_addr(*a), Duration::from_secs(1));
        }
        self.shutdown_conns();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // A connection an acceptor took just before it saw the flag.
        self.shutdown_conns();
        let end = Instant::now() + STOP_WAIT;
        let mut open = lock(&self.conns.open);
        while !open.is_empty() {
            let Some(left) = end.checked_duration_since(Instant::now()) else { break };
            open = self.conns.ended.wait_timeout(open, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        drop(open);
        if let Some(s) = &self.counts {
            write_stats(s, false);
        }
        log(&format!("stoppad, lyssnar inte längre på {}", list(&self.addrs)));
    }

    fn shutdown_conns(&self) {
        for s in lock(&self.conns.open).values() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

/// The addresses as one line.
pub fn list(addrs: &[SocketAddr]) -> String {
    addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>().join(", ")
}

/// Where to connect to reach a listener on `a`.
fn wake_addr(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), a.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), a.port()),
        _ => a,
    }
}

/// What a TCP connection's thread needs.
#[derive(Clone)]
struct TcpCfg {
    client: Arc<Client>,
    qopts: Arc<QueryOpts>,
    max: usize,
    idle: Duration,
    message: Duration,
    lifetime: Duration,
}

/// Binds UDP and TCP on every address in `listen` (port 0: one free port,
/// the same for both) and starts serving. Nothing is served unless every
/// address could be bound.
pub fn serve(client: Arc<Client>, listen: &[SocketAddr], opts: ServeOpts) -> Result<Handle, String> {
    if listen.is_empty() {
        return Err("ingen adress att lyssna på".into());
    }
    let mut sockets = Vec::new();
    for a in listen {
        let udp = UdpSocket::bind(a).map_err(|e| format!("kunde inte lyssna på {a} (UDP): {e}"))?;
        let local = udp.local_addr().map_err(|e| format!("kunde inte lyssna på {a} (UDP): {e}"))?;
        let tcp = TcpListener::bind(local).map_err(|e| format!("kunde inte lyssna på {local} (TCP): {e}"))?;
        sockets.push((udp, tcp));
    }
    serve_sockets(client, sockets, opts)
}

/// Serves on sockets that are already bound: one UDP socket and one
/// listening TCP socket per address, on the same address. On macOS launchd
/// binds port 53 on loopback for the daemon (`--launchd`), since a process
/// without root may not bind a port below 1024 to a given address there.
/// Both are made blocking, whatever they were handed over as.
pub fn serve_sockets(client: Arc<Client>, sockets: Vec<(UdpSocket, TcpListener)>, opts: ServeOpts) -> Result<Handle, String> {
    if sockets.is_empty() {
        return Err("ingen adress att lyssna på".into());
    }
    let mut bound = Vec::new();
    for (udp, tcp) in sockets {
        let local = udp.local_addr().map_err(|e| format!("UDP-uttaget saknar adress: {e}"))?;
        let tcp_local = tcp.local_addr().map_err(|e| format!("TCP-uttaget för {local} saknar adress: {e}"))?;
        if tcp_local != local {
            return Err(format!("UDP på {local} och TCP på {tcp_local} är inte samma adress"));
        }
        udp.set_nonblocking(false).map_err(|e| format!("kunde inte lyssna på {local} (UDP): {e}"))?;
        tcp.set_nonblocking(false).map_err(|e| format!("kunde inte lyssna på {local} (TCP): {e}"))?;
        udp.set_read_timeout(Some(POLL)).map_err(|e| format!("kunde inte lyssna på {local} (UDP): {e}"))?;
        bound.push((local, Arc::new(udp), tcp));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let conns = Arc::new(Conns::default());
    let stats = Arc::new(ServerStats::default());
    let max_wait = opts.net_max_wait;
    let qopts = Arc::new(QueryOpts { fallback: opts.fallback, stats: opts.stats.clone() });
    let tcp_cfg = TcpCfg {
        client: client.clone(),
        qopts: qopts.clone(),
        max: opts.max_tcp.max(1),
        idle: opts.tcp_idle,
        message: opts.tcp_message,
        lifetime: opts.tcp_lifetime,
    };
    let mut threads = Vec::new();
    let (fast_tx, fast_rx) = mpsc::sync_channel::<Job>(opts.queue.max(1));
    let (net_tx, net_rx) = mpsc::sync_channel::<Job>(opts.net_queue.max(1));
    let (fast_rx, net_rx) = (Arc::new(Mutex::new(fast_rx)), Arc::new(Mutex::new(net_rx)));
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new().name(name.into()).spawn(f).map_err(|e| format!("kunde inte starta en tråd: {e}"))
    };
    let mut handle = Handle {
        addrs: bound.iter().map(|b| b.0).collect(),
        stop: stop.clone(),
        threads: Vec::new(),
        conns: conns.clone(),
        stats: stats.clone(),
        counts: opts.stats.clone(),
    };

    let started = (|| -> Result<(), String> {
        for _ in 0..opts.workers.max(1) {
            let (rx, client, qopts, st, stats) = (net_rx.clone(), client.clone(), qopts.clone(), stop.clone(), stats.clone());
            threads.push(spawn("bf-net", Box::new(move || net_worker(&rx, &client, &qopts, &st, &stats, max_wait)))?);
        }
        for _ in 0..opts.fast_workers.max(1) {
            let (rx, tx, client, qopts, st, stats) =
                (fast_rx.clone(), net_tx.clone(), client.clone(), qopts.clone(), stop.clone(), stats.clone());
            threads.push(spawn("bf-fast", Box::new(move || fast_worker(&rx, &tx, &client, &qopts, &st, &stats)))?);
        }
        for (local, udp, tcp) in bound {
            let (tx, st) = (fast_tx.clone(), stop.clone());
            threads.push(spawn("bf-udp", Box::new(move || udp_reader(local, udp, &tx, &st)))?);
            let (st, cn, cfg) = (stop.clone(), conns.clone(), tcp_cfg.clone());
            threads.push(spawn("bf-tcp", Box::new(move || acceptor(local, tcp, &st, &cn, &cfg)))?);
        }
        Ok(())
    })();
    // The readers hold the only senders of the fast queue and the fast
    // workers those of the network queue: once the readers end, the fast
    // workers do, and then the network workers.
    drop(fast_tx);
    drop(net_tx);
    handle.threads = threads;
    match started {
        Ok(()) => Ok(handle),
        Err(e) => {
            handle.stop();
            Err(e)
        }
    }
}

/// The next job, or `None` when the queue is closed. The lock is held only
/// while waiting.
fn next_job(rx: &Mutex<Receiver<Job>>) -> Option<Job> {
    lock(rx).recv().ok()
}

/// Answers what needs no network; hands the rest to the network queue. A
/// full network queue is SERVFAIL at once, so the client need not wait.
fn fast_worker(
    rx: &Mutex<Receiver<Job>>,
    net: &SyncSender<Job>,
    client: &Client,
    qopts: &QueryOpts,
    stop: &AtomicBool,
    stats: &ServerStats,
) {
    while let Some(job) = next_job(rx) {
        if stop.load(Ordering::SeqCst) {
            continue;
        }
        let step = catch_unwind(AssertUnwindSafe(|| handle_local_with(client, &job.msg, MAX_UDP, qopts)))
            .unwrap_or_else(|_| Local::Done(internal_error(&job.msg, MAX_UDP, qopts)));
        match step {
            Local::Done(Some(resp)) => {
                let _ = job.sock.send_to(&resp, job.from);
            }
            Local::Done(None) => {}
            Local::Network => match net.try_send(job) {
                Ok(()) => {}
                Err(TrySendError::Full(job)) => {
                    stats.full.fetch_add(1, Ordering::Relaxed);
                    count_error(qopts);
                    if let Some(resp) = servfail(&job.msg, MAX_UDP) {
                        let _ = job.sock.send_to(&resp, job.from);
                    }
                }
                // Stopping.
                Err(TrySendError::Disconnected(_)) => {}
            },
        }
    }
}

/// Answers queries that need the network. A query that has waited longer
/// than `max_wait` since it arrived is dropped: its client has given up.
fn net_worker(
    rx: &Mutex<Receiver<Job>>,
    client: &Client,
    qopts: &QueryOpts,
    stop: &AtomicBool,
    stats: &ServerStats,
    max_wait: Duration,
) {
    while let Some(job) = next_job(rx) {
        if stop.load(Ordering::SeqCst) {
            continue;
        }
        if job.received.elapsed() > max_wait {
            stats.stale.fetch_add(1, Ordering::Relaxed);
            count_error(qopts);
            continue;
        }
        let resp = guarded(&job.msg, MAX_UDP, qopts, || handle_query_with(client, &job.msg, MAX_UDP, qopts));
        if let Some(resp) = resp {
            let _ = job.sock.send_to(&resp, job.from);
        }
    }
}

/// Errors of a UDP receive that need neither a line in the journal nor a
/// pause: the read timeout, an interrupted call, and an earlier reply whose
/// client had already closed its port. Linux reports that ICMP error as
/// `ConnectionRefused` (on connected sockets); Windows reports it as
/// WSAECONNRESET (`ConnectionReset`) on the next `recv_from`, and its DNS
/// client gives up and closes its port after about a second, so a slow
/// layer 2 lookup often ends that way.
fn recv_error_is_harmless(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
    )
}

fn udp_reader(local: SocketAddr, sock: Arc<UdpSocket>, tx: &SyncSender<Job>, stop: &AtomicBool) {
    let mut buf = vec![0u8; 65535];
    while !stop.load(Ordering::SeqCst) {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let job = Job { msg: buf[..n].to_vec(), from, sock: sock.clone(), received: Instant::now() };
                match tx.try_send(job) {
                    Ok(()) | Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            Err(e) if recv_error_is_harmless(e.kind()) => {}
            Err(e) => {
                log(&format!("fel i lyssningen på {local} (UDP): {e}"));
                std::thread::sleep(POLL);
            }
        }
    }
}

fn acceptor(local: SocketAddr, listener: TcpListener, stop: &AtomicBool, conns: &Arc<Conns>, cfg: &TcpCfg) {
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let stream = match accepted {
            Ok((s, _)) => s,
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => continue,
            Err(e) => {
                // For example too many open files: wait a little.
                log(&format!("fel i lyssningen på {local} (TCP): {e}"));
                std::thread::sleep(POLL);
                continue;
            }
        };
        let key = conns.next.fetch_add(1, Ordering::SeqCst);
        {
            let mut open = lock(&conns.open);
            if open.len() >= cfg.max {
                // Closed at once (dropped).
                continue;
            }
            let Ok(clone) = stream.try_clone() else { continue };
            open.insert(key, clone);
        }
        let slot = Slot { conns: conns.clone(), key };
        let cfg = cfg.clone();
        // If the thread does not start, the closure and with it the slot are
        // dropped, which gives the place back.
        let _ = std::thread::Builder::new().name("bf-tcp-conn".into()).spawn(move || {
            let _slot = slot;
            connection(stream, &cfg);
        });
    }
}

/// Fills `buf` from `s` before `deadline`. The time left is set again
/// before every read, so a peer that sends one byte at a time gets no more
/// time than one that sends nothing.
fn read_by(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> bool {
    let mut got = 0;
    while got < buf.len() {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return false;
        };
        if s.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        match s.read(&mut buf[got..]) {
            Ok(0) => return false,
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// Queries on one TCP connection, one after another, each framed by its
/// length (RFC 1035 4.2.2). Garbage, a read or write error, `idle` without
/// the start of a query, a message not complete `message` after its first
/// byte, or the end of `lifetime` ends the connection.
fn connection(mut s: TcpStream, cfg: &TcpCfg) {
    let end_of_life = Instant::now() + cfg.lifetime;
    let _ = s.set_nodelay(true);
    loop {
        let mut len = [0u8; 2];
        if !read_by(&mut s, &mut len[..1], (Instant::now() + cfg.idle).min(end_of_life)) {
            break;
        }
        // From the first byte of the length on, the whole message has
        // `message` to arrive.
        let deadline = (Instant::now() + cfg.message).min(end_of_life);
        if !read_by(&mut s, &mut len[1..], deadline) {
            break;
        }
        let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if !read_by(&mut s, &mut msg, deadline) {
            break;
        }
        let resp = guarded(&msg, None, &cfg.qopts, || handle_query_with(&cfg.client, &msg, None, &cfg.qopts));
        let Some(resp) = resp else { break };
        let Ok(n) = u16::try_from(resp.len()) else { break };
        let mut out = Vec::with_capacity(resp.len() + 2);
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&resp);
        let left = (Instant::now() + cfg.message).min(end_of_life).saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_write_timeout(Some(left)).is_err() || s.write_all(&out).is_err() {
            break;
        }
    }
    let _ = s.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ett svar som kom fram för sent till en klient som redan stängt sin
    /// port ger ett fel vid nästa läsning: `ConnectionRefused` på Linux
    /// (anslutna uttag) och `ConnectionReset` (WSAECONNRESET) på Windows.
    /// Båda hoppas över utan rad i loggen och utan paus; andra fel gör det
    /// inte.
    #[test]
    fn late_reply_errors_are_skipped_quietly() {
        for k in [
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
        ] {
            assert!(recv_error_is_harmless(k), "{k:?}");
        }
        for k in [ErrorKind::PermissionDenied, ErrorKind::InvalidInput, ErrorKind::OutOfMemory, ErrorKind::Other] {
            assert!(!recv_error_is_harmless(k), "{k:?}");
        }
    }
}
