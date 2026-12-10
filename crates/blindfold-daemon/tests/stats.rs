//! The daemon's statistics: what each kind of query counts as, the file
//! written every interval (by the statistics job) and on stop. Loopback only, without the test
//! environment: the client has no server and no layer 3, so nothing can
//! leave the computer.

use blindfold_client::stats::{Stats, StatsView};
use blindfold_client::{Client, ClientConfig};
use blindfold_daemon::jobs::{spawn_jobs, JobCfg};
use blindfold_daemon::server::{serve, ServeOpts};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(tag: &str) -> Dir {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-dstats-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

impl Dir {
    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
    fn run(&self) -> PathBuf {
        self.0.join("run")
    }
    fn stats(&self) -> Arc<Stats> {
        Arc::new(Stats::open(&self.state(), &self.run()).unwrap())
    }
}

fn offline_client() -> Arc<Client> {
    Arc::new(
        Client::new(ClientConfig { server: None, state: None, pubkey: None, witness: None, witness2: None, lager3: None, cache_entries: 0, hosts: None })
            .unwrap(),
    )
}

fn query(id: u16, opcode: u8, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[(opcode << 3) | 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m
}

fn ask(addr: SocketAddr, msg: &[u8]) -> u8 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.send_to(msg, addr).unwrap();
    let mut buf = [0u8; 1500];
    let n = s.recv(&mut buf).unwrap();
    assert!(n >= 12);
    buf[3] & 0x0f
}

fn count(v: &StatsView, key: &str) -> u64 {
    v.per_layer[key].lookups
}

#[test]
fn queries_are_counted_per_kind_and_written_on_stop() {
    let d = dir("kinds");
    let stats = d.stats();
    let h = serve(
        offline_client(),
        &["127.0.0.1:0".parse().unwrap()],
        ServeOpts { stats: Some(stats.clone()), ..ServeOpts::default() },
    )
    .unwrap();
    let addr = h.local_addrs()[0];
    // Local: a local name, HTTPS (counted apart), PTR, another opcode, the root name.
    assert_eq!(ask(addr, &query(1, 0, "nas.local", 1)), 3);
    assert_eq!(ask(addr, &query(2, 0, "www.exempel.se", 65)), 0);
    assert_eq!(ask(addr, &query(3, 0, "1.0.0.127.in-addr.arpa", 12)), 3);
    assert_eq!(ask(addr, &query(4, 2, "www.exempel.se", 1)), 4);
    assert_eq!(ask(addr, &query(5, 0, ".", 1)), 5);
    // Errors: no layer that can answer (SERVFAIL), and a broken question (FORMERR).
    assert_eq!(ask(addr, &query(6, 0, "www.exempel.se", 1)), 2);
    let mut broken = query(7, 0, "www.exempel.se", 1);
    broken[5] = 2;
    assert_eq!(ask(addr, &broken), 1);
    // Written once by open, not again before the first interval.
    assert_eq!(StatsView::load(&d.state().join("stats.json")).unwrap().lookups_total(), 0);
    h.stop();

    let v = StatsView::load(&d.state().join("stats.json")).unwrap();
    assert_eq!(count(&v, "lokalt"), 4, "{v:?}");
    assert_eq!(count(&v, "https-lokalt"), 1, "{v:?}");
    assert_eq!(count(&v, "fel"), 2, "{v:?}");
    assert_eq!(v.lookups_total(), 6);
    assert_eq!(v.protected, 4);
    assert_eq!(v.unprotected, 0);
    // localhost and the reverse name; the rest has no name to count, and
    // HTTPS has no unique names.
    assert_eq!(v.per_layer["lokalt"].unique_estimate, 2);
}

#[test]
fn a_full_network_queue_counts_as_an_error() {
    let d = dir("queue");
    let stats = d.stats();
    // No network worker can take anything: one worker, a queue of one, and
    // every lookup without layers fails fast, so fill the queue with many at once.
    let h = serve(
        offline_client(),
        &["127.0.0.1:0".parse().unwrap()],
        ServeOpts { stats: Some(stats.clone()), workers: 1, net_queue: 1, net_max_wait: Duration::ZERO, ..ServeOpts::default() },
    )
    .unwrap();
    let addr = h.local_addrs()[0];
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    for i in 0..50u16 {
        s.send_to(&query(100 + i, 0, &format!("n{i}.exempel.se"), 1), addr).unwrap();
    }
    let mut buf = [0u8; 1500];
    while s.recv(&mut buf).is_ok() {}
    let full = h.stats();
    h.stop();
    let v = stats.snapshot();
    // Every query is counted once: answered (SERVFAIL), refused by a full
    // queue, or dropped after waiting; all of them are errors.
    assert_eq!(count(&v, "fel"), 50, "{v:?}");
    assert!(full.net_queue_full() + full.net_queue_stale() > 0, "the queue was never overrun");
}

fn wait_for(secs: u64, mut ok: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// The daemon binary on a free loopback port, without a server or layer 3
/// (nothing can leave the computer), and its log lines.
struct Daemon {
    child: Child,
    addr: SocketAddr,
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_daemon(state: &Path, run: &Path) -> Daemon {
    std::fs::create_dir_all(state).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_blindfold-daemon"))
        .args(["--listen", "127.0.0.1:0", "--state"])
        .arg(state)
        .arg("--runtime")
        .arg(run)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    let (stderr, lines) = (child.stderr.take().unwrap(), log.clone());
    std::thread::spawn(move || {
        for l in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = l.split("lyssnar på ").nth(1) {
                let a: String = rest.split(' ').next().unwrap().to_string();
                let _ = tx.send(a);
            }
            lines.lock().unwrap().push(l);
        }
    });
    let addr = rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("no start: {:?}", log.lock().unwrap()));
    Daemon { child, addr: addr.parse().unwrap(), log }
}

#[test]
fn an_empty_key_does_not_stop_the_daemon() {
    let d = dir("emptykey");
    std::fs::create_dir_all(d.run()).unwrap();
    std::fs::write(d.run().join("stats.key"), b"").unwrap();
    let daemon = start_daemon(&d.state(), &d.run());
    assert_eq!(ask(daemon.addr, &query(1, 0, "nas.local", 1)), 3);
    assert_eq!(std::fs::read(d.run().join("stats.key")).unwrap().len(), 32);
    let log = daemon.log.lock().unwrap().join("\n");
    assert!(log.contains("nyckel var trasig"), "{log}");
    assert!(!log.contains("nas.local"), "{log}");
}

#[test]
fn statistics_that_cannot_be_written_are_turned_off() {
    let d = dir("readonly");
    std::fs::create_dir_all(d.state()).unwrap();
    std::fs::set_permissions(d.state(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let daemon = start_daemon(&d.state(), &d.run());
    let answered = ask(daemon.addr, &query(1, 0, "nas.local", 1));
    std::fs::set_permissions(d.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(answered, 3);
    let log = daemon.log.lock().unwrap().join("\n");
    assert!(log.contains("statistiken är avstängd"), "{log}");
}

#[test]
fn the_file_is_written_every_interval() {
    let d = dir("interval");
    let stats = d.stats();
    let client = offline_client();
    let h = serve(
        client.clone(),
        &["127.0.0.1:0".parse().unwrap()],
        ServeOpts { stats: Some(stats.clone()), ..ServeOpts::default() },
    )
    .unwrap();
    // The statistics job is the one periodic writer.
    let jobs = spawn_jobs(client, Some(stats), None, JobCfg { flush_every: Duration::from_millis(300), ..JobCfg::default() });
    assert_eq!(ask(h.local_addrs()[0], &query(1, 0, "nas.local", 1)), 3);
    let path = d.state().join("stats.json");
    assert!(
        wait_for(10, || StatsView::load(&path).is_ok_and(|v| count(&v, "lokalt") == 1)),
        "stats.json not written again while running"
    );
    let t = Instant::now();
    jobs.stop();
    assert!(t.elapsed() < Duration::from_secs(1), "a sleeping job did not stop at once");
    h.stop();
}

#[test]
fn the_same_state_and_runtime_directory_turns_statistics_off() {
    let d = dir("same");
    let daemon = start_daemon(&d.state(), &d.state());
    assert_eq!(ask(daemon.addr, &query(1, 0, "nas.local", 1)), 3);
    let log = daemon.log.lock().unwrap().join("\n");
    assert!(log.contains("statistiken är avstängd") && log.contains("samma katalog"), "{log}");
    assert!(!d.state().join("stats.key").exists());
    assert!(!d.state().join("stats.json").exists());
}

#[test]
fn a_runtime_directory_on_lasting_disk_is_warned_about() {
    let d = dir("lasting");
    let daemon = start_daemon(&d.state(), &d.run());
    assert_eq!(ask(daemon.addr, &query(1, 0, "nas.local", 1)), 3);
    let warned = || daemon.log.lock().unwrap().iter().any(|l| l.contains("varning") && l.contains("tmpfs"));
    // The tests' scratch directory is lasting disk: the warning, and the
    // statistics are still on.
    if blindfold_client::stats::is_ram_fs(&d.run()) == Some(false) {
        assert!(warned(), "{:?}", daemon.log.lock().unwrap());
    }
    assert!(d.run().join("stats.key").exists());
}
