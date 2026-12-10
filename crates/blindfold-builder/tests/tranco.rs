//! `blindfold-builder tranco` against `bf-testdns` on loopback only.
//!
//! Every test starts its own bf-testdns (signed test zones, fresh keys) on a
//! free loopback port and stops it by PID when done. No query goes to any
//! other resolver or name server.
//!
//! Runs only with the `testenv` feature and needs the test tools built
//! first: `cargo build -p blindfold-testenv -p blindfold-cli` (bf-testdns and,
//! for `fifth_column_sets_record_flag`, the `blindfold` client).

use blindfold_builder::plaindns::PlainUpstream;
use blindfold_builder::tranco::{run_tranco, Pacer, TrancoConfig, TrancoSummary};
use blindfold_builder::{build, parse_csv};
use blindfold_l3::{test_zones, TestZones, TransportError, TrustAnchors, Upstream};
use blindfold_proto::{normalize, tag_of, Record, SLOT_BYTES};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::collections::HashSet;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// `$CARGO_TARGET_DIR` (relative to the workspace if relative), else `<workspace>/target`.
fn target_dir() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(d) if !d.is_empty() => {
            let d = PathBuf::from(d);
            if d.is_relative() {
                repo().join(d)
            } else {
                d
            }
        }
        _ => repo().join("target"),
    }
}

fn tool(name: &str) -> PathBuf {
    let p = target_dir().join("debug").join(name);
    assert!(
        p.exists(),
        "{} saknas: bygg testverktygen först (cargo build -p blindfold-testenv -p blindfold-cli)",
        p.display()
    );
    p
}

/// Removes a scratch directory on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("bf-tranco-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }

    fn path(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A port free for both UDP and TCP on 127.0.0.1.
fn free_port() -> u16 {
    loop {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = u.local_addr().unwrap().port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// bf-testdns on a free loopback port, killed by PID on drop.
struct TestDns {
    child: Child,
    addr: SocketAddr,
    anchor: PathBuf,
}

impl TestDns {
    fn start(dir: &Scratch, top: Option<&str>) -> TestDns {
        let port = free_port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let anchor = dir.path("anchor.ds");
        let mut c = Command::new(tool("bf-testdns"));
        c.args(["--listen", &addr.to_string(), "--anchor-out"]).arg(&anchor);
        if let Some(t) = top {
            c.args(["--top", t]);
        }
        let child = c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut t = TestDns { child, addr, anchor };
        let end = Instant::now() + Duration::from_secs(30);
        while !std::fs::read_to_string(&t.anchor).is_ok_and(|s| s.ends_with('\n')) {
            if let Ok(Some(st)) = t.child.try_wait() {
                panic!("bf-testdns avslutades: {st}");
            }
            assert!(Instant::now() < end, "bf-testdns startade inte");
            std::thread::sleep(Duration::from_millis(20));
        }
        t
    }
}

impl Drop for TestDns {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write(p: &Path, text: &str) -> PathBuf {
    std::fs::write(p, text).unwrap();
    p.to_path_buf()
}

fn tranco(dns: &TestDns, list: &Path, from: u64, to: u64, rate: &str, out: &Path) -> Output {
    let o = Command::new(env!("CARGO_BIN_EXE_blindfold-builder"))
        .arg("tranco")
        .arg("--list")
        .arg(list)
        .args(["--from", &from.to_string(), "--to", &to.to_string()])
        .args(["--upstream", &dns.addr.to_string(), "--rate", rate, "--workers", "4", "--out"])
        .arg(out)
        .arg("--trust-anchor")
        .arg(&dns.anchor)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    o
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The value of a `label: N` line of the summary.
fn count(err: &str, label: &str) -> u64 {
    let pre = format!("  {label}: ");
    err.lines()
        .find_map(|l| l.strip_prefix(&pre))
        .unwrap_or_else(|| panic!("ingen rad '{label}' i:\n{err}"))
        .trim()
        .parse()
        .unwrap()
}

fn csv_lines(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(p).unwrap().lines().map(String::from).collect();
    v.sort();
    v
}

fn line_for<'a>(lines: &'a [String], name: &str) -> Option<&'a String> {
    lines.iter().find(|l| l.split(',').next() == Some(name))
}

/// Splits `name,ttl,a,aaaa,flag`.
fn fields(l: &str) -> Vec<String> {
    l.split(',').map(String::from).collect()
}

#[test]
fn resolves_apex_and_www_with_signed_flag() {
    let d = Scratch::new("flag");
    let dns = TestDns::start(&d, None);
    let list = write(
        &d.path("list.csv"),
        "1,secure.blindfold.test\n2,insecure.blindfold.test\n3,alias.secure.blindfold.test\n4,nsec3.blindfold.test\n",
    );
    let out = d.path("out.csv");
    let o = tranco(&dns, &list, 1, 4, "1000", &out);
    let err = stderr(&o);
    let lines = csv_lines(&out);

    let s = fields(line_for(&lines, "www.secure.blindfold.test").expect("www.secure"));
    assert_eq!(s.len(), 5, "{s:?}");
    assert_eq!(s[2], "192.0.2.53");
    assert_eq!(s[3], "2001:db8::53");
    assert_eq!(s[4], "s");
    let ttl: u32 = s[1].parse().unwrap();
    assert!(ttl > 0 && ttl <= 3600, "{ttl}");

    let u = fields(line_for(&lines, "www.insecure.blindfold.test").expect("www.insecure"));
    assert_eq!(&u[2..], ["192.0.2.53", "2001:db8::53", "u"]);

    // A CNAME from the signed zone into the unsigned one: the name asked is
    // written with the addresses at the end of the chain, unsigned.
    let a = fields(line_for(&lines, "alias.secure.blindfold.test").expect("alias"));
    assert_eq!(&a[2..], ["192.0.2.53", "2001:db8::53", "u"]);

    let n = fields(line_for(&lines, "www.nsec3.blindfold.test").expect("www.nsec3"));
    assert_eq!(n[4], "s");

    // The zone apexes have no addresses; www.alias.secure does not exist.
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(count(&err, "skrivna"), 4, "{err}");
    assert_eq!(count(&err, "signerade"), 2, "{err}");
    assert_eq!(count(&err, "osignerade"), 2, "{err}");
    assert_eq!(count(&err, "utan adresser"), 3, "{err}");
    assert_eq!(count(&err, "NXDOMAIN"), 1, "{err}");
    assert_eq!(std::fs::read_to_string(d.path("out.csv.done")).unwrap(), "1 4\n");
    // The builder reads the output as it is.
    let (names, bad) = parse_csv(&std::fs::read_to_string(&out).unwrap());
    assert_eq!((names.len(), bad), (4, 0));
    assert!(std::fs::read(&out).unwrap().ends_with(b"\n"));
    assert!(!std::fs::read(&out).unwrap().contains(&b'\r'));
}

#[test]
fn bogus_and_nxdomain_are_skipped_with_counts() {
    let d = Scratch::new("skip");
    let dns = TestDns::start(&d, None);
    let list = write(
        &d.path("list.csv"),
        "1,secure.blindfold.test\n2,bogus.blindfold.test\n3,nope.secure.blindfold.test\n\
         4,bad\\name.test\n5,a..b.test\n6,inte,ett,namn\nskräp\n7,unknown.example\n",
    );
    let out = d.path("out.csv");
    let o = tranco(&dns, &list, 1, 7, "1000", &out);
    let err = stderr(&o);
    let lines = csv_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("www.secure.blindfold.test,"), "{lines:?}");
    // secure and bogus apexes: signed NODATA.
    assert_eq!(count(&err, "utan adresser"), 2, "{err}");
    // nope and www.nope under the signed zone.
    assert_eq!(count(&err, "NXDOMAIN"), 2, "{err}");
    // www.bogus has a changed A record.
    assert_eq!(count(&err, "underkänt av DNSSEC"), 1, "{err}");
    // Outside the test anchor no chain can be built (and the root is
    // REFUSED by bf-testdns): both names fail without being written.
    assert_eq!(
        count(&err, "DNSSEC obestämt") + count(&err, "felkod från resolvern"),
        2,
        "{err}"
    );
    assert_eq!(count(&err, "transportfel"), 0, "{err}");
    // `bad\name` and `a..b` (both names each), and `inte` with commas.
    assert_eq!(count(&err, "ogiltigt"), 6, "{err}");
    assert_eq!(count(&err, "felaktiga rader i listan"), 1, "{err}");
    assert_eq!(count(&err, "skrivna"), 1, "{err}");
    // Counts only: never a name on stderr.
    for n in ["blindfold.test", "unknown.example", "bad\\", "a..b", "inte,ett"] {
        assert!(!err.contains(n), "stderr innehåller {n}: {err}");
    }
    assert_eq!(std::fs::read_to_string(d.path("out.csv.done")).unwrap(), "1 7\n");
}

#[test]
fn rate_limit_is_respected() {
    let d = Scratch::new("rate");
    let dns = TestDns::start(&d, None);
    // 50 missing names under the signed zone: each gives at least four
    // queries (A and AAAA for the name and for its www name).
    let list: String = (1..=50).map(|i| format!("{i},nope{i}.secure.blindfold.test\n")).collect();
    let list = write(&d.path("list.csv"), &list);
    let out = d.path("out.csv");
    let t = Instant::now();
    let o = tranco(&dns, &list, 1, 50, "100", &out);
    let took = t.elapsed();
    let err = stderr(&o);
    let sent = count(&err, "frågor skickade");
    assert!(sent >= 200, "{sent} frågor: {err}");
    assert!(took >= Duration::from_millis(1900), "{took:?} för {sent} frågor");
    // Never faster than the rate, whatever the number of workers.
    let floor = Duration::from_secs_f64((sent - 1) as f64 / 100.0 * 0.99);
    assert!(took >= floor, "{took:?} < {floor:?} för {sent} frågor");
    assert_eq!(count(&err, "NXDOMAIN"), 100, "{err}");
}

#[test]
fn resume_continues_after_done_marker() {
    let d = Scratch::new("resume");
    let dns = TestDns::start(&d, None);
    let list = write(
        &d.path("list.csv"),
        "1,secure.blindfold.test\n2,insecure.blindfold.test\n3,nsec3.blindfold.test\n4,alias.secure.blindfold.test\n",
    );
    let out = d.path("out.csv");
    let done = d.path("out.csv.done");
    tranco(&dns, &list, 1, 2, "1000", &out);
    assert_eq!(std::fs::read_to_string(&done).unwrap(), "1 2\n");
    let first = csv_lines(&out);
    assert_eq!(first.len(), 2, "{first:?}");

    // An interrupted run: place 3's row was written but the marker still says
    // 2, and the last row was cut off in the middle.
    let mut text = std::fs::read_to_string(&out).unwrap();
    text.push_str("www.nsec3.blindfold.test,300,192.0.2.53,2001:db8::53,s\n");
    text.push_str("www.alias.secure.blindfold.test,300,192.0.2.5");
    std::fs::write(&out, text).unwrap();

    let o = tranco(&dns, &list, 1, 4, "1000", &out);
    let err = stderr(&o);
    assert!(err.contains("fortsätter efter plats 2"), "{err}");
    let lines = csv_lines(&out);
    // No duplicates, the cut row is gone, place 4's row is new.
    let names: Vec<&str> = lines.iter().map(|l| l.split(',').next().unwrap()).collect();
    assert_eq!(
        names,
        [
            "alias.secure.blindfold.test",
            "www.insecure.blindfold.test",
            "www.nsec3.blindfold.test",
            "www.secure.blindfold.test",
        ],
        "{lines:?}"
    );
    assert_eq!(count(&err, "fanns redan"), 1, "{err}");
    assert_eq!(count(&err, "skrivna"), 1, "{err}");
    assert_eq!(std::fs::read_to_string(&done).unwrap(), "1 4\n");

    // Everything done: a third run says so and reads no list at all.
    let o = tranco(&dns, &d.path("no-such-list.csv"), 1, 4, "1000", &out);
    let err = stderr(&o);
    assert!(err.contains("redan klara"), "{err}");
    assert_eq!(csv_lines(&out), lines);

    // A marker from a run with another --from is refused rather than trusted.
    let refused = |from: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold-builder"))
            .arg("tranco")
            .arg("--list")
            .arg(&list)
            .args(["--from", from, "--to", "20", "--upstream", &dns.addr.to_string()])
            .args(["--rate", "1000", "--workers", "1", "--out"])
            .arg(&out)
            .arg("--trust-anchor")
            .arg(&dns.anchor)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
        assert!(stderr(&o).starts_with("fel: "), "{}", stderr(&o));
        stderr(&o)
    };
    assert!(refused("2").contains("från plats 1"));
    assert!(refused("10").contains("från plats 1"));
    // The old form with only P is not accepted.
    std::fs::write(&done, "4\n").unwrap();
    assert!(refused("1").contains("gammalt format"));
}

#[test]
fn rate_out_of_bounds_is_refused() {
    let d = Scratch::new("ratebound");
    let list = write(&d.path("list.csv"), "1,secure.blindfold.test\n");
    for rate in ["0", "0.0009", "10001", "-5", "NaN", "inf"] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold-builder"))
            .arg("tranco")
            .arg("--list")
            .arg(&list)
            .args(["--from", "1", "--to", "1", "--upstream", "127.0.0.1:9", "--rate", rate])
            .args(["--workers", "1", "--out"])
            .arg(d.path("out.csv"))
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{rate}: {}", stderr(&o));
        assert!(stderr(&o).starts_with("fel: "), "{rate}: {}", stderr(&o));
    }
    assert!(!d.path("out.csv").exists(), "nothing written for a refused rate");
}

/// Builds `<state>/g1-1/` from a snapshot directory as a sync would.
fn state_from(pubd: &Path, state: &Path) {
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(pubd.join("manifest.json")).unwrap()).unwrap();
    let g = state.join("g1-1");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::copy(pubd.join(m["snapshot_file"].as_str().unwrap()), g.join("base.bfs")).unwrap();
    std::fs::copy(pubd.join("manifest.json"), g.join("manifest.json")).unwrap();
    std::fs::copy(pubd.join("manifest.sig"), g.join("manifest.sig")).unwrap();
    std::fs::write(state.join("CURRENT"), "g1-1\n").unwrap();
}

#[test]
fn fifth_column_sets_record_flag() {
    let d = Scratch::new("fifth");
    // Under blindfold.example: `blindfold` answers names under .test locally.
    let dns = TestDns::start(&d, Some("blindfold.example"));
    let list = write(&d.path("list.csv"), "1,secure.blindfold.example\n2,insecure.blindfold.example\n");
    let out = d.path("out.csv");
    tranco(&dns, &list, 1, 2, "1000", &out);
    drop(dns);
    // A four column row stays unsigned.
    let mut text = std::fs::read_to_string(&out).unwrap();
    text.push_str("four.example.net,300,198.51.100.4,\n");
    std::fs::write(&out, &text).unwrap();

    let builder = env!("CARGO_BIN_EXE_blindfold-builder");
    let key = d.path("sign.key");
    let o = Command::new(builder).args(["keygen", "--out"]).arg(&key).output().unwrap();
    assert!(o.status.success());
    let pubkey = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let pubd = d.path("pub");
    let o = Command::new(builder)
        .args(["snapshot", "--input"])
        .arg(&out)
        .arg("--key")
        .arg(&key)
        .arg("--out")
        .arg(&pubd)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let state = d.path("state");
    state_from(&pubd, &state);

    // Nothing listens on the server port: a local hit makes no request.
    let dead = format!("http://127.0.0.1:{}", free_port());
    let lookup = |name: &str| {
        let o = Command::new(tool("blindfold"))
            .args(["lookup", name, "--server", &dead, "--state"])
            .arg(&state)
            .args(["--pubkey", &pubkey])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&o.stdout).into_owned();
        assert_eq!(o.status.code(), Some(0), "{s}{}", stderr(&o));
        assert!(s.contains("lager:         1 (lokal kopia)"), "{s}");
        s
    };
    let s = lookup("www.secure.blindfold.example");
    assert!(s.contains("DNSSEC:        kontrollerat av byggaren"), "{s}");
    let s = lookup("www.insecure.blindfold.example");
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");
    let s = lookup("four.example.net");
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");

    // The PIR build reads the same column into the record.
    let (names, bad) = parse_csv(&text);
    assert_eq!(bad, 0);
    let key16 = [7u8; 16];
    let (rows, cols) = (256u64, 4u64);
    let built = build(&names, rows, cols, key16);
    let mut flags = std::collections::BTreeMap::new();
    for c in 0..cols as usize {
        for k in 0..(rows as usize / SLOT_BYTES) {
            let mut slot = [0u8; 64];
            for (i, b) in slot.iter_mut().enumerate() {
                *b = built.db[(k * SLOT_BYTES + i) * cols as usize + c];
            }
            if let Some(r) = Record::decode(&slot) {
                flags.insert(r.tag, r.unsigned);
            }
        }
    }
    let tag = |n: &str| tag_of(&key16, &normalize(n).unwrap());
    assert_eq!(flags.get(&tag("www.secure.blindfold.example")), Some(&false));
    assert_eq!(flags.get(&tag("www.insecure.blindfold.example")), Some(&true));
    assert_eq!(flags.get(&tag("four.example.net")), Some(&true));
}

/// The in-process test zones, with three unsorted A and AAAA records for
/// `many.insecure.blindfold.test` (an unsigned zone, so no signature breaks).
struct Many(Arc<TestZones>);

const MANY: &[u8] = b"\x04many\x08insecure\x09blindfold\x04test\x00";

impl Upstream for Many {
    fn exchange(&mut self, q: &[u8]) -> Result<Vec<u8>, TransportError> {
        let end = 12 + MANY.len();
        if q.len() >= end + 4 && q[12..end].eq_ignore_ascii_case(MANY) {
            let qtype = u16::from_be_bytes([q[end], q[end + 1]]);
            let rdatas: Vec<Vec<u8>> = match qtype {
                1 => vec![vec![192, 0, 2, 9], vec![192, 0, 2, 3], vec![192, 0, 2, 7]],
                28 => [9u8, 3, 7]
                    .iter()
                    .map(|l| {
                        let mut a = vec![0x20, 0x01, 0x0d, 0xb8];
                        a.extend_from_slice(&[0; 11]);
                        a.push(*l);
                        a
                    })
                    .collect(),
                _ => return Ok(self.0.answer(q)),
            };
            let mut r = q[..2].to_vec();
            r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, rdatas.len() as u8, 0, 0, 0, 0]);
            r.extend_from_slice(&q[12..end + 4]);
            for rd in rdatas {
                r.extend_from_slice(&[0xc0, 0x0c]);
                r.extend_from_slice(&qtype.to_be_bytes());
                r.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
                r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                r.extend_from_slice(&rd);
            }
            return Ok(r);
        }
        Ok(self.0.answer(q))
    }
}

#[test]
fn at_most_two_addresses_per_family_kept_sorted() {
    let d = Scratch::new("two");
    let zones = Arc::new(test_zones());
    let anchors = TrustAnchors::from_ds_file(&zones.anchor_ds()).unwrap();
    let list = write(&d.path("list.csv"), "1,many.insecure.blindfold.test\n2,secure.blindfold.test\n");
    let out = d.path("out.csv");
    let cfg = TrancoConfig {
        list,
        from: 1,
        to: 2,
        rate: 10_000.0,
        workers: 2,
        out: out.clone(),
        anchors,
        names_only: false,
    };
    let make = |_: &Arc<Pacer>| -> Box<dyn Upstream + Send> { Box::new(Many(zones.clone())) };
    let s = run_tranco(&cfg, &make).unwrap();
    assert_eq!(s.written(), 2, "{s:?}");
    let lines = csv_lines(&out);
    let m = fields(line_for(&lines, "many.insecure.blindfold.test").expect("many"));
    assert_eq!(&m[2..], ["192.0.2.3;192.0.2.7", "2001:db8::3;2001:db8::7", "u"]);
    let w = fields(line_for(&lines, "www.secure.blindfold.test").expect("www.secure"));
    assert_eq!(&w[2..], ["192.0.2.53", "2001:db8::53", "s"]);
}

/// A TXT query for `big.blindfold.test` (about 2 KB of TXT): over UDP the
/// answer is cut with TC, so PlainUpstream has to repeat it over TCP.
#[test]
fn plain_upstream_retries_over_tcp_on_tc() {
    let d = Scratch::new("tc");
    let dns = TestDns::start(&d, None);
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    q.extend_from_slice(b"\x03big\x09blindfold\x04test\x00\x00\x10\x00\x01");
    // OPT with a 1232 byte payload.
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let pacer = Arc::new(Pacer::new(1000.0));
    let mut up = PlainUpstream::new(dns.addr, pacer.clone());
    let r = up.exchange(&q).unwrap();
    assert_eq!(&r[..2], &[0x12, 0x34], "the caller's ID comes back");
    assert_eq!(r[2] & 0x02, 0, "not truncated");
    assert!(r.len() > 1232, "{}", r.len());
    assert_eq!(pacer.sent(), 2, "UDP and the TCP retry both count");

    // Nothing listens: a clear transport error within the time limit.
    drop(dns);
    let t = Instant::now();
    let mut up = PlainUpstream::new(format!("127.0.0.1:{}", free_port()).parse().unwrap(), pacer);
    assert!(up.exchange(&q).is_err());
    assert!(t.elapsed() < Duration::from_secs(7));
}

/// What the fake resolver does to the first query it sees.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Drops the first datagram of every (QNAME, QTYPE).
    DropFirst,
    /// Answers the first A query of every QNAME with SERVFAIL.
    ServfailFirstA,
}

/// A UDP resolver on loopback in front of bf-testdns that injects `Fault`
/// and forwards everything else. Counts the datagrams it received and the
/// faults it injected.
struct FakeResolver {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
    faults: Arc<AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Lowercased QNAME (wire form) and QTYPE of a query.
fn qkey(q: &[u8]) -> Option<(Vec<u8>, u16, usize)> {
    let mut i = 12;
    while *q.get(i)? != 0 {
        i += 1 + q[i] as usize;
    }
    let qtype = u16::from_be_bytes([*q.get(i + 1)?, *q.get(i + 2)?]);
    Some((q.get(12..i)?.to_ascii_lowercase(), qtype, i + 5))
}

impl FakeResolver {
    fn start(upstream: SocketAddr, fault: Fault) -> FakeResolver {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let addr = sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(AtomicU64::new(0));
        let faults = Arc::new(AtomicU64::new(0));
        let (st, rc, fa) = (stop.clone(), received.clone(), faults.clone());
        let thread = std::thread::spawn(move || {
            let mut seen = HashSet::new();
            let mut buf = vec![0u8; 4096];
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
                rc.fetch_add(1, Ordering::SeqCst);
                let q = buf[..n].to_vec();
                let Some((name, qtype, qend)) = qkey(&q) else { continue };
                match fault {
                    Fault::DropFirst if seen.insert((name.clone(), qtype)) => {
                        fa.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    Fault::ServfailFirstA if qtype == 1 && seen.insert((name.clone(), qtype)) => {
                        fa.fetch_add(1, Ordering::SeqCst);
                        let mut r = q[..qend].to_vec();
                        r[2] |= 0x80;
                        r[3] = (r[3] & 0xf0) | 2;
                        r[6..12].copy_from_slice(&[0; 6]);
                        let _ = sock.send_to(&r, from);
                        continue;
                    }
                    _ => {}
                }
                let up = UdpSocket::bind("127.0.0.1:0").unwrap();
                up.connect(upstream).unwrap();
                up.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut rb = vec![0u8; 4096];
                if up.send(&q).is_ok() {
                    if let Ok(m) = up.recv(&mut rb) {
                        let _ = sock.send_to(&rb[..m], from);
                    }
                }
            }
        });
        FakeResolver { addr, stop, received, faults, thread: Some(thread) }
    }
}

impl Drop for FakeResolver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run_through(fake: &FakeResolver, anchor: &Path, list: PathBuf, out: &Path, to: u64) -> TrancoSummary {
    let anchors = TrustAnchors::from_ds_file(&std::fs::read_to_string(anchor).unwrap()).unwrap();
    let cfg = TrancoConfig { list, from: 1, to, rate: 2000.0, workers: 2, out: out.to_path_buf(), anchors, names_only: false };
    let addr = fake.addr;
    let make = move |p: &Arc<Pacer>| -> Box<dyn Upstream + Send> {
        Box::new(PlainUpstream::new(addr, p.clone()).with_timeout(Duration::from_millis(300)))
    };
    run_tranco(&cfg, &make).unwrap()
}

#[test]
fn lost_first_datagram_is_retried_over_udp() {
    let d = Scratch::new("drop");
    let dns = TestDns::start(&d, None);
    let fake = FakeResolver::start(dns.addr, Fault::DropFirst);
    let list = write(
        &d.path("list.csv"),
        "1,secure.blindfold.test\n2,insecure.blindfold.test\n3,alias.secure.blindfold.test\n4,nsec3.blindfold.test\n",
    );
    let out = d.path("out.csv");
    let s = run_through(&fake, &dns.anchor, list, &out, 4);
    let lines = csv_lines(&out);
    let names: Vec<&str> = lines.iter().map(|l| l.split(',').next().unwrap()).collect();
    assert_eq!(
        names,
        [
            "alias.secure.blindfold.test",
            "www.insecure.blindfold.test",
            "www.nsec3.blindfold.test",
            "www.secure.blindfold.test",
        ],
        "{s:?}"
    );
    assert_eq!((s.signed, s.unsigned, s.no_addresses, s.nxdomain), (2, 2, 3, 1), "{s:?}");
    assert_eq!((s.transport, s.upstream_rcode, s.retried), (0, 0, 0), "{s:?}");
    assert!(fake.faults.load(Ordering::SeqCst) >= 8, "{}", fake.faults.load(Ordering::SeqCst));
    // Every UDP attempt took a token, the dropped ones too.
    assert_eq!(s.queries, fake.received.load(Ordering::SeqCst), "{s:?}");
    assert_eq!(std::fs::read_to_string(d.path("out.csv.done")).unwrap(), "1 4\n");
}

#[test]
fn servfail_is_retried_once_per_name() {
    let d = Scratch::new("servfail");
    let dns = TestDns::start(&d, None);
    let fake = FakeResolver::start(dns.addr, Fault::ServfailFirstA);
    let list = write(&d.path("list.csv"), "1,secure.blindfold.test\n2,insecure.blindfold.test\n");
    let out = d.path("out.csv");
    let t = Instant::now();
    let s = run_through(&fake, &dns.anchor, list, &out, 2);
    let lines = csv_lines(&out);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(line_for(&lines, "www.secure.blindfold.test").unwrap().ends_with(",s"));
    assert!(line_for(&lines, "www.insecure.blindfold.test").unwrap().ends_with(",u"));
    // Each of the four names got one SERVFAIL and one second lookup.
    assert_eq!(fake.faults.load(Ordering::SeqCst), 4);
    assert_eq!(s.retried, 4, "{s:?}");
    assert_eq!((s.upstream_rcode, s.transport, s.no_addresses), (0, 0, 2), "{s:?}");
    assert!(t.elapsed() >= Duration::from_secs(1), "the pause before the second lookup");
}

/// `--names-only`: each place is one full host name; `www.` is not added.
#[test]
fn names_only_looks_up_the_name_alone() {
    let d = Scratch::new("namesonly");
    let dns = TestDns::start(&d, None);
    let list = write(
        &d.path("extra.csv"),
        "1,ns.blindfold.test\n2,alias.secure.blindfold.test\n3,secure.blindfold.test\n4,nx.blindfold.test\n",
    );
    let out = d.path("out.csv");
    let o = Command::new(env!("CARGO_BIN_EXE_blindfold-builder"))
        .arg("tranco")
        .arg("--list")
        .arg(&list)
        .args(["--from", "1", "--to", "4", "--upstream", &dns.addr.to_string(), "--rate", "1000", "--workers", "2"])
        .arg("--out")
        .arg(&out)
        .arg("--trust-anchor")
        .arg(&dns.anchor)
        .arg("--names-only")
        .output()
        .unwrap();
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    let lines = csv_lines(&out);
    let names: Vec<&str> = lines.iter().map(|l| l.split(',').next().unwrap()).collect();
    // secure.blindfold.test has no addresses at the apex, and its www. is
    // not asked for.
    assert_eq!(names, ["alias.secure.blindfold.test", "ns.blindfold.test"], "{err}");
    assert_eq!(count(&err, "uppslag"), 4, "{err}");
    assert_eq!(count(&err, "utan adresser"), 1, "{err}");
    assert_eq!(count(&err, "NXDOMAIN"), 1, "{err}");
    assert!(line_for(&lines, "ns.blindfold.test").unwrap().ends_with(",s"));
}
