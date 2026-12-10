//! `tranco`: looks up the names of a Tranco list with a DNSSEC check and
//! writes rows for layer 1 and layer 2.
//!
//! Input: the Tranco format `place,domain`, sorted by place. For every place
//! in `from..=to` the domain itself and `www.` plus the domain are looked up
//! (A and AAAA, with the chain walked by `blindfold-l3`). With `names_only`
//! (`--names-only`) only the name itself is looked up: the list made by
//! `extra` holds full host names, not registered domains.
//!
//! Output, one row per name with addresses, in the order the lookups finish:
//! `name,ttl,a1;a2,aaaa1;aaaa2,s|u`. `s`: every RRset on the way was
//! validated from the trust anchor; `u`: proven unsigned. At most two
//! addresses per family are kept: the smallest two after sorting. After a
//! CNAME chain the row carries the asked name with the chain's final
//! addresses. Names without addresses, NXDOMAIN and every failure are counted
//! by cause and never written.
//!
//! Retries: PlainUpstream repeats a UDP query that timed out (see
//! `plaindns`). A name whose lookup still ends in a transport error or an
//! error RCODE (SERVFAIL and the like) is looked up once more as a whole
//! after [`RETRY_PAUSE`]; only if that fails too is it counted and left out.
//!
//! Resuming: `OUT.done` holds `FROM P`: the run's first place and the
//! highest place P such that every place from FROM up to and including P is
//! finished and its rows are on disk (the CSV is fsynced before the marker is
//! replaced). A run with another `--from` is refused. Workers finish out of
//! order, so the marker only moves over a gap-free prefix. A new run starts
//! after P; names already in the CSV (rows of places after P from an
//! interrupted run) are not looked up or written again, and a row cut off by
//! the interruption is removed first.
//!
//! Rate: one shared [`Pacer`] for all workers, one token per query sent
//! (including the DS and DNSKEY queries of the chain and TCP retries).
//!
//! Memory: the list is streamed; the set of names already claimed holds a
//! 64-bit keyed hash per name, not the names.
//!
//! Privacy: nothing here prints a name; the summary holds counts only.

use blindfold_l3::{resolve_validated_cached, DnssecError, KeyCache, Proof, TrustAnchors, Upstream};
use blindfold_proto::normalize;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::hash::BuildHasher;
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Zones the shared key cache holds (top-level domains and the zones of the
/// names being looked up right now).
pub const KEY_CACHE_ZONES: usize = 20_000;
/// The CSV and the marker are synced at least this often.
pub const SYNC_EVERY: Duration = Duration::from_secs(2);
/// Upper bound for `--workers`.
pub const MAX_WORKERS: usize = 256;
/// Bounds for `--rate` (queries per second).
pub const MIN_RATE: f64 = 0.001;
pub const MAX_RATE: f64 = 10_000.0;
/// Pause before a name is looked up again after a transport error or an
/// error RCODE.
pub const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// A token bucket of capacity one shared by all workers: the n-th query
/// after the start goes out no earlier than `n / rate` seconds after the
/// first, whichever thread sends it. Also counts the queries sent.
pub struct Pacer {
    interval: Duration,
    next: Mutex<Option<Instant>>,
    sent: AtomicU64,
}

impl Pacer {
    /// `rate` queries per second, positive and finite.
    pub fn new(rate: f64) -> Pacer {
        assert!(rate.is_finite() && rate > 0.0, "rate must be positive");
        Pacer { interval: Duration::from_secs_f64(1.0 / rate), next: Mutex::new(None), sent: AtomicU64::new(0) }
    }

    /// Waits for the next token. Call once per query, right before sending.
    pub fn take(&self) {
        let slot = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let slot = match *next {
                Some(n) if n > now => n,
                _ => now,
            };
            *next = Some(slot + self.interval);
            slot
        };
        let wait = slot.saturating_duration_since(Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        self.sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Queries sent so far.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }
}

pub struct TrancoConfig {
    pub list: PathBuf,
    pub from: u64,
    pub to: u64,
    /// Queries per second, all workers together.
    pub rate: f64,
    pub workers: usize,
    pub out: PathBuf,
    pub anchors: TrustAnchors,
    /// Look up only the name of each place, not also `www.` plus the name.
    pub names_only: bool,
}

/// Counts of one run. Never names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TrancoSummary {
    /// The marker the run started from.
    pub resumed_after: Option<u64>,
    /// The marker at the end.
    pub done: Option<u64>,
    pub places: u64,
    pub looked_up: u64,
    pub signed: u64,
    pub unsigned: u64,
    pub already_present: u64,
    pub no_addresses: u64,
    pub nxdomain: u64,
    pub bogus: u64,
    pub indeterminate: u64,
    pub upstream_rcode: u64,
    pub transport: u64,
    pub invalid: u64,
    pub bad_list_lines: u64,
    pub queries: u64,
    /// Names looked up a second time after a transport error or error RCODE.
    pub retried: u64,
    /// The marker already covered `--to`: nothing was read or looked up.
    pub already_done: bool,
}

impl TrancoSummary {
    pub fn written(&self) -> u64 {
        self.signed + self.unsigned
    }

    fn add(&mut self, c: &TrancoSummary) {
        self.places += c.places;
        self.looked_up += c.looked_up;
        self.signed += c.signed;
        self.unsigned += c.unsigned;
        self.already_present += c.already_present;
        self.no_addresses += c.no_addresses;
        self.nxdomain += c.nxdomain;
        self.bogus += c.bogus;
        self.indeterminate += c.indeterminate;
        self.upstream_rcode += c.upstream_rcode;
        self.transport += c.transport;
        self.invalid += c.invalid;
        self.retried += c.retried;
    }

    /// The summary for stderr, in Swedish, counts only.
    pub fn report(&self, from: u64, to: u64) -> String {
        if self.already_done {
            return format!(
                "tranco: platser {from} till {to} är redan klara (klart till och med plats {}), inget att göra\n",
                self.done.unwrap_or(0)
            );
        }
        let mut s = format!("tranco: platser {from} till {to}");
        if let Some(p) = self.resumed_after {
            s.push_str(&format!(", fortsätter efter plats {p}"));
        }
        s.push('\n');
        let rows: [(&str, u64); 17] = [
            ("platser", self.places),
            ("uppslag", self.looked_up),
            ("skrivna", self.written()),
            ("signerade", self.signed),
            ("osignerade", self.unsigned),
            ("fanns redan", self.already_present),
            ("utan adresser", self.no_addresses),
            ("NXDOMAIN", self.nxdomain),
            ("underkänt av DNSSEC", self.bogus),
            ("DNSSEC obestämt", self.indeterminate),
            ("felkod från resolvern", self.upstream_rcode),
            ("transportfel", self.transport),
            ("ogiltigt", self.invalid),
            ("felaktiga rader i listan", self.bad_list_lines),
            ("nya försök", self.retried),
            ("frågor skickade", self.queries),
            ("klart till och med plats", self.done.unwrap_or(0)),
        ];
        for (label, n) in rows {
            s.push_str(&format!("  {label}: {n}\n"));
        }
        s
    }
}

/// Sorts and keeps the two smallest.
pub fn keep_two<T: Ord + Copy>(v: &[T]) -> Vec<T> {
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    v.truncate(2);
    v
}

/// A name the CSV can carry: normalizes, and only letters, digits, `-` and
/// `_` in the labels (no comma, semicolon or line break can reach a row).
pub fn checked_name(raw: &str) -> Option<String> {
    let n = normalize(raw).ok()?;
    n.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.')
        .then_some(n)
}

/// The names to look up for one place: the domain and `www.` plus the
/// domain, or with `names_only` the name alone. `None` for a name the CSV
/// cannot carry.
pub fn place_names(domain: &str, names_only: bool) -> Vec<Option<String>> {
    let d = checked_name(domain);
    if names_only {
        return vec![d];
    }
    match d {
        None => vec![None, None],
        Some(d) => {
            let www = checked_name(&format!("www.{d}"));
            vec![Some(d), www]
        }
    }
}

/// The path of the marker: `OUT` with `.done` appended.
pub fn done_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_os_string();
    p.push(".done");
    PathBuf::from(p)
}

/// `FROM P` from the marker; any other content (also the old form with
/// only `P`) is an error.
fn read_done(p: &Path) -> Result<Option<(u64, u64)>, String> {
    let bad = || format!("{} är skadad eller har ett gammalt format (väntade \"FRÅN P\")", p.display());
    match std::fs::read_to_string(p) {
        Ok(t) => {
            let mut it = t.split_whitespace();
            let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) else {
                return Err(bad());
            };
            let (from, done): (u64, u64) = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
            if from == 0 || done < from {
                return Err(bad());
            }
            Ok(Some((from, done)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("kan inte läsa {}: {e}", p.display())),
    }
}

fn write_done(p: &Path, from: u64, done: u64) -> Result<(), String> {
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = p.file_name().and_then(|n| n.to_str()).ok_or("ogiltig sökväg för utfilen")?;
    crate::write_atomic(&dir, name, format!("{from} {done}\n").as_bytes())
        .map_err(|e| format!("kan inte skriva {}: {e}", p.display()))
}

/// Claimed names as keyed 64-bit hashes.
struct Seen {
    hasher: RandomState,
    set: HashSet<u64>,
}

impl Seen {
    fn new() -> Seen {
        Seen { hasher: RandomState::new(), set: HashSet::new() }
    }

    /// True when the name was not claimed before.
    fn claim(&mut self, name: &str) -> bool {
        self.set.insert(self.hasher.hash_one(name))
    }
}

/// Opens (or creates) the CSV under an exclusive lock, cuts a last row
/// without line break and claims the names already in it.
fn open_csv(out: &Path, seen: &mut Seen) -> Result<(File, u64), String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(out)
        .map_err(|e| format!("kan inte öppna {}: {e}", out.display()))?;
    // SAFETY: plain flock(2) on a descriptor we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!("en annan körning skriver redan till {}", out.display()));
    }
    let mut r = BufReader::new(&f);
    let (mut keep, mut present) = (0u64, 0u64);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = r.read_until(b'\n', &mut line).map_err(|e| format!("kan inte läsa {}: {e}", out.display()))?;
        if n == 0 || line.last() != Some(&b'\n') {
            break;
        }
        keep += n as u64;
        let first = line.split(|b| *b == b',').next().unwrap_or(&[]);
        if let Some(name) = std::str::from_utf8(first).ok().and_then(|s| normalize(s.trim()).ok()) {
            if seen.claim(&name) {
                present += 1;
            }
        }
    }
    drop(r);
    let mut f = f;
    if f.metadata().map_err(|e| e.to_string())?.len() != keep {
        f.set_len(keep).map_err(|e| format!("kan inte korta {}: {e}", out.display()))?;
    }
    f.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    Ok((f, present))
}

/// One place to process. `names` are the names still to look up.
struct Job {
    seq: u64,
    place: u64,
    names: Vec<String>,
    counts: TrancoSummary,
}

struct Done {
    seq: u64,
    place: u64,
    rows: Vec<String>,
    counts: TrancoSummary,
}

/// Tracks finished jobs and the place up to which there is no gap.
#[derive(Default)]
struct Progress {
    next_seq: u64,
    waiting: BTreeMap<u64, u64>,
    done: Option<u64>,
}

impl Progress {
    fn finish(&mut self, seq: u64, place: u64) {
        self.waiting.insert(seq, place);
        while let Some(place) = self.waiting.remove(&self.next_seq) {
            self.done = Some(place);
            self.next_seq += 1;
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Looks up one name and returns its row or counts the reason it has none.
fn lookup(up: &mut dyn Upstream, name: &str, anchors: &TrustAnchors, cache: &KeyCache, c: &mut TrancoSummary) -> Option<String> {
    c.looked_up += 1;
    let mut r = resolve_validated_cached(up, name, anchors, now_unix(), cache);
    if matches!(r, Err(DnssecError::Transport(_) | DnssecError::UpstreamRcode { .. })) {
        // Likely passing (a lost packet, a SERVFAIL under load): once more.
        c.retried += 1;
        std::thread::sleep(RETRY_PAUSE);
        r = resolve_validated_cached(up, name, anchors, now_unix(), cache);
    }
    match r {
        Ok(v) if v.nxdomain => c.nxdomain += 1,
        Ok(v) if v.a.is_empty() && v.aaaa.is_empty() => c.no_addresses += 1,
        Ok(v) => {
            let a: Vec<String> = keep_two::<Ipv4Addr>(&v.a).iter().map(|x| x.to_string()).collect();
            let aaaa: Vec<String> = keep_two::<Ipv6Addr>(&v.aaaa).iter().map(|x| x.to_string()).collect();
            let flag = match v.proof {
                Proof::Secure => {
                    c.signed += 1;
                    's'
                }
                Proof::Insecure => {
                    c.unsigned += 1;
                    'u'
                }
            };
            return Some(format!("{name},{},{},{},{flag}\n", v.ttl, a.join(";"), aaaa.join(";")));
        }
        Err(DnssecError::Bogus) => c.bogus += 1,
        Err(DnssecError::Indeterminate) => c.indeterminate += 1,
        Err(DnssecError::UpstreamRcode { .. }) => c.upstream_rcode += 1,
        Err(DnssecError::Transport(_)) => c.transport += 1,
    }
    None
}

/// Reads the list and sends one job per place in `start..=to`. Returns the
/// number of lines that are not `place,domain`.
fn dispatch(
    cfg: &TrancoConfig,
    start: u64,
    mut seen: Seen,
    jobs: std::sync::mpsc::SyncSender<Job>,
) -> Result<u64, String> {
    let f = File::open(&cfg.list).map_err(|e| format!("kan inte öppna listan {}: {e}", cfg.list.display()))?;
    let mut r = BufReader::new(f);
    let (mut seq, mut bad) = (0u64, 0u64);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf).map_err(|e| format!("kan inte läsa listan: {e}"))? == 0 {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            bad += 1;
            continue;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((p, domain)) = line.split_once(',') else {
            bad += 1;
            continue;
        };
        let Ok(place) = p.trim().parse::<u64>() else {
            bad += 1;
            continue;
        };
        if place < start {
            continue;
        }
        // The list is sorted by place.
        if place > cfg.to {
            break;
        }
        let mut counts = TrancoSummary { places: 1, ..Default::default() };
        let mut names = Vec::with_capacity(2);
        for n in place_names(domain.trim(), cfg.names_only) {
            match n {
                None => counts.invalid += 1,
                Some(n) if seen.claim(&n) => names.push(n),
                Some(_) => counts.already_present += 1,
            }
        }
        if jobs.send(Job { seq, place, names, counts }).is_err() {
            break;
        }
        seq += 1;
    }
    Ok(bad)
}

fn work(
    jobs: &Mutex<Receiver<Job>>,
    results: std::sync::mpsc::SyncSender<Done>,
    mut up: Box<dyn Upstream + Send>,
    anchors: &TrustAnchors,
    cache: &KeyCache,
) {
    loop {
        let job = match jobs.lock().unwrap_or_else(|e| e.into_inner()).recv() {
            Ok(j) => j,
            Err(_) => return,
        };
        let mut counts = job.counts;
        let rows = job.names.iter().filter_map(|n| lookup(up.as_mut(), n, anchors, cache, &mut counts)).collect();
        if results.send(Done { seq: job.seq, place: job.place, rows, counts }).is_err() {
            return;
        }
    }
}

/// CSV then marker: the marker never claims rows that are not on disk.
fn sync(w: &mut BufWriter<File>, out: &Path, marker: &Path, from: u64, done: Option<u64>) -> Result<(), String> {
    w.flush().map_err(|e| format!("kan inte skriva {}: {e}", out.display()))?;
    w.get_ref().sync_data().map_err(|e| format!("kan inte synka {}: {e}", out.display()))?;
    if let Some(d) = done {
        write_done(marker, from, d)?;
    }
    Ok(())
}

/// Runs the whole job. `make` gives each worker its upstream; it gets the
/// shared pacer, which the upstream calls once per query it sends.
pub fn run_tranco(
    cfg: &TrancoConfig,
    make: &(dyn Fn(&Arc<Pacer>) -> Box<dyn Upstream + Send> + Sync),
) -> Result<TrancoSummary, String> {
    if cfg.from == 0 || cfg.to < cfg.from {
        return Err("--from måste vara minst 1 och --to minst --from".into());
    }
    if !(cfg.rate.is_finite() && (MIN_RATE..=MAX_RATE).contains(&cfg.rate)) {
        return Err(format!("--rate måste vara mellan {MIN_RATE} och {MAX_RATE} frågor per sekund"));
    }
    if cfg.workers == 0 || cfg.workers > MAX_WORKERS {
        return Err(format!("--workers måste vara mellan 1 och {MAX_WORKERS}"));
    }
    let marker = done_path(&cfg.out);
    let marked = read_done(&marker)?;
    if marked.is_some() && !cfg.out.exists() {
        return Err(format!("{} finns men inte {}", marker.display(), cfg.out.display()));
    }
    if let Some((from, _)) = marked {
        if from != cfg.from {
            return Err(format!(
                "{} hör till en körning från plats {from}, men --from är {}; använd samma --from eller en ny utfil",
                marker.display(),
                cfg.from
            ));
        }
    }
    let prev = marked.map(|(_, p)| p);
    if let Some(p) = prev.filter(|p| *p >= cfg.to) {
        return Ok(TrancoSummary { resumed_after: Some(p), done: Some(p), already_done: true, ..Default::default() });
    }
    let start = prev.map_or(cfg.from, |p| p + 1);
    let mut seen = Seen::new();
    let (file, _present) = open_csv(&cfg.out, &mut seen)?;
    let mut w = BufWriter::new(file);

    let mut sum = TrancoSummary { resumed_after: prev, done: prev, ..Default::default() };
    let pacer = Arc::new(Pacer::new(cfg.rate));
    let cache = KeyCache::new(KEY_CACHE_ZONES);
    let (job_tx, job_rx) = sync_channel::<Job>(cfg.workers * 4);
    // Shared by the workers only: once they are all gone the reader's send
    // fails, so an early stop never leaves the reader blocked.
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (res_tx, res_rx) = sync_channel::<Done>(cfg.workers * 4);

    let mut progress = Progress::default();
    let outcome = std::thread::scope(|s| -> Result<u64, String> {
        let reader = s.spawn(move || dispatch(cfg, start, seen, job_tx));
        for _ in 0..cfg.workers {
            let (tx, up, rx) = (res_tx.clone(), make(&pacer), job_rx.clone());
            let (anchors, cache) = (&cfg.anchors, &cache);
            s.spawn(move || work(&rx, tx, up, anchors, cache));
        }
        drop(res_tx);
        drop(job_rx);

        let mut written_err = None;
        let mut last_sync = Instant::now();
        let mut synced_done = prev;
        loop {
            match res_rx.recv_timeout(SYNC_EVERY) {
                Ok(d) => {
                    for row in &d.rows {
                        if let Err(e) = w.write_all(row.as_bytes()) {
                            written_err = Some(format!("kan inte skriva {}: {e}", cfg.out.display()));
                        }
                    }
                    if written_err.is_some() {
                        break;
                    }
                    sum.add(&d.counts);
                    progress.finish(d.seq, d.place);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if last_sync.elapsed() >= SYNC_EVERY {
                let done = progress.done.or(prev);
                if let Err(e) = sync(&mut w, &cfg.out, &marker, cfg.from, done.filter(|_| done != synced_done)) {
                    written_err = Some(e);
                    break;
                }
                synced_done = done;
                last_sync = Instant::now();
            }
        }
        // Dropping the receiver stops the workers, which stops the reader.
        drop(res_rx);
        let bad = reader.join().map_err(|_| "läsaren av listan kraschade".to_string())?;
        match written_err {
            Some(e) => Err(e),
            None => bad,
        }
    });
    sum.done = progress.done.or(prev);
    let synced = sync(&mut w, &cfg.out, &marker, cfg.from, sum.done);
    sum.queries = pacer.sent();
    sum.bad_list_lines = outcome?;
    synced?;
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_moves_only_over_a_gap_free_prefix() {
        let mut p = Progress::default();
        p.finish(1, 11);
        assert_eq!(p.done, None);
        p.finish(2, 12);
        assert_eq!(p.done, None);
        p.finish(0, 10);
        assert_eq!(p.done, Some(12));
        // Places need not be consecutive, sequence numbers are.
        p.finish(4, 20);
        assert_eq!(p.done, Some(12));
        p.finish(3, 15);
        assert_eq!(p.done, Some(20));
    }

    #[test]
    fn keep_two_sorts_and_truncates() {
        let v = [Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(9, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];
        assert_eq!(keep_two(&v), [Ipv4Addr::new(9, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        assert_eq!(keep_two::<u8>(&[]), Vec::<u8>::new());
        assert_eq!(keep_two(&[3u8, 3, 1]), [1, 3]);
    }

    #[test]
    fn checked_name_refuses_what_a_row_cannot_hold() {
        assert_eq!(checked_name("Example.COM."), Some("example.com".into()));
        assert_eq!(checked_name("_dmarc.example.com"), Some("_dmarc.example.com".into()));
        for bad in ["a,b.com", "a;b.com", "a b.com", "a\nb.com", "a..b", "a\\b.com", "", "ex\u{e4}mple.se"] {
            assert_eq!(checked_name(bad), None, "{bad:?}");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert_eq!(checked_name(&long), None);
    }

    #[test]
    fn place_names_with_and_without_www() {
        assert_eq!(place_names("Example.com", false), [Some("example.com".into()), Some("www.example.com".into())]);
        assert_eq!(place_names("api.example.com", true), [Some("api.example.com".into())]);
        assert_eq!(place_names("a,b.com", false), [None, None]);
        assert_eq!(place_names("a,b.com", true), [None]);
        // 251 bytes: the name fits, `www.` plus it (255) does not.
        let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(59));
        assert_eq!(long.len(), 251);
        assert_eq!(place_names(&long, false), [Some(long.clone()), None]);
    }

    #[test]
    fn pacer_spaces_queries() {
        let p = Pacer::new(200.0);
        let t = Instant::now();
        for _ in 0..21 {
            p.take();
        }
        assert!(t.elapsed() >= Duration::from_millis(99), "{:?}", t.elapsed());
        assert_eq!(p.sent(), 21);
    }
}
