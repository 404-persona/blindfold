//! The second channel: a copy of the witness that the Blindfold server does
//! not control (in the first version the public git repository
//! `404-persona/blindfold-vittne`, read through its raw address).
//!
//! A snapshot, a delta or a PIR header is used only when it is listed with
//! the same checksum both in the server's witness and here. What is not
//! listed here (yet) is *waiting*:
//! - layer 1 keeps the last copy that passed, and the sync is tried again
//!   later;
//! - layer 2 does not use the header: the names go on to layer 3 without
//!   any PIR query, so the server sees nothing (the rule against selective
//!   failure).
//!
//! A check that is stopped (the channel cannot be reached, the name of its
//! host cannot be looked up, the certificate does not hold) is the same as a
//! version that is missing. GitHub may cache the raw file for a few minutes,
//! so nothing is refused for good: a missing entry is fetched again at the
//! next check, at most once per [`REFETCH_AFTER`].
//!
//! The witness only grows, so an entry seen here once stays confirmed in
//! memory, and a check whose entries are all known makes no request. A
//! fetched list that lacks an entry seen before is noted (`shrunk`).
//!
//! With a store ([`SecondChannel::set_store`], the daemon's
//! [`CONFIRMED_FILE`] in `--state`) every entry that both witnesses have
//! confirmed is also written to disk, atomically, and read again at the
//! next start. A version already confirmed then needs no request after a
//! restart, so the channel is fetched once per new version and at a start
//! only when nothing is saved, and a restart without the network keeps
//! layer 2 for that version. Only confirmed entries are saved (never the
//! rest of a fetched list). The file only grows: an entry once accepted is
//! never replaced, a version listed later with another checksum is a
//! conflict, and only the oldest versions of a kind beyond
//! [`MAX_SAVED_PER_KIND`] are left out. A file that cannot be read, is not
//! valid or belongs to another address is moved aside
//! (`andra-kanalen-bekraftat.json.undanlagd-*`, nothing is deleted), and the
//! channel starts without saved entries.
//!
//! The host name is never looked up with the system resolver. It is looked
//! up as the daemon looks up its server's name: the client that owns the
//! channel sets its [`HostResolver`], which asks Blindfold's own layers,
//! layer 1 first and then layer 3, keeps the answer for its TTL and
//! resolves it again after a failed connection (see `serverhost`). Without
//! one, only IP literals and `localhost` work. The HTTP agent is the one the
//! server gets (`layer2::http_builder`), with shorter limits. HTTPS checks
//! the certificate against the usual root certificates, so a resolver that
//! lies about the address can only stop the check, never forge it. Plain
//! HTTP only to the local computer, as for the server's witness.
//!
//! Privacy: the fetch carries no name that was looked up, and the status
//! holds versions, times and the address of the channel only.

use crate::layer1::{check_witness_url, parse_witness, MAX_WITNESS_BYTES};
use crate::layer2::{http_builder, read_limited, Http};
use crate::serverhost::HostResolver;
use crate::ClientError;
use blindfold_proto::{witness_contains, WitnessEntry};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The public address of the second channel.
pub const DEFAULT_URL: &str = "https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json";

/// A check with an entry that is not known yet fetches the list again at
/// most this often.
pub const REFETCH_AFTER: Duration = Duration::from_secs(60);

/// Most time one fetch of the list may take (lookup of the host, connection
/// and body).
const FETCH_LIMIT: Duration = Duration::from_secs(10);

/// Most versions kept in the list of what is waiting.
const MAX_WAITING: usize = 32;

/// The status file in the daemon's state directory, read by `blindfold status`.
pub const STATUS_FILE: &str = "andra-kanalen.json";

/// The entries both witnesses have confirmed, next to [`STATUS_FILE`].
pub const CONFIRMED_FILE: &str = "andra-kanalen-bekraftat.json";

/// Most confirmed entries kept on disk per kind (the newest versions).
pub const MAX_SAVED_PER_KIND: usize = 64;

/// The kinds of entry a witness lists.
const KINDS: [&str; 3] = ["snapshot", "delta", "pir-header"];

const MSG_WAITING: &str = "versionen finns inte ännu i den andra kanalen (vittnesrepot)";
const MSG_CONFLICT: &str = "versionen finns i den andra kanalen med en annan kontrollsumma än i serverns vittne";

/// The error text of a version that is waiting for the second channel.
pub(crate) fn waiting_text(conflict: bool) -> &'static str {
    if conflict {
        MSG_CONFLICT
    } else {
        MSG_WAITING
    }
}

/// What a check gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every entry is listed with the same checksum.
    Confirmed,
    /// At least one entry is not listed (or the list could not be read).
    /// `conflict`: one is listed with another checksum.
    Waiting { conflict: bool },
}

/// A version that waits for the second channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingEntry {
    pub kind: String,
    pub version: u64,
    pub since_unix: u64,
    /// Listed there with another checksum.
    pub conflict: bool,
}

/// What `blindfold status` shows of the channel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecondStatus {
    pub url: String,
    /// The last time the list was fetched and read.
    pub last_ok_unix: Option<u64>,
    /// The last attempt to fetch it.
    pub last_try_unix: Option<u64>,
    /// Why the last attempt failed (`None` when it worked).
    pub last_error: Option<String>,
    pub waiting: Vec<WaitingEntry>,
    /// A fetched list lacked an entry that was there before.
    pub shrunk: bool,
}

#[derive(Default)]
struct St {
    known: Vec<WitnessEntry>,
    /// Confirmed by both witnesses (a subset of `known`), saved in the store.
    saved: Vec<WitnessEntry>,
    last_try: Option<Instant>,
    status: SecondStatus,
}

/// The second channel. Shared by the client (layer 2) and the sync
/// (layer 1) with an `Arc`.
pub struct SecondChannel {
    url: String,
    refetch_after: Duration,
    st: Mutex<St>,
    /// Held while the list is fetched: one fetch at a time, and the state
    /// lock is never held during the request.
    fetching: Mutex<()>,
    resolver: RwLock<Option<Arc<HostResolver>>>,
    status_file: Mutex<Option<PathBuf>>,
    /// Where the confirmed entries are saved ([`SecondChannel::set_store`]).
    store_file: Mutex<Option<PathBuf>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl SecondChannel {
    /// Checks the address locally (https, or http to the local computer).
    /// Makes no request.
    pub fn new(url: &str) -> Result<SecondChannel, ClientError> {
        check_witness_url(url).map_err(|_| {
            ClientError::Layer1(
                "den andra kanalens adress måste börja med https:// (http bara till den egna datorn, utan användarnamn)"
                    .into(),
            )
        })?;
        Ok(SecondChannel {
            url: url.to_string(),
            refetch_after: REFETCH_AFTER,
            st: Mutex::new(St { status: SecondStatus { url: url.to_string(), ..SecondStatus::default() }, ..St::default() }),
            fetching: Mutex::new(()),
            resolver: RwLock::new(None),
            status_file: Mutex::new(None),
            store_file: Mutex::new(None),
        })
    }

    /// Fetches again at most once per `d` while something is missing
    /// (default [`REFETCH_AFTER`]; shorter in tests).
    pub fn with_refetch_after(mut self, d: Duration) -> SecondChannel {
        self.refetch_after = d;
        self
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Sets how the channel's host is looked up (the client does it).
    pub fn set_resolver(&self, r: Arc<HostResolver>) {
        *self.resolver.write().unwrap_or_else(|e| e.into_inner()) = Some(r);
    }

    /// Writes the status to `path` now and after every fetch.
    pub fn set_status_file(&self, path: &Path) -> Result<(), String> {
        *lock(&self.status_file) = Some(path.to_path_buf());
        let s = self.status();
        write_status(path, Some(&s), true)
    }

    pub fn status(&self) -> SecondStatus {
        lock(&self.st).status.clone()
    }

    /// Reads the entries confirmed before from `path` (when it exists) and
    /// saves every new confirmation there. Never fails: a file that cannot
    /// be used is moved aside and the channel goes on without saved
    /// entries. Gives the lines for the journal (without any name).
    pub fn set_store(&self, path: &Path) -> Vec<String> {
        let mut notes = Vec::new();
        match read_store(path, &self.url) {
            Ok(None) => {}
            Ok(Some(entries)) => {
                let mut st = lock(&self.st);
                for e in &entries {
                    if !witness_contains(&st.known, &e.kind, e.version, &e.sha256) {
                        st.known.push(e.clone());
                    }
                }
                notes.push(format!(
                    "andra kanalen: {} poster som båda vittnena har bekräftat lästes från {}",
                    entries.len(),
                    path.display()
                ));
                st.saved = entries;
            }
            Err(why) => {
                let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(CONFIRMED_FILE);
                let aside = path.with_file_name(format!("{name}.undanlagd-{nanos}"));
                let what = match std::fs::rename(path, &aside) {
                    Ok(()) => format!("den är flyttad till {}", aside.display()),
                    Err(_) => "den kunde inte flyttas undan och skrivs över vid nästa bekräftelse".to_string(),
                };
                notes.push(format!(
                    "andra kanalen: {} går inte att använda ({why}); {what}. Daemonen startar utan sparade bekräftelser",
                    path.display()
                ));
            }
        }
        *lock(&self.store_file) = Some(path.to_path_buf());
        notes
    }

    /// The entries saved as confirmed by both witnesses.
    pub fn saved(&self) -> Vec<WitnessEntry> {
        lock(&self.st).saved.clone()
    }

    /// The error text of a check that gave [`Verdict::Waiting`], with why
    /// the last fetch failed when it did.
    pub(crate) fn waiting_message(&self, conflict: bool) -> String {
        match &lock(&self.st).status.last_error {
            Some(e) => format!("{} ({e})", waiting_text(conflict)),
            None => waiting_text(conflict).to_string(),
        }
    }

    /// Whether every entry of `needed` is listed with the same checksum.
    /// Fetches the list when something is not known yet and the last
    /// attempt was at least `refetch_after` ago. With `deadline` the fetch
    /// ends by then; a fetch cut off that way does not count as an attempt.
    pub fn confirm(&self, needed: &[WitnessEntry], deadline: Option<Instant>) -> Verdict {
        if let Some(v) = self.known_verdict(needed, false) {
            return v;
        }
        let _one = lock(&self.fetching);
        // Another check may have fetched meanwhile.
        if let Some(v) = self.known_verdict(needed, false) {
            return v;
        }
        let due = lock(&self.st).last_try.is_none_or(|t| t.elapsed() >= self.refetch_after);
        if due {
            let limit = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()).min(FETCH_LIMIT),
                None => FETCH_LIMIT,
            };
            let r = if limit.is_zero() { Err("tiden tog slut".to_string()) } else { self.fetch(limit) };
            let cut = r.is_err() && deadline.is_some_and(|d| Instant::now() >= d);
            let mut st = lock(&self.st);
            let now = now_unix();
            if !cut {
                st.last_try = Some(Instant::now());
            }
            st.status.last_try_unix = Some(now);
            match r {
                Ok(list) => {
                    if st.known.iter().any(|k| !witness_contains(&list, &k.kind, k.version, &k.sha256)) {
                        st.status.shrunk = true;
                    }
                    for e in list {
                        if !witness_contains(&st.known, &e.kind, e.version, &e.sha256) {
                            st.known.push(e);
                        }
                    }
                    st.status.last_ok_unix = Some(now);
                    st.status.last_error = None;
                }
                Err(m) => st.status.last_error = Some(m),
            }
        }
        let v = self.known_verdict(needed, true).unwrap_or(Verdict::Waiting { conflict: false });
        self.save_status();
        v
    }

    /// The verdict from what is known. `None` when something is missing and
    /// `record` is false; with `record` the missing entries go into the
    /// list of what is waiting and the verdict is given.
    fn known_verdict(&self, needed: &[WitnessEntry], record: bool) -> Option<Verdict> {
        let mut st = lock(&self.st);
        // An entry accepted before is never replaced: the same version with
        // another checksum is not confirmed, whatever the list says now.
        let missing: Vec<&WitnessEntry> = needed
            .iter()
            .filter(|e| {
                !witness_contains(&st.known, &e.kind, e.version, &e.sha256) || conflicts(&st.saved, e)
            })
            .collect();
        if missing.is_empty() {
            let mut changed = false;
            let mut to_save = false;
            for e in needed {
                let before = st.status.waiting.len();
                // A confirmed version, and older ones of the same kind, wait no more.
                st.status.waiting.retain(|w| !(w.kind == e.kind && w.version <= e.version));
                changed |= st.status.waiting.len() != before;
                if !witness_contains(&st.saved, &e.kind, e.version, &e.sha256) {
                    st.saved.push(e.clone());
                    to_save = true;
                }
            }
            let saved = to_save.then(|| st.saved.clone());
            drop(st);
            if changed {
                self.save_status();
            }
            if let Some(saved) = saved {
                self.save_confirmed(&saved);
            }
            return Some(Verdict::Confirmed);
        }
        if !record {
            return None;
        }
        let mut conflict = false;
        let now = now_unix();
        for e in missing {
            let c = st.known.iter().any(|k| k.kind == e.kind && k.version == e.version);
            conflict |= c;
            match st.status.waiting.iter_mut().find(|w| w.kind == e.kind && w.version == e.version) {
                Some(w) => w.conflict = c,
                None => {
                    if st.status.waiting.len() >= MAX_WAITING {
                        st.status.waiting.remove(0);
                    }
                    st.status.waiting.push(WaitingEntry { kind: e.kind.clone(), version: e.version, since_unix: now, conflict: c });
                }
            }
        }
        Some(Verdict::Waiting { conflict })
    }

    fn save_status(&self) {
        let path = lock(&self.status_file).clone();
        if let Some(p) = path {
            let s = self.status();
            let _ = write_status(&p, Some(&s), true);
        }
    }

    /// Writes the confirmed entries to the store, when there is one. A
    /// failure only means the next start fetches the list again.
    fn save_confirmed(&self, saved: &[WitnessEntry]) {
        let path = lock(&self.store_file).clone();
        if let Some(p) = path {
            let _ = write_store(&p, &self.url, saved);
        }
    }

    /// Fetches and parses the list.
    fn fetch(&self, limit: Duration) -> Result<Vec<WitnessEntry>, String> {
        // Without a resolver of the client's: one with no layers, so that a
        // name fails at once and never goes to the system.
        let hosts = self.resolver.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(HostResolver::new);
        let agent = http_builder(Some(&hosts))
            .timeout_connect(limit.min(Duration::from_secs(5)))
            .timeout(limit)
            .build();
        let http = Http::from_parts(agent, Some(hosts));
        let resp = http.agent().get(&self.url).call().map_err(|e| {
            // A failed connection: the name is resolved again next time.
            http.note(&self.url, &e);
            e
        });
        let resp = resp.map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("den andra kanalen svarade med HTTP {code}"),
            ureq::Error::Transport(t) if t.kind() == ureq::ErrorKind::Dns => {
                "den andra kanalens värdnamn kunde inte slås upp i lager 1 eller lager 3".to_string()
            }
            ureq::Error::Transport(_) => "den andra kanalen kunde inte nås".to_string(),
        })?;
        let body = read_limited(resp, MAX_WITNESS_BYTES).map_err(|_| "den andra kanalens lista kunde inte läsas".to_string())?;
        parse_witness(&body).map_err(|_| "den andra kanalens lista är inte ett giltigt vittne".to_string())
    }
}

/// Whether `saved` has the same kind and version as `e` with another checksum.
fn conflicts(saved: &[WitnessEntry], e: &WitnessEntry) -> bool {
    saved.iter().any(|s| s.kind == e.kind && s.version == e.version && !s.sha256.eq_ignore_ascii_case(&e.sha256))
}

/// Writes `bytes` to `path` atomically: a temporary file in the same
/// directory, synced, then renamed over `path`.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let e = |_| format!("{} kunde inte skrivas", path.display());
    let dir = path.parent().ok_or_else(|| format!("{} kunde inte skrivas", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(STATUS_FILE);
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp).map_err(e)?;
    f.write_all(bytes).map_err(e)?;
    f.sync_all().map_err(e)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(e)?;
    // The rename itself on disk (best effort; not possible on every system).
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The entries to save: the newest [`MAX_SAVED_PER_KIND`] of each kind,
/// sorted by kind and version.
fn kept(saved: &[WitnessEntry]) -> Vec<WitnessEntry> {
    let mut out = Vec::new();
    for kind in KINDS {
        let mut of: Vec<&WitnessEntry> = saved.iter().filter(|e| e.kind == kind).collect();
        of.sort_by_key(|e| e.version);
        let skip = of.len().saturating_sub(MAX_SAVED_PER_KIND);
        out.extend(of.into_iter().skip(skip).cloned());
    }
    out
}

/// Writes the confirmed entries of the channel at `url` to `path`, atomically.
pub fn write_store(path: &Path, url: &str, saved: &[WitnessEntry]) -> Result<(), String> {
    let v = serde_json::json!({"format": 1, "url": url, "confirmed": kept(saved)});
    write_atomic(path, serde_json::to_string_pretty(&v).unwrap_or_default().as_bytes())
}

/// Reads the store. `Ok(None)`: there is none. `Err`: why it cannot be used.
fn read_store(path: &Path, url: &str) -> Result<Option<Vec<WitnessEntry>>, String> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("den kunde inte läsas".into()),
    };
    let mut b = Vec::new();
    f.take(MAX_WITNESS_BYTES + 1).read_to_end(&mut b).map_err(|_| "den kunde inte läsas".to_string())?;
    if b.len() as u64 > MAX_WITNESS_BYTES {
        return Err("den är för stor".into());
    }
    let v: serde_json::Value = serde_json::from_slice(&b).map_err(|_| "den är inte giltig JSON".to_string())?;
    if v["format"].as_u64() != Some(1) {
        return Err("formatet är okänt".into());
    }
    if v["url"].as_str() != Some(url) {
        return Err("den gäller en annan adress för den andra kanalen".into());
    }
    let entries: Vec<WitnessEntry> =
        serde_json::from_value(v["confirmed"].clone()).map_err(|_| "posterna går inte att läsa".to_string())?;
    let mut ok: Vec<WitnessEntry> = Vec::new();
    for e in entries {
        let hex = e.sha256.len() == 64 && e.sha256.bytes().all(|c| c.is_ascii_hexdigit());
        if !KINDS.contains(&e.kind.as_str()) || !hex {
            return Err("en post är inte giltig".into());
        }
        if conflicts(&ok, &e) {
            return Err("samma version står med två kontrollsummor".into());
        }
        if !witness_contains(&ok, &e.kind, e.version, &e.sha256) {
            ok.push(e);
        }
    }
    Ok(Some(ok))
}

/// Writes the status file atomically. `status` `None`: the channel is off
/// (`witness`: whether a witness is checked at all).
pub fn write_status(path: &Path, status: Option<&SecondStatus>, witness: bool) -> Result<(), String> {
    let v = match status {
        None => serde_json::json!({"format": 1, "on": false, "witness": witness}),
        Some(s) => serde_json::json!({
            "format": 1,
            "on": true,
            "witness": witness,
            "url": s.url,
            "last_ok_unix": s.last_ok_unix,
            "last_try_unix": s.last_try_unix,
            "last_error": s.last_error,
            "shrunk": s.shrunk,
            "waiting": s.waiting.iter().map(|w| serde_json::json!({
                "kind": w.kind, "version": w.version, "since_unix": w.since_unix, "conflict": w.conflict,
            })).collect::<Vec<_>>(),
        }),
    };
    write_atomic(path, serde_json::to_string_pretty(&v).unwrap_or_default().as_bytes())
}

/// The status file as `blindfold status` reads it: `(on, witness, status)`.
pub fn read_status(path: &Path) -> Result<(bool, bool, SecondStatus), String> {
    let bad = || format!("{} kunde inte läsas", path.display());
    let b = std::fs::read(path).map_err(|_| bad())?;
    let v: serde_json::Value = serde_json::from_slice(&b).map_err(|_| bad())?;
    let on = v["on"].as_bool().ok_or_else(bad)?;
    let witness = v["witness"].as_bool().unwrap_or(true);
    let s = SecondStatus {
        url: v["url"].as_str().unwrap_or_default().to_string(),
        last_ok_unix: v["last_ok_unix"].as_u64(),
        last_try_unix: v["last_try_unix"].as_u64(),
        last_error: v["last_error"].as_str().map(str::to_string),
        shrunk: v["shrunk"].as_bool().unwrap_or(false),
        waiting: v["waiting"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|w| {
                        Some(WaitingEntry {
                            kind: w["kind"].as_str()?.to_string(),
                            version: w["version"].as_u64()?,
                            since_unix: w["since_unix"].as_u64().unwrap_or(0),
                            conflict: w["conflict"].as_bool().unwrap_or(false),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };
    Ok((on, witness, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl crate::serverhost::AddrSource for Fake {
        fn layer1(&self, host: &str) -> Option<crate::serverhost::Found> {
            (host == "raw.githubusercontent.com").then(|| crate::serverhost::Found {
                addrs: vec!["127.0.0.2".parse().unwrap()],
                ttl: 300,
                layer: blindfold_core::Layer::Layer1,
                dnssec: blindfold_core::DnssecStatus::BuilderChecked,
            })
        }
        fn layer3(&self, _host: &str) -> Result<crate::serverhost::Found, String> {
            Err("inte här".into())
        }
    }

    #[test]
    fn the_channel_host_goes_only_to_the_clients_layers() {
        // Nothing listens on 127.0.0.2:1; the name is looked up in the fake
        // layer 1, never by the system.
        let hosts = HostResolver::new();
        let fake: Arc<dyn crate::serverhost::AddrSource> = Arc::new(Fake);
        hosts.attach(Arc::downgrade(&fake));
        let ch = SecondChannel::new("https://raw.githubusercontent.com:1/w.json").unwrap();
        ch.set_resolver(hosts.clone());
        let e = WitnessEntry { kind: "snapshot".into(), version: 1, sha256: "ab".repeat(32) };
        assert_eq!(ch.confirm(std::slice::from_ref(&e), None), Verdict::Waiting { conflict: false });
        assert_eq!(ch.status().last_error.as_deref(), Some("den andra kanalen kunde inte nås"));
        let st = hosts.status("raw.githubusercontent.com").unwrap();
        assert_eq!(st.addrs, vec!["127.0.0.2".parse::<std::net::IpAddr>().unwrap()]);
        // Without the client's resolver a name is never looked up.
        let alone = SecondChannel::new("https://raw.githubusercontent.com:1/w.json").unwrap();
        assert_eq!(alone.confirm(&[e], None), Verdict::Waiting { conflict: false });
        assert_eq!(
            alone.status().last_error.as_deref(),
            Some("den andra kanalens värdnamn kunde inte slås upp i lager 1 eller lager 3")
        );
    }

    #[test]
    fn plain_http_only_to_the_local_computer() {
        assert!(SecondChannel::new("http://example.org/w.json").is_err());
        assert!(SecondChannel::new("http://user@127.0.0.1/w.json").is_err());
        assert!(SecondChannel::new("ftp://example.org/w.json").is_err());
        assert!(SecondChannel::new("http://127.0.0.1:1/w.json").is_ok());
        assert!(SecondChannel::new(DEFAULT_URL).is_ok());
    }

    #[test]
    fn unreachable_channel_is_waiting_and_retried_only_after_the_pause() {
        // Port 1 on loopback: nothing listens.
        let ch = SecondChannel::new("http://127.0.0.1:1/w.json").unwrap().with_refetch_after(Duration::from_secs(3600));
        let e = WitnessEntry { kind: "snapshot".into(), version: 3, sha256: "ab".repeat(32) };
        assert_eq!(ch.confirm(std::slice::from_ref(&e), None), Verdict::Waiting { conflict: false });
        let s = ch.status();
        assert!(s.last_ok_unix.is_none() && s.last_error.is_some());
        let tried = s.last_try_unix;
        assert_eq!(s.waiting.len(), 1);
        assert_eq!((s.waiting[0].kind.as_str(), s.waiting[0].version), ("snapshot", 3));
        // Within the pause: no new attempt.
        assert_eq!(ch.confirm(&[e], None), Verdict::Waiting { conflict: false });
        assert_eq!(ch.status().last_try_unix, tried);
    }

    /// Serves `body` (read at each request) at `/w.json` on loopback until
    /// `stop`; counts the requests.
    fn serve(body: Arc<Mutex<String>>) -> (String, Arc<std::sync::atomic::AtomicUsize>, Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/w.json", server.server_addr().to_ip().unwrap());
        let (hits, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (h, st) = (hits.clone(), stop.clone());
        std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(20)) else { continue };
                h.fetch_add(1, Ordering::SeqCst);
                let b = lock(&body).clone();
                let _ = req.respond(tiny_http::Response::from_string(b));
            }
        });
        (url, hits, stop)
    }

    fn entry(kind: &str, version: u64, c: char) -> WitnessEntry {
        WitnessEntry { kind: kind.into(), version, sha256: c.to_string().repeat(64) }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bf-second-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn set_aside_files(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(&format!("{CONFIRMED_FILE}.undanlagd-")))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn confirmed_entries_are_saved_and_need_no_fetch_after_a_restart() {
        use std::sync::atomic::Ordering;
        let d = scratch("store");
        let store = d.join(CONFIRMED_FILE);
        let (h1, h2, other) = (entry("pir-header", 1, 'a'), entry("pir-header", 2, 'b'), entry("snapshot", 9, 'c'));
        // The list has an entry the server's witness never asked about.
        let body = Arc::new(Mutex::new(serde_json::to_string(&vec![h1.clone(), other.clone()]).unwrap()));
        let (url, hits, stop) = serve(body.clone());
        let ch = SecondChannel::new(&url).unwrap();
        assert!(ch.set_store(&store).is_empty());
        assert_eq!(ch.confirm(std::slice::from_ref(&h1), None), Verdict::Confirmed);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Only what both witnesses confirmed is saved.
        assert_eq!(ch.saved(), vec![h1.clone()]);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
        assert_eq!(v["url"], url.as_str());
        assert_eq!(v["confirmed"].as_array().unwrap().len(), 1);
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);

        // A restart without the network: the saved version is confirmed
        // without any request, a new one waits.
        stop.store(true, Ordering::SeqCst);
        let again = SecondChannel::new(&url).unwrap();
        let notes = again.set_store(&store);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("1 poster"), "{notes:?}");
        assert_eq!(again.confirm(std::slice::from_ref(&h1), None), Verdict::Confirmed);
        assert!(again.status().last_try_unix.is_none(), "a request was made");
        assert_eq!(again.confirm(std::slice::from_ref(&h2), None), Verdict::Waiting { conflict: false });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_accepted_entry_never_goes_back_or_changes() {
        use std::sync::atomic::Ordering;
        let d = scratch("never-back");
        let store = d.join(CONFIRMED_FILE);
        let (h1, h2) = (entry("pir-header", 1, 'a'), entry("pir-header", 2, 'b'));
        let body = Arc::new(Mutex::new(serde_json::to_string(&vec![h1.clone(), h2.clone()]).unwrap()));
        let (url, _hits, stop) = serve(body.clone());
        let ch = SecondChannel::new(&url).unwrap().with_refetch_after(Duration::ZERO);
        ch.set_store(&store);
        assert_eq!(ch.confirm(std::slice::from_ref(&h2), None), Verdict::Confirmed);
        // An older version confirmed later is added; nothing is dropped.
        assert_eq!(ch.confirm(std::slice::from_ref(&h1), None), Verdict::Confirmed);
        assert_eq!(ch.saved(), vec![h2.clone(), h1.clone()]);
        // The list is rewritten: version 2 with another checksum. It is a
        // conflict, and the saved entry stays as it was.
        let h2x = entry("pir-header", 2, 'f');
        *lock(&body) = serde_json::to_string(&vec![h1.clone(), h2x.clone()]).unwrap();
        let again = SecondChannel::new(&url).unwrap().with_refetch_after(Duration::ZERO);
        again.set_store(&store);
        assert_eq!(again.confirm(std::slice::from_ref(&h2x), None), Verdict::Waiting { conflict: true });
        assert!(again.status().shrunk);
        let kept: Vec<WitnessEntry> = {
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
            serde_json::from_value(v["confirmed"].clone()).unwrap()
        };
        assert_eq!(kept, vec![h1, h2]);
        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_newest_entries_of_a_kind_are_kept_on_disk() {
        let many: Vec<WitnessEntry> = (1..=MAX_SAVED_PER_KIND as u64 + 5).map(|v| entry("delta", v, 'd')).collect();
        let mut all = many.clone();
        all.push(entry("snapshot", 1, 'e'));
        let k = kept(&all);
        assert_eq!(k.len(), MAX_SAVED_PER_KIND + 1);
        assert_eq!(k.iter().filter(|e| e.kind == "delta").map(|e| e.version).min(), Some(6));
        assert!(k.contains(&entry("snapshot", 1, 'e')));
    }

    #[test]
    fn a_broken_store_is_set_aside_and_the_channel_starts_without_it() {
        let d = scratch("broken");
        let store = d.join(CONFIRMED_FILE);
        let url = "http://127.0.0.1:1/w.json";
        let good = |c: &serde_json::Value| serde_json::json!({"format": 1, "url": url, "confirmed": c}).to_string();
        let cases = [
            "inte json".to_string(),
            serde_json::json!({"format": 2, "url": url, "confirmed": []}).to_string(),
            serde_json::json!({"format": 1, "url": "https://annan.example/w.json", "confirmed": []}).to_string(),
            good(&serde_json::json!([{"kind": "pir-header", "version": 1}])),
            good(&serde_json::json!([{"kind": "annat", "version": 1, "sha256": "a".repeat(64)}])),
            good(&serde_json::json!([{"kind": "pir-header", "version": 1, "sha256": "xyz"}])),
            good(&serde_json::json!([
                {"kind": "pir-header", "version": 1, "sha256": "a".repeat(64)},
                {"kind": "pir-header", "version": 1, "sha256": "b".repeat(64)}
            ])),
        ];
        for (i, text) in cases.iter().enumerate() {
            std::fs::write(&store, text).unwrap();
            let ch = SecondChannel::new(url).unwrap();
            let notes = ch.set_store(&store);
            assert_eq!(notes.len(), 1, "case {i}: {notes:?}");
            assert!(notes[0].contains("går inte att använda") && notes[0].contains("utan sparade bekräftelser"), "{notes:?}");
            assert!(ch.saved().is_empty());
            assert!(!store.exists(), "case {i}: not set aside");
            let aside = set_aside_files(&d);
            assert_eq!(aside.len(), i + 1, "case {i}");
            // Nothing is lost: the file lies there as it was.
            assert_eq!(&std::fs::read_to_string(aside.last().unwrap()).unwrap(), text);
            assert_eq!(ch.confirm(&[entry("pir-header", 1, 'a')], None), Verdict::Waiting { conflict: false });
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_file_round_trip() {
        let d = std::env::temp_dir().join(format!("bf-second-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(STATUS_FILE);
        write_status(&p, None, true).unwrap();
        assert!(!read_status(&p).unwrap().0);
        let s = SecondStatus {
            url: DEFAULT_URL.into(),
            last_ok_unix: Some(5),
            last_try_unix: Some(6),
            last_error: Some("x".into()),
            waiting: vec![WaitingEntry { kind: "pir-header".into(), version: 4, since_unix: 7, conflict: true }],
            shrunk: true,
        };
        write_status(&p, Some(&s), true).unwrap();
        assert_eq!(read_status(&p).unwrap(), (true, true, s));
        let _ = std::fs::remove_dir_all(&d);
    }
}
