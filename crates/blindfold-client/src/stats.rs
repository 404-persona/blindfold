//! Statistics per layer without names.
//!
//! [`Stats`] counts queries per layer and estimates the number of unique
//! names per layer with a HyperLogLog sketch of 2^12 registers. A name is
//! hashed as `sha256(key || name)` (the normalized name, 64 bits used) with
//! a secret random key. No name and no hash of a name is ever kept beyond
//! one call.
//!
//! Two places, kept apart on purpose:
//! - The runtime directory (`/run/blindfold`, a tmpfs emptied when the
//!   computer restarts) holds the key ([`KEY_FILE`]) and the registers
//!   ([`SKETCH_FILE`]), both `0600` ([`Stats::open`], Unix only). With the
//!   key, the registers could be tested against a candidate name, so they
//!   never go to lasting disk (or a backup of it). A restart of the daemon reads them back and the
//!   unique count goes on; a restart of the computer starts a new key and
//!   a new count of unique names (the "session").
//! - The state directory (lasting disk) holds [`STATS_FILE`]: only numbers.
//!   Queries per key, `via_cache`, protected and unprotected, the session's
//!   `unique_estimate` per key and in all, and the start of the totals and
//!   of the session. No register and no key.
//!
//! Windows har inget minnesfilsystem och ingen `0600` (planens beslut 4):
//! där öppnas statistiken med [`Stats::open_in_memory`]. Nyckeln och
//! registren finns då bara i processens minne och skrivs aldrig till någon
//! fil, så räkningen av unika namn börjar om varje gång processen startar.
//! Statuskatalogen med `stats.json` (bara antal) är densamma som på Linux.
//! Samma konstruktor finns på alla system, så läget prövas även på Linux.
//!
//! The keys of `per_layer` are [`KEYS`]:
//! - `lager1`, `lager2`, `lager3`: where the answer came from, also when it
//!   came from the cache (`via_cache` counts those), so the share per layer
//!   holds.
//! - `cache`: answers from the in-memory cache, also counted under their
//!   layer. Only a count.
//! - `lokalt`: answered on the computer without a layer: local names, PTR,
//!   NOTIMP and the like.
//! - `https-lokalt`: the local empty answers to HTTPS and SVCB, the
//!   browser's follow-up queries. Only a count.
//! - `vanlig-dns`: queries sent to the plain DNS fallback.
//! - `fel`: SERVFAIL, FORMERR, a full queue and queries that waited too long.
//!
//! `protected` counts answers that came neither from layer 3 nor from the
//! fallback (layers 1 and 2, also from the cache, and local answers);
//! `unprotected` counts layer 3 answers, queries sent to the fallback and
//! layer 3 errors (the query may have gone out). Other errors are neither,
//! and HTTPS and SVCB are left out of both, as they are of
//! [`StatsView::lookups_total`].
//!
//! Nothing here ever stops the daemon: broken or unreadable runtime files
//! and a broken `stats.json` are replaced (the latter kept aside as
//! `stats.json.trasig-TID`), with a note for the journal
//! ([`Stats::take_notes`]). [`Stats::open`] fails only when the files
//! cannot be written at all; the daemon then runs without statistics.
//!
//! Every file is written atomically: a temporary file in the same
//! directory, fsync, rename, fsync of the directory.
//!
//! The two directories must be apart: [`Stats::open`] refuses the same
//! directory or one inside the other (after resolving links and `..`), and
//! notes when the runtime directory is not on tmpfs or ramfs. Files from
//! the first version, which kept the registers on lasting disk (a
//! `stats.json` of format 1 or with `registers`, a `stats.key` in the state
//! directory, a `stats.json.trasig-*` with `registers`), are removed, each
//! with a note.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use crate::platform;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

/// The keys of [`StatsView::per_layer`], in the order of the internal table.
pub const KEYS: [&str; 8] = ["cache", "lager1", "lager2", "lager3", "lokalt", "https-lokalt", "vanlig-dns", "fel"];
const CACHE: usize = 0;
const LAGER1: usize = 1;
const LAGER2: usize = 2;
const LAGER3: usize = 3;
const LOKALT: usize = 4;
const HTTPS_LOKALT: usize = 5;
const VANLIG: usize = 6;
const FEL: usize = 7;
/// The keys with a sketch of unique names, and so a union.
const SKETCHED: [usize; 6] = [LAGER1, LAGER2, LAGER3, LOKALT, VANLIG, FEL];

/// Bits of the hash that choose the register.
const P: u32 = 12;
/// Registers of a sketch.
pub const REGISTERS: usize = 1 << P;
/// Bits left after the register index; a register is at most `Q + 1`.
const Q: u32 = 64 - P;
const KEY_BYTES: usize = 32;
/// The format of `stats.json`. Format 1 held the registers.
const FORMAT: u64 = 2;
/// The format of the runtime sketch file.
const SKETCH_FORMAT: u64 = 1;
/// Both files are far smaller; anything larger is not ours.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// In the state directory (lasting disk): numbers only.
pub const STATS_FILE: &str = "stats.json";
/// In the runtime directory: the secret key.
pub const KEY_FILE: &str = "stats.key";
/// In the runtime directory: the registers of the sketches.
pub const SKETCH_FILE: &str = "stats-sketch.json";

/// Queries of one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayerCount {
    pub lookups: u64,
    /// Estimated unique names since the session started (0 for `cache` and
    /// `https-lokalt`, which have no sketch).
    pub unique_estimate: u64,
    /// Of `lookups`, how many came from the cache (for `lager1`, `lager2`
    /// and `lager3`; 0 elsewhere, and for `cache` itself equal to `lookups`).
    pub via_cache: u64,
}

/// The statistics at one moment. Carries no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsView {
    /// When the totals started.
    pub since_unix: u64,
    /// When the count of unique names started (the key was made, normally
    /// at the first start after the computer started).
    pub session_since_unix: u64,
    /// When the numbers were taken: the write of the file, or now for
    /// [`Stats::snapshot`].
    pub updated_unix: u64,
    pub per_layer: BTreeMap<String, LayerCount>,
    /// The plain DNS fallback is on in the daemon that counted.
    pub fallback_enabled: bool,
    /// Answers not from layer 3 or the fallback.
    pub protected: u64,
    /// Layer 3 answers and errors, and queries sent to the fallback.
    pub unprotected: u64,
    /// Estimated unique names of the session over every sketched key (a
    /// union, so a name in two layers counts once).
    pub unique_total: u64,
}

impl StatsView {
    /// All queries but `cache` (also counted under their layer) and
    /// `https-lokalt` (the browser's follow-up queries).
    pub fn lookups_total(&self) -> u64 {
        self.per_layer
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "cache" | "https-lokalt"))
            .map(|(_, c)| c.lookups)
            .sum()
    }

    /// Reads a `stats.json` written by [`Stats::flush`]. Local only.
    pub fn load(path: &Path) -> Result<StatsView, String> {
        let bytes = read_limited(path)?;
        parse_view(&bytes).map_err(|e| format!("{} går inte att läsa: {e}", path.display()))
    }
}

/// An I/O error in Swedish (the standard library's text is English).
pub fn io_text(e: &std::io::Error) -> &'static str {
    match e.kind() {
        ErrorKind::NotFound => "finns inte",
        ErrorKind::PermissionDenied => "behörighet saknas",
        ErrorKind::ReadOnlyFilesystem => "filsystemet är skrivskyddat",
        ErrorKind::StorageFull => "disken är full",
        ErrorKind::QuotaExceeded => "diskkvoten är slut",
        ErrorKind::AlreadyExists => "finns redan",
        ErrorKind::IsADirectory => "är en katalog",
        ErrorKind::NotADirectory => "en del av sökvägen är ingen katalog",
        _ => "in- eller utmatningsfel",
    }
}

fn io_err(path: &Path, what: &str, e: &std::io::Error) -> String {
    format!("{} kunde inte {what}: {}", path.display(), io_text(e))
}

#[derive(Clone, Copy, Default)]
struct Count {
    lookups: u64,
    via_cache: u64,
}

#[derive(Clone)]
struct Inner {
    since: u64,
    session_since: u64,
    updated: u64,
    fallback_enabled: bool,
    protected: u64,
    unprotected: u64,
    counts: [Count; KEYS.len()],
    /// One sketch per key in [`SKETCHED`], in that order.
    sketches: Vec<Vec<u8>>,
}

fn sketch_slot(key: usize) -> Option<usize> {
    SKETCHED.iter().position(|&k| k == key)
}

fn empty_sketches() -> Vec<Vec<u8>> {
    vec![vec![0u8; REGISTERS]; SKETCHED.len()]
}

impl Inner {
    fn add(&mut self, key: usize, h: Option<u64>) {
        self.counts[key].lookups += 1;
        if let (Some(h), Some(slot)) = (h, sketch_slot(key)) {
            let idx = (h >> Q) as usize;
            let w = h << P;
            let rho = if w == 0 { Q + 1 } else { (w.leading_zeros() + 1).min(Q + 1) } as u8;
            let r = &mut self.sketches[slot][idx];
            if *r < rho {
                *r = rho;
            }
        }
    }

    fn view(&self, updated: u64) -> StatsView {
        let per_layer = KEYS
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let c = self.counts[i];
                let unique_estimate = sketch_slot(i).map_or(0, |s| estimate(&self.sketches[s]));
                (k.to_string(), LayerCount { lookups: c.lookups, unique_estimate, via_cache: c.via_cache })
            })
            .collect();
        let mut union = vec![0u8; REGISTERS];
        for s in &self.sketches {
            for (u, r) in union.iter_mut().zip(s) {
                *u = (*u).max(*r);
            }
        }
        StatsView {
            since_unix: self.since,
            session_since_unix: self.session_since,
            updated_unix: updated,
            per_layer,
            fallback_enabled: self.fallback_enabled,
            protected: self.protected,
            unprotected: self.unprotected,
            unique_total: estimate(&union),
        }
    }
}

/// `stats.json`: numbers only.
fn view_json(v: &StatsView) -> String {
    let per: serde_json::Map<String, serde_json::Value> = v
        .per_layer
        .iter()
        .map(|(k, c)| {
            let o = serde_json::json!({
                "lookups": c.lookups,
                "via_cache": c.via_cache,
                "unique_estimate": c.unique_estimate,
            });
            (k.clone(), o)
        })
        .collect();
    serde_json::json!({
        "format": FORMAT,
        "since_unix": v.since_unix,
        "session_since_unix": v.session_since_unix,
        "updated_unix": v.updated_unix,
        "fallback_enabled": v.fallback_enabled,
        "protected": v.protected,
        "unprotected": v.unprotected,
        "unique_total": v.unique_total,
        "per_layer": per,
    })
    .to_string()
}

fn num(v: &serde_json::Value, k: &str) -> Result<u64, String> {
    v[k].as_u64().ok_or_else(|| format!("fältet {k} saknas"))
}

fn parse_view(bytes: &[u8]) -> Result<StatsView, String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "inte giltig JSON".to_string())?;
    if num(&v, "format")? != FORMAT {
        return Err("okänt format".into());
    }
    let mut per_layer = BTreeMap::new();
    for k in KEYS {
        let c = &v["per_layer"][k];
        let lc = LayerCount {
            lookups: num(c, "lookups")?,
            unique_estimate: num(c, "unique_estimate")?,
            via_cache: num(c, "via_cache")?,
        };
        per_layer.insert(k.to_string(), lc);
    }
    Ok(StatsView {
        since_unix: num(&v, "since_unix")?,
        session_since_unix: num(&v, "session_since_unix")?,
        updated_unix: num(&v, "updated_unix")?,
        per_layer,
        fallback_enabled: v["fallback_enabled"].as_bool().ok_or("fältet fallback_enabled saknas")?,
        protected: num(&v, "protected")?,
        unprotected: num(&v, "unprotected")?,
        unique_total: num(&v, "unique_total")?,
    })
}

/// The runtime sketch file: the session's start and the registers.
fn sketch_json(session_since: u64, sketches: &[Vec<u8>]) -> String {
    let regs: serde_json::Map<String, serde_json::Value> =
        SKETCHED.iter().zip(sketches).map(|(&k, s)| (KEYS[k].to_string(), B64.encode(s).into())).collect();
    serde_json::json!({ "format": SKETCH_FORMAT, "session_since_unix": session_since, "registers": regs }).to_string()
}

#[cfg(unix)]
fn parse_sketch(bytes: &[u8]) -> Result<(u64, Vec<Vec<u8>>), String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "inte giltig JSON".to_string())?;
    if num(&v, "format")? != SKETCH_FORMAT {
        return Err("okänt format".into());
    }
    let mut sketches = Vec::with_capacity(SKETCHED.len());
    for &k in &SKETCHED {
        let r = v["registers"][KEYS[k]]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .filter(|r| r.len() == REGISTERS && r.iter().all(|&x| u32::from(x) <= Q + 1))
            .ok_or_else(|| format!("skissen för {} är trasig", KEYS[k]))?;
        sketches.push(r);
    }
    Ok((num(&v, "session_since_unix")?, sketches))
}

/// Whether `path` is on tmpfs or ramfs (memory, emptied when the computer
/// restarts). `None` when that cannot be told, and always on Windows.
pub use crate::platform::is_ram_fs;

/// The state and runtime directories, refused when they are the same or
/// one is inside the other. Both exist when this is called.
#[cfg(unix)]
fn check_apart(state: &Path, runtime: &Path) -> Result<(), String> {
    let s = std::fs::canonicalize(state).map_err(|e| io_err(state, "läsas", &e))?;
    let r = std::fs::canonicalize(runtime).map_err(|e| io_err(runtime, "läsas", &e))?;
    if s == r {
        return Err(format!(
            "statuskatalogen och runtime-katalogen är samma katalog ({}), men nyckeln och skissen får inte ligga på bestående disk",
            s.display()
        ));
    }
    if r.starts_with(&s) || s.starts_with(&r) {
        return Err(format!(
            "den ena av statuskatalogen ({}) och runtime-katalogen ({}) ligger inuti den andra",
            s.display(),
            r.display()
        ));
    }
    Ok(())
}

/// Removes what the first version kept on lasting disk, with a note per file.
fn remove_old_files(state: &Path, notes: &mut Vec<String>) {
    let mut remove = |p: &Path, what: &str| match std::fs::remove_file(p) {
        Ok(()) => notes.push(format!("{} togs bort ({what})", p.display())),
        Err(e) => notes.push(format!("{} kunde inte tas bort ({what}): {}", p.display(), io_text(&e))),
    };
    let old_key = state.join(KEY_FILE);
    if old_key.exists() {
        remove(&old_key, "en gammal nyckel för statistiken på bestående disk");
    }
    let stats = state.join(STATS_FILE);
    if let Ok(b) = read_limited(&stats) {
        let format = serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v["format"].as_u64());
        if format == Some(1) || contains(&b, b"registers") {
            remove(&stats, "en gammal statistikfil med register");
        }
    }
    let Ok(entries) = std::fs::read_dir(state) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let p = e.path();
        if name.to_string_lossy().starts_with(&format!("{STATS_FILE}.trasig-"))
            && read_limited(&p).is_ok_and(|b| contains(&b, b"registers"))
        {
            remove(&p, "en undanlagd statistikfil med register");
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let f = File::open(path).map_err(|e| io_err(path, "öppnas", &e))?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf).map_err(|e| io_err(path, "läsas", &e))?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{} är för stor", path.display()));
    }
    Ok(buf)
}

/// Writes `dir/name` atomically: a temporary file (`0600` on Unix, see
/// [`platform::create_new`]), fsync, rename, fsync of the directory (not on
/// Windows, see [`platform::sync_dir`]).
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = dir.join(name);
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let err = |e: std::io::Error| io_err(&path, "skrivas", &e);
    let mut f = platform::create_new(&tmp).map_err(err)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, &path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(e));
    }
    platform::sync_dir(dir).map_err(err)?;
    Ok(())
}

/// The cardinality estimate of a sketch: Ertl's improved estimator ("New
/// cardinality estimation algorithms for HyperLogLog sketches", 2017),
/// near unbiased from a few names to far beyond the register count, without
/// tables of empirical bias. Standard error about 1.04 / sqrt(4096) = 1.6 %.
fn estimate(registers: &[u8]) -> u64 {
    let m = registers.len() as f64;
    let mut c = vec![0u32; (Q + 2) as usize];
    for &r in registers {
        c[usize::from(r)] += 1;
    }
    let mut z = m * tau(1.0 - f64::from(c[(Q + 1) as usize]) / m);
    for k in (1..=Q as usize).rev() {
        z = 0.5 * (z + f64::from(c[k]));
    }
    z += m * sigma(f64::from(c[0]) / m);
    if z.is_infinite() {
        return 0;
    }
    let alpha = 0.5 / std::f64::consts::LN_2;
    (alpha * m * m / z).round() as u64
}

fn sigma(mut x: f64) -> f64 {
    if x == 1.0 {
        return f64::INFINITY;
    }
    let mut y = 1.0;
    let mut z = x;
    loop {
        x *= x;
        let old = z;
        z += x * y;
        y += y;
        if z == old {
            return z;
        }
    }
}

fn tau(mut x: f64) -> f64 {
    if x == 0.0 || x == 1.0 {
        return 0.0;
    }
    let mut y = 1.0;
    let mut z = 1.0 - x;
    loop {
        x = x.sqrt();
        let old = z;
        y *= 0.5;
        z -= (1.0 - x).powi(2) * y;
        if z == old {
            return z / 3.0;
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The statistics of a running daemon. `Send + Sync`: shared by every
/// worker. Recording takes a short lock; nothing is written until
/// [`flush`](Self::flush).
pub struct Stats {
    state: PathBuf,
    /// `None`: the key and the registers are in memory only
    /// ([`Stats::open_in_memory`]).
    runtime: Option<PathBuf>,
    key: [u8; KEY_BYTES],
    inner: Mutex<Inner>,
    /// One write of the files at a time.
    writing: Mutex<()>,
    notes: Mutex<Vec<String>>,
}

/// Redacting: never prints the key.
impl fmt::Debug for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Stats");
        d.field("state", &self.state);
        match &self.runtime {
            Some(r) => d.field("runtime", r),
            None => d.field("runtime", &"ingen, nyckeln finns bara i minnet"),
        };
        d.finish_non_exhaustive()
    }
}

impl Stats {
    /// Opens the statistics: the totals from `state/stats.json` (lasting
    /// disk), the key and the registers from `runtime` (a tmpfs). Both
    /// directories are created if missing, and must be apart (neither the
    /// same nor one inside the other); a runtime directory not on tmpfs or
    /// ramfs gives a note. Old files with registers in `state` are removed. A missing or broken key gives a
    /// new key and new registers; broken registers give new registers; a
    /// broken `stats.json` is renamed `stats.json.trasig-TID` and the totals
    /// start over. Each of those leaves a note ([`take_notes`](Self::take_notes)).
    /// The files are written once at once; when that fails, so does `open`
    /// (the daemon then runs without statistics). The fallback flag always
    /// starts off: it is the running daemon's
    /// ([`set_fallback_enabled`](Self::set_fallback_enabled)).
    ///
    /// Bara på Unix, där nyckeln kan skrivas med `0600`. På Windows används
    /// [`open_in_memory`](Self::open_in_memory).
    #[cfg(unix)]
    pub fn open(state: &Path, runtime: &Path) -> Result<Stats, String> {
        let mut notes = Vec::new();
        for d in [state, runtime] {
            std::fs::create_dir_all(d).map_err(|e| io_err(d, "skapas", &e))?;
        }
        check_apart(state, runtime)?;
        if is_ram_fs(runtime) != Some(true) {
            notes.push(format!(
                "varning: runtime-katalogen {} ligger inte på tmpfs eller ramfs, så statistikens nyckel och skiss kan hamna på bestående disk",
                runtime.display()
            ));
        }
        remove_old_files(state, &mut notes);
        let now = now_unix();
        let (key, new_key) = load_or_create_key(runtime, &mut notes)?;

        let sketch_path = runtime.join(SKETCH_FILE);
        let (session_since, sketches) = if new_key {
            (now, empty_sketches())
        } else {
            match read_limited(&sketch_path).and_then(|b| parse_sketch(&b)) {
                Ok(s) => s,
                Err(_) if !sketch_path.exists() => (now, empty_sketches()),
                Err(_) => {
                    notes.push("statistikens skiss över unika namn var trasig, räkningen av unika namn börjar om".into());
                    (now, empty_sketches())
                }
            }
        };
        Self::open_totals(state, Some(runtime), key, session_since, sketches, notes, now)
    }

    /// Öppnar statistiken med nyckeln och registren bara i minnet (Windows,
    /// planens beslut 4). Ingen runtime-katalog finns: en ny slumpad nyckel
    /// och tomma register varje gång, så räkningen av unika namn (sessionen)
    /// börjar om när processen startar. `state` behandlas som i
    /// [`open`](Self::open): katalogen skapas, gamla filer med register eller
    /// nyckel tas bort, antalen läses från `stats.json` och en trasig fil
    /// läggs undan. [`flush`](Self::flush) skriver bara `stats.json`. Fel
    /// bara när `stats.json` inte går att skriva.
    pub fn open_in_memory(state: &Path) -> Result<Stats, String> {
        let mut notes = Vec::new();
        std::fs::create_dir_all(state).map_err(|e| io_err(state, "skapas", &e))?;
        remove_old_files(state, &mut notes);
        let now = now_unix();
        let key = random_key()?;
        Self::open_totals(state, None, key, now, empty_sketches(), notes, now)
    }

    /// The common end of [`open`](Self::open) and
    /// [`open_in_memory`](Self::open_in_memory): the totals from
    /// `state/stats.json`, then the first write.
    fn open_totals(
        state: &Path,
        runtime: Option<&Path>,
        key: [u8; KEY_BYTES],
        session_since: u64,
        sketches: Vec<Vec<u8>>,
        mut notes: Vec<String>,
        now: u64,
    ) -> Result<Stats, String> {
        let stats_path = state.join(STATS_FILE);
        let totals = if stats_path.exists() {
            match read_limited(&stats_path).and_then(|b| parse_view(&b)) {
                Ok(v) => Some(v),
                Err(_) => {
                    let aside = state.join(format!("{STATS_FILE}.trasig-{now}"));
                    let kept = std::fs::rename(&stats_path, &aside).is_ok();
                    notes.push(if kept {
                        format!("{} var trasig och sparades som {}, räkningen börjar om", stats_path.display(), aside.display())
                    } else {
                        format!("{} var trasig, räkningen börjar om", stats_path.display())
                    });
                    None
                }
            }
        } else {
            None
        };
        let mut counts = [Count::default(); KEYS.len()];
        let (mut since, mut protected, mut unprotected) = (now, 0, 0);
        if let Some(v) = totals {
            for (i, k) in KEYS.iter().enumerate() {
                let c = &v.per_layer[*k];
                counts[i] = Count { lookups: c.lookups, via_cache: c.via_cache };
            }
            (since, protected, unprotected) = (v.since_unix, v.protected, v.unprotected);
        }
        let inner = Inner {
            since,
            session_since,
            updated: now,
            fallback_enabled: false,
            protected,
            unprotected,
            counts,
            sketches,
        };
        let stats = Stats {
            state: state.to_path_buf(),
            runtime: runtime.map(Path::to_path_buf),
            key,
            inner: Mutex::new(inner),
            writing: Mutex::new(()),
            notes: Mutex::new(notes),
        };
        stats.flush()?;
        Ok(stats)
    }

    /// Notes for the journal from [`open`](Self::open) (broken files that
    /// were replaced). Never contain a name.
    pub fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.notes))
    }

    /// Whether the plain DNS fallback is on, for the status command.
    pub fn set_fallback_enabled(&self, on: bool) {
        lock(&self.inner).fallback_enabled = on;
    }

    /// The 64 bits of `sha256(key || name)` for the normalized name.
    fn hash(&self, name: &str) -> u64 {
        let norm = blindfold_proto::normalize(name)
            .unwrap_or_else(|_| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase());
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(norm.as_bytes());
        let d = h.finalize();
        u64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
    }

    /// One answer from the client. A cache hit counts under `cache` and
    /// under the layer it came from; an answer without a layer under
    /// `lokalt`. HTTPS and SVCB go to [`record_https_local`](Self::record_https_local).
    pub fn record(&self, name: &str, ans: &crate::Answer) {
        let h = Some(self.hash(name));
        let mut i = lock(&self.inner);
        if ans.rcode == crate::Rcode::ServFail {
            i.add(FEL, h);
            return;
        }
        let origin = match ans.layer {
            None => LOKALT,
            Some(crate::Layer::Layer1) => LAGER1,
            Some(crate::Layer::Layer2) => LAGER2,
            Some(crate::Layer::Layer3) => LAGER3,
        };
        i.add(origin, h);
        if ans.from_cache && origin != LOKALT {
            i.counts[origin].via_cache += 1;
            i.add(CACHE, None);
            i.counts[CACHE].via_cache += 1;
        }
        if ans.protected {
            i.protected += 1;
        } else {
            i.unprotected += 1;
        }
    }

    /// The local empty answer to an HTTPS or SVCB query. Only counted: no
    /// unique name, neither protected nor unprotected.
    pub fn record_https_local(&self) {
        lock(&self.inner).add(HTTPS_LOKALT, None);
    }

    /// A query answered on the computer without the client (NOTIMP for
    /// another opcode, REFUSED for the root name). `None` when the query
    /// has no usable name.
    pub fn record_local(&self, name: Option<&str>) {
        let h = name.map(|n| self.hash(n));
        let mut i = lock(&self.inner);
        i.add(LOKALT, h);
        i.protected += 1;
    }

    /// A query sent to the plain DNS fallback, answered or not.
    pub fn record_fallback(&self, name: &str) {
        let h = Some(self.hash(name));
        let mut i = lock(&self.inner);
        i.add(VANLIG, h);
        i.unprotected += 1;
    }

    /// SERVFAIL, FORMERR, a full queue or a query that waited too long.
    /// `None` when the name is not at hand.
    pub fn record_error(&self, name: Option<&str>) {
        let h = name.map(|n| self.hash(n));
        lock(&self.inner).add(FEL, h);
    }

    /// A layer 3 failure: an error, and unprotected, since the query may
    /// have gone out.
    pub fn record_unprotected_error(&self, name: &str) {
        let h = Some(self.hash(name));
        let mut i = lock(&self.inner);
        i.add(FEL, h);
        i.unprotected += 1;
    }

    /// The statistics now.
    pub fn snapshot(&self) -> StatsView {
        lock(&self.inner).view(now_unix())
    }

    /// Writes the registers to the runtime directory (not when they are in
    /// memory only) and the numbers to `stats.json`, each atomically and on
    /// Unix with `0600`. On Windows `stats.json` gets the state directory's
    /// inherited rights; it holds numbers only.
    pub fn flush(&self) -> Result<(), String> {
        let _w = lock(&self.writing);
        let (view, sketch) = {
            let mut i = lock(&self.inner);
            i.updated = now_unix();
            (i.view(i.updated), self.runtime.as_ref().map(|r| (r, sketch_json(i.session_since, &i.sketches))))
        };
        if let Some((runtime, sketch)) = sketch {
            write_atomic(runtime, SKETCH_FILE, sketch.as_bytes())?;
        }
        write_atomic(&self.state, STATS_FILE, view_json(&view).as_bytes())
    }
}

/// The key in `runtime`, and whether it was made now. A missing key is
/// made; a broken or unreadable one is replaced with a note.
#[cfg(unix)]
fn load_or_create_key(runtime: &Path, notes: &mut Vec<String>) -> Result<([u8; KEY_BYTES], bool), String> {
    let path = runtime.join(KEY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() == KEY_BYTES => {
            platform::ensure_private(&path).map_err(|e| io_err(&path, "göras privat", &e))?;
            Ok((bytes.try_into().expect("checked length"), false))
        }
        Ok(_) => {
            notes.push("statistikens nyckel var trasig, en ny nyckel skapas och räkningen av unika namn börjar om".into());
            Ok((create_key(runtime)?, true))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok((create_key(runtime)?, true)),
        Err(e) => {
            notes.push(format!(
                "statistikens nyckel kunde inte läsas ({}), en ny nyckel skapas och räkningen av unika namn börjar om",
                io_text(&e)
            ));
            let _ = std::fs::remove_file(&path);
            Ok((create_key(runtime)?, true))
        }
    }
}

fn random_key() -> Result<[u8; KEY_BYTES], String> {
    let mut key = [0u8; KEY_BYTES];
    getrandom::getrandom(&mut key).map_err(|_| "ingen slumpkälla för statistikens nyckel".to_string())?;
    Ok(key)
}

#[cfg(unix)]
fn create_key(runtime: &Path) -> Result<[u8; KEY_BYTES], String> {
    let key = random_key()?;
    write_atomic(runtime, KEY_FILE, &key)?;
    Ok(key)
}

#[allow(dead_code)]
fn assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<Stats>();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sketch(n: u64) -> Vec<u8> {
        let mut i = Inner {
            since: 0,
            session_since: 0,
            updated: 0,
            fallback_enabled: false,
            protected: 0,
            unprotected: 0,
            counts: [Count::default(); KEYS.len()],
            sketches: empty_sketches(),
        };
        for x in 0..n {
            let d = Sha256::digest(x.to_be_bytes());
            i.add(LAGER1, Some(u64::from_be_bytes(d[..8].try_into().unwrap())));
        }
        i.sketches[0].clone()
    }

    #[test]
    fn estimate_holds_across_ranges() {
        assert_eq!(estimate(&vec![0; REGISTERS]), 0);
        for n in [1u64, 10, 100, 1000, 4096, 10_000, 50_000, 200_000] {
            let e = estimate(&sketch(n)) as f64;
            let err = (e - n as f64).abs() / n as f64;
            assert!(err < 0.05, "{n}: {e}");
        }
    }

    #[test]
    fn io_errors_are_swedish() {
        let e = std::io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(io_text(&e), "behörighet saknas");
    }
}
