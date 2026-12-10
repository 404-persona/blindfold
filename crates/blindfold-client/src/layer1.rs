//! Layer 1 on the client: the signed local copy on disk, `sync`, the public
//! key and the witness source.
//!
//! State layout (decision, see the task 5 report): the verified result of a
//! delta chain is not re-signed, so what is stored is what was signed: the
//! base snapshot plus every delta applied on top of it, in order, together
//! with the verified manifest. Every `lookup` re-verifies base and deltas
//! (signature, and witness when given) before using them.
//!
//! ```text
//! <state>/CURRENT                  name of the live generation, e.g. g3-1700000000
//! <state>/g3-1700000000/base.bfs
//! <state>/g3-1700000000/deltas/delta-A-B.bfd
//! <state>/g3-1700000000/manifest.json
//! <state>/g3-1700000000/manifest.sig
//! ```
//!
//! A new generation is written completely, then `CURRENT` is replaced with an
//! atomic rename. Any failure before that leaves the previous state untouched.
//! The public key is never stored (no trust on first use).

use crate::layer2::{get_file, http_agent_with, read_limited, time_left, Http};
use crate::second::Verdict;
use crate::{ClientConfig, ClientError};
use blindfold_core::{CoreError, LocalStore, SplitView};
use blindfold_proto::{verify_manifest, Manifest, WitnessEntry};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MAX_WITNESS_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Compressed file size cap. The decompressed body is capped separately at
/// 64 MiB by `blindfold-proto`.
pub const MAX_FILE_BYTES: u64 = 80 * 1024 * 1024;

/// Most deltas kept on top of a stored base. Every lookup replays them, so a
/// longer chain is replaced by a fresh full snapshot at the next sync.
pub const MAX_STORED_DELTAS: usize = 7;

/// Most time one sync may take in all (witness, manifest and files). After
/// that it is cut off and the old copy stays.
pub const SYNC_LIMIT: Duration = Duration::from_secs(5 * 60);

/// Compile-time public key, set with `BLINDFOLD_PUBKEY=<hex> cargo build`.
pub const BUILTIN_PUBKEY: Option<&str> = option_env!("BLINDFOLD_PUBKEY");

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn parse_pubkey(s: &str) -> Option<[u8; 32]> {
    hex::decode(s.trim()).ok()?.try_into().ok()
}

/// Why something failed, mapped to an exit code by the caller.
#[derive(Debug)]
pub enum LayerError {
    /// The witness lacks the version, or could not be read.
    Witness(&'static str),
    /// The header does not match the manifest pin.
    HeaderPin,
    Other(String),
}

pub const MSG_NOT_WITNESSED: &str = "databasversionen finns inte i vittnet";
pub const MSG_WITNESS_UNREADABLE: &str = "vittnet kunde inte läsas";
pub const MSG_HEADER_PIN: &str =
    "versionshuvudet stämmer inte med förteckningen, kör blindfold sync för att hämta en ny kopia";
const MSG_WITNESS_NOT_HTTPS: &str =
    "vittnets adress måste börja med https:// (http bara till den egna datorn, utan användarnamn)";

impl From<LayerError> for ClientError {
    fn from(e: LayerError) -> ClientError {
        match e {
            LayerError::Witness(m) => ClientError::NotWitnessed(m.to_string()),
            LayerError::HeaderPin => ClientError::NotWitnessed(MSG_HEADER_PIN.to_string()),
            LayerError::Other(m) => ClientError::Layer1(m),
        }
    }
}

fn other(m: &str) -> LayerError {
    LayerError::Other(m.to_string())
}

pub fn map_core(e: CoreError) -> LayerError {
    match e {
        CoreError::NotWitnessed => LayerError::Witness(MSG_NOT_WITNESSED),
        _ => other("kontrollen av den lokala kopian misslyckades (signatur eller format)"),
    }
}

pub fn parse_witness(bytes: &[u8]) -> Result<Vec<WitnessEntry>, LayerError> {
    serde_json::from_slice(bytes).map_err(|_| LayerError::Witness(MSG_WITNESS_UNREADABLE))
}

pub fn read_witness_file(path: &str) -> Result<Vec<WitnessEntry>, LayerError> {
    let f = std::fs::File::open(path).map_err(|_| LayerError::Witness(MSG_WITNESS_UNREADABLE))?;
    let mut buf = Vec::new();
    f.take(MAX_WITNESS_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| LayerError::Witness(MSG_WITNESS_UNREADABLE))?;
    if buf.len() as u64 > MAX_WITNESS_BYTES {
        return Err(LayerError::Witness(MSG_WITNESS_UNREADABLE));
    }
    parse_witness(&buf)
}

/// A verified local copy as loaded from disk.
pub struct Loaded {
    pub store: LocalStore,
    pub base: Vec<u8>,
    /// `(from, to, bytes)` in application order.
    pub deltas: Vec<(u64, u64, Vec<u8>)>,
    pub manifest: Manifest,
    /// The copy was witness-checked when it was synced (marker in the generation).
    pub witnessed_at_sync: bool,
    /// The copy was also found in the second channel when it was synced
    /// (marker `andra-kanalen` in the generation).
    pub second_at_sync: bool,
}

fn gen_name_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('g') else {
        return false;
    };
    let mut it = rest.splitn(2, '-');
    let (a, b) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit())
        && b.bytes().all(|c| c.is_ascii_digit())
}

pub fn delta_file_name(from: u64, to: u64) -> String {
    format!("delta-{from}-{to}.bfd")
}

fn parse_delta_name(n: &str) -> Option<(u64, u64)> {
    let rest = n.strip_prefix("delta-")?.strip_suffix(".bfd")?;
    let (a, b) = rest.split_once('-')?;
    let (from, to): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
    (delta_file_name(from, to) == n).then_some((from, to))
}

/// Loads and fully re-verifies the stored copy. `Ok(None)` when there is no
/// state yet.
pub fn load_state(
    dir: &Path,
    pubkey: &[u8; 32],
    witness: Option<&[WitnessEntry]>,
) -> Result<Option<Loaded>, LayerError> {
    let cur = match std::fs::read_to_string(dir.join("CURRENT")) {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(other("kunde inte läsa den lokala kopian")),
    };
    if !gen_name_ok(&cur) {
        return Err(other("den lokala kopian är skadad"));
    }
    let g = dir.join(&cur);
    let rd = |p: PathBuf| std::fs::read(p).map_err(|_| other("den lokala kopian är ofullständig"));
    let base = rd(g.join("base.bfs"))?;
    let manifest_bytes = rd(g.join("manifest.json"))?;
    let manifest_sig: [u8; 64] = rd(g.join("manifest.sig"))?
        .try_into()
        .map_err(|_| other("den lokala kopian är skadad"))?;
    let manifest = verify_manifest(&manifest_bytes, &manifest_sig, pubkey)
        .map_err(|_| other("den lagrade förteckningen stämmer inte med den publika nyckeln"))?;
    let mut store = LocalStore::from_verified(&base, pubkey, witness).map_err(map_core)?;
    let base_version = store.version();
    let mut names: Vec<(u64, u64, String)> = Vec::new();
    match std::fs::read_dir(g.join("deltas")) {
        Ok(rdir) => {
            for e in rdir {
                let e = e.map_err(|_| other("den lokala kopian är skadad"))?;
                let n = e.file_name().to_string_lossy().into_owned();
                let (f, t) =
                    parse_delta_name(&n).ok_or_else(|| other("den lokala kopian är skadad"))?;
                names.push((f, t, n));
            }
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && manifest.snapshot_version == base_version => {}
        Err(_) => return Err(other("den lokala kopian är ofullständig")),
    }
    names.sort();
    let mut deltas = Vec::new();
    for (f, t, n) in names {
        let b = rd(g.join("deltas").join(n))?;
        store.apply(&b, pubkey, witness).map_err(map_core)?;
        deltas.push((f, t, b));
    }
    if store.version() != manifest.snapshot_version {
        return Err(other(
            "den lokala kopian stämmer inte med den lagrade förteckningen",
        ));
    }
    let witnessed_at_sync = std::fs::read(g.join("witnessed")).is_ok_and(|b| b == b"1");
    let second_at_sync = std::fs::read(g.join("andra-kanalen")).is_ok_and(|b| b == b"1");
    Ok(Some(Loaded {
        store,
        base,
        deltas,
        manifest,
        witnessed_at_sync,
        second_at_sync,
    }))
}

fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn sync_dir(p: &Path) {
    if let Ok(d) = std::fs::File::open(p) {
        let _ = d.sync_all();
    }
}

/// Highest `(snapshot_version, created_at)` ever committed. It does not depend
/// on the stored copy verifying, so a broken copy cannot be used to roll back.
pub fn read_mark(dir: &Path) -> Result<Option<(u64, u64)>, String> {
    let bad = || "versionsmärket i den lokala kopian är skadat".to_string();
    match std::fs::read_to_string(dir.join("HIGHWATER")) {
        Ok(t) => {
            let (v, c) = t.trim().split_once(' ').ok_or_else(bad)?;
            Ok(Some((
                v.parse().map_err(|_| bad())?,
                c.parse().map_err(|_| bad())?,
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dir.join("CURRENT").exists() {
                Err(bad())
            } else {
                Ok(None)
            }
        }
        Err(_) => Err(bad()),
    }
}

/// Exclusive advisory lock on `<state>/.lock`, released when dropped.
pub struct StateLock(#[allow(dead_code)] std::fs::File);

impl StateLock {
    /// Takes the lock without waiting: when another sync holds it, an error
    /// says so at once.
    pub fn try_acquire(dir: &Path) -> Result<StateLock, String> {
        let e = |_| "kunde inte låsa den lokala kopian".to_string();
        std::fs::create_dir_all(dir).map_err(e)?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(".lock"))
            .map_err(e)?;
        match f.try_lock() {
            Ok(()) => Ok(StateLock(f)),
            Err(std::fs::TryLockError::WouldBlock) => {
                Err("en annan synk av den lokala kopian pågår redan, försök igen senare".into())
            }
            Err(std::fs::TryLockError::Error(_)) => Err("kunde inte låsa den lokala kopian".into()),
        }
    }
}

pub struct Commit<'a> {
    pub base: &'a [u8],
    pub deltas: &'a [(u64, u64, Vec<u8>)],
    pub manifest_bytes: &'a [u8],
    pub manifest_sig: &'a [u8; 64],
    pub version: u64,
    pub created_at: u64,
    pub witnessed: bool,
    /// Every file of the copy is listed in the second channel too.
    pub second: bool,
}

/// Writes a complete new generation and switches `CURRENT` to it atomically,
/// then removes older generations. On error nothing live has changed. The
/// high-water mark is raised before the switch, so a crash can only make the
/// guard stricter, never weaker. Call with the [`StateLock`] held.
pub fn commit_state(dir: &Path, c: &Commit) -> Result<(), String> {
    let e = |_| "kunde inte skriva den lokala kopian".to_string();
    std::fs::create_dir_all(dir).map_err(e)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!("g{}-{nanos}", c.version);
    let g = dir.join(&name);
    let tmp_name = format!(".CURRENT.{nanos}");
    let result = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(g.join("deltas"))?;
        write_synced(&g.join("base.bfs"), c.base)?;
        for (f, t, b) in c.deltas {
            write_synced(&g.join("deltas").join(delta_file_name(*f, *t)), b)?;
        }
        write_synced(&g.join("manifest.json"), c.manifest_bytes)?;
        write_synced(&g.join("manifest.sig"), c.manifest_sig)?;
        write_synced(&g.join("witnessed"), if c.witnessed { b"1" } else { b"0" })?;
        write_synced(&g.join("andra-kanalen"), if c.second { b"1" } else { b"0" })?;
        sync_dir(&g.join("deltas"));
        sync_dir(&g);
        // Make the new generation's directory entry durable before CURRENT
        // can point at it.
        sync_dir(dir);
        let mark_tmp = dir.join(format!(".HIGHWATER.{nanos}"));
        write_synced(
            &mark_tmp,
            format!("{} {}", c.version, c.created_at).as_bytes(),
        )?;
        std::fs::rename(&mark_tmp, dir.join("HIGHWATER"))?;
        // The raised mark must be durable before CURRENT can switch.
        sync_dir(dir);
        let tmp = dir.join(&tmp_name);
        write_synced(&tmp, name.as_bytes())?;
        std::fs::rename(&tmp, dir.join("CURRENT"))?;
        sync_dir(dir);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&g);
        let _ = std::fs::remove_file(dir.join(&tmp_name));
        let _ = std::fs::remove_file(dir.join(format!(".HIGHWATER.{nanos}")));
        return Err("kunde inte skriva den lokala kopian".into());
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let n = ent.file_name().to_string_lossy().into_owned();
            if n != name && gen_name_ok(&n) {
                let _ = std::fs::remove_dir_all(ent.path());
            } else if n.starts_with(".CURRENT.") || n.starts_with(".HIGHWATER.") {
                let _ = std::fs::remove_file(ent.path());
            }
        }
    }
    Ok(())
}

/// Moves the stored copy that `CURRENT` names out of the way without
/// deleting anything: that generation and `CURRENT` go into a new directory
/// `undanlagd-<nanoseconds>` in `dir`, which no sync touches or removes.
/// The high-water mark stays, so a copy set aside cannot be used to roll
/// back. Takes the state lock and fails at once when a sync holds it.
/// Returns the new directory.
pub fn set_aside_copy(dir: &Path) -> Result<PathBuf, String> {
    let _lock = StateLock::try_acquire(dir)?;
    let e = |_| "den lokala kopian kunde inte flyttas undan".to_string();
    let cur = dir.join("CURRENT");
    let generation = std::fs::read_to_string(&cur)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|g| gen_name_ok(g) && dir.join(g).is_dir());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let aside = dir.join(format!("undanlagd-{nanos}"));
    std::fs::create_dir(&aside).map_err(e)?;
    // The generation first: a crash in between leaves a CURRENT that names
    // nothing, which is set aside the next time, never a generation that a
    // sync would clean up.
    if let Some(g) = generation {
        std::fs::rename(dir.join(&g), aside.join(&g)).map_err(e)?;
    }
    if cur.exists() {
        std::fs::rename(&cur, aside.join("CURRENT")).map_err(e)?;
    }
    sync_dir(dir);
    Ok(aside)
}

/// A manifest file name is used in a URL: accept only the exact shapes.
pub fn snapshot_name_ok(name: &str, version: u64) -> bool {
    name == format!("snapshot-{version}.bfs")
}

pub fn delta_name_ok(name: &str, from: u64, to: u64) -> bool {
    name == delta_file_name(from, to)
}

/// Picks a gap-free chain of manifest deltas from `from` up to `to`, or `None`.
pub fn plan_chain(
    m: &Manifest,
    from: u64,
    to: u64,
) -> Option<Vec<&blindfold_proto::ManifestDelta>> {
    let mut chain = Vec::new();
    let mut cur = from;
    while cur < to {
        let next = m
            .deltas
            .iter()
            .filter(|d| d.from == cur && d.to > cur && d.to <= to)
            .max_by_key(|d| d.to)?;
        chain.push(next);
        cur = next.to;
    }
    (cur == to).then_some(chain)
}

// ---- public key and witness source ----

/// `flag`, else the key compiled in with `BLINDFOLD_PUBKEY`.
pub fn resolve_pubkey(flag: Option<&str>) -> Result<[u8; 32], ClientError> {
    let s = flag.or(BUILTIN_PUBKEY).ok_or_else(|| {
        ClientError::Layer1(
            "ingen publik nyckel angiven: ge --pubkey <hex> (eller bygg klienten med BLINDFOLD_PUBKEY)"
                .into(),
        )
    })?;
    parse_pubkey(s).ok_or_else(|| {
        ClientError::Layer1("den publika nyckeln måste vara 64 hexadecimala tecken".into())
    })
}

/// The witness is read before any request about a name is made. A witness that
/// cannot be read is a hard error, never a silent fallback to "unchecked".
pub(crate) fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// `https` with any host. Plain `http` only for the local machine: no user
/// info, and the host is exactly `localhost` or a loopback IP address.
pub(crate) fn check_witness_url(src: &str) -> Result<(), LayerError> {
    let bad = || LayerError::Witness(MSG_WITNESS_NOT_HTTPS);
    let u = url::Url::parse(src).map_err(|_| bad())?;
    match u.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match u.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(a)) => a.is_loopback(),
                Some(url::Host::Ipv6(a)) => a.is_loopback(),
                None => false,
            };
            if loopback && u.username().is_empty() && u.password().is_none() {
                Ok(())
            } else {
                Err(bad())
            }
        }
        _ => Err(bad()),
    }
}

/// Reads the witness from a URL (fetched now) or a file.
pub(crate) fn load_witness(
    http: &Http,
    src: Option<&str>,
    deadline: Option<Instant>,
) -> Result<Option<Vec<WitnessEntry>>, LayerError> {
    let Some(src) = src else { return Ok(None) };
    if is_url(src) {
        check_witness_url(src)?;
        let mut req = http.agent().get(src);
        if let Some(d) = deadline {
            req = req.timeout(time_left(d).map_err(|_| LayerError::Witness(MSG_WITNESS_UNREADABLE))?);
        }
        let resp = req.call().map_err(|e| {
            http.note(src, &e);
            LayerError::Witness(MSG_WITNESS_UNREADABLE)
        })?;
        let body = read_limited(resp, MAX_WITNESS_BYTES)
            .map_err(|_| LayerError::Witness(MSG_WITNESS_UNREADABLE))?;
        parse_witness(&body).map(Some)
    } else {
        read_witness_file(src).map(Some)
    }
}

// ---- the loaded copy as the client keeps it ----

/// What a lookup needs of the loaded local copy.
pub(crate) struct Layer1 {
    pub store: LocalStore,
    /// The split-view status of an answer from this copy.
    pub split: SplitView,
    /// The manifest's pin of the PIR header (may be empty: no pin).
    pub pin: String,
    /// The copy was found in the second channel when it was synced.
    pub second: bool,
}

/// Loads and verifies the copy in `dir`. With a URL witness the status comes
/// from the marker written by the sync that checked it; with a file witness
/// from the check just made.
pub(crate) fn load_layer1(
    dir: &Path,
    pubkey: &[u8; 32],
    file_witness: Option<&[WitnessEntry]>,
    url_witness: bool,
) -> Result<Layer1, ClientError> {
    let loaded = match load_state(dir, pubkey, file_witness) {
        Ok(Some(l)) => l,
        Ok(None) => {
            return Err(ClientError::Layer1(
                "ingen lokal kopia finns, kör först: blindfold sync".into(),
            ))
        }
        Err(e) => return Err(e.into()),
    };
    let checked = if url_witness {
        loaded.witnessed_at_sync
    } else {
        loaded.store.is_witnessed()
    };
    Ok(Layer1 {
        second: loaded.second_at_sync,
        pin: loaded.manifest.pir_header_sha256.clone(),
        store: loaded.store,
        split: if checked { SplitView::Checked } else { SplitView::NotChecked },
    })
}

// ---- sync ----

/// What a sync did to the local copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetched {
    Current,
    Deltas(usize),
    Full,
}

/// The result of [`sync_layer1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub version: u64,
    pub entries: usize,
    pub fetched: Fetched,
    pub witnessed: bool,
    /// The copy was checked against the second channel (`None`: the
    /// channel is off).
    pub second: Option<bool>,
}

/// Brings the local copy in `cfg.state` up to the server's signed manifest.
/// Needs `server`, `state` and `pubkey`. Contains no names: only the manifest
/// and the files it lists are fetched. Any failure leaves the old copy in place.
/// The whole sync takes at most [`SYNC_LIMIT`]. A sync already running in the
/// same directory makes it fail at once instead of waiting.
pub fn sync_layer1(cfg: &ClientConfig) -> Result<SyncReport, ClientError> {
    sync_layer1_within(cfg, SYNC_LIMIT)
}

/// Like [`sync_layer1`], cut off after `limit` in all.
pub fn sync_layer1_within(cfg: &ClientConfig, limit: Duration) -> Result<SyncReport, ClientError> {
    let deadline = Some(Instant::now() + limit);
    let (Some(server), Some(state)) = (cfg.server.as_deref(), cfg.state.as_deref()) else {
        return Err(ClientError::Layer1(
            "synk kräver både server och katalog för den lokala kopian".into(),
        ));
    };
    let pubkey = cfg.pubkey.ok_or_else(|| {
        ClientError::Layer1(
            "ingen publik nyckel angiven: ge --pubkey <hex> (eller bygg klienten med BLINDFOLD_PUBKEY)"
                .into(),
        )
    })?;
    let server = server.trim_end_matches('/');
    let agent = http_agent_with(cfg.hosts.clone());
    let witness = load_witness(&agent, cfg.witness.as_deref(), deadline)?;
    let w = witness.as_deref();
    let state_dir = state;
    let _lock = StateLock::try_acquire(state_dir).map_err(ClientError::Layer1)?;
    let refuse = |m: &str| ClientError::Layer1(format!("{m}, den gamla kopian behålls"));

    let mbytes =
        get_file(&agent, server, "/v1/manifest.json", MAX_MANIFEST_BYTES, deadline).map_err(ClientError::Layer1)?;
    let msig: [u8; 64] = get_file(&agent, server, "/v1/manifest.sig", 64, deadline)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| refuse("förteckningens signatur kunde inte hämtas"))?;
    let manifest =
        verify_manifest(&mbytes, &msig, &pubkey).map_err(|_| refuse("förteckningens signatur stämmer inte"))?;
    let latest = manifest.snapshot_version;
    if !snapshot_name_ok(&manifest.snapshot_file, latest) {
        return Err(refuse("förteckningen innehåller ett ogiltigt filnamn"));
    }

    // Rollback guard: it uses the high-water mark, which does not depend on the
    // stored copy verifying. A manifest older than anything ever committed, or
    // the same version with an older creation time, is refused.
    match read_mark(state_dir) {
        Ok(Some((v, c))) if latest < v || (latest == v && manifest.created_at < c) => {
            return Err(refuse("servern erbjuder en äldre version än den lokala kopian"));
        }
        Ok(_) => {}
        Err(e) => return Err(ClientError::Layer1(e)),
    }
    // An existing copy that no longer verifies is not trusted as a base; it is
    // still left in place until a complete new copy has been verified.
    let current = load_state(state_dir, &pubkey, w).ok().flatten();

    // The full snapshot, used when there is no usable copy or chain, or when the
    // stored chain would get too long or too big.
    let fetch_full = || -> Result<(LocalStore, Vec<u8>), ClientError> {
        let b = get_file(
            &agent,
            server,
            &format!("/v1/files/{}", manifest.snapshot_file),
            MAX_FILE_BYTES,
            deadline,
        )
        .map_err(ClientError::Layer1)?;
        if !sha256_hex(&b).eq_ignore_ascii_case(&manifest.snapshot_sha256) {
            return Err(refuse("ögonblicksbilden stämmer inte med förteckningens kontrollsumma"));
        }
        match LocalStore::from_verified(&b, &pubkey, w) {
            Ok(s) => Ok((s, b)),
            Err(e) => Err(match map_core(e) {
                LayerError::Other(_) => refuse("ögonblicksbilden klarade inte kontrollen"),
                other => other.into(),
            }),
        }
    };

    let (store, base, deltas, how) = match current {
        Some(c) if c.store.version() > latest => {
            return Err(refuse("servern erbjuder en äldre version än den lokala kopian"));
        }
        Some(c) if c.store.version() == latest => (c.store, c.base, c.deltas, Fetched::Current),
        cur => {
            let chain = cur
                .as_ref()
                .and_then(|c| plan_chain(&manifest, c.store.version(), latest))
                // Every lookup replays the stored deltas, so the chain is capped.
                .filter(|chain| {
                    cur.as_ref()
                        .is_some_and(|c| c.deltas.len() + chain.len() <= MAX_STORED_DELTAS)
                });
            let mut via_deltas = None;
            if let (Some(c), Some(chain)) = (cur, chain) {
                let mut store = c.store;
                let mut deltas = c.deltas;
                for d in &chain {
                    if !delta_name_ok(&d.file, d.from, d.to) {
                        return Err(refuse("förteckningen innehåller ett ogiltigt filnamn"));
                    }
                    let b = get_file(&agent, server, &format!("/v1/files/{}", d.file), MAX_FILE_BYTES, deadline)
                        .map_err(ClientError::Layer1)?;
                    if !sha256_hex(&b).eq_ignore_ascii_case(&d.sha256) {
                        return Err(refuse("en deltafil stämmer inte med förteckningens kontrollsumma"));
                    }
                    // A failing delta is an error, not a reason to quietly
                    // switch to the full snapshot.
                    if let Err(e) = store.apply(&b, &pubkey, w) {
                        return Err(match map_core(e) {
                            LayerError::Other(_) => refuse("en deltafil klarade inte kontrollen"),
                            other => other.into(),
                        });
                    }
                    deltas.push((d.from, d.to, b));
                }
                // The stored base is about as big as the new snapshot. Deltas that
                // together outweigh it are worse than one fresh snapshot.
                let total: usize = deltas.iter().map(|(_, _, b)| b.len()).sum();
                if total <= c.base.len() {
                    via_deltas = Some((store, c.base, deltas, Fetched::Deltas(chain.len())));
                }
            }
            match via_deltas {
                Some(v) => v,
                None => {
                    let (s, b) = fetch_full()?;
                    (s, b, Vec::new(), Fetched::Full)
                }
            }
        }
    };
    if store.version() != latest {
        return Err(refuse("den hämtade versionen stämmer inte med förteckningen"));
    }
    // The second channel: every file of the new copy (the base and each
    // delta on it) must be listed there too, else the old copy stays and the
    // sync is tried again later.
    if let Some(w2) = &cfg.witness2 {
        let base_version = deltas.first().map_or(store.version(), |(from, _, _)| *from);
        let mut needed = vec![WitnessEntry { kind: "snapshot".into(), version: base_version, sha256: sha256_hex(&base) }];
        needed.extend(deltas.iter().map(|(_, to, b)| WitnessEntry { kind: "delta".into(), version: *to, sha256: sha256_hex(b) }));
        if let Verdict::Waiting { conflict } = w2.confirm(&needed, deadline) {
            return Err(ClientError::AwaitingSecondChannel(format!("{}, den gamla kopian behålls", w2.waiting_message(conflict))));
        }
    }
    let commit = Commit {
        base: &base,
        deltas: &deltas,
        manifest_bytes: &mbytes,
        manifest_sig: &msig,
        version: latest,
        created_at: manifest.created_at,
        witnessed: store.is_witnessed(),
        second: cfg.witness2.is_some(),
    };
    commit_state(state_dir, &commit).map_err(ClientError::Layer1)?;
    Ok(SyncReport {
        version: store.version(),
        entries: store.len(),
        fetched: how,
        witnessed: store.is_witnessed(),
        second: cfg.witness2.as_ref().map(|_| true),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(u: &str) -> bool {
        matches!(check_witness_url(u), Err(LayerError::Witness(_)))
    }

    #[test]
    fn witness_url_refuses_plain_http_to_anything_but_loopback() {
        for u in [
            "http://127.0.0.1:1@evil.example/w.json",
            "http://localhost@evil.example/",
            "http://localhost:80@evil.example/",
            "http://evil.example/",
            "http://127.0.0.1.evil.example/",
            "http://user:pw@127.0.0.1/w.json",
            "http://localhost.evil.example/",
        ] {
            assert!(refused(u), "{u}");
        }
    }

    #[test]
    fn witness_url_accepts_https_and_loopback_http() {
        for u in [
            "https://example.se/w.json",
            "http://127.0.0.1:8080/w.json",
            "http://[::1]/w.json",
            "http://localhost:9/w.json",
        ] {
            assert!(check_witness_url(u).is_ok(), "{u}");
        }
    }

    #[test]
    fn uppercase_scheme_is_a_url_not_a_file() {
        assert!(is_url("HTTPS://example.se/w.json"));
        assert!(is_url("Http://127.0.0.1/w.json"));
        assert!(refused("HTTP://evil.example/w.json"));
    }
}
