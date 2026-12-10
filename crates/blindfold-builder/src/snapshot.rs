//! Signed local copy (layer 1): keys, snapshots, deltas, manifest and witness.
//!
//! File layout is `header ‖ zstd(body) ‖ signature`, where the signature is Ed25519 over
//! `SHA-256(domain ‖ header ‖ compressed body)` (`blindfold_proto::signing_digest`).
//! Nothing here prints names; errors carry counts and file kinds only.

use crate::{parse_csv, sha256_hex, write_atomic, InputName};
use blindfold_proto::{
    delta_body, normalize, signing_digest, snapshot_body, verify_manifest, verify_snapshot,
    LocalEntry, Manifest, ManifestDelta, WitnessEntry, MAX_BODY_BYTES, MAX_ENTRIES,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroize;
use std::collections::BTreeMap;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const ZSTD_LEVEL: i32 = 12;

/// Create a new signing key file (32 raw secret bytes, mode 0600, created atomically with that
/// mode, never overwritten) and return the public key.
pub fn keygen(path: &Path) -> Result<[u8; 32], String> {
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| format!("os rng: {e}"))?;
    let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(f) => f,
        Err(e) => {
            secret.zeroize();
            return Err(format!("create key file: {e}"));
        }
    };
    let res = std::io::Write::write_all(&mut f, &secret).and_then(|()| f.sync_all());
    let pk = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
    secret.zeroize();
    if let Err(e) = res {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("write key file: {e}"));
    }
    Ok(pk)
}

/// Read a key file made by [`keygen`]. Refuses wrong length and group/world accessible files.
pub fn read_key(path: &Path) -> Result<SigningKey, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("read key file: {e}"))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("key file must not be accessible by group or others (use mode 0600)".into());
    }
    let b = std::fs::read(path).map_err(|e| format!("read key file: {e}"))?;
    let b: [u8; 32] = b.try_into().map_err(|_| "key file must hold exactly 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&b))
}

fn entry_of(n: &InputName, name: String) -> LocalEntry {
    LocalEntry { name, ttl: n.ttl, unsigned: !n.signed, a: n.a.clone(), aaaa: n.aaaa.clone() }
}

/// Parse CSV files into entries keyed by normalized name. Later files win. Returns the entries
/// and the number of skipped lines (malformed or invalid names; never their content).
pub fn load_entries(inputs: &[PathBuf]) -> Result<(Vec<LocalEntry>, usize), String> {
    let mut map: BTreeMap<String, LocalEntry> = BTreeMap::new();
    let mut skipped = 0;
    for p in inputs {
        let text = std::fs::read_to_string(p).map_err(|e| format!("read input: {e}"))?;
        let (names, bad) = parse_csv(&text);
        skipped += bad;
        for n in names {
            match normalize(&n.name) {
                Ok(norm) => {
                    map.insert(norm.clone(), entry_of(&n, norm));
                }
                Err(_) => skipped += 1,
            }
        }
    }
    Ok((map.into_values().collect(), skipped))
}

fn sign_file(key: &SigningKey, domain: &str, mut signed: Vec<u8>) -> Vec<u8> {
    let sig = key.sign(&signing_digest(domain, &signed));
    signed.extend_from_slice(&sig.to_bytes());
    signed
}

fn compress(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.len() as u64 > MAX_BODY_BYTES {
        return Err("uncompressed body exceeds 64 MiB".into());
    }
    zstd::encode_all(body, ZSTD_LEVEL).map_err(|e| format!("compress: {e}"))
}

/// Encode and sign a snapshot file.
pub fn encode_snapshot(
    key: &SigningKey,
    version: u64,
    created_unix: u64,
    entries: &[LocalEntry],
) -> Result<Vec<u8>, String> {
    if entries.len() > MAX_ENTRIES as usize {
        return Err("too many entries (limit 2 000 000)".into());
    }
    let mut v = b"BFS1".to_vec();
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&version.to_le_bytes());
    v.extend_from_slice(&created_unix.to_le_bytes());
    v.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    v.extend_from_slice(&compress(&snapshot_body(entries))?);
    Ok(sign_file(key, "blindfold-snapshot-v1", v))
}

/// Encode and sign a delta file. `removed` and `upserts` must be sorted by name.
pub fn encode_delta(
    key: &SigningKey,
    from: u64,
    to: u64,
    removed: &[String],
    upserts: &[LocalEntry],
) -> Result<Vec<u8>, String> {
    if removed.len() > MAX_ENTRIES as usize || upserts.len() > MAX_ENTRIES as usize {
        return Err("too many entries (limit 2 000 000)".into());
    }
    let mut v = b"BFD1".to_vec();
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&from.to_le_bytes());
    v.extend_from_slice(&to.to_le_bytes());
    v.extend_from_slice(&(removed.len() as u32).to_le_bytes());
    v.extend_from_slice(&(upserts.len() as u32).to_le_bytes());
    v.extend_from_slice(&compress(&delta_body(removed, upserts))?);
    Ok(sign_file(key, "blindfold-delta-v1", v))
}

/// Removed names (in `old`, not in `new`) and upserts (new or changed), both sorted.
pub fn diff(old: &[LocalEntry], new: &[LocalEntry]) -> (Vec<String>, Vec<LocalEntry>) {
    let o: BTreeMap<&str, &LocalEntry> = old.iter().map(|e| (e.name.as_str(), e)).collect();
    let n: BTreeMap<&str, &LocalEntry> = new.iter().map(|e| (e.name.as_str(), e)).collect();
    let removed = o.keys().filter(|k| !n.contains_key(*k)).map(|k| k.to_string()).collect();
    let upserts = new.iter().filter(|e| o.get(e.name.as_str()) != Some(e)).cloned().collect();
    (removed, upserts)
}

pub struct SnapshotConfig {
    pub inputs: Vec<PathBuf>,
    pub key: PathBuf,
    pub out_dir: PathBuf,
    pub prev: Option<PathBuf>,
    pub pir_header: Option<PathBuf>,
    pub witness: Option<PathBuf>,
    /// The new version is at least this (default: the previous version plus
    /// one). The nightly build numbers past versions the witness repository
    /// already lists but that never became current; the delta then goes
    /// from the previous version straight to the new one.
    pub min_version: Option<u64>,
}

/// Counts only.
#[derive(Debug)]
pub struct SnapshotSummary {
    pub version: u64,
    pub entries: usize,
    pub removed: usize,
    pub upserts: usize,
    pub skipped: usize,
    pub deltas_listed: usize,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Read and verify the previous publication (manifest signature, snapshot hash and signature).
fn load_prev(dir: &Path, pubkey: &[u8; 32]) -> Result<(Manifest, Vec<LocalEntry>), String> {
    let mb = std::fs::read(dir.join("manifest.json")).map_err(|e| format!("read prev manifest: {e}"))?;
    let sig: [u8; 64] = std::fs::read(dir.join("manifest.sig"))
        .map_err(|e| format!("read prev manifest.sig: {e}"))?
        .try_into()
        .map_err(|_| "prev manifest.sig must be 64 bytes".to_string())?;
    let m = verify_manifest(&mb, &sig, pubkey).map_err(|e| format!("prev manifest: {e}"))?;
    let sb = std::fs::read(dir.join(&m.snapshot_file)).map_err(|e| format!("read prev snapshot: {e}"))?;
    if !sha256_hex(&sb).eq_ignore_ascii_case(&m.snapshot_sha256) {
        return Err("prev snapshot does not match its manifest hash".into());
    }
    let snap = verify_snapshot(&sb, pubkey).map_err(|e| format!("prev snapshot: {e}"))?;
    if snap.version != m.snapshot_version {
        return Err("prev snapshot version does not match its manifest".into());
    }
    Ok((m, snap.entries))
}

fn read_witness(path: &Path) -> Result<Vec<WitnessEntry>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| "witness file is not a valid list".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read witness: {e}")),
    }
}

/// Exclusive advisory lock (flock on a sibling `.<name>.lock` file), released on drop.
struct Lock(std::fs::File);

impl Lock {
    fn acquire(dir: &Path, name: &str) -> Result<Lock, String> {
        use std::os::fd::AsRawFd;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!(".{name}.lock")))
            .map_err(|e| format!("open witness lock: {e}"))?;
        // SAFETY: plain flock(2) on a file descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!("lock witness: {}", std::io::Error::last_os_error()));
        }
        Ok(Lock(f))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: unlocking our own descriptor; closing would release it anyway.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Append entries not already present to the witness file under an exclusive lock. Never removes
/// or reorders existing entries.
pub fn append_witness(path: &Path, new: Vec<WitnessEntry>) -> Result<(), String> {
    let (dir, name) = split_path(path)?;
    let _lock = Lock::acquire(&dir, &name)?;
    let mut list = read_witness(path)?;
    for e in new {
        if !list.contains(&e) {
            list.push(e);
        }
    }
    let text = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    write_atomic(&dir, &name, text.as_bytes()).map_err(|e| format!("write witness: {e}"))
}

fn split_path(p: &Path) -> Result<(PathBuf, String), String> {
    let name = p.file_name().and_then(|n| n.to_str()).ok_or("bad witness path")?.to_string();
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((dir, name))
}

/// Build and write a signed snapshot, an optional delta, the witness entries and the manifest.
///
/// Order: snapshot, delta, witness, then `manifest.sig` and last `manifest.json`, so a manifest
/// never points at a file or witness entry that is not there yet. Everything is written
/// atomically. The manifest lists the new delta and any earlier delta of `--prev`'s manifest
/// whose file exists in `--out` with the listed hash; nothing is copied between directories.
pub fn run_snapshot(cfg: &SnapshotConfig) -> Result<SnapshotSummary, String> {
    if cfg.inputs.is_empty() {
        return Err("give at least one --input".into());
    }
    let key = read_key(&cfg.key)?;
    let pubkey = key.verifying_key().to_bytes();
    let (entries, skipped) = load_entries(&cfg.inputs)?;

    if cfg.pir_header.is_none() {
        eprintln!("varning: inget PIR-huvud angivet, manifestet fäster inget huvud");
    }
    // Without --prev the version restarts at 1 and would overwrite snapshot-1.bfs,
    // which the server serves as immutable and which clients refuse to go back to.
    if cfg.prev.is_none() && cfg.out_dir.join("manifest.json").exists() {
        return Err(format!(
            "utkatalogen {} innehåller redan en manifest.json: ange --prev {} för att bygga vidare på den, eller välj en tom katalog",
            cfg.out_dir.display(),
            cfg.out_dir.display()
        ));
    }
    let prev = match &cfg.prev {
        Some(d) => Some(load_prev(d, &pubkey)?),
        None => None,
    };
    let version = prev.as_ref().map_or(1, |(m, _)| m.snapshot_version + 1).max(cfg.min_version.unwrap_or(0));
    // Never rebuild a version that --out already publishes: clients at that version
    // would keep the old copy as "current" and the next delta would not apply.
    let out_manifest = cfg.out_dir.join("manifest.json");
    if out_manifest.exists() {
        let b = std::fs::read(&out_manifest).map_err(|e| format!("read {}: {e}", out_manifest.display()))?;
        let v: serde_json::Value =
            serde_json::from_slice(&b).map_err(|e| format!("parse {}: {e}", out_manifest.display()))?;
        let have = v
            .get("snapshot_version")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| format!("{} saknar snapshot_version", out_manifest.display()))?;
        if version <= have {
            return Err(format!(
                "utkatalogen {} publicerar redan version {have}; den nya versionen {version} måste vara högre. Ange den senaste katalogen som --prev",
                cfg.out_dir.display()
            ));
        }
    }

    let header_info = match &cfg.pir_header {
        Some(p) => {
            let b = std::fs::read(p).map_err(|e| format!("read pir header: {e}"))?;
            let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| format!("parse pir header: {e}"))?;
            let ver = v.get("db_version").and_then(|x| x.as_u64()).ok_or("pir header has no db_version")?;
            Some((sha256_hex(&b), ver))
        }
        None => None,
    };

    let created = now_unix();
    let snap_bytes = encode_snapshot(&key, version, created, &entries)?;
    let snap_name = format!("snapshot-{version}.bfs");
    let (mut removed_n, mut upserts_n) = (0, 0);
    let mut delta_out: Option<(String, Vec<u8>, u64)> = None;
    if let Some((pm, old)) = &prev {
        let (removed, upserts) = diff(old, &entries);
        removed_n = removed.len();
        upserts_n = upserts.len();
        let from = pm.snapshot_version;
        let bytes = encode_delta(&key, from, version, &removed, &upserts)?;
        delta_out = Some((format!("delta-{from}-{version}.bfd"), bytes, from));
    }

    std::fs::create_dir_all(&cfg.out_dir).map_err(|e| format!("create out dir: {e}"))?;
    let wr = |n: &str, d: &[u8]| write_atomic(&cfg.out_dir, n, d).map_err(|e| format!("write {n}: {e}"));
    wr(&snap_name, &snap_bytes)?;
    let mut deltas: Vec<ManifestDelta> = Vec::new();
    if let Some((pm, _)) = &prev {
        for d in &pm.deltas {
            if let Ok(b) = std::fs::read(cfg.out_dir.join(&d.file)) {
                if sha256_hex(&b).eq_ignore_ascii_case(&d.sha256) && d.to < version {
                    deltas.push(d.clone());
                }
            }
        }
    }
    let mut witness_new = vec![WitnessEntry { kind: "snapshot".into(), version, sha256: sha256_hex(&snap_bytes) }];
    if let Some((name, bytes, from)) = &delta_out {
        wr(name, bytes)?;
        let sha = sha256_hex(bytes);
        deltas.push(ManifestDelta { from: *from, to: version, file: name.clone(), sha256: sha.clone() });
        witness_new.push(WitnessEntry { kind: "delta".into(), version, sha256: sha });
    }
    if let Some((sha, db_version)) = &header_info {
        witness_new.push(WitnessEntry { kind: "pir-header".into(), version: *db_version, sha256: sha.clone() });
    }
    deltas.sort_by_key(|d| (d.from, d.to));
    deltas.dedup_by(|b, a| a.from == b.from && a.to == b.to);

    if let Some(wp) = &cfg.witness {
        append_witness(wp, witness_new)?;
    }

    let manifest = Manifest {
        format: 1,
        snapshot_version: version,
        snapshot_file: snap_name,
        snapshot_sha256: sha256_hex(&snap_bytes),
        deltas,
        pir_header_sha256: header_info.map(|(s, _)| s).unwrap_or_default(),
        created_at: created,
    };
    let mb = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    let sig = key.sign(&signing_digest("blindfold-manifest-v1", mb.as_bytes()));
    wr("manifest.sig", &sig.to_bytes())?;
    wr("manifest.json", mb.as_bytes())?;
    Ok(SnapshotSummary {
        version,
        entries: entries.len(),
        removed: removed_n,
        upserts: upserts_n,
        skipped,
        deltas_listed: manifest.deltas.len(),
    })
}
