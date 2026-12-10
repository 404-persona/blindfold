//! Blindfold database builder.
//!
//! Layout: `db` is `rows * cols` bytes in row order, element `(r, c)` at
//! `r * cols + c`. Slot `k` of column `c` occupies rows `64k .. 64k+63` of
//! column `c`. Empty slots are all zero.
//!
//! Privacy: nothing here prints names. Callers get counts only; the overflow
//! list is the single place names are returned (written to `overflow.json`).

pub mod extra;
pub mod lager3list;
pub mod plaindns;
pub mod snapshot;
pub mod tranco;

use blindfold_proto::{column_of, normalize, tag_of, Header, Record, SLOT_BYTES};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

/// One input name with its addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputName {
    pub name: String,
    pub ttl: u32,
    pub a: Vec<[u8; 4]>,
    pub aaaa: Vec<[u8; 16]>,
    /// The builder walked the DNSSEC chain and it was signed all the way
    /// (CSV column 5 `s`). False gives `Record.unsigned`.
    pub signed: bool,
}

#[derive(Debug, Default)]
pub struct BuildOutput {
    pub db: Vec<u8>,
    /// Normalized names that did not fit, sorted.
    pub overflow: Vec<String>,
    /// Full rows of the overflow names, same order as `overflow`.
    pub overflow_rows: Vec<InputName>,
    /// Names dropped as duplicates after normalization (count only).
    pub duplicates: usize,
    /// Names skipped as invalid or with too many addresses (count only).
    pub skipped: usize,
}

/// Build the database. Deterministic: names are normalized and sorted first.
///
/// # Panics
/// If `rows` is not a positive multiple of 64 or `cols` is zero.
pub fn build(names: &[InputName], rows: u64, cols: u64, key: [u8; 16]) -> BuildOutput {
    assert!(rows > 0 && rows.is_multiple_of(SLOT_BYTES as u64) && cols > 0, "bad database shape");
    let slots_per_col = (rows / SLOT_BYTES as u64) as usize;
    let mut out = BuildOutput { db: vec![0u8; (rows * cols) as usize], ..Default::default() };

    let mut items: Vec<(String, &InputName)> = Vec::with_capacity(names.len());
    for n in names {
        match normalize(&n.name) {
            Ok(norm) => items.push((norm, n)),
            Err(_) => out.skipped += 1,
        }
    }
    items.sort_by(|x, y| x.0.cmp(&y.0));
    let before = items.len();
    items.dedup_by(|later, first| later.0 == first.0);
    out.duplicates = before - items.len();

    let mut used = vec![0usize; cols as usize];
    for (norm, n) in items {
        let rec = Record {
            tag: tag_of(&key, &norm),
            ttl: n.ttl,
            unsigned: !n.signed,
            a: n.a.clone(),
            aaaa: n.aaaa.clone(),
        };
        let Ok(bytes) = rec.try_encode() else {
            out.skipped += 1;
            continue;
        };
        let c = column_of(&key, &norm, cols) as usize;
        let k = used[c];
        if k >= slots_per_col {
            out.overflow.push(norm.clone());
            out.overflow_rows.push(InputName { name: norm, ..(*n).clone() });
            continue;
        }
        used[c] += 1;
        for (i, b) in bytes.iter().enumerate() {
            let r = k * SLOT_BYTES + i;
            out.db[r * cols as usize + c] = *b;
        }
    }
    out.overflow.sort();
    out.overflow_rows.sort_by(|x, y| x.name.cmp(&y.name));
    out
}

/// `n` deterministic synthetic names `s{i}.synthetic.test` (i from 0) with
/// documentation addresses: A `192.0.2.(i mod 256)`, AAAA `2001:db8::` with
/// `i` as big endian u32 in the last four bytes, TTL 300. For load tests.
pub fn synthetic_names(n: usize) -> Vec<InputName> {
    (0..n)
        .map(|i| {
            let mut aaaa = [0u8; 16];
            aaaa[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            aaaa[12..].copy_from_slice(&(i as u32).to_be_bytes());
            InputName {
                name: format!("s{i}.synthetic.test"),
                ttl: 300,
                a: vec![[192, 0, 2, (i % 256) as u8]],
                aaaa: vec![aaaa],
                signed: false,
            }
        })
        .collect()
}

/// Parse `name,ttl,a1;a2,aaaa1;aaaa2[,s|u]` lines. The optional fifth column
/// is `s` for checked signed and `u` or empty for unsigned; four columns mean
/// unsigned. Blank lines and `#` comments are ignored. Returns the parsed names and the number of malformed lines
/// (never their content).
pub fn parse_csv(text: &str) -> (Vec<InputName>, usize) {
    let mut names = Vec::new();
    let mut bad = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_line(line) {
            Some(n) => names.push(n),
            None => bad += 1,
        }
    }
    (names, bad)
}

fn parse_line(line: &str) -> Option<InputName> {
    let mut f = line.split(',');
    let name = f.next()?.trim().to_string();
    let ttl: u32 = f.next()?.trim().parse().ok()?;
    let a_s = f.next().unwrap_or("").trim();
    let aaaa_s = f.next().unwrap_or("").trim();
    let signed = match f.next().map(str::trim) {
        None | Some("") | Some("u") => false,
        Some("s") => true,
        Some(_) => return None,
    };
    if f.next().is_some() {
        return None;
    }
    let mut a = Vec::new();
    for p in a_s.split(';').filter(|p| !p.trim().is_empty()) {
        a.push(p.trim().parse::<Ipv4Addr>().ok()?.octets());
    }
    let mut aaaa = Vec::new();
    for p in aaaa_s.split(';').filter(|p| !p.trim().is_empty()) {
        aaaa.push(p.trim().parse::<Ipv6Addr>().ok()?.octets());
    }
    if a.len() > 2 || aaaa.len() > 2 {
        return None;
    }
    Some(InputName { name, ttl, a, aaaa, signed })
}

/// Inverse of [`parse_csv`]: one `name,ttl,a1;a2,aaaa1;aaaa2` line per row,
/// with `,s` appended for a signed row.
pub fn rows_to_csv(rows: &[InputName]) -> String {
    let mut s = String::new();
    for r in rows {
        let a: Vec<String> = r.a.iter().map(|x| Ipv4Addr::from(*x).to_string()).collect();
        let aaaa: Vec<String> = r.aaaa.iter().map(|x| Ipv6Addr::from(*x).to_string()).collect();
        let flag = if r.signed { ",s" } else { "" };
        s.push_str(&format!("{},{},{},{}{flag}\n", r.name, r.ttl, a.join(";"), aaaa.join(";")));
    }
    s
}

/// Current UTC time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339_from_unix(secs)
}

pub fn rfc3339_from_unix(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Write `data` to `dir/name` atomically: unique temp file in the same dir (pid + random
/// suffix), fsync, rename, then fsync of the directory (best effort).
pub fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), hex::encode(rnd)));
    let res = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(name))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return res;
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Run `pird --gen-header` and parse its output.
pub fn gen_header(pird: &Path, rows: u64, cols: u64, scratch: &Path) -> Result<Header, String> {
    let out = scratch.join(format!(".gen-header-{}.json", std::process::id()));
    let st = Command::new(pird)
        .args(["--gen-header", "--rows", &rows.to_string(), "--cols", &cols.to_string(), "--out"])
        .arg(&out)
        .status()
        .map_err(|e| format!("cannot run pird: {e}"))?;
    if !st.success() {
        let _ = std::fs::remove_file(&out);
        return Err(format!("pird --gen-header failed: {st}"));
    }
    let text = std::fs::read_to_string(&out).map_err(|e| format!("read gen-header output: {e}"));
    let _ = std::fs::remove_file(&out);
    serde_json::from_str(&text?).map_err(|e| format!("parse gen-header output: {e}"))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn parse_key_hex(s: &str) -> Result<[u8; 16], String> {
    let v = hex::decode(s).map_err(|_| "hash_key_hex is not hex".to_string())?;
    v.try_into().map_err(|_| "hash_key_hex must be 16 bytes".to_string())
}

pub struct Config {
    /// CSV input; exactly one of `input` and `synthetic` must be set.
    pub input: Option<PathBuf>,
    /// Generate this many synthetic names instead of reading a CSV.
    pub synthetic: Option<usize>,
    pub rows: u64,
    pub cols: u64,
    pub out_dir: PathBuf,
    pub pird: PathBuf,
    pub reuse_header: Option<PathBuf>,
    /// Fixed hash key (reproducible builds). Conflicts with `reuse_header`.
    pub hash_key: Option<[u8; 16]>,
    /// CSV files whose names are left out of the database: layer 1, which
    /// the client asks before it asks PIR.
    pub exclude: Vec<PathBuf>,
    /// At most this percentage of the slots (`rows / 64 * cols`) gets a
    /// name: the first distinct names of the input, in input order. The
    /// rest is counted as cut.
    pub max_fill: Option<f64>,
    /// `db_version` is at least this (default: the reused header's plus one,
    /// or 1 for a new header), so that a version the witness repository
    /// already lists is never built again with another header.
    pub min_db_version: Option<u64>,
}

/// Summary of a run (counts only).
#[derive(Debug)]
pub struct Summary {
    pub placed: usize,
    pub overflow: usize,
    pub duplicates: usize,
    pub skipped: usize,
    pub db_version: u64,
    /// Names left out because they are in an `exclude` file.
    pub excluded: usize,
    /// Distinct names left out by `max_fill`.
    pub cut: usize,
    /// Slots of the shape: `rows / 64 * cols`.
    pub slots: u64,
}

/// The number of names `max_fill` percent of `slots` allows.
pub fn fill_limit(slots: u64, max_fill: f64) -> usize {
    ((slots as f64) * max_fill / 100.0).floor() as usize
}

/// Normalized names of CSV files (malformed lines and invalid names are
/// skipped).
pub fn names_of(paths: &[PathBuf]) -> Result<std::collections::HashSet<String>, String> {
    let mut set = std::collections::HashSet::new();
    for p in paths {
        let text = std::fs::read_to_string(p).map_err(|e| format!("read exclude: {e}"))?;
        set.extend(parse_csv(&text).0.into_iter().filter_map(|n| normalize(&n.name).ok()));
    }
    Ok(set)
}

/// Leaves out the names in `exclude`, keeps the first row of each name and
/// stops taking new names at `limit`. Returns the rows kept and the counts
/// (excluded, duplicates, cut, skipped). Input order decides: the first row
/// of a name wins, and the first `limit` names are kept.
pub fn select(
    names: Vec<InputName>,
    exclude: &std::collections::HashSet<String>,
    limit: Option<usize>,
) -> (Vec<InputName>, usize, usize, usize, usize) {
    let (mut excluded, mut dups, mut cut, mut skipped) = (0, 0, 0, 0);
    let mut seen = std::collections::HashSet::new();
    let mut cut_names = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let Ok(norm) = normalize(&n.name) else {
            skipped += 1;
            continue;
        };
        if exclude.contains(&norm) {
            excluded += 1;
        } else if seen.contains(&norm) || cut_names.contains(&norm) {
            dups += 1;
        } else if limit.is_some_and(|l| seen.len() >= l) {
            cut += 1;
            cut_names.insert(norm);
        } else {
            seen.insert(norm.clone());
            out.push(InputName { name: norm, ..n });
        }
    }
    (out, excluded, dups, cut, skipped)
}

/// Full CLI pipeline: read CSV, obtain header, build, write files.
pub fn run(cfg: &Config) -> Result<Summary, String> {
    if cfg.rows == 0 || !cfg.rows.is_multiple_of(SLOT_BYTES as u64) || cfg.cols == 0 {
        return Err("rows must be a positive multiple of 64 and cols positive".into());
    }
    if let Some(f) = cfg.max_fill {
        if !(f.is_finite() && f > 0.0 && f <= 100.0) {
            return Err("max fill must be a percentage above 0 and at most 100".into());
        }
    }
    let (names, bad_lines) = match (&cfg.input, cfg.synthetic) {
        (Some(p), None) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("read input: {e}"))?;
            parse_csv(&text)
        }
        (None, Some(n)) => (synthetic_names(n), 0),
        _ => return Err("give exactly one of --input and --synthetic".into()),
    };
    std::fs::create_dir_all(&cfg.out_dir).map_err(|e| format!("create out dir: {e}"))?;

    // Decide the header base first so a shape mismatch fails before any work.
    if cfg.hash_key.is_some() && cfg.reuse_header.is_some() {
        return Err("--hash-key cannot be combined with --reuse-header".into());
    }
    let old = match &cfg.reuse_header {
        Some(p) => {
            let s = std::fs::read_to_string(p).map_err(|e| format!("read reuse-header: {e}"))?;
            let h: Header =
                serde_json::from_str(&s).map_err(|e| format!("parse reuse-header: {e}"))?;
            if h.rows != cfg.rows || h.cols != cfg.cols {
                return Err(format!(
                    "reuse-header shape {}x{} differs from requested {}x{}",
                    h.rows, h.cols, cfg.rows, cfg.cols
                ));
            }
            Some(h)
        }
        None => None,
    };
    let (mut header, key, mut version) = match old {
        Some(h) => {
            let key = parse_key_hex(&h.hash_key_hex)?;
            let v = h.db_version + 1;
            (h, key, v)
        }
        None => {
            let mut h = gen_header(&cfg.pird, cfg.rows, cfg.cols, &cfg.out_dir)?;
            let mut key = [0u8; 16];
            match cfg.hash_key {
                Some(k) => key = k,
                None => getrandom::getrandom(&mut key).map_err(|e| format!("os rng: {e}"))?,
            }
            h.hash_key_hex = hex::encode(key);
            (h, key, 1)
        }
    };

    version = version.max(cfg.min_db_version.unwrap_or(0));

    let slots = cfg.rows / SLOT_BYTES as u64 * cfg.cols;
    let exclude = names_of(&cfg.exclude)?;
    let (names, excluded, dups, cut, invalid) =
        select(names, &exclude, cfg.max_fill.map(|f| fill_limit(slots, f)));
    let out = build(&names, cfg.rows, cfg.cols, key);
    header.format = 1;
    header.method = "hintless-v1".into();
    header.region = "eu".into();
    header.built_at = rfc3339_now();
    header.slot_bytes = SLOT_BYTES as u32;
    header.db_version = version;
    header.db_sha256 = sha256_hex(&out.db);

    let wr = |n: &str, d: &[u8]| write_atomic(&cfg.out_dir, n, d).map_err(|e| format!("write {n}: {e}"));
    wr("db.bin", &out.db)?;
    wr("overflow.json", serde_json::to_string_pretty(&out.overflow).map_err(|e| e.to_string())?.as_bytes())?;
    wr("overflow.csv", rows_to_csv(&out.overflow_rows).as_bytes())?;
    // The header goes last: it is the commit marker for this version.
    wr("header.json", serde_json::to_string_pretty(&header).map_err(|e| e.to_string())?.as_bytes())?;

    let total = names.len() - out.skipped - out.duplicates;
    Ok(Summary {
        placed: total - out.overflow.len(),
        overflow: out.overflow.len(),
        duplicates: out.duplicates + dups,
        skipped: out.skipped + bad_lines + invalid,
        db_version: version,
        excluded,
        cut,
        slots,
    })
}
