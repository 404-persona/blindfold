//! Blindfold client core.
//!
//! No network and no I/O, so it can be embedded in other front ends. The caller
//! asks `prepare` for a request frame, transports it, and hands the response
//! (or `None` if there was none) to `finish`.
//!
//! Privacy and failure rules (see the project constraints):
//! - A response that is missing, has the wrong length, cannot be decoded, or
//!   contains no slot with the wanted tag is `NotInLayer2`. The core never
//!   retries and has nothing to report to the server.
//! - Errors never contain the looked-up name.

use base64::Engine;
use blindfold_pir::{PirClient, PirError, QueryState};
use blindfold_proto::{
    column_of, normalize, slots_in_column, tag_of, FormatError, Header, LocalEntry, ProtoError,
    Record,
};
use sha2::{Digest, Sha256};

mod cache;
pub use cache::{Cache, CachedAnswer, DnssecStatus, Freshness, MAX_STALE_SECS, OS_TTL_STALE};
mod local;
pub use local::{header_verified, lookup_local, LocalStore, SplitView};

/// Which layer answered: layer 1 (the signed local copy), layer 2 (the PIR
/// database) or layer 3 (the outside resolver via a relay).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Layer1,
    Layer2,
    Layer3,
}

/// Result of a lookup.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    Answer {
        record: Record,
        layer: Layer,
    },
    /// Answer from layer 1, the signed local copy. Kept separate from `Answer`
    /// (which carries a 64-byte PIR `Record`) because a local entry has its own
    /// name, flags and address lists; the CLI composes `LocalStore` and `Core`.
    Local {
        entry: LocalEntry,
    },
    /// Not found in layer 2, or the response was unusable. There is no layer 3
    /// yet, so this is final: no fallback to ordinary DNS.
    NotInLayer2,
    InvalidName,
}

/// Redacting: never prints addresses or any other content of the answer.
impl core::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Outcome::Answer { layer, .. } => write!(f, "Answer {{ layer: {layer:?}, .. }}"),
            Outcome::Local { .. } => f.write_str("Local { layer: Layer1, .. }"),
            Outcome::NotInLayer2 => f.write_str("NotInLayer2"),
            Outcome::InvalidName => f.write_str("InvalidName"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    InvalidName,
    /// The header is unusable (bad key, bad base64, inconsistent lengths).
    BadHeader(&'static str),
    Pir(PirError),
    /// A required witness entry is missing (split-view protection failed).
    NotWitnessed,
    /// The signature on a snapshot or delta did not verify.
    BadSignature,
    /// A snapshot or delta is malformed or does not fit the local copy.
    BadLocalData(FormatError),
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CoreError::InvalidName => f.write_str("invalid name"),
            CoreError::BadHeader(why) => write!(f, "bad header: {why}"),
            CoreError::Pir(e) => write!(f, "pir: {e}"),
            CoreError::NotWitnessed => f.write_str("not listed in the witness"),
            CoreError::BadSignature => f.write_str("bad signature"),
            CoreError::BadLocalData(e) => write!(f, "bad local data: {e}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<PirError> for CoreError {
    fn from(e: PirError) -> Self {
        CoreError::Pir(e)
    }
}

impl From<FormatError> for CoreError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::BadSignature => CoreError::BadSignature,
            other => CoreError::BadLocalData(other),
        }
    }
}

impl From<ProtoError> for CoreError {
    fn from(_: ProtoError) -> Self {
        CoreError::InvalidName
    }
}

/// A prepared lookup: the frame to send, what to look for in the answer and
/// the query's secret state (the LinPIR secret key seed), which decodes the
/// response.
///
/// Several `Prepared` values can be pending on one `Core` at once: each one
/// carries its own secret, so `finish` decodes every response with the secret
/// of the query it answers. A `Prepared` stays valid until a `replace_header`
/// rebuilds the PIR client; `finish` then returns `NotInLayer2` instead of
/// decoding with the wrong client.
///
/// Neither `Clone` nor `PartialEq`: the secret state exists once and is wiped
/// when the `Prepared` is dropped.
pub struct Prepared {
    pub request: Vec<u8>,
    pub column: u64,
    pub tag: [u8; 8],
    state: QueryState,
    epoch: u64,
}

/// Redacting: prints neither the column, the tag (both identify the name) nor
/// the secret state.
impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Prepared {{ request_len: {}, .. }}", self.request.len())
    }
}

/// Many lookups can be pending at once: the LinPIR secret of each query
/// travels in its `Prepared`, so `prepare(A)`, `prepare(B)`, `finish(A)`
/// decodes A's response with A's secret. `prepare` and `finish` take
/// `&mut self` (the PIR client is not thread-safe); a caller that shares a
/// `Core` holds a lock only around those two calls, never while the request
/// is in transit. The epoch changes when the PIR client is rebuilt, and
/// `finish` refuses a `Prepared` from an older epoch.
pub struct Core {
    header: Header,
    pir: PirClient,
    key: [u8; 16],
    client_builds: u32,
    epoch: u64,
}

/// Everything derived from a header, built before any state is replaced.
struct Derived {
    key: [u8; 16],
    params: Vec<u8>,
}

/// Largest accepted shape; real databases are far below these bounds, and
/// they keep a hostile header from driving huge allocations.
const MAX_ROWS: u64 = 65_536;
const MAX_COLS: u64 = 1_048_576;
const MAX_CELLS: u64 = 1 << 32;

fn check_shape(rows: u64, cols: u64) -> Result<(), CoreError> {
    if rows == 0 || cols == 0 {
        return Err(CoreError::BadHeader("empty database shape"));
    }
    if !rows.is_multiple_of(64) {
        return Err(CoreError::BadHeader("rows must be a multiple of 64"));
    }
    if rows > MAX_ROWS || cols > MAX_COLS {
        return Err(CoreError::BadHeader("database shape too large"));
    }
    if rows.checked_mul(cols).is_none_or(|c| c > MAX_CELLS) {
        return Err(CoreError::BadHeader("database shape too large"));
    }
    Ok(())
}

fn derive(header: &Header) -> Result<Derived, CoreError> {
    // Shape first: nothing is decoded or allocated for an absurd header.
    check_shape(header.rows, header.cols)?;
    let key: [u8; 16] = hex::decode(&header.hash_key_hex)
        .map_err(|_| CoreError::BadHeader("hash key is not hex"))?
        .try_into()
        .map_err(|_| CoreError::BadHeader("hash key must be 16 bytes"))?;
    let params = base64::engine::general_purpose::STANDARD
        .decode(&header.public_params_b64)
        .map_err(|_| CoreError::BadHeader("public params are not base64"))?;
    Ok(Derived { key, params })
}

fn build_client(header: &Header, d: &Derived) -> Result<PirClient, CoreError> {
    let pir = PirClient::new(header.rows, header.cols, &d.params)?;
    if pir.request_len() as u64 != header.request_len
        || pir.response_len() as u64 != header.response_len
    {
        return Err(CoreError::BadHeader(
            "frame lengths do not match the parameters",
        ));
    }
    Ok(pir)
}

impl Core {
    /// Decodes the public parameters and builds the PIR client.
    pub fn new(header: Header) -> Result<Self, CoreError> {
        let d = derive(&header)?;
        let pir = build_client(&header, &d)?;
        Ok(Core {
            header,
            pir,
            key: d.key,
            client_builds: 1,
            epoch: 0,
        })
    }

    /// Normalizes the name and builds the request frame. An invalid name
    /// produces no frame. Earlier `Prepared` values stay valid.
    pub fn prepare(&mut self, name: &str) -> Result<Prepared, CoreError> {
        let norm = normalize(name)?;
        let column = column_of(&self.key, &norm, self.header.cols);
        let tag = tag_of(&self.key, &norm);
        let (request, state) = self.pir.query_with_state(column, self.header.db_version)?;
        Ok(Prepared {
            request,
            column,
            tag,
            state,
            epoch: self.epoch,
        })
    }

    /// Decodes the response and looks for the prepared tag among all slots of
    /// the column. Every failure is `NotInLayer2`.
    pub fn finish(&mut self, prepared: &Prepared, response: Option<&[u8]>) -> Outcome {
        let Some(response) = response else {
            return Outcome::NotInLayer2;
        };
        if prepared.epoch != self.epoch {
            return Outcome::NotInLayer2;
        }
        match self.pir.decode_column_with_state(&prepared.state, response) {
            Ok(rows) => find_record(&rows, &prepared.tag),
            Err(_) => Outcome::NotInLayer2,
        }
    }

    /// Whether [`replace_header`](Self::replace_header) with `header` would keep
    /// the PIR client (same shape and public parameters). `false` for a header
    /// that cannot be used at all.
    pub fn keeps_client(&self, header: &Header) -> bool {
        derive(header).is_ok_and(|d| {
            header.rows == self.header.rows
                && header.cols == self.header.cols
                && Sha256::digest(&d.params).as_slice() == self.pir.params_fingerprint()
        })
    }

    /// Takes over `next` (a core built and warmed up elsewhere, so the heavy
    /// work happened outside any lock) as a client rebuild: every `Prepared`
    /// of this core becomes stale, as with `replace_header` and new parameters.
    pub fn adopt(&mut self, next: Core) {
        let (epoch, builds) = (self.epoch + 1, self.client_builds + 1);
        *self = next;
        self.epoch = epoch;
        self.client_builds = builds;
    }

    /// Switches to a new database version. The PIR client (with its pad
    /// cache) is kept when the public parameters and shape are unchanged;
    /// otherwise a new client is built. On error nothing changes.
    pub fn replace_header(&mut self, header: Header) -> Result<(), CoreError> {
        let d = derive(&header)?;
        let same_params = header.rows == self.header.rows
            && header.cols == self.header.cols
            && Sha256::digest(&d.params).as_slice() == self.pir.params_fingerprint();
        if same_params {
            if header.request_len != self.header.request_len
                || header.response_len != self.header.response_len
            {
                return Err(CoreError::BadHeader(
                    "frame lengths changed with equal parameters",
                ));
            }
        } else {
            self.pir = build_client(&header, &d)?;
            self.client_builds += 1;
            // Pending queries belonged to the old client.
            self.epoch += 1;
        }
        self.key = d.key;
        self.header = header;
        Ok(())
    }

    /// Whether `finish` would decode `prepared` (it was made by the current
    /// PIR client).
    pub fn is_pending(&self, prepared: &Prepared) -> bool {
        prepared.epoch == self.epoch
    }

    /// The header currently in use.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// SHA-256 of the public parameters in use.
    pub fn params_fingerprint(&self) -> [u8; 32] {
        self.pir.params_fingerprint()
    }

    /// How many PIR clients this core has built (1 after `new`).
    pub fn client_builds(&self) -> u32 {
        self.client_builds
    }
}

/// Searches all slots of a decoded column for `tag`. An empty or undecodable
/// slot is skipped, never treated as a match.
fn find_record(column_rows: &[u8], tag: &[u8; 8]) -> Outcome {
    for slot in slots_in_column(column_rows) {
        if let Some(record) = Record::decode(&slot) {
            if &record.tag == tag {
                return Outcome::Answer {
                    record,
                    layer: Layer::Layer2,
                };
            }
        }
    }
    Outcome::NotInLayer2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(tag: [u8; 8], last: u8) -> [u8; 64] {
        Record {
            tag,
            ttl: 60,
            unsigned: true,
            a: vec![[192, 0, 2, last]],
            aaaa: vec![],
        }
        .encode()
    }

    fn column(slots: &[[u8; 64]], total: usize) -> Vec<u8> {
        let mut v = vec![0u8; total * 64];
        for (i, s) in slots.iter().enumerate() {
            v[i * 64..(i + 1) * 64].copy_from_slice(s);
        }
        v
    }

    fn header_with(rows: u64, cols: u64) -> Header {
        Header {
            format: 1,
            method: "hintless-v1".into(),
            region: "eu".into(),
            db_version: 1,
            built_at: "2026-11-27T10:00:00Z".into(),
            rows,
            cols,
            slot_bytes: 64,
            hash_key_hex: "00".repeat(16),
            public_params_b64: String::new(),
            db_sha256: "ab".repeat(32),
            request_len: 0,
            response_len: 0,
        }
    }

    fn shape_error(rows: u64, cols: u64) -> Option<&'static str> {
        match Core::new(header_with(rows, cols)) {
            Err(CoreError::BadHeader(why)) => Some(why),
            _ => None,
        }
    }

    #[test]
    fn absurd_shapes_are_rejected_before_any_client_is_built() {
        for (rows, cols) in [
            (0, 64),
            (128, 0),
            (100, 64),           // not a multiple of 64
            (65_600, 64),        // rows > 65536 (and multiple of 64)
            (128, 1_048_577),    // cols > 1_048_576
            (65_536, 1_048_576), // product 2^36 > 2^32
            (65_536, 65_537),    // product just over 2^32
        ] {
            let why = shape_error(rows, cols);
            assert!(
                matches!(why, Some(w) if w.contains("shape") || w.contains("multiple")),
                "{rows}x{cols}: {why:?}"
            );
        }
    }

    #[test]
    fn largest_accepted_shapes_pass_the_shape_check() {
        // Not a shape error: the failure (if any) comes later, from the empty parameters.
        for (rows, cols) in [(64, 1), (2048, 40960), (65_536, 65_536), (4096, 1_048_576)] {
            let r = Core::new(header_with(rows, cols));
            assert!(
                !matches!(&r, Err(CoreError::BadHeader(w)) if w.contains("shape") || w.contains("multiple")),
                "{rows}x{cols}"
            );
        }
    }

    #[test]
    fn matching_tag_is_found_in_any_slot() {
        let col = column(&[slot([1; 8], 1), slot([2; 8], 2), slot([3; 8], 3)], 4);
        for (t, last) in [([1u8; 8], 1u8), ([2; 8], 2), ([3; 8], 3)] {
            match find_record(&col, &t) {
                Outcome::Answer { record, layer } => {
                    assert_eq!(layer, Layer::Layer2);
                    assert_eq!(record.a, vec![[192, 0, 2, last]]);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn missing_tag_in_occupied_column_is_not_in_layer2() {
        let col = column(&[slot([1; 8], 1), slot([2; 8], 2)], 4);
        assert_eq!(find_record(&col, &[9; 8]), Outcome::NotInLayer2);
    }

    #[test]
    fn empty_column_and_empty_slots_never_match() {
        assert_eq!(find_record(&vec![0u8; 256], &[1; 8]), Outcome::NotInLayer2);
        // Slot with a matching tag but unknown version does not decode: no match.
        let mut bad = slot([5; 8], 1);
        bad[8] = 99;
        assert_eq!(
            find_record(&column(&[bad], 2), &[5; 8]),
            Outcome::NotInLayer2
        );
    }
}
