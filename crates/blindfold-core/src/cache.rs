//! In-memory answer cache. No I/O and no clock: the caller passes the time.
//!
//! Entries from layers 1 and 2 may be served stale (with a short OS TTL) after
//! they expire, since those answers come from the signed copy and the PIR
//! database, but for at most `MAX_STALE_SECS` past their TTL (RFC 8767; the
//! layer 2 database is rebuilt about that often). Layer 3 answers, including
//! negative ones, are never served stale. Names that fail `normalize` are not
//! cached: `put` ignores them and `get` returns `None`.

use crate::Layer;
use blindfold_proto::normalize;
use std::collections::BTreeMap;

/// TTL handed to the system for a stale answer.
pub const OS_TTL_STALE: u32 = 30;

/// How long past its TTL a layer 1 or 2 entry may still be served stale.
pub const MAX_STALE_SECS: u64 = 6 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnssecStatus {
    Validated,
    BuilderChecked,
    Unsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CachedAnswer {
    pub a: Vec<[u8; 4]>,
    pub aaaa: Vec<[u8; 16]>,
    pub layer: Layer,
    pub dnssec: DnssecStatus,
    pub stored_unix: u64,
    pub ttl: u32,
    /// A negative answer: the name has no addresses (no A and no AAAA).
    pub negative: bool,
    /// With `negative`: the name does not exist (NXDOMAIN), not just NODATA.
    pub nxdomain: bool,
    /// Layer 3: the CNAME chains the A and the AAAA lookup followed, as
    /// opaque records (wire format) served before the addresses. Empty for
    /// layers 1 and 2, which have no chains.
    pub cname_a: Vec<Vec<u8>>,
    pub cname_aaaa: Vec<Vec<u8>>,
}

/// Redacting: never prints addresses.
impl core::fmt::Debug for CachedAnswer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "CachedAnswer {{ layer: {:?}, dnssec: {:?}, negative: {}, .. }}",
            self.layer, self.dnssec, self.negative
        )
    }
}

struct Entry {
    ans: CachedAnswer,
    seq: u64,
}

/// Bounded cache; evicts the entry that was stored longest ago.
pub struct Cache {
    max_entries: usize,
    next_seq: u64,
    entries: BTreeMap<String, Entry>,
    /// Insertion order: sequence number to key, for O(log n) eviction.
    order: BTreeMap<u64, String>,
}

/// Redacting: never prints names or addresses.
impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Cache {{ entries: {}, max_entries: {} }}",
            self.entries.len(),
            self.max_entries
        )
    }
}

impl Cache {
    pub fn new(max_entries: usize) -> Self {
        Cache {
            max_entries,
            next_seq: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn put(&mut self, name: &str, ans: CachedAnswer) {
        let Ok(key) = normalize(name) else { return };
        if self.max_entries == 0 {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.order.remove(&old.seq);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.order.insert(seq, key.clone());
        self.entries.insert(key, Entry { ans, seq });
        while self.entries.len() > self.max_entries {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    /// Returns the answer, its freshness and the TTL to give the system. A
    /// fresh answer gets its remaining TTL; a stale layer 1/2 answer gets
    /// `OS_TTL_STALE`. An expired layer 3 answer, and a layer 1/2 answer more
    /// than `MAX_STALE_SECS` past its TTL, is dropped and gives `None`.
    pub fn get(&mut self, name: &str, now_unix: u64) -> Option<(CachedAnswer, Freshness, u32)> {
        let key = normalize(name).ok()?;
        let entry = self.entries.get(&key)?;
        let age = now_unix.saturating_sub(entry.ans.stored_unix);
        let ttl = u64::from(entry.ans.ttl);
        if age < ttl {
            return Some((entry.ans.clone(), Freshness::Fresh, (ttl - age) as u32));
        }
        if entry.ans.layer == Layer::Layer3 || age >= ttl.saturating_add(MAX_STALE_SECS) {
            self.remove_key(&key);
            return None;
        }
        Some((entry.ans.clone(), Freshness::Stale, OS_TTL_STALE))
    }

    fn remove_key(&mut self, key: &str) {
        if let Some(e) = self.entries.remove(key) {
            self.order.remove(&e.seq);
        }
    }

    /// Removes the entry for `name`, if any.
    pub fn remove(&mut self, name: &str) {
        if let Ok(key) = normalize(name) {
            self.remove_key(&key);
        }
    }

    /// Removes every entry that came from `layer` (for example all layer 2
    /// entries when the PIR database changes version).
    pub fn remove_layer(&mut self, layer: Layer) {
        let keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| e.ans.layer == layer)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            self.remove_key(&k);
        }
    }
}
