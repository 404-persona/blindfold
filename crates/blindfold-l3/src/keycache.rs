//! A DNSSEC key cache shared between lookups.
//!
//! It keeps what one validated chain walk learned so the next lookup does not
//! have to walk from the trust anchor again:
//!
//! - the validated DNSKEY RRset of a zone apex, together with the DS set it
//!   was validated against;
//! - the validated outcome of a DS probe for a name below a signed zone: a
//!   secure zone cut (its DS RRset), a validated NSEC/NSEC3 proof that the
//!   name has no DS, or the proof that the zone is delegated without DS
//!   (`Insecure`).
//!
//! Rules:
//! - Only results of validations that succeeded are stored, and only after
//!   the whole lookup succeeded (see `resolve_validated_cached`). Nothing from
//!   a lookup that ended in `Bogus`, `Indeterminate` or a transport error is
//!   kept.
//! - An entry lives from the time it was validated until the earliest of its
//!   TTL, its RRSIG expiration and the lifetime of the chain above it. It is
//!   only used for a `now_unix` inside that window. The cache never reads a
//!   clock itself.
//! - The key is the normalized zone name plus a SHA-256 fingerprint of the
//!   trust anchors, so lookups with other anchors never share entries.
//! - It holds at most `max_zones` names. When full, the entry that expires
//!   first is removed.
//! - It lives in memory only, and its `Debug` output holds no names.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use hickory_proto::dnssec::rdata::{DNSKEY, DS};
use hickory_proto::rr::Name;

use crate::dnssec::Probe;

/// SHA-256 over the trust anchors.
pub(crate) type AnchorPrint = [u8; 32];

type Key = (String, AnchorPrint);

#[derive(Clone)]
struct Window {
    /// When the data was validated.
    from: u64,
    /// First second at which it may no longer be used.
    until: u64,
}

impl Window {
    fn covers(&self, now: u64) -> bool {
        self.from <= now && now < self.until
    }
}

#[derive(Clone)]
struct KeysEntry {
    keys: Vec<DNSKEY>,
    /// The DS set the keys were validated against.
    ds: Vec<DS>,
    window: Window,
}

#[derive(Clone)]
struct ProbeEntry {
    probe: Probe,
    window: Window,
}

#[derive(Default)]
struct Entry {
    keys: Option<KeysEntry>,
    probe: Option<ProbeEntry>,
}

impl Entry {
    /// When nothing in the entry can be used any more.
    fn until(&self) -> u64 {
        let k = self.keys.as_ref().map_or(0, |k| k.window.until);
        let p = self.probe.as_ref().map_or(0, |p| p.window.until);
        k.max(p)
    }
}

/// Something learned during one lookup, stored once the lookup succeeded.
pub(crate) enum Learned {
    Keys {
        apex: Name,
        keys: Vec<DNSKEY>,
        ds: Vec<DS>,
        from: u64,
        until: u64,
    },
    Probe {
        child: Name,
        probe: Probe,
        from: u64,
        until: u64,
    },
}

/// DNSKEY and DS results shared between lookups. `Send + Sync`, with an
/// internal lock that is only held for a map access.
pub struct KeyCache {
    max_zones: usize,
    map: Mutex<HashMap<Key, Entry>>,
}

impl KeyCache {
    /// A cache for at most `max_zones` names (zone apexes and probed names).
    /// `0` stores nothing.
    pub fn new(max_zones: usize) -> KeyCache {
        KeyCache {
            max_zones,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Number of names held.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when no name is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Entry>> {
        // A panic elsewhere while holding the lock leaves a consistent map
        // (every update is a single insert or remove), so keep using it.
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Validated keys of `apex`, if they were validated against the same DS
    /// set and are valid at `now`. Returns the keys and their end of life.
    pub(crate) fn keys(
        &self,
        apex: &Name,
        print: &AnchorPrint,
        ds: &[DS],
        now: u64,
    ) -> Option<(Vec<DNSKEY>, u64)> {
        let map = self.lock();
        let k = map.get(&(normalize(apex), *print))?.keys.as_ref()?;
        (k.window.covers(now) && same_ds(&k.ds, ds)).then(|| (k.keys.clone(), k.window.until))
    }

    /// The validated DS probe outcome for `child`, if valid at `now`.
    pub(crate) fn probe(
        &self,
        child: &Name,
        print: &AnchorPrint,
        now: u64,
    ) -> Option<(Probe, u64)> {
        let map = self.lock();
        let p = map.get(&(normalize(child), *print))?.probe.as_ref()?;
        p.window
            .covers(now)
            .then(|| (p.probe.clone(), p.window.until))
    }

    /// Stores what a successful lookup learned.
    pub(crate) fn store(&self, print: &AnchorPrint, learned: Vec<Learned>) {
        if self.max_zones == 0 {
            return;
        }
        let mut map = self.lock();
        for l in learned {
            match l {
                Learned::Keys {
                    apex,
                    keys,
                    ds,
                    from,
                    until,
                } => {
                    if until > from {
                        let window = Window { from, until };
                        self.slot(&mut map, &apex, print).keys =
                            Some(KeysEntry { keys, ds, window });
                    }
                }
                Learned::Probe {
                    child,
                    probe,
                    from,
                    until,
                } => {
                    if until > from {
                        let window = Window { from, until };
                        self.slot(&mut map, &child, print).probe =
                            Some(ProbeEntry { probe, window });
                    }
                }
            }
        }
    }

    /// The entry for `name`, made room for when it is new.
    fn slot<'m>(
        &self,
        map: &'m mut HashMap<Key, Entry>,
        name: &Name,
        print: &AnchorPrint,
    ) -> &'m mut Entry {
        let key = (normalize(name), *print);
        if !map.contains_key(&key) {
            while map.len() >= self.max_zones {
                let first = map
                    .iter()
                    .min_by_key(|(_, e)| e.until())
                    .map(|(k, _)| k.clone());
                match first {
                    Some(k) => map.remove(&k),
                    None => break,
                };
            }
        }
        map.entry(key).or_default()
    }
}

impl fmt::Debug for KeyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyCache")
            .field("len", &self.len())
            .field("max_zones", &self.max_zones)
            .finish()
    }
}

/// Lowercase, fully qualified presentation form.
fn normalize(name: &Name) -> String {
    let mut n = name.to_lowercase();
    n.set_fqdn(true);
    n.to_ascii()
}

/// Same DS records, in any order.
fn same_ds(a: &[DS], b: &[DS]) -> bool {
    a.len() == b.len() && a.iter().all(|d| b.contains(d)) && b.iter().all(|d| a.contains(d))
}
