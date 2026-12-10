//! The pair pool: a few relay/resolver pairs chosen by measured latency.
//!
//! A random pair from the whole list can put relay and resolver on different
//! continents (0.5 to 5 s per lookup was measured), and a random pair is
//! dominated by whichever operator runs the most servers (one operator stood
//! on one side of 94 % of the pairs). So the pool:
//!
//! - measures a sample of pairs drawn evenly over operator pairs (relay
//!   operator, resolver operator), and evenly within each operator pair;
//! - keeps the fastest healthy ones, at most a quarter of the places (2 of
//!   8) per relay operator and per resolver operator unless the pool could
//!   not be filled otherwise;
//! - hands them out evenly per operator pair;
//! - drops a pair after two failures in a row, until the next measurement.
//!
//! What `Layer3` counts as a failure of a pair (see `Layer3::run`):
//!
//! - a transport failure (timeout, network error, broken or tampered
//!   response);
//! - an error RCODE (SERVFAIL, REFUSED and the like) on a chain query the
//!   client builds itself: DNSKEY or DS of the root or of a top-level domain;
//! - an attempt cut off by the lookup's total deadline, unless it started
//!   with less than one exchange timeout of the budget left.
//!
//! A validated answer resets the count. Everything that depends on the
//! looked-up name (Bogus, Indeterminate, an error RCODE for any other query)
//! leaves it as it is, so nobody can empty the pool by making the user look
//! up names with broken or forged servers.
//!
//! The measurements carry no looked-up name: DNSCrypt fetches the resolver
//! certificate, ODoH asks `. NS`. No lock is held while measuring; the pool's
//! lock only guards short updates of its list.

use crate::dnscrypt::DnsCryptUpstream;
use crate::list::{norm, Pair, Protocol};
use crate::odoh::{OdohOpts, OdohUpstream};
use crate::upstream::TransportError;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// Time limit of one measurement.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Consecutive transport failures that remove a pair from the pool.
const EVICT_AFTER: u32 = 2;

/// Measures how long one pair takes to answer a query that carries no
/// looked-up name.
pub trait Probe {
    fn probe(&mut self, pair: &Pair, timeout: Duration) -> Result<Duration, TransportError>;
}

/// The real measurement: for DNSCrypt the certificate query through the
/// relay, for ODoH the query `. NS` with DO through the relay. Each
/// measurement uses a fresh transport (and so a fresh key).
#[derive(Debug, Clone, Copy, Default)]
pub struct NetProbe {
    pub odoh: OdohOpts,
}

impl Probe for NetProbe {
    fn probe(&mut self, pair: &Pair, timeout: Duration) -> Result<Duration, TransportError> {
        match pair.protocol {
            Protocol::DnsCrypt => DnsCryptUpstream::new(pair, timeout).measure_certificate(),
            Protocol::Odoh => OdohUpstream::new(pair, timeout, self.odoh).measure_root_ns(),
        }
    }
}

struct Entry {
    pair: Pair,
    failures: u32,
}

/// Measured pairs, fastest first. `Send + Sync`; share it with `Arc`.
pub struct PairPool {
    sample: usize,
    keep: usize,
    entries: Mutex<Vec<Entry>>,
}

/// The operator pair of a pair, in comparison form.
fn operators(p: &Pair) -> (String, String) {
    (norm(&p.relay.operator), norm(&p.resolver.operator))
}

/// Positions `0..len` grouped by operator pair (`ops(i)`), in a fixed (sorted) order.
fn groups_of(len: usize, ops: impl Fn(usize) -> (String, String)) -> Vec<Vec<usize>> {
    let mut by_ops: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for i in 0..len {
        by_ops.entry(ops(i)).or_default().push(i);
    }
    by_ops.into_values().collect()
}

/// Positions of `items` grouped by operator pair, in a fixed (sorted) order.
fn groups(items: &[Pair]) -> Vec<Vec<usize>> {
    groups_of(items.len(), |i| operators(&items[i]))
}

/// Most pairs the pool keeps with one relay operator, and with one resolver
/// operator, unless the pool cannot be filled otherwise.
fn per_operator_cap(keep: usize) -> usize {
    keep.div_ceil(4).max(1)
}

/// Fills up to `keep` places from `by_time` (fastest first): greedily, with
/// at most `per_operator_cap(keep)` pairs per relay operator and per resolver
/// operator; then, only if places are left, with the fastest of the rest.
fn select(by_time: &[(usize, (String, String))], keep: usize) -> Vec<usize> {
    let cap = per_operator_cap(keep);
    let mut relays: BTreeMap<&str, usize> = BTreeMap::new();
    let mut resolvers: BTreeMap<&str, usize> = BTreeMap::new();
    let mut taken = vec![false; by_time.len()];
    let mut out = Vec::with_capacity(keep);
    for (k, (i, (rel, res))) in by_time.iter().enumerate() {
        if out.len() == keep {
            break;
        }
        let (a, b) = (relays.entry(rel.as_str()).or_default(), resolvers.entry(res.as_str()).or_default());
        if *a < cap && *b < cap {
            *a += 1;
            *b += 1;
            taken[k] = true;
            out.push(*i);
        }
    }
    for (k, (i, _)) in by_time.iter().enumerate() {
        if out.len() == keep {
            break;
        }
        if !taken[k] {
            out.push(*i);
        }
    }
    out
}

impl PairPool {
    /// A pool that measures up to `sample` pairs per refresh and keeps the
    /// `keep` fastest healthy ones. Empty until the first `refresh`.
    pub fn new(sample: usize, keep: usize) -> PairPool {
        PairPool { sample, keep, entries: Mutex::new(Vec::new()) }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        // Every update is a single assignment or removal, so a panic elsewhere
        // cannot leave the list half changed.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Measures a sample of `pairs` and replaces the pool, as
    /// [`crate::Layer3::refresh_pool`] does with the pairs of its own list.
    /// The daemon uses `Layer3::refresh_pool`, so the pool never holds a pair
    /// the list in use does not allow; this form is for tests and tools.
    pub fn refresh(&self, pairs: &[Pair], probe: &mut dyn Probe, rng: &mut impl RngCore) {
        self.refresh_from(pairs.len(), |i| operators(&pairs[i]), |i| pairs[i].clone(), probe, rng);
    }

    /// Measures a sample of the `len` pairs `pair_at(0..len)` one after the
    /// other, each within `PROBE_TIMEOUT`, and replaces the pool with the
    /// fastest healthy ones (see `select` for the per-operator cap).
    /// The sample takes one pair from each operator pair (`ops(i)`, in
    /// comparison form) in random order, then a second from each, and so on,
    /// so no operator pair is measured twice before every other one has been
    /// measured once; the pair within an operator pair is random. Only the
    /// sampled pairs are built. No lock is held while measuring.
    pub(crate) fn refresh_from(
        &self,
        len: usize,
        ops: impl Fn(usize) -> (String, String),
        pair_at: impl Fn(usize) -> Pair,
        probe: &mut dyn Probe,
        rng: &mut impl RngCore,
    ) {
        let mut groups = groups_of(len, &ops);
        for g in &mut groups {
            g.shuffle(rng);
        }
        groups.shuffle(rng);
        let mut sample = Vec::with_capacity(self.sample.min(len));
        let mut round = 0;
        'rounds: while sample.len() < self.sample {
            let mut any = false;
            for g in &groups {
                if let Some(&i) = g.get(round) {
                    any = true;
                    sample.push(i);
                    if sample.len() == self.sample {
                        break 'rounds;
                    }
                }
            }
            if !any {
                break;
            }
            round += 1;
        }

        let mut healthy: Vec<(Duration, Pair)> = sample
            .into_iter()
            .filter_map(|i| {
                let pair = pair_at(i);
                probe.probe(&pair, PROBE_TIMEOUT).ok().map(|d| (d, pair))
            })
            .collect();
        // Stable: equal times keep the (random) sample order.
        healthy.sort_by_key(|(d, _)| *d);
        let by_time: Vec<(usize, (String, String))> =
            healthy.iter().enumerate().map(|(k, (_, p))| (k, operators(p))).collect();
        let mut chosen = select(&by_time, self.keep);
        chosen.sort_unstable();
        let fresh: Vec<Entry> = healthy
            .into_iter()
            .enumerate()
            .filter(|(k, _)| chosen.binary_search(k).is_ok())
            .map(|(_, (_, pair))| Entry { pair, failures: 0 })
            .collect();
        *self.lock() = fresh;
    }

    /// Up to `n` distinct pairs from the pool, in the order to try them:
    /// each one picks an operator pair uniformly among those left, then a
    /// pair within it uniformly. Empty when the pool is empty.
    pub fn choose(&self, n: usize, rng: &mut impl RngCore) -> Vec<Pair> {
        if n == 0 {
            return Vec::new();
        }
        // Clone the few pairs and let go of the lock before choosing.
        let pairs: Vec<Pair> = self.lock().iter().map(|e| e.pair.clone()).collect();
        let mut groups = groups(&pairs);
        let mut out = Vec::with_capacity(n.min(pairs.len()));
        while out.len() < n && !groups.is_empty() {
            let g = rng.random_range(0..groups.len());
            let k = rng.random_range(0..groups[g].len());
            let i = groups[g].swap_remove(k);
            if groups[g].is_empty() {
                groups.swap_remove(g);
            }
            out.push(pairs[i].clone());
        }
        out
    }

    /// The outcome of one attempt over `pair`: `ok` true for a validated
    /// answer, false for a failure of the pair (see the module docs). Two failures in a row remove the pair until the
    /// next `refresh`; a success resets the count. A pair not in the pool is
    /// ignored.
    pub fn report(&self, pair: &Pair, ok: bool) {
        let mut entries = self.lock();
        let Some(i) = entries.iter().position(|e| e.pair == *pair) else { return };
        if ok {
            entries[i].failures = 0;
            return;
        }
        entries[i].failures += 1;
        if entries[i].failures >= EVICT_AFTER {
            entries.remove(i);
        }
    }

    /// Consecutive failures of `pair` so far, or `None` when it is not in the
    /// pool. A failure is what `report(pair, false)` was called for: a
    /// transport failure, an error RCODE on a DNSKEY or DS query for the root
    /// or a top-level domain, or an attempt that used up the lookup's budget
    /// although it started with at least one exchange timeout left.
    pub fn failures(&self, pair: &Pair) -> Option<u32> {
        self.lock().iter().find(|e| e.pair == *pair).map(|e| e.failures)
    }

    /// Number of pairs in the pool.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when the pool holds no pair.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for PairPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairPool").field("sample", &self.sample).field("keep", &self.keep).field("len", &self.len()).finish()
    }
}
