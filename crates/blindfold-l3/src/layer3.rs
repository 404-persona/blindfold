//! The layer-3 orchestrator: picks relay/resolver pairs, runs one lookup
//! through one pair at a time and validates DNSSEC through that same transport.

use crate::dnscrypt::DnsCryptUpstream;
use crate::dnssec::{resolve_validated_cached, DnssecError, TrustAnchors, Validated};
use crate::keycache::KeyCache;
use crate::rrset::{resolve_rrset_validated, ValidatedRrset};
use crate::list::{draw, norm, Pair, PairIndex, Protocol, ServerList};
use crate::odoh::{OdohOpts, OdohUpstream};
use crate::pool::{PairPool, Probe};
use crate::stamp::Stamp;
use std::collections::{HashMap, HashSet};
use crate::upstream::{TransportError, Upstream};
use rand::rngs::{OsRng, StdRng};
use rand::SeedableRng;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct Layer3Opts {
    /// Most pairs tried for one lookup (transport failures only).
    pub max_pairs: usize,
    /// Timeout of one exchange with a relay.
    pub timeout: Duration,
    /// Deadline for a whole lookup over all pairs and all queries (DS and DNSKEY included).
    pub total_timeout: Duration,
    pub odoh: OdohOpts,
    /// DNSKEY and DS results shared between lookups. `None`: a cache for one
    /// lookup only.
    pub key_cache: Option<Arc<KeyCache>>,
    /// Measured pairs tried before the random choice, and told the outcome
    /// of every attempt. Fill it with [`Layer3::refresh_pool`], which only
    /// measures this list's pairs. Pool pairs the list does not allow are
    /// never used. `None` or empty: only the random choice.
    pub pool: Option<Arc<PairPool>>,
}

impl Default for Layer3Opts {
    fn default() -> Self {
        Layer3Opts {
            max_pairs: 3,
            timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(10),
            odoh: OdohOpts::default(),
            key_cache: None,
            pool: None,
        }
    }
}

/// A validated answer and the pair that carried it, as (name, operator).
#[derive(Debug, Clone)]
pub struct L3Answer {
    pub validated: Validated,
    pub relay: (String, String),
    pub resolver: (String, String),
}

/// Why a lookup failed. Never contains the queried name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3Error {
    /// The list yields no usable pair.
    NoPairs,
    /// Every pair tried failed at the transport level.
    AllPairsFailed,
    /// The operating system could not supply randomness for the pair choice.
    Entropy,
    /// Validation failed. Not retried on another pair, so the name is not spread.
    Dnssec(DnssecError),
}

impl fmt::Display for L3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            L3Error::NoPairs => write!(f, "serverlistan ger inget användbart par av ombud och resolver"),
            L3Error::AllPairsFailed => write!(f, "alla prövade par misslyckades med nätverksfel"),
            L3Error::Entropy => write!(f, "operativsystemet kunde inte ge slumptal"),
            L3Error::Dnssec(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for L3Error {}

/// Ends a lookup at a fixed point in time: after the deadline no new exchange starts.
struct DeadlineUpstream {
    inner: Box<dyn Upstream>,
    deadline: Instant,
    /// Set when an exchange was refused because the deadline had passed.
    expired: bool,
}

impl Upstream for DeadlineUpstream {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError> {
        if Instant::now() >= self.deadline {
            self.expired = true;
            return Err(TransportError::Timeout);
        }
        self.inner.exchange(query)
    }
}

/// An answer and the pair that carried it: (relay, resolver) as (name, operator).
type Carried<T> = (T, (String, String), (String, String));

type Factory = Box<dyn Fn(&Pair) -> Box<dyn Upstream> + Send + Sync>;

pub struct Layer3 {
    list: ServerList,
    /// The usable pairs per protocol, computed once (no duplicates).
    dnscrypt: Vec<PairIndex>,
    odoh: Vec<PairIndex>,
    /// Every usable pair as (relay, resolver) positions, and the positions of
    /// each stamp, so a pair from the pool can be checked against the list.
    allowed: HashSet<(u32, u32)>,
    relay_at: HashMap<Stamp, Vec<u32>>,
    resolver_at: HashMap<Stamp, Vec<u32>>,
    anchors: TrustAnchors,
    opts: Layer3Opts,
    factory: Factory,
}

impl Layer3 {
    pub fn new(list: ServerList, anchors: TrustAnchors, opts: Layer3Opts) -> Result<Layer3, L3Error> {
        let (timeout, odoh) = (opts.timeout, opts.odoh);
        let factory: Factory = Box::new(move |pair: &Pair| -> Box<dyn Upstream> {
            match pair.protocol {
                Protocol::DnsCrypt => Box::new(DnsCryptUpstream::new(pair, timeout)),
                Protocol::Odoh => Box::new(OdohUpstream::new(pair, timeout, odoh)),
            }
        });
        Self::build(list, anchors, opts, factory)
    }

    /// Like `new`, with the transport construction replaced (for tests).
    #[cfg(feature = "testzone")]
    pub fn with_transport_factory(list: ServerList, anchors: TrustAnchors, opts: Layer3Opts, factory: Factory) -> Result<Layer3, L3Error> {
        Self::build(list, anchors, opts, factory)
    }

    fn build(list: ServerList, anchors: TrustAnchors, opts: Layer3Opts, factory: Factory) -> Result<Layer3, L3Error> {
        let (dnscrypt, odoh): (Vec<PairIndex>, Vec<PairIndex>) =
            list.pair_indices().into_iter().partition(|p| p.protocol == Protocol::DnsCrypt);
        // max_pairs == 0 would make every lookup fail without trying anything.
        if (dnscrypt.is_empty() && odoh.is_empty()) || opts.max_pairs == 0 {
            return Err(L3Error::NoPairs);
        }
        let allowed = dnscrypt.iter().chain(odoh.iter()).map(|i| (i.relay, i.resolver)).collect();
        let mut relay_at: HashMap<Stamp, Vec<u32>> = HashMap::new();
        for (i, r) in list.relays().iter().enumerate() {
            relay_at.entry(r.stamp.clone()).or_default().push(i as u32);
        }
        let mut resolver_at: HashMap<Stamp, Vec<u32>> = HashMap::new();
        for (i, r) in list.resolvers().iter().enumerate() {
            resolver_at.entry(r.stamp.clone()).or_default().push(i as u32);
        }
        Ok(Layer3 { list, dnscrypt, odoh, allowed, relay_at, resolver_at, anchors, opts, factory })
    }

    /// True if `pair` is one of this list's usable pairs, server for server
    /// (names, operators, stamps and pinned configuration).
    fn in_list(&self, pair: &Pair) -> bool {
        let (Some(rels), Some(ress)) = (self.relay_at.get(&pair.relay.stamp), self.resolver_at.get(&pair.resolver.stamp)) else {
            return false;
        };
        rels.iter().any(|&li| {
            ress.iter().any(|&ri| {
                self.allowed.contains(&(li, ri))
                    && self.list.relays()[li as usize] == pair.relay
                    && self.list.resolvers()[ri as usize] == pair.resolver
            })
        })
    }

    /// Measures a sample of this list's usable pairs and refills the pool
    /// (see [`PairPool::refresh`]). Does nothing without a pool. Only the
    /// sampled pairs are cloned. Takes a few seconds per unreachable pair, so
    /// it runs outside any lookup; no lock is held while measuring.
    pub fn refresh_pool(&self, probe: &mut dyn Probe, rng: &mut impl rand::RngCore) {
        let Some(pool) = &self.opts.pool else { return };
        let all: Vec<PairIndex> = self.dnscrypt.iter().chain(self.odoh.iter()).copied().collect();
        let (relays, resolvers) = (self.list.relays(), self.list.resolvers());
        let relay_ops: Vec<String> = relays.iter().map(|s| norm(&s.operator)).collect();
        let resolver_ops: Vec<String> = resolvers.iter().map(|s| norm(&s.operator)).collect();
        pool.refresh_from(
            all.len(),
            |i| (relay_ops[all[i].relay as usize].clone(), resolver_ops[all[i].resolver as usize].clone()),
            |i| self.list.pair_at(all[i]),
            probe,
            rng,
        );
    }

    /// The pairs one lookup tries, in order: first the pool's choice (if a
    /// pool is set), limited to pairs this list allows, then distinct pairs
    /// drawn at random, DNSCrypt before ODoH, up to `max_pairs` in all and
    /// without duplicates. Costs O(max_pairs) plus the (small) pool.
    fn choose(&self, rng: &mut impl rand::RngCore) -> Vec<Pair> {
        let n = self.opts.max_pairs;
        let mut chosen: Vec<Pair> = match &self.opts.pool {
            // The whole pool (at most a few pairs), so pairs the list refuses
            // do not take the places of allowed ones.
            Some(p) => p.choose(usize::MAX, rng).into_iter().filter(|q| self.in_list(q)).take(n).collect(),
            None => Vec::new(),
        };
        if chosen.len() >= n {
            return chosen;
        }
        // `n` distinct random pairs hold at most `chosen.len()` duplicates of
        // the pool's pairs, so this always fills up to `n` when the list can.
        for (p, i) in draw(self.dnscrypt.len(), self.odoh.len(), n, rng) {
            if chosen.len() >= n {
                break;
            }
            let pair = self.list.pair_at(if p == Protocol::DnsCrypt { self.dnscrypt[i] } else { self.odoh[i] });
            if !chosen.contains(&pair) {
                chosen.push(pair);
            }
        }
        chosen
    }

    /// The shared key cache, or a cache for this lookup only.
    fn with_cache<T>(&self, f: impl FnOnce(&KeyCache) -> T) -> T {
        match &self.opts.key_cache {
            Some(c) => f(c),
            None => f(&KeyCache::new(0)),
        }
    }

    /// Resolves an already normalized name. Every attempt gets a new
    /// transport instance; all queries of an attempt (including DS and DNSKEY)
    /// go through it. Only transport failures move on to the next pair.
    pub fn resolve(&self, normalized_name: &str) -> Result<L3Answer, L3Error> {
        let (validated, relay, resolver) = self.with_cache(|cache| {
            self.run(|up, now| resolve_validated_cached(up, normalized_name, &self.anchors, now, cache))
        })?;
        Ok(L3Answer { validated, relay, resolver })
    }

    /// Resolves the RRset of type `qtype` for an already normalized name,
    /// with the same pair rules and deadlines as [`Layer3::resolve`].
    /// Returns the answer and the pair that carried it, as (name, operator).
    pub fn resolve_rrset(
        &self,
        normalized_name: &str,
        qtype: u16,
    ) -> Result<Carried<ValidatedRrset>, L3Error> {
        self.with_cache(|cache| {
            self.run(|up, now| resolve_rrset_validated(up, normalized_name, qtype, &self.anchors, now, cache))
        })
    }

    /// Runs `lookup` through up to `max_pairs` pairs, a new transport per
    /// attempt, within the total deadline.
    fn run<T>(
        &self,
        lookup: impl Fn(&mut dyn Upstream, u64) -> Result<T, DnssecError>,
    ) -> Result<Carried<T>, L3Error> {
        // Fail closed: an unreadable clock or one before 1970 must not become
        // time 0 in signature checks.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| L3Error::Dnssec(DnssecError::Indeterminate))?
            .as_secs();
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| L3Error::Entropy)?;
        let chosen = self.choose(&mut rng);
        // The deadline starts after the choice, so it only bounds network work.
        let deadline = Instant::now() + self.opts.total_timeout;
        for pair in &chosen {
            if Instant::now() >= deadline {
                break;
            }
            // An attempt that starts with less than one exchange timeout left
            // may be cut off by the lookup's budget through no fault of the pair.
            let late = deadline.saturating_duration_since(Instant::now()) < self.opts.timeout;
            let mut up = DeadlineUpstream { inner: (self.factory)(pair), deadline, expired: false };
            let result = lookup(&mut up, now);
            if let Some(pool) = &self.opts.pool {
                match &result {
                    Ok(_) => pool.report(pair, true),
                    // Cut off by the budget after a late start: not the pair's fault.
                    Err(DnssecError::Transport(_)) if up.expired && late => {}
                    // A transport failure, or a pair that used up the whole
                    // budget by itself.
                    Err(DnssecError::Transport(_)) => pool.report(pair, false),
                    // The resolver failed the client's own DNSKEY or DS query
                    // for the root or a top-level domain: no name decides that.
                    Err(DnssecError::UpstreamRcode { chain_top: true }) => pool.report(pair, false),
                    // An error code for any other query, Bogus and
                    // Indeterminate depend on the looked-up name, and anyone
                    // can make the user look up a name with broken or forged
                    // servers: neutral, the count stays as it is.
                    Err(DnssecError::UpstreamRcode { chain_top: false })
                    | Err(DnssecError::Bogus)
                    | Err(DnssecError::Indeterminate) => {}
                }
            }
            match result {
                Ok(answer) => {
                    return Ok((
                        answer,
                        (pair.relay.name.clone(), pair.relay.operator.clone()),
                        (pair.resolver.name.clone(), pair.resolver.operator.clone()),
                    ))
                }
                Err(DnssecError::Transport(_)) => continue,
                Err(e) => return Err(L3Error::Dnssec(e)),
            }
        }
        Err(L3Error::AllPairsFailed)
    }
}
