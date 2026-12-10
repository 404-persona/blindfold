//! The lookup flow: cache, layer 1, layer 2, layer 3, in that order.

use crate::layer1::{self, is_url, Layer1};
use crate::layer2::{http_agent_with, L2Fail, Layer2, Timing};
use crate::policy::{is_local_name, is_localhost, route, Answer, Rcode, Route};
use crate::serverhost::{AddrSource, Found, HostResolver};
use crate::{AddrAnswer, ClientConfig, ClientError, OS_TTL_LAYER3_MAX, OS_TTL_SHORT};
use blindfold_core::{lookup_local, Cache, CachedAnswer, DnssecStatus, Freshness, Layer, Outcome, SplitView};
use blindfold_l3::{DnssecError, L3Error, Layer3, Proof};
use blindfold_proto::{normalize, Record, WitnessEntry};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record as DnsRecord};
use hickory_proto::serialize::binary::BinDecodable;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The time in Unix seconds, for the cache's TTLs.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Arc::new(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
}

/// Most background refreshes of stale layer 2 answers running at once. A
/// stale hit beyond that is still served; the next hit tries again.
const MAX_REFRESHES: usize = 8;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

/// Most negative answers for other record types kept at once.
const MAX_NEG_ENTRIES: usize = 10_000;

/// The CNAME chains (wire format) of the A and the AAAA lookup in layer 3.
/// Empty for layers 1 and 2.
#[derive(Default)]
struct Chains {
    a: Vec<Vec<u8>>,
    aaaa: Vec<Vec<u8>>,
}

/// Layer 3 records in wire format as answer records, each with `ttl`. A
/// record that does not decode fails the lookup (SERVFAIL), it is never
/// left out.
fn decode(wire: &[Vec<u8>], ttl: u32) -> Result<Vec<DnsRecord>, ClientError> {
    wire.iter()
        .map(|w| {
            let mut r = DnsRecord::from_bytes(w)
                .map_err(|_| ClientError::Layer3(L3Error::Dnssec(DnssecError::Indeterminate)))?;
            r.ttl = ttl;
            Ok(r)
        })
        .collect()
}

/// Key of a negative answer for another record type in the negative cache:
/// the type in decimal, a dot, the name (one to one, since the type has no
/// dot).
fn neg_key(norm: &str, qtype: u16) -> String {
    format!("{qtype}.{norm}")
}

/// The query name as an owner name (fully qualified).
fn owner_name(norm: &str) -> Result<Name, ClientError> {
    Name::from_ascii(norm)
        .map(|mut n| {
            n.set_fqdn(true);
            n
        })
        .map_err(|_| ClientError::InvalidName)
}

/// The A or AAAA answer from the address flow's result. Layers 1 and 2 have
/// no chain: the records are owned by the query name. A layer 3 answer has
/// the chain first, then the addresses, owned by the chain's last name.
fn address_answer(owner: Name, qtype: u16, ans: AddrAnswer, chains: Chains) -> Result<Answer, ClientError> {
    let is_a = qtype == QTYPE_A;
    let found = if is_a { !ans.a.is_empty() } else { !ans.aaaa.is_empty() };
    // NXDOMAIN and empty answers: 30 s at most.
    let os_ttl = if found { ans.os_ttl } else { ans.os_ttl.min(OS_TTL_SHORT) };
    let mut records = decode(if is_a { &chains.a } else { &chains.aaaa }, os_ttl)?;
    let target = match records.last().map(|r| &r.data) {
        Some(RData::CNAME(c)) => c.0.clone(),
        _ => owner,
    };
    if is_a {
        records.extend(ans.a.iter().map(|a| DnsRecord::from_rdata(target.clone(), os_ttl, RData::A(A(*a)))));
    } else {
        records.extend(ans.aaaa.iter().map(|a| DnsRecord::from_rdata(target.clone(), os_ttl, RData::AAAA(AAAA(*a)))));
    }
    Ok(Answer {
        records,
        rcode: if ans.nxdomain { Rcode::NxDomain } else { Rcode::NoError },
        layer: ans.layer,
        dnssec: ans.dnssec,
        os_ttl,
        protected: ans.layer != Some(Layer::Layer3),
        from_cache: ans.from_cache,
    })
}

/// The answer for `localhost` and names under it (RFC 6761 section 6.3):
/// A gives 127.0.0.1, AAAA gives ::1, every other type an empty NOERROR.
/// Made on the computer; nothing is sent.
fn loopback_answer(norm: &str, qtype: u16) -> Result<Answer, ClientError> {
    let owner = owner_name(norm)?;
    let data = match qtype {
        QTYPE_A => Some(RData::A(A(Ipv4Addr::LOCALHOST))),
        QTYPE_AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
        _ => None,
    };
    let mut ans = Answer::local(Rcode::NoError, OS_TTL_SHORT);
    ans.records = data.into_iter().map(|d| DnsRecord::from_rdata(owner.clone(), OS_TTL_SHORT, d)).collect();
    Ok(ans)
}

/// A witness ready for [`Client::from_parts`]: a URL that passed the local
/// check (fetched only when layer 2 is needed) or a file's entries, read once.
pub struct Witness {
    url: Option<String>,
    entries: Option<Vec<WitnessEntry>>,
}

/// Checks a witness source locally: a URL must be allowed, a file is read and
/// parsed. Makes no request.
pub fn read_witness(src: Option<&str>) -> Result<Option<Witness>, ClientError> {
    match src {
        None => Ok(None),
        Some(u) if is_url(u) => {
            layer1::check_witness_url(u)?;
            Ok(Some(Witness { url: Some(u.to_string()), entries: None }))
        }
        Some(f) => Ok(Some(Witness { url: None, entries: Some(layer1::read_witness_file(f)?) })),
    }
}

/// What a lookup went through, for a front end that shows details (the CLI).
/// Filled as far as the lookup got, also when it ends in an error. Carries no
/// name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trace {
    /// Split-view status of the layer 1 copy or the layer 2 header used.
    pub split: Option<SplitView>,
    /// The layer 2 query, when one was made.
    pub layer2: Option<Timing>,
    /// The TTL of the record as the answering layer gave it (before the cap
    /// for the operating system).
    pub ttl: Option<u32>,
    /// Layer 3 proved or reported that the name has no addresses (NXDOMAIN or
    /// NODATA).
    pub layer3_nx: bool,
    /// Time spent in layer 3.
    pub layer3_time: Option<Duration>,
    /// With the second channel on: whether the layer 1 copy or the layer 2
    /// header used was listed there too. `None`: the channel is off.
    pub second: Option<bool>,
    /// Layer 2 was skipped because its header waits for the second channel.
    pub awaiting_second: bool,
}

/// Layers 1 and 2 carry the builder's flag; the client cannot validate those
/// records itself without asking outsiders about the name.
fn builder_status(unsigned: bool) -> DnssecStatus {
    if unsigned {
        DnssecStatus::Unsigned
    } else {
        DnssecStatus::BuilderChecked
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn layer2_entry(record: &Record, now: u64) -> CachedAnswer {
    CachedAnswer {
        a: record.a.clone(),
        aaaa: record.aaaa.clone(),
        layer: Layer::Layer2,
        dnssec: builder_status(record.unsigned),
        stored_unix: now,
        ttl: record.ttl,
        negative: false,
        nxdomain: false,
        cname_a: Vec::new(),
        cname_aaaa: Vec::new(),
    }
}

/// A name whose stale layer 2 answer is being refreshed; removed from
/// `Inner::refreshing` on drop.
struct Refreshing {
    inner: Arc<Inner>,
    key: String,
}

impl Drop for Refreshing {
    fn drop(&mut self) {
        lock(&self.inner.refreshing).remove(&self.key);
    }
}

/// The lookup flow. `Send + Sync`: share it between threads with an `Arc`.
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    state: Option<PathBuf>,
    pubkey: Option<[u8; 32]>,
    file_witness: Option<Vec<WitnessEntry>>,
    /// The witness file `file_witness` was read from, read again by
    /// `reload_layer1` so that it checks a synced copy against the same
    /// witness the sync did.
    witness_file: Option<String>,
    url_witness: bool,
    layer1: RwLock<Option<Arc<Layer1>>>,
    layer2: Option<Layer2>,
    layer3: Option<Layer3>,
    cache: Arc<Mutex<Cache>>,
    /// Negative layer 3 answers (NXDOMAIN, NODATA) for record types other
    /// than A and AAAA, for 30 s, keyed by [`neg_key`], at most
    /// `MAX_NEG_ENTRIES`. Apart from the
    /// address cache, so that such an answer never hides a layer 1 or 2
    /// answer. In memory only.
    neg: Mutex<Cache>,
    /// Names whose stale layer 2 answer is being refreshed right now. In
    /// memory only, and empty again when the refresh ends.
    refreshing: Mutex<HashSet<String>>,
    clock: Clock,
    /// Set by [`Client::set_stale_hook`]: called when layer 2 is stale, and
    /// a stale layer 2 sends the lookup on to layer 3.
    stale_hook: OnceLock<StaleHook>,
    /// The second channel is on.
    second: bool,
}

/// What [`Client::set_stale_hook`] calls. It gets no name, only how many
/// PIR lookups so far got a usable answer from the server (so the hook can
/// tell that layer 2 has worked since it was last stale), and must not
/// block. It returns whether the lookup that found layer 2 stale may go on
/// to layer 3 (true only while a sync is on its way and for a short time).
pub type StaleHook = Box<dyn Fn(u64) -> bool + Send + Sync>;

impl Client {
    /// Loads and verifies everything local (witness file, local copy). Makes
    /// no request: a URL witness and the server's header are fetched by the
    /// first lookup that needs layer 2.
    pub fn new(cfg: ClientConfig) -> Result<Client, ClientError> {
        Self::new_with_clock(cfg, system_clock())
    }

    /// Like [`new`](Self::new), with the time taken from `clock` (Unix seconds).
    pub fn new_with_clock(cfg: ClientConfig, clock: Clock) -> Result<Client, ClientError> {
        let witness = read_witness(cfg.witness.as_deref())?;
        Self::from_parts(cfg, witness, clock)
    }

    /// Like [`new_with_clock`](Self::new_with_clock) with the witness already
    /// read by [`read_witness`]; `cfg.witness` is not used.
    pub fn from_parts(cfg: ClientConfig, witness: Option<Witness>, clock: Clock) -> Result<Client, ClientError> {
        Self::build(cfg, witness, clock, None)
    }

    /// Like [`new`](Self::new), for a client whose local copy is kept up to
    /// date by [`sync_layer1`](crate::sync_layer1): when `cfg.state` holds no
    /// copy yet, layer 1 stays empty (a lookup goes on to layer 2 or 3) until
    /// [`reload_layer1`](Self::reload_layer1) after the first sync. A copy
    /// that is there but cannot be read or verified (another public key, a
    /// broken file, a format this version cannot read) is left out the same
    /// way, and its error comes back next to the client, for the caller to
    /// report; the next sync replaces it. A missing public key is still an
    /// error.
    pub fn new_awaiting_sync(cfg: ClientConfig) -> Result<(Client, Option<ClientError>), ClientError> {
        let witness = read_witness(cfg.witness.as_deref())?;
        let mut unusable = None;
        let c = Self::build(cfg, witness, system_clock(), Some(&mut unusable))?;
        Ok((c, unusable))
    }

    /// `awaiting`: `Some` for [`new_awaiting_sync`](Self::new_awaiting_sync),
    /// which takes the error of a copy that does not load.
    fn build(
        cfg: ClientConfig,
        witness: Option<Witness>,
        clock: Clock,
        awaiting: Option<&mut Option<ClientError>>,
    ) -> Result<Client, ClientError> {
        let allow_no_copy = awaiting.is_some();
        let (witness_url, file_witness) = match witness {
            Some(w) => (w.url, w.entries),
            None => (None, None),
        };
        let url_witness = witness_url.is_some();
        let witness_file = cfg.witness.clone().filter(|w| file_witness.is_some() && !is_url(w));
        let l1 = match &cfg.state {
            Some(dir) if allow_no_copy && !dir.join("CURRENT").exists() => None,
            Some(dir) => {
                let pubkey = cfg.pubkey.ok_or_else(|| {
                    ClientError::Layer1(
                        "ingen publik nyckel angiven: ge --pubkey <hex> (eller bygg klienten med BLINDFOLD_PUBKEY)"
                            .into(),
                    )
                })?;
                match (layer1::load_layer1(dir, &pubkey, file_witness.as_deref(), url_witness), awaiting) {
                    (Ok(l), _) => Some(Arc::new(l)),
                    (Err(e), Some(slot)) => {
                        *slot = Some(e);
                        None
                    }
                    (Err(e), None) => return Err(e),
                }
            }
            None => None,
        };
        let cache = Arc::new(Mutex::new(Cache::new(cfg.cache_entries)));
        let neg = Mutex::new(Cache::new(cfg.cache_entries.min(MAX_NEG_ENTRIES)));
        let witness2 = cfg.witness2.clone();
        let hosts = cfg.hosts.clone();
        let layer2 = cfg
            .server
            .as_deref()
            .map(|s| Layer2::new(s, witness_url, file_witness.clone(), witness2.clone(), cache.clone(), http_agent_with(hosts.clone())));
        let inner = Arc::new(Inner {
            state: cfg.state,
            pubkey: cfg.pubkey,
            file_witness,
            witness_file,
            url_witness,
            layer1: RwLock::new(l1),
            layer2,
            layer3: cfg.lager3,
            cache,
            neg,
            refreshing: Mutex::new(HashSet::new()),
            clock,
            stale_hook: OnceLock::new(),
            second: witness2.is_some(),
        });
        let source: Weak<dyn AddrSource> = Arc::downgrade(&inner) as Weak<Inner>;
        if let Some(h) = &hosts {
            h.attach(source.clone());
        }
        if let Some(w2) = &witness2 {
            // The second channel's host is looked up as the server's is:
            // through this client's own layer 1 and then layer 3, never the
            // system resolver (see `serverhost`). With the client's resolver
            // when it has one (the daemon), else with one of its own.
            let h = hosts.clone().unwrap_or_else(|| {
                let own = HostResolver::new();
                own.attach(source.clone());
                own
            });
            w2.set_resolver(h);
        }
        Ok(Client { inner })
    }

    /// Reads the local copy from `state` again, after a sync. A witness file
    /// is read again too, as the sync did. On error, and when the copy on
    /// disk is older than the one in use, the copy in use is kept. A changed
    /// manifest pin makes the next layer 2 lookup fetch and check the header
    /// again.
    pub fn reload_layer1(&self) -> Result<(), ClientError> {
        let i = &self.inner;
        let (Some(dir), Some(pubkey)) = (&i.state, &i.pubkey) else {
            return Err(ClientError::Layer1("ingen lokal kopia är konfigurerad".into()));
        };
        let reread;
        let witness = match &i.witness_file {
            Some(f) => {
                reread = layer1::read_witness_file(f)?;
                Some(reread.as_slice())
            }
            None => i.file_witness.as_deref(),
        };
        let l1 = layer1::load_layer1(dir, pubkey, witness, i.url_witness)?;
        let version = l1.store.version();
        let mut slot = i.layer1.write().unwrap_or_else(|e| e.into_inner());
        let old_version = slot.as_ref().map(|o| o.store.version());
        if old_version.is_some_and(|v| version < v) {
            return Err(ClientError::Layer1(
                "kopian på disk är äldre än den som används, den som används behålls".into(),
            ));
        }
        *slot = Some(Arc::new(l1));
        drop(slot);
        if old_version.is_some_and(|v| v != version) {
            // Answers from the old copy are not served any more.
            lock(&i.cache).remove_layer(Layer::Layer1);
        }
        Ok(())
    }

    /// Whether a Blindfold server is configured (layer 2 and sync).
    pub fn has_server(&self) -> bool {
        self.inner.layer2.is_some()
    }

    /// Whether a local copy is loaded (layer 1).
    pub fn has_layer1(&self) -> bool {
        self.inner.current_layer1().is_some()
    }

    /// Layer 3, when it is on: for measuring its pair pool
    /// ([`Layer3::refresh_pool`]).
    pub fn layer3(&self) -> Option<&Layer3> {
        self.inner.layer3.as_ref()
    }

    /// Fetches the server's header again and checks it (witness, manifest
    /// pin). Contains no name. Lookups keep running meanwhile. A new database
    /// version removes the layer 2 answers from the cache. A header that
    /// does not match the pin calls the stale hook.
    pub fn refresh_header(&self) -> Result<(), ClientError> {
        self.refresh_header_by(None)
    }

    /// Like [`refresh_header`](Self::refresh_header), cut off after `limit`
    /// in all (witness and header).
    pub fn refresh_header_within(&self, limit: Duration) -> Result<(), ClientError> {
        self.refresh_header_by(Some(Instant::now() + limit))
    }

    fn refresh_header_by(&self, deadline: Option<Instant>) -> Result<(), ClientError> {
        let Some(l2) = &self.inner.layer2 else {
            return Err(ClientError::Layer2("ingen server är konfigurerad".into()));
        };
        let pin = self.inner.pin();
        l2.refresh(pin.as_deref(), deadline).map(|_| ()).map_err(|f| self.inner.failed_layer2(f).0)
    }

    /// For a front end that keeps the local copy up to date (the daemon):
    /// `hook` is called, without a name, whenever layer 2 turns out to be
    /// stale, that is the server's header does not match the manifest pin of
    /// the local copy, or the server refuses the query frame as an old
    /// version also after a fresh header. The hook should start a sync of
    /// layer 1. When it returns true, the lookup that found layer 2 stale
    /// goes on to layer 3, as without a server, instead of failing; without
    /// layer 3, or when it returns false, it fails as before (SERVFAIL).
    /// Without a hook (the CLI) a stale layer 2 is an error. Set once; a
    /// second call is ignored.
    pub fn set_stale_hook(&self, hook: StaleHook) {
        let _ = self.inner.stale_hook.set(hook);
    }

    /// How many background refreshes of stale layer 2 answers are running.
    pub fn refreshes_in_flight(&self) -> usize {
        lock(&self.inner.refreshing).len()
    }

    /// The A and AAAA addresses of `name`.
    pub fn resolve_addr(&self, name: &str) -> Result<AddrAnswer, ClientError> {
        self.resolve_addr_traced(name, &mut Trace::default())
    }

    /// Like [`resolve_addr`](Self::resolve_addr), and records in `trace` what
    /// the lookup went through.
    pub fn resolve_addr_traced(&self, name: &str, trace: &mut Trace) -> Result<AddrAnswer, ClientError> {
        // Validate before anything else. The name is normalized once here and
        // used as is by every layer.
        let norm = normalize(name).map_err(|_| ClientError::InvalidName)?;
        // localhost and names under it: the loopback addresses (RFC 6761
        // section 6.3), nothing sent.
        if is_localhost(&norm) {
            return Ok(AddrAnswer {
                a: vec![Ipv4Addr::LOCALHOST],
                aaaa: vec![Ipv6Addr::LOCALHOST],
                nxdomain: false,
                layer: None,
                dnssec: None,
                os_ttl: OS_TTL_SHORT,
                from_cache: false,
                stale: false,
                relay: None,
                resolver: None,
            });
        }
        // A local name never leaves the computer: NXDOMAIN, nothing sent.
        if is_local_name(&norm) {
            return Ok(AddrAnswer {
                a: Vec::new(),
                aaaa: Vec::new(),
                nxdomain: true,
                layer: None,
                dnssec: None,
                os_ttl: OS_TTL_SHORT,
                from_cache: false,
                stale: false,
                relay: None,
                resolver: None,
            });
        }
        self.addresses(norm, trace).map(|(ans, _)| ans)
    }

    /// The answer to one query of type `qtype` for `name`, by the rules of
    /// [`route`], which runs on the normalized name before anything else:
    /// - A and AAAA go through the cache and the layers like
    ///   [`resolve_addr`](Self::resolve_addr);
    /// - HTTPS and SVCB get an empty answer, PTR and local names NXDOMAIN,
    ///   and the types that are no ordinary RRset NOTIMP, all without
    ///   sending anything;
    /// - every other type goes to layer 3 only, never to layer 2 or the
    ///   Blindfold server (without layer 3: [`ClientError::NoLayer3`]).
    ///
    /// An invalid name is [`ClientError::InvalidName`] and sends nothing.
    pub fn resolve(&self, name: &str, qtype: u16) -> Result<Answer, ClientError> {
        let norm = normalize(name).map_err(|_| ClientError::InvalidName)?;
        match route(&norm, qtype) {
            Route::LocalEmpty => Ok(Answer::local(Rcode::NoError, OS_TTL_SHORT)),
            Route::LocalNxdomain => Ok(Answer::local(Rcode::NxDomain, OS_TTL_SHORT)),
            Route::NotImplemented => Ok(Answer::local(Rcode::NotImp, 0)),
            Route::Loopback => loopback_answer(&norm, qtype),
            Route::Layers => self.address_records(norm, qtype),
            Route::Layer3Only => self.inner.layer3_only(&norm, qtype),
        }
    }

    /// The part of [`resolve`](Self::resolve) that needs no network: the
    /// rules of [`route`] (local names, HTTPS, SVCB, PTR, NOTIMP and invalid
    /// names), the address cache (also a stale layer 2 entry, refreshed in
    /// the background as by `resolve`), the negative cache for other record
    /// types, and layer 1. `None`: the answer needs the network (layer 2 or
    /// layer 3); call `resolve`. Never waits for a network request, so a
    /// front end can answer these at once while slow lookups wait elsewhere.
    pub fn resolve_local(&self, name: &str, qtype: u16) -> Option<Result<Answer, ClientError>> {
        let Ok(norm) = normalize(name) else {
            return Some(Err(ClientError::InvalidName));
        };
        match route(&norm, qtype) {
            Route::LocalEmpty => Some(Ok(Answer::local(Rcode::NoError, OS_TTL_SHORT))),
            Route::LocalNxdomain => Some(Ok(Answer::local(Rcode::NxDomain, OS_TTL_SHORT))),
            Route::NotImplemented => Some(Ok(Answer::local(Rcode::NotImp, 0))),
            Route::Loopback => Some(loopback_answer(&norm, qtype)),
            Route::Layers => {
                let owner = match owner_name(&norm) {
                    Ok(o) => o,
                    Err(e) => return Some(Err(e)),
                };
                let now = (self.inner.clock)();
                let (ans, chains) = self.local_addresses(&norm, now, &mut Trace::default()).0?;
                Some(address_answer(owner, qtype, ans, chains))
            }
            Route::Layer3Only => self.inner.negative_hit(&norm, qtype, (self.inner.clock)()).map(Ok),
        }
    }

    /// A or AAAA records for a normalized name.
    fn address_records(&self, norm: String, qtype: u16) -> Result<Answer, ClientError> {
        let owner = owner_name(&norm)?;
        let (ans, chains) = self.addresses(norm, &mut Trace::default())?;
        address_answer(owner, qtype, ans, chains)
    }

    /// The cache, then layer 1: what the address flow answers without the
    /// network. Also returns the layer 1 copy in use (for its pin).
    #[allow(clippy::type_complexity)]
    fn local_addresses(
        &self,
        norm: &str,
        now: u64,
        trace: &mut Trace,
    ) -> (Option<(AddrAnswer, Chains)>, Option<Arc<Layer1>>) {
        let i = &self.inner;
        if let Some((hit, negative, chains)) = i.cached(norm, now) {
            trace.ttl = Some(hit.os_ttl);
            trace.layer3_nx = negative;
            if hit.stale {
                // Served at once; a fresh copy is fetched from layer 2 in the
                // background (never from layer 3).
                Inner::spawn_refresh(&self.inner, norm.to_string());
            }
            return (Some((hit, chains)), None);
        }

        let l1 = i.current_layer1();
        if let Some(l1) = &l1 {
            // Layer 1 first. A hit makes no request at all.
            if let Some(Outcome::Local { entry }) = lookup_local(&l1.store, norm) {
                trace.split = Some(l1.split);
                trace.second = i.second.then_some(l1.second);
                trace.ttl = Some(entry.ttl);
                let ans = AddrAnswer {
                    a: entry.a.iter().map(|a| Ipv4Addr::from(*a)).collect(),
                    aaaa: entry.aaaa.iter().map(|a| Ipv6Addr::from(*a)).collect(),
                    nxdomain: false,
                    layer: Some(Layer::Layer1),
                    dnssec: Some(builder_status(entry.unsigned)),
                    os_ttl: entry.ttl.min(OS_TTL_SHORT),
                    from_cache: false,
                    stale: false,
                    relay: None,
                    resolver: None,
                };
                return (Some((ans, Chains::default())), Some(l1.clone()));
            }
        }
        (None, l1)
    }

    /// The address flow for a normalized name: cache, layer 1, layer 2,
    /// layer 3. Also returns layer 3's CNAME chains.
    fn addresses(&self, norm: String, trace: &mut Trace) -> Result<(AddrAnswer, Chains), ClientError> {
        let i = &self.inner;
        let now = (i.clock)();

        let (hit, l1) = self.local_addresses(&norm, now, trace);
        if let Some(hit) = hit {
            return Ok(hit);
        }

        // Without a server, a layer 1 miss goes straight to layer 3.
        let Some(l2) = &i.layer2 else {
            return i.layer3(&norm, now, trace);
        };
        let pin = l1.as_ref().map(|l| l.pin.as_str());
        // Failures outside the query's content are errors here (after one
        // more try with a fresh header), never a reason for layer 3. The
        // exception is a stale layer 2 with a stale hook (the daemon): the
        // server has a version the local copy does not know yet, the hook
        // starts a sync, and until then the lookup goes on as without a
        // server.
        let (split, t) = match l2.lookup(&norm, pin) {
            Ok(v) => v,
            // The header waits for the second channel: no PIR query, and the
            // name goes on to layer 3 as without a server. Nothing about it
            // reaches the Blindfold server.
            Err(f) if f.pending => {
                trace.awaiting_second = true;
                return match &i.layer3 {
                    Some(_) => i.layer3(&norm, now, trace),
                    None => Err(f.err),
                };
            }
            Err(f) => {
                let (err, go_on) = i.failed_layer2(f);
                if go_on {
                    return i.layer3(&norm, now, trace);
                }
                return Err(err);
            }
        };
        trace.split = Some(split);
        trace.second = l2.has_second().then_some(true);
        trace.layer2 = Some(t.timing);
        match t.outcome {
            Outcome::Answer { record, .. } => {
                trace.ttl = Some(record.ttl);
                let entry = layer2_entry(&record, now);
                let dnssec = entry.dnssec;
                lock(&i.cache).put(&norm, entry);
                Ok((AddrAnswer {
                    a: record.a.iter().map(|a| Ipv4Addr::from(*a)).collect(),
                    aaaa: record.aaaa.iter().map(|a| Ipv6Addr::from(*a)).collect(),
                    nxdomain: false,
                    layer: Some(Layer::Layer2),
                    dnssec: Some(dnssec),
                    os_ttl: record.ttl.min(OS_TTL_SHORT),
                    from_cache: false,
                    stale: false,
                    relay: None,
                    resolver: None,
                }, Chains::default()))
            }
            // Layer 3 only after layer 2 has answered "not here", never in
            // parallel, and nothing more is sent to the Blindfold server.
            Outcome::NotInLayer2 => i.layer3(&norm, now, trace),
            Outcome::InvalidName => Err(ClientError::InvalidName),
            // A local hit is returned above; the PIR path never produces it.
            Outcome::Local { .. } => Err(ClientError::Layer2("oväntat svar".into())),
        }
    }
}

impl Inner {
    fn current_layer1(&self) -> Option<Arc<Layer1>> {
        self.layer1.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn pin(&self) -> Option<String> {
        self.current_layer1().map(|l| l.pin.clone())
    }

    /// The error of a failed layer 2 step, and whether the lookup may go on
    /// to layer 3: a stale one calls the stale hook, which decides.
    fn failed_layer2(&self, f: L2Fail) -> (ClientError, bool) {
        let answered = self.layer2.as_ref().map_or(0, Layer2::answered);
        let go_on = f.stale && self.stale_hook.get().is_some_and(|h| h(answered));
        (f.err, go_on)
    }

    /// A cache hit, whether it is a negative answer, and its CNAME chains.
    fn cached(&self, norm: &str, now: u64) -> Option<(AddrAnswer, bool, Chains)> {
        let (ans, fresh, os_ttl) = lock(&self.cache).get(norm, now)?;
        let os_ttl = match (fresh, ans.layer) {
            (Freshness::Fresh, Layer::Layer3) => os_ttl,
            (Freshness::Fresh, _) => os_ttl.min(OS_TTL_SHORT),
            (Freshness::Stale, _) => OS_TTL_SHORT,
        };
        let hit = AddrAnswer {
            a: ans.a.iter().map(|a| Ipv4Addr::from(*a)).collect(),
            aaaa: ans.aaaa.iter().map(|a| Ipv6Addr::from(*a)).collect(),
            nxdomain: ans.negative && ans.nxdomain,
            layer: Some(ans.layer),
            dnssec: Some(ans.dnssec),
            os_ttl,
            from_cache: true,
            stale: fresh == Freshness::Stale,
            relay: None,
            resolver: None,
        };
        Some((hit, ans.negative, Chains { a: ans.cname_a, aaaa: ans.cname_aaaa }))
    }

    /// Refreshes a stale layer 2 answer in the background, at most one
    /// refresh per name and `MAX_REFRESHES` in all.
    fn spawn_refresh(this: &Arc<Inner>, norm: String) {
        if this.layer2.is_none() {
            return;
        }
        {
            let mut r = lock(&this.refreshing);
            if r.len() >= MAX_REFRESHES || !r.insert(norm.clone()) {
                return;
            }
        }
        // The guard takes the name out of `refreshing` when the refresh ends,
        // also when it panics, and when the thread never starts (the closure
        // and the guard in it are then dropped).
        let guard = Refreshing { inner: this.clone(), key: norm };
        let _ = std::thread::Builder::new().name("blindfold-refresh".into()).spawn(move || {
            guard.inner.refresh_layer2(&guard.key);
        });
    }

    /// The same layer 2 path as a lookup, without layer 3. An answer replaces
    /// the entry; "not in layer 2" removes it; an error keeps the stale entry.
    fn refresh_layer2(&self, norm: &str) {
        let Some(l2) = &self.layer2 else { return };
        let pin = self.pin();
        let t = match l2.lookup(norm, pin.as_deref()) {
            Ok((_, t)) => t,
            Err(f) => {
                self.failed_layer2(f);
                return;
            }
        };
        let now = (self.clock)();
        match t.outcome {
            Outcome::Answer { record, .. } => lock(&self.cache).put(norm, layer2_entry(&record, now)),
            Outcome::NotInLayer2 => lock(&self.cache).remove(norm),
            _ => {}
        }
    }

    /// Layer 3 for a normalized name. No fallback: a failure is an error, and
    /// the error never contains the name.
    fn layer3(&self, norm: &str, now: u64, trace: &mut Trace) -> Result<(AddrAnswer, Chains), ClientError> {
        let Some(l3) = &self.layer3 else {
            return Err(ClientError::NoLayer3);
        };
        let t = Instant::now();
        let r = l3.resolve(norm);
        trace.layer3_time = Some(t.elapsed());
        let ans = r.map_err(ClientError::Layer3)?;
        let v = ans.validated;
        trace.ttl = Some(v.ttl);
        trace.layer3_nx = v.nx;
        let dnssec = match v.proof {
            Proof::Secure => DnssecStatus::Validated,
            Proof::Insecure => DnssecStatus::Unsigned,
        };
        // The validated TTL already respects the signatures' validity. A
        // negative answer (NXDOMAIN or no addresses) gets 30 s.
        let os_ttl = if v.nx { OS_TTL_SHORT } else { v.ttl.min(OS_TTL_LAYER3_MAX) };
        // Never cached longer than the system is told, and an expired layer 3
        // entry (also a negative one) is dropped, not served stale. Caching
        // the negative answer keeps repeated queries for the name from
        // spreading it to more relay and resolver pairs.
        if os_ttl > 0 {
            lock(&self.cache).put(
                norm,
                CachedAnswer {
                    a: v.a.iter().map(|a| a.octets()).collect(),
                    aaaa: v.aaaa.iter().map(|a| a.octets()).collect(),
                    layer: Layer::Layer3,
                    dnssec,
                    stored_unix: now,
                    ttl: os_ttl,
                    negative: v.nx,
                    nxdomain: v.nxdomain,
                    cname_a: v.cname_a.clone(),
                    cname_aaaa: v.cname_aaaa.clone(),
                },
            );
        }
        let chains = Chains { a: v.cname_a, aaaa: v.cname_aaaa };
        Ok((AddrAnswer {
            a: v.a,
            aaaa: v.aaaa,
            nxdomain: v.nxdomain,
            layer: Some(Layer::Layer3),
            dnssec: Some(dnssec),
            os_ttl,
            from_cache: false,
            stale: false,
            relay: Some(ans.relay),
            resolver: Some(ans.resolver),
        }, chains))
    }

    /// A cached negative layer 3 answer for another record type.
    fn negative_hit(&self, norm: &str, qtype: u16, now: u64) -> Option<Answer> {
        let (hit, _, os_ttl) = lock(&self.neg).get(&neg_key(norm, qtype), now)?;
        Some(Answer {
            records: Vec::new(),
            rcode: if hit.nxdomain { Rcode::NxDomain } else { Rcode::NoError },
            layer: Some(Layer::Layer3),
            dnssec: Some(hit.dnssec),
            os_ttl,
            protected: false,
            from_cache: true,
        })
    }

    /// Another record type: layer 3 only, never layer 2 or the Blindfold
    /// server. Positive answers are not cached; NXDOMAIN and NODATA are, for
    /// 30 s, apart from the address cache.
    fn layer3_only(&self, norm: &str, qtype: u16) -> Result<Answer, ClientError> {
        let now = (self.clock)();
        let key = neg_key(norm, qtype);
        if let Some(hit) = self.negative_hit(norm, qtype, now) {
            return Ok(hit);
        }
        let Some(l3) = &self.layer3 else {
            return Err(ClientError::NoLayer3);
        };
        let (v, _relay, _resolver) = l3.resolve_rrset(norm, qtype).map_err(ClientError::Layer3)?;
        let dnssec = match v.proof {
            Proof::Secure => DnssecStatus::Validated,
            Proof::Insecure => DnssecStatus::Unsigned,
        };
        // Decoded with a placeholder TTL first: whether the answer is empty
        // decides the TTL.
        let mut records = decode(&v.records, 0)?;
        let found = records.iter().any(|r| u16::from(r.record_type()) == qtype);
        let os_ttl = if v.nxdomain || !found { OS_TTL_SHORT } else { v.ttl.min(OS_TTL_LAYER3_MAX) };
        for r in &mut records {
            r.ttl = os_ttl;
        }
        // Only a negative answer without a chain is cached: from the cache
        // it is served without records.
        if (v.nxdomain || !found) && records.is_empty() {
            lock(&self.neg).put(
                &key,
                CachedAnswer {
                    a: Vec::new(),
                    aaaa: Vec::new(),
                    layer: Layer::Layer3,
                    dnssec,
                    stored_unix: now,
                    ttl: os_ttl,
                    negative: true,
                    nxdomain: v.nxdomain,
                    cname_a: Vec::new(),
                    cname_aaaa: Vec::new(),
                },
            );
        }
        Ok(Answer {
            records,
            rcode: if v.nxdomain { Rcode::NxDomain } else { Rcode::NoError },
            layer: Some(Layer::Layer3),
            dnssec: Some(dnssec),
            os_ttl,
            protected: false,
            from_cache: false,
        })
    }
}

/// The server's and the witness's host names: layer 1, then layer 3. Never
/// the cache of looked-up names, never layer 2.
impl AddrSource for Inner {
    fn layer1(&self, host: &str) -> Option<Found> {
        let l1 = self.current_layer1()?;
        let Some(Outcome::Local { entry }) = lookup_local(&l1.store, host) else { return None };
        let mut addrs: Vec<IpAddr> = entry.a.iter().map(|a| IpAddr::from(*a)).collect();
        addrs.extend(entry.aaaa.iter().map(|a| IpAddr::from(*a)));
        Some(Found { addrs, ttl: entry.ttl, layer: Layer::Layer1, dnssec: builder_status(entry.unsigned) })
    }

    fn layer3(&self, host: &str) -> Result<Found, String> {
        // A local name never leaves the computer (`localhost` is answered
        // before this, without any lookup).
        if is_local_name(host) {
            return Err("namnet är ett lokalt namn och lämnar aldrig datorn".into());
        }
        let l3 = self
            .layer3
            .as_ref()
            .ok_or_else(|| "namnet finns inte i lager 1 och lager 3 är inte påslaget".to_string())?;
        let ans = l3.resolve(host).map_err(|e| format!("lager 3 kunde inte lösa upp namnet: {e}"))?;
        let v = ans.validated;
        if v.nx {
            return Err("namnet har ingen adress (lager 3)".into());
        }
        let mut addrs: Vec<IpAddr> = v.a.iter().map(|a| IpAddr::from(*a)).collect();
        addrs.extend(v.aaaa.iter().map(|a| IpAddr::from(*a)));
        let dnssec = match v.proof {
            Proof::Secure => DnssecStatus::Validated,
            Proof::Insecure => DnssecStatus::Unsigned,
        };
        Ok(Found { addrs, ttl: v.ttl, layer: Layer::Layer3, dnssec })
    }
}
