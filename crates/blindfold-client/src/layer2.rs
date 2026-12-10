//! Layer 2: the blind PIR query to the Blindfold server, and the HTTP helpers
//! shared with layer 1's sync.
//!
//! One `Core` serves every lookup. It sits behind a mutex that is held only
//! while a query is built (`prepare`) and while a response is decoded
//! (`finish`). The HTTP request in between runs without any lock, so many PIR
//! queries can be in flight at once; each `Prepared` carries the secret of its
//! own query. Setting up the header (first use and refresh) runs without the
//! core lock; a new PIR client is built and warmed up before it is put in.
//!
//! "Fail rather than unprotected": a failure that does not depend on the
//! query's content (no usable HTTP answer, or a PIR client that changed under
//! the query) gets one fresh header and one more try. If that fails too the
//! lookup is an error, never a trip to layer 3. Only an answer that decodes
//! without the wanted tag (or not at all) is `NotInLayer2`.
//!
//! One kind of failure is marked *stale* ([`L2Fail::stale`]): the server's
//! header does not match the manifest pin of the local copy, or the server
//! refuses the query frame (HTTP 400 or 409, an old database version) also
//! after a fresh header. Both mean that the server has a new version and the
//! local copy has not been synced yet. The client decides what a stale
//! failure leads to (see `Client::set_stale_hook`).
//!
//! After a failed setup the next one waits [`SETUP_RETRY_AFTER`] (before the
//! first header was ever installed only `startup_retry_after`: 2, 4, 8,
//! 16 s, so that a first start does not wait half a minute), also for
//! the second try of a lookup: until then the failure is given again at once,
//! without a request. A header that does not match the pin is not used any
//! more. A frame refused with a header that was just fetched and matches the
//! pin (the second try of a lookup, or the first after a new setup) counts
//! as a failed setup the same way. A stale server therefore gets, from
//! lookups, at most two PIR queries, one witness and one header in the first
//! round, and one PIR query, one witness and one header per
//! `SETUP_RETRY_AFTER` after that.

use crate::layer1::{load_witness, LayerError, MSG_NOT_WITNESSED};
use crate::second::{SecondChannel, Verdict};
use crate::serverhost::{host_name_of, startup_retry_after, AgentResolver, HostResolver};
use crate::ClientError;
use blindfold_core::{header_verified, Cache, Core, CoreError, Layer, Outcome, SplitView};
use blindfold_proto::{Header, WitnessEntry};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

/// Upper bound for the header download. A real header is about 0.5 KiB (the
/// public parameters are derived from seeds), so 64 KiB leaves ample room.
const MAX_HEADER_BYTES: u64 = 64 * 1024;

/// After a failed setup of layer 2, the next attempt waits at least this long.
pub const SETUP_RETRY_AFTER: Duration = Duration::from_secs(30);

/// How long a lookup waits for a setup another lookup has started.
const SETUP_WAIT: Duration = Duration::from_secs(2);

/// A name that is never sent: a `prepare` with it builds the pad of a new
/// PIR client before the client is used.
const WARMUP_NAME: &str = "warmup.blindfold.invalid";

const MSG_NO_USABLE_ANSWER: &str = "servern gav inget användbart svar på den blinda frågan";

/// The HTTP agent for the Blindfold server and a URL witness, and the
/// resolver of their host names when the client resolves them itself.
#[derive(Clone)]
pub struct Http {
    agent: ureq::Agent,
    hosts: Option<Arc<HostResolver>>,
}

impl Http {
    /// An agent from [`http_builder`] (for example with other TLS roots in
    /// a test) and the resolver it was built with.
    #[doc(hidden)]
    pub fn from_parts(agent: ureq::Agent, hosts: Option<Arc<HostResolver>>) -> Http {
        Http { agent, hosts }
    }

    pub fn agent(&self) -> &ureq::Agent {
        &self.agent
    }

    /// After a request to `url` failed: a failed connection makes the host
    /// name be resolved again (see [`HostResolver::connection_failed`]).
    pub(crate) fn note(&self, url: &str, e: &ureq::Error) {
        let (Some(hosts), ureq::Error::Transport(t)) = (&self.hosts, e) else { return };
        if matches!(t.kind(), ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Io) {
            if let Some(h) = host_name_of(url) {
                hosts.connection_failed(&h);
            }
        }
    }
}

/// The agent's settings. With `hosts` every host name is resolved by it,
/// never by the system; TLS is still checked against the URL's host name.
#[doc(hidden)]
pub fn http_builder(hosts: Option<&Arc<HostResolver>>) -> ureq::AgentBuilder {
    let b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(120))
        .timeout_write(Duration::from_secs(60))
        // A redirect would send the query somewhere the user did not choose.
        .redirects(0);
    match hosts {
        Some(h) => b.resolver(AgentResolver(h.clone())).try_proxy_from_env(false),
        None => b,
    }
}

/// The HTTP agent for the Blindfold server and a URL witness, with the
/// system's resolver (the CLI).
pub fn http_agent() -> Http {
    http_agent_with(None)
}

/// Like [`http_agent`], with host names resolved by `hosts` when given.
pub fn http_agent_with(hosts: Option<Arc<HostResolver>>) -> Http {
    Http { agent: http_builder(hosts.as_ref()).build(), hosts }
}

/// A layer 2 failure, and whether it is stale: the server has a newer
/// version than the local copy (its header does not match the manifest
/// pin, or it refuses the query frame as an old version). Carries no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct L2Fail {
    pub err: ClientError,
    pub stale: bool,
    /// The header is in the server's witness but not (yet) in the second
    /// channel: no PIR query is made, and the lookup goes on to layer 3.
    pub pending: bool,
}

impl From<ClientError> for L2Fail {
    fn from(err: ClientError) -> L2Fail {
        L2Fail { err, stale: false, pending: false }
    }
}

pub(crate) fn read_limited(resp: ureq::Response, limit: u64) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    resp.into_reader()
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "kunde inte läsa svaret från servern".to_string())?;
    if buf.len() as u64 > limit {
        return Err("svaret från servern är större än väntat".into());
    }
    Ok(buf)
}

fn status_error(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("servern svarade med HTTP {code}"),
        ureq::Error::Transport(_) => "kunde inte nå servern".to_string(),
    }
}

/// The error of a request cut off by its deadline.
pub(crate) const MSG_DEADLINE: &str = "hämtningen tog för lång tid och avbröts";

/// The time left until `deadline`, or the deadline's error.
pub(crate) fn time_left(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| MSG_DEADLINE.to_string())
}

/// `GET {server}{path}`, at most `limit` bytes. With `deadline` the whole
/// request, body included, ends by then.
pub(crate) fn get_file(
    http: &Http,
    server: &str,
    path: &str,
    limit: u64,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    let url = format!("{server}{path}");
    let mut req = http.agent.get(&url);
    if let Some(d) = deadline {
        req = req.timeout(time_left(d)?);
    }
    let past = |e: String| if deadline.is_some_and(|d| Instant::now() >= d) { MSG_DEADLINE.to_string() } else { e };
    let resp = req.call().map_err(|e| {
        http.note(&url, &e);
        past(status_error(e))
    })?;
    read_limited(resp, limit).map_err(past)
}

/// Fetches and parses `/v1/header`; returns the header and the exact bytes the
/// server delivered (the manifest pin and the witness are checked over them).
pub fn fetch_header(http: &Http, server: &str) -> Result<(Header, Vec<u8>), String> {
    fetch_header_within(http, server, None)
}

/// Like [`fetch_header`]; with `deadline` the request ends by then.
pub fn fetch_header_within(
    http: &Http,
    server: &str,
    deadline: Option<Instant>,
) -> Result<(Header, Vec<u8>), String> {
    let body = get_file(http, server, "/v1/header", MAX_HEADER_BYTES, deadline)?;
    let header = serde_json::from_slice(&body).map_err(|_| "ogiltigt versionshuvud".to_string())?;
    Ok((header, body))
}

/// Why `POST /v1/pir` gave no usable body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PirFail {
    /// No HTTP answer, non-200, or the body broke off: not about the query.
    Transport,
    /// A 200 with a body longer than a response: treated like a body that
    /// does not decode.
    Oversized,
    /// HTTP 400 or 409: the server refused the frame. A frame of the right
    /// length is refused when it was built for another database version,
    /// so this says the header in use is old; not about the query.
    Rejected,
}

/// `POST /v1/pir`. Nothing is retried here, and no name is involved.
fn post_pir(http: &Http, server: &str, request: &[u8], response_len: usize) -> Result<Vec<u8>, PirFail> {
    let url = format!("{server}/v1/pir");
    let resp = http
        .agent
        .post(&url)
        .set("Content-Type", "application/octet-stream")
        .send_bytes(request)
        .map_err(|e| {
            http.note(&url, &e);
            match e {
                ureq::Error::Status(400 | 409, _) => PirFail::Rejected,
                _ => PirFail::Transport,
            }
        })?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(response_len as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| PirFail::Transport)?;
    if buf.len() > response_len {
        return Err(PirFail::Oversized);
    }
    Ok(buf)
}

/// Timing and size of one PIR lookup. Nothing in it depends on the name
/// except through the encrypted frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timing {
    pub prepare: Duration,
    pub server: Duration,
    pub decode: Duration,
    pub sent: usize,
    pub received: usize,
    /// The request got no usable HTTP answer (transport error, non-200, a
    /// broken-off or oversized body).
    pub transport_failed: bool,
    /// First 8 hex characters of SHA-256 of the request frame (the same value
    /// `/v1/seen` shows). Derived from the encrypted frame, never from the name.
    pub frame_sha8: String,
}

/// One PIR lookup and its timing.
pub struct Timed {
    pub outcome: Outcome,
    pub timing: Timing,
    /// The failure did not depend on the query's content (no usable HTTP
    /// answer, or the PIR client changed meanwhile): worth one more try with
    /// a fresh header, never a reason to go to layer 3.
    pub retryable: bool,
    /// The server refused the frame (HTTP 400 or 409): the header in use is
    /// for an older database version. Implies `retryable`.
    pub rejected: bool,
}

/// Locks a mutex; a panic in another lookup does not stop this one.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One full lookup with the core behind `core_lock` (`None`: no usable
/// header). The name must already be normalized. The lock is held for
/// `prepare` and for `finish`, never for the HTTP request. No retry: used by
/// the client (which retries) and by `blindfold bench`.
pub fn lookup_with(core_lock: &Mutex<Option<Core>>, http: &Http, server: &str, name: &str) -> Result<Timed, ClientError> {
    let (prepared, response_len, prepare) = {
        let mut g = lock(core_lock);
        let t0 = Instant::now();
        let core = g
            .as_mut()
            .ok_or_else(|| ClientError::Layer2("versionshuvudet från servern går inte att använda".into()))?;
        let p = match core.prepare(name) {
            Ok(p) => p,
            Err(CoreError::InvalidName) => return Err(ClientError::InvalidName),
            Err(_) => return Err(ClientError::Layer2("kunde inte bygga frågan".into())),
        };
        (p, core.header().response_len as usize, t0.elapsed())
    };
    let t1 = Instant::now();
    let r = post_pir(http, server, &prepared.request, response_len);
    let server_time = t1.elapsed();
    let rejected = r == Err(PirFail::Rejected);
    let transport = r == Err(PirFail::Transport) || rejected;
    let body = r.ok();
    let (outcome, epoch_changed, decode) = {
        let mut g = lock(core_lock);
        let t2 = Instant::now();
        match g.as_mut() {
            Some(core) if core.is_pending(&prepared) => (core.finish(&prepared, body.as_deref()), false, t2.elapsed()),
            // The PIR client was rebuilt (new parameters) while the query
            // was out: the answer cannot be decoded, but says nothing about
            // the name.
            _ => (Outcome::NotInLayer2, true, t2.elapsed()),
        }
    };
    Ok(Timed {
        outcome,
        retryable: transport || epoch_changed,
        rejected,
        timing: Timing {
            prepare,
            server: server_time,
            decode,
            sent: prepared.request.len(),
            received: body.as_ref().map_or(0, Vec::len),
            transport_failed: body.is_none(),
            frame_sha8: hex::encode(&Sha256::digest(&prepared.request)[..4]),
        },
    })
}

/// The header in use has been checked against this pin and gave this view.
#[derive(Clone)]
struct Ready {
    split: SplitView,
    pin: Option<String>,
}

/// Why a setup is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A lookup needs a header: the one in place will do, and a recent
    /// failure is reported again instead of retried.
    Ensure,
    /// An explicit refresh: always fetch.
    Refresh,
    /// One more try after a failure seen when this many installs had been
    /// made: fetch unless a newer install exists.
    Retry(u64),
}

/// A failed setup: when, why, and for which pin.
#[derive(Clone)]
struct Failed {
    at: Instant,
    fail: L2Fail,
    pin: Option<String>,
    /// How long the failure holds.
    wait: Duration,
    /// Failed setups in a row.
    streak: u32,
}

impl Failed {
    /// The failure still holds for a setup with `pin`: recent, same pin.
    fn holds(&self, pin: Option<&str>) -> bool {
        self.at.elapsed() < self.wait && self.pin.as_deref() == pin
    }
}

/// Setup of the header: at most one at a time, and a pause after a failure.
#[derive(Default)]
struct Setup {
    running: bool,
    failed: Option<Failed>,
}

pub(crate) struct Layer2 {
    server: String,
    http: Http,
    /// A witness URL, fetched at every header setup.
    witness_url: Option<String>,
    /// A witness read from a file when the client was made.
    file_witness: Option<Vec<WitnessEntry>>,
    /// The second channel: a header must be listed there too.
    witness2: Option<Arc<SecondChannel>>,
    setup: Mutex<Setup>,
    setup_done: Condvar,
    installs: AtomicU64,
    /// PIR lookups that got a usable answer (a record or "not here").
    answered: AtomicU64,
    core: Mutex<Option<Core>>,
    ready: RwLock<Option<Ready>>,
    /// The client's answer cache: layer 2 entries go when the version changes.
    cache: Arc<Mutex<Cache>>,
}

impl Layer2 {
    pub(crate) fn new(
        server: &str,
        witness_url: Option<String>,
        file_witness: Option<Vec<WitnessEntry>>,
        witness2: Option<Arc<SecondChannel>>,
        cache: Arc<Mutex<Cache>>,
        http: Http,
    ) -> Layer2 {
        Layer2 {
            server: server.trim_end_matches('/').to_string(),
            http,
            witness_url,
            file_witness,
            witness2,
            setup: Mutex::new(Setup::default()),
            setup_done: Condvar::new(),
            installs: AtomicU64::new(0),
            answered: AtomicU64::new(0),
            core: Mutex::new(None),
            ready: RwLock::new(None),
            cache,
        }
    }

    /// Fetches the witness (if a URL) and the header, checks the header against
    /// the witness, the second channel and `pin`, in that order, and installs
    /// it. Runs with `Setup::running` set and no lock held during network
    /// requests. With `deadline` the requests end by then.
    ///
    /// A header that the second channel does not list (yet) is not used: the
    /// header in place is dropped too (the server has moved on from it), and
    /// the failure is `pending`. The second channel comes before the pin, so
    /// that a version still on its way there never starts a sync that could
    /// not pass either.
    fn install(&self, pin: Option<&str>, deadline: Option<Instant>) -> Result<SplitView, L2Fail> {
        let fetched;
        let witness = match &self.witness_url {
            Some(u) => {
                fetched = load_witness(&self.http, Some(u), deadline).map_err(ClientError::from)?;
                fetched.as_deref()
            }
            None => self.file_witness.as_deref(),
        };
        let (header, raw) =
            fetch_header_within(&self.http, &self.server, deadline).map_err(ClientError::Layer2)?;
        // The header is checked against the witness, the second channel and
        // the manifest pin before any PIR query is built.
        let split = match header_verified(&raw, &header, witness, None) {
            Ok(v) => v,
            Err(CoreError::NotWitnessed) => return Err(ClientError::from(LayerError::Witness(MSG_NOT_WITNESSED)).into()),
            Err(_) => return Err(ClientError::Layer2("versionshuvudet från servern går inte att använda".into()).into()),
        };
        if let Some(w2) = &self.witness2 {
            let entry = WitnessEntry { kind: "pir-header".into(), version: header.db_version, sha256: hex::encode(Sha256::digest(&raw)) };
            if let Verdict::Waiting { conflict } = w2.confirm(&[entry], deadline) {
                *self.ready.write().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(L2Fail {
                    err: ClientError::AwaitingSecondChannel(format!("{}, versionshuvudet används inte", w2.waiting_message(conflict))),
                    stale: false,
                    pending: true,
                });
            }
        }
        match header_verified(&raw, &header, None, pin) {
            Ok(_) => {}
            Err(_) => {
                // The server has moved on from the header in use (the new one
                // is pinned by a manifest the local copy has not got yet):
                // the old header is not used for queries any more.
                *self.ready.write().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(L2Fail { err: LayerError::HeaderPin.into(), stale: true, pending: false });
            }
        }
        let unusable = || L2Fail::from(ClientError::Layer2("versionshuvudet från servern går inte att använda".into()));
        let version = header.db_version;
        let (old_version, keeps) = match lock(&self.core).as_ref() {
            Some(c) => (Some(c.header().db_version), c.keeps_client(&header)),
            None => (None, false),
        };
        if keeps {
            // Same parameters: the PIR client and its pad stay; cheap.
            lock(&self.core).as_mut().map_or(Ok(()), |c| c.replace_header(header)).map_err(|_| unusable())?;
        } else {
            // A new PIR client is built and its pad expanded (a `prepare` that
            // is never sent) without holding the core lock.
            let mut next = Core::new(header).map_err(|_| unusable())?;
            drop(next.prepare(WARMUP_NAME).map_err(|_| unusable())?);
            let mut g = lock(&self.core);
            match g.as_mut() {
                Some(c) => c.adopt(next),
                None => *g = Some(next),
            }
        }
        if old_version.is_some_and(|v| v != version) {
            // Answers from the old database version are not served any more.
            lock(&self.cache).remove_layer(Layer::Layer2);
        }
        *self.ready.write().unwrap_or_else(|e| e.into_inner()) =
            Some(Ready { split, pin: pin.map(str::to_string) });
        Ok(split)
    }

    fn current(&self, pin: Option<&str>) -> Option<SplitView> {
        let r = self.ready.read().unwrap_or_else(|e| e.into_inner());
        r.as_ref().filter(|r| r.pin.as_deref() == pin).map(|r| r.split)
    }

    /// Successful installs so far.
    fn installs(&self) -> u64 {
        self.installs.load(Ordering::SeqCst)
    }

    /// Runs a setup unless `mode` says the header in place will do. A lookup
    /// never queues behind a setup for longer than `SETUP_WAIT`. For a lookup
    /// (`Ensure` and `Retry`), a failed setup with the same pin less than
    /// `SETUP_RETRY_AFTER` ago is given again without a request.
    fn setup(&self, pin: Option<&str>, mode: Mode, deadline: Option<Instant>) -> Result<SplitView, L2Fail> {
        let wait_end = Instant::now() + SETUP_WAIT;
        // What may be used instead of a new install.
        let usable = |l: &Layer2| -> Option<SplitView> {
            match mode {
                Mode::Ensure => l.current(pin),
                // Another lookup installed a header after this one's failure
                // was seen: use that one.
                Mode::Retry(seen) if l.installs() > seen => l.current(pin),
                Mode::Retry(_) | Mode::Refresh => None,
            }
        };
        let paused = |st: &Setup| -> Option<L2Fail> {
            if mode == Mode::Refresh {
                return None;
            }
            st.failed.as_ref().filter(|f| f.holds(pin)).map(|f| f.fail.clone())
        };
        let mut st = lock(&self.setup);
        loop {
            if let Some(s) = usable(self) {
                return Ok(s);
            }
            if !st.running {
                break;
            }
            let left = wait_end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ClientError::Layer2("servern svarar inte ännu".into()).into());
            }
            st = self.setup_done.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
            // Whatever the other setup gave, it was just tried.
            if !st.running {
                if let Some(f) = paused(&st) {
                    return Err(f);
                }
            }
        }
        if let Some(f) = paused(&st) {
            return Err(f);
        }
        st.running = true;
        drop(st);
        let r = self.install(pin, deadline);
        let mut st = lock(&self.setup);
        st.running = false;
        st.failed = match &r {
            Err(f) => Some(self.failed(&st, pin, f.clone())),
            Ok(_) => None,
        };
        if r.is_ok() {
            self.installs.fetch_add(1, Ordering::SeqCst);
        }
        drop(st);
        self.setup_done.notify_all();
        r
    }

    /// Fetches the header again (a new database version). With `deadline`
    /// the requests end by then.
    pub(crate) fn refresh(&self, pin: Option<&str>, deadline: Option<Instant>) -> Result<SplitView, L2Fail> {
        self.setup(pin, Mode::Refresh, deadline)
    }

    /// A PIR lookup of a normalized name, with one more try after a fresh
    /// header when the first failed for reasons outside the query. Many
    /// lookups failing at once share one new header.
    pub(crate) fn lookup(&self, name: &str, pin: Option<&str>) -> Result<(SplitView, Timed), L2Fail> {
        let before = self.installs();
        let split = self.setup(pin, Mode::Ensure, None)?;
        let seen = self.installs();
        let t = lookup_with(&self.core, &self.http, &self.server, name)?;
        if !t.retryable {
            self.answered.fetch_add(1, Ordering::SeqCst);
            return Ok((split, t));
        }
        if t.rejected && seen > before {
            // Refused with a header that was just fetched: another one
            // would be the same. A failed setup, as below.
            let fail = L2Fail { err: ClientError::Layer2(MSG_NO_USABLE_ANSWER.into()), stale: true, pending: false };
            self.mark_failed(pin, fail.clone());
            return Err(fail);
        }
        let split = self.setup(pin, Mode::Retry(seen), None)?;
        let t = lookup_with(&self.core, &self.http, &self.server, name)?;
        if t.retryable {
            let fail = L2Fail { err: ClientError::Layer2(MSG_NO_USABLE_ANSWER.into()), stale: t.rejected, pending: false };
            if t.rejected {
                // Refused twice, the second time with a header that matches
                // the pin: the server itself is between versions. That counts
                // as a failed setup, so the pause holds and the header gets
                // no more PIR queries until a setup succeeds again.
                self.mark_failed(pin, fail.clone());
            }
            return Err(fail);
        }
        self.answered.fetch_add(1, Ordering::SeqCst);
        Ok((split, t))
    }

    /// Whether a header must be listed in the second channel too.
    pub(crate) fn has_second(&self) -> bool {
        self.witness2.is_some()
    }

    /// PIR lookups so far that got a usable answer from the server.
    pub(crate) fn answered(&self) -> u64 {
        self.answered.load(Ordering::SeqCst)
    }

    /// Records `fail` as a failed setup for `pin` and stops using the header
    /// in place: for `SETUP_RETRY_AFTER` a lookup gets `fail` again without
    /// a request.
    /// A new failure after `st`'s: it holds `SETUP_RETRY_AFTER`, or a
    /// growing shorter time while no header was ever installed.
    fn failed(&self, st: &Setup, pin: Option<&str>, fail: L2Fail) -> Failed {
        let streak = st.failed.as_ref().map_or(0, |f| f.streak).saturating_add(1);
        let wait = if self.installs() == 0 { startup_retry_after(streak) } else { SETUP_RETRY_AFTER };
        Failed { at: Instant::now(), fail, pin: pin.map(str::to_string), wait, streak }
    }

    fn mark_failed(&self, pin: Option<&str>, fail: L2Fail) {
        let mut st = lock(&self.setup);
        *self.ready.write().unwrap_or_else(|e| e.into_inner()) = None;
        st.failed = Some(self.failed(&st, pin, fail));
    }
}
