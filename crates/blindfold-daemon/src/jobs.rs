//! The daemon's background jobs, one thread each:
//!
//! - **sync of layer 1** (`sync_every`, default 6 h, the first right after
//!   start): [`sync_layer1`] into the state directory, with the same checks
//!   as `blindfold sync` (signature, witness, high-water mark), then
//!   [`Client::reload_layer1`] and, for a new version, at once
//!   [`Client::refresh_header`]. A failed sync is one line in the journal
//!   and the copy in use stays. The client's stale hook
//!   ([`Client::set_stale_hook`]) starts a sync at once when the server has
//!   a version the local copy does not know yet (the header does not match
//!   the manifest pin, or the server refuses the query frame): at most one
//!   sync runs at a time, and after a sync that failed, or that was started
//!   this way and found nothing new, the next started this way waits
//!   [`SYNC_KICK_PAUSE`]. A lookup that finds layer 2 stale goes on to
//!   layer 3 only during the first [`STALE_WINDOW`] of such a spell (every
//!   such lookup asks for a sync, so one is waiting or running all that
//!   time); after that it gets SERVFAIL, as for any other layer 2 failure,
//!   and a line in the journal says so, once per spell. The spell ends only
//!   with a sync that brings a new copy whose pin the server's header
//!   matches, or once a PIR lookup has got a usable answer from the server
//!   again; never after a quiet while, so a server that stays between
//!   versions gets no new window. The hook is set only when the sync is on.
//!   A sync whose new version is not in the second channel yet keeps the
//!   copy in use and is tried again after [`PENDING_SYNC_RETRY`] instead of
//!   `sync_every` (GitHub may cache the raw file for a few minutes).
//! - **the server's header** (`header_every`, default 30 min; the daemon
//!   fetched it before it began to listen): [`Client::refresh_header`].
//! - **the layer 3 pair pool** (`probe_every`, default 1 h, the first right
//!   after start, so that start is not held up): [`Layer3::refresh_pool`]
//!   with the daemon's [`pool_probe`].
//! - **the statistics** (`flush_every`, default 60 s): `stats.json`.
//!
//! A job sleeps on a `Condvar`, so [`JobHandle::stop`] ends it at once
//! unless it is in the middle of its work. No job holds a lock of the
//! client while it waits for the network (the client's own rule), so no
//! lookup ever waits for a job.
//!
//! Privacy: sync and header go to the configured Blindfold server and carry
//! no name; the pair measurement carries no looked-up name. Nothing a job
//! sends depends on which lookups were made. Log lines carry no name.
//!
//! [`Layer3::refresh_pool`]: blindfold_l3::Layer3::refresh_pool

use crate::server::write_stats;
use crate::{log, pool_probe};
use blindfold_client::stats::Stats;
use blindfold_client::{sync_layer1, Client, ClientConfig, ClientError, Fetched};
use blindfold_l3::PairPool;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Most time [`JobHandle::stop`] waits for a job in the middle of its work
/// (a download or a measurement); after that the thread is left to end with
/// the process.
const STOP_WAIT: Duration = Duration::from_secs(5);

/// After a sync that failed, or one started by the stale hook that found
/// nothing new, the next sync the hook starts waits this long.
pub const SYNC_KICK_PAUSE: Duration = Duration::from_secs(60);

/// How long into a spell of stale layer 2 a lookup may still go on to layer
/// 3. Two kick pauses: room for a sync that found nothing new because the
/// manifest came a little after the header, the pause, and the next sync,
/// which normally takes seconds. Longer, and a server that stays between
/// versions would send names to layer 3 without end.
pub const STALE_WINDOW: Duration = Duration::from_secs(120);

/// After a sync whose version waits for the second channel, the next sync
/// comes this soon.
pub const PENDING_SYNC_RETRY: Duration = Duration::from_secs(5 * 60);

/// The intervals of the jobs, and what the sync needs.
pub struct JobCfg {
    pub sync_every: Duration,
    pub header_every: Duration,
    pub probe_every: Duration,
    pub flush_every: Duration,
    /// [`STALE_WINDOW`], shorter in tests.
    pub stale_window: Duration,
    /// [`PENDING_SYNC_RETRY`], shorter in tests.
    pub pending_retry: Duration,
    /// Server, state directory, public key and witness for [`sync_layer1`].
    /// `None`: no sync (no server, or no public key).
    pub sync: Option<ClientConfig>,
}

impl Default for JobCfg {
    fn default() -> Self {
        JobCfg {
            sync_every: Duration::from_secs(6 * 3600),
            header_every: Duration::from_secs(30 * 60),
            probe_every: Duration::from_secs(3600),
            flush_every: Duration::from_secs(60),
            stale_window: STALE_WINDOW,
            pending_retry: PENDING_SYNC_RETRY,
            sync: None,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct State {
    stopped: bool,
    /// A sync was asked for by the stale hook.
    kick: bool,
    /// The current spell of stale layer 2: when it began, how many PIR
    /// lookups had been answered then, and whether its end has been logged.
    stale_since: Option<Instant>,
    stale_answered: u64,
    stale_logged: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    /// Jobs whose thread has not ended yet.
    running: Mutex<usize>,
    ended: Condvar,
}

impl Shared {
    /// Sleeps for `d` or until stop. Gives whether the jobs are stopping.
    fn sleep(&self, d: Duration) -> bool {
        self.sleep_or_kick(d, None).is_none()
    }

    /// Sleeps for `d`, until stop, or, with `kick_after`, until a kick
    /// arrives and that time has come (`Some(None)`: a kick counts at
    /// once). `None`: stopping; `Some(true)`: woken by a kick, which is
    /// taken; `Some(false)`: the time is up.
    fn sleep_or_kick(&self, d: Duration, kick_after: Option<Option<Instant>>) -> Option<bool> {
        let end = Instant::now() + d;
        let mut st = lock(&self.state);
        loop {
            if st.stopped {
                return None;
            }
            let now = Instant::now();
            let mut until = end;
            if let (true, Some(after)) = (st.kick, kick_after) {
                let at = after.unwrap_or(now);
                if now >= at {
                    st.kick = false;
                    return Some(true);
                }
                until = until.min(at);
            }
            if now >= end {
                return Some(false);
            }
            st = self.wake.wait_timeout(st, until - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// The stale hook: asks for a sync and tells whether the lookup may go
    /// on to layer 3 (the first `window` of the spell). `answered`: PIR
    /// lookups answered so far; more than at the start of the spell means
    /// layer 2 has worked in between, and this is a new spell.
    fn stale(&self, window: Duration, answered: u64) -> bool {
        let now = Instant::now();
        let mut st = lock(&self.state);
        if st.stale_since.is_none() || answered > st.stale_answered {
            st.stale_since = Some(now);
            st.stale_answered = answered;
            st.stale_logged = false;
        }
        st.kick = true;
        self.wake.notify_all();
        let within = st.stale_since.is_some_and(|t| now.duration_since(t) < window);
        if !within && !st.stale_logged {
            st.stale_logged = true;
            drop(st);
            log(&format!(
                "lager 2 är fortfarande inaktuellt efter {} s: namn som saknas i lager 1 får SERVFAIL tills servern och kopian stämmer",
                window.as_secs()
            ));
        }
        within
    }

    /// A sync brought a new copy whose pin the server's header matches: the
    /// spell of stale layer 2 is over.
    fn stale_over(&self) {
        let mut st = lock(&self.state);
        st.stale_since = None;
        st.stale_logged = false;
    }

    /// Takes a kick that arrived before a sync began: that sync serves it.
    fn take_kick(&self) -> bool {
        std::mem::take(&mut lock(&self.state).kick)
    }
}

/// Counts a job's thread as ended when it ends, also by a panic.
struct Running(Arc<Shared>);

impl Drop for Running {
    fn drop(&mut self) {
        *lock(&self.0.running) -= 1;
        self.0.ended.notify_all();
    }
}

/// The running jobs.
pub struct JobHandle {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl JobHandle {
    /// Stops the jobs: a sleeping job ends at once; one in the middle of its
    /// work gets up to 5 s to finish it.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        lock(&self.shared.state).stopped = true;
        self.shared.wake.notify_all();
        let end = Instant::now() + STOP_WAIT;
        let mut running = lock(&self.shared.running);
        while *running > 0 {
            let Some(left) = end.checked_duration_since(Instant::now()) else { break };
            running = self.shared.ended.wait_timeout(running, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        drop(running);
        for t in self.threads.drain(..) {
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.halt();
        }
    }
}

/// Starts the jobs:
/// - sync of layer 1 when `cfg.sync` is set (first run at once), also
///   started by the client's stale hook, which this sets when the client
///   has a server;
/// - the header when the client has a server;
/// - the pair measurement when `pool` is set and layer 3 is on (first run
///   at once);
/// - the statistics when `stats` is set.
///
/// Call it after the service listens: the first runs then happen in the
/// background and never hold up the start.
pub fn spawn_jobs(client: Arc<Client>, stats: Option<Arc<Stats>>, pool: Option<Arc<PairPool>>, cfg: JobCfg) -> JobHandle {
    let shared = Arc::new(Shared::default());
    let mut h = JobHandle { shared: shared.clone(), threads: Vec::new() };
    if cfg.sync.is_some() {
        // Only with a sync: going on to layer 3 is for the time until the
        // sync has brought the copy that matches the server.
        let (sh, window) = (shared.clone(), cfg.stale_window);
        client.set_stale_hook(Box::new(move |answered| sh.stale(window, answered)));
    }
    if let Some(sync) = cfg.sync {
        let c = client.clone();
        let every = cfg.sync_every;
        let pending_retry = cfg.pending_retry;
        *lock(&shared.running) += 1;
        let guard = Running(shared.clone());
        let r = std::thread::Builder::new().name("bf-sync".into()).spawn(move || {
            let guard = guard;
            let sh = &guard.0;
            let (mut failing, mut pause_until, mut wait) = (false, None::<Instant>, Duration::ZERO);
            // The first sync runs at once; then every `every`, or at a kick
            // once the pause is over.
            while let Some(kicked) = sh.sleep_or_kick(wait, Some(pause_until)) {
                let kicked = sh.take_kick() || kicked;
                let r = sync_once(&c, &sync, failing);
                if r.pin_ok {
                    sh.stale_over();
                }
                failing = r.failed;
                pause_until = (r.failed || (kicked && !r.changed)).then(|| Instant::now() + SYNC_KICK_PAUSE);
                // The next regular sync comes `every` after this one,
                // whatever started it, or sooner when the version waits for
                // the second channel.
                wait = if r.pending { every.min(pending_retry) } else { every }.max(Duration::from_millis(10));
            }
        });
        match r {
            Ok(t) => h.threads.push(t),
            Err(e) => log(&format!("ett bakgrundsjobb kunde inte startas: {e}")),
        }
    }
    let mut spawn = |name: &str, first: Duration, every: Duration, mut work: Box<dyn FnMut() + Send>| {
        *lock(&shared.running) += 1;
        let guard = Running(shared.clone());
        let every = every.max(Duration::from_millis(10));
        let r = std::thread::Builder::new().name(name.into()).spawn(move || {
            let guard = guard;
            let mut wait = first;
            while !guard.0.sleep(wait) {
                work();
                wait = every;
            }
        });
        match r {
            Ok(t) => h.threads.push(t),
            // The guard went with the closure and was dropped: counted down.
            Err(e) => log(&format!("ett bakgrundsjobb kunde inte startas: {e}")),
        }
    };

    if client.has_server() {
        let c = client.clone();
        let mut failing = false;
        spawn(
            "bf-header",
            cfg.header_every,
            cfg.header_every,
            Box::new(move || match c.refresh_header() {
                Ok(()) => {
                    if failing {
                        log("versionshuvudet hämtades igen");
                    }
                    failing = false;
                }
                Err(e) => {
                    if !failing {
                        log(&format!("versionshuvudet kunde inte hämtas, försöker igen varje intervall: {e}"));
                    }
                    failing = true;
                }
            }),
        );
    }
    if let (Some(pool), true) = (pool, client.layer3().is_some()) {
        let c = client.clone();
        spawn(
            "bf-probe",
            Duration::ZERO,
            cfg.probe_every,
            Box::new(move || {
                let Some(l3) = c.layer3() else { return };
                l3.refresh_pool(&mut pool_probe(), &mut rand::rng());
                match pool.len() {
                    0 => log("parpoolen mätt: inget par svarade, slumpvalet används"),
                    n => log(&format!("parpoolen mätt: {n} par i poolen")),
                }
            }),
        );
    }
    if let Some(stats) = stats {
        let mut failing = false;
        spawn("bf-stats", cfg.flush_every, cfg.flush_every, Box::new(move || failing = write_stats(&stats, failing)));
    }
    h
}

/// What one sync gave.
struct SyncOutcome {
    failed: bool,
    /// The copy in use changed.
    changed: bool,
    /// The server's header then matched the new copy's pin.
    pin_ok: bool,
    /// The version waits for the second channel.
    pending: bool,
}

/// One sync of layer 1, then a reload of the copy and, for a new version,
/// the server's header at once (the new copy may pin a new one).
fn sync_once(client: &Client, cfg: &ClientConfig, failing: bool) -> SyncOutcome {
    let fail = |pending| SyncOutcome { failed: true, changed: false, pin_ok: false, pending };
    let rep = match sync_layer1(cfg) {
        Ok(r) => r,
        Err(e @ ClientError::AwaitingSecondChannel(_)) => {
            log(&format!("synk av lager 1 väntar på den andra kanalen och görs om senare: {e}"));
            return fail(true);
        }
        Err(e) => {
            log(&format!("synk av lager 1 misslyckades, kopian som används behålls: {e}"));
            return fail(false);
        }
    };
    let changed = rep.fetched != Fetched::Current;
    let reload = changed || !client.has_layer1();
    let mut pin_ok = false;
    if reload {
        if let Err(e) = client.reload_layer1() {
            log(&format!("den synkade kopian kunde inte läsas in, kopian som används behålls: {e}"));
            return fail(false);
        }
        if client.has_server() {
            match client.refresh_header() {
                Ok(()) => pin_ok = true,
                Err(e) => log(&format!("versionshuvudet efter synken kunde inte hämtas, försöker igen: {e}")),
            }
        }
    }
    if changed || failing {
        let how = match rep.fetched {
            Fetched::Current => "redan aktuell".to_string(),
            Fetched::Deltas(n) => format!("{n} deltor"),
            Fetched::Full => "hel ögonblicksbild".to_string(),
        };
        log(&format!("lager 1 synkat: version {}, {} poster ({how})", rep.version, rep.entries));
    }
    SyncOutcome { failed: false, changed: reload, pin_ok, pending: false }
}
