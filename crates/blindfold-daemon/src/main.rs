//! `blindfold-daemon`: the local DNS service.
//!
//! ```text
//! blindfold-daemon [--listen ADRESS:PORT ...] --state KATALOG [--server URL] [--pubkey HEX]
//!                  [--witness KÄLLA] [--vittne2 URL|av] [--lager3 FIL] [--trust-anchor FIL]
//!                  [--reserv-vanlig-dns ADRESS:PORT] [--runtime KATALOG]
//! ```
//!
//! - `--vittne2`: the second channel ([`blindfold_client::SecondChannel`]).
//!   With a witness URL it is on by default, at
//!   [`blindfold_client::second::DEFAULT_URL`]; `av` turns it off, and the
//!   split-view check then rests on the server's witness alone. A version
//!   that the channel does not list yet keeps the old copy of layer 1 (the
//!   sync is tried again after [`blindfold_daemon::jobs::PENDING_SYNC_RETRY`]),
//!   and layer 2 does not use such a header: those names go to layer 3. Its
//!   host is looked up as the server's is (below): in layer 1 and then
//!   layer 3, never with the system resolver, so it may be a host name also
//!   on port 53 and on Windows. It needs `https://` (plain HTTP only to the
//!   computer itself), and a local name is refused. Without layer 3 a host
//!   outside layer 1 cannot be looked up, and every new version then waits
//!   (a line in the journal says so at start); with neither layer 3 nor a
//!   copy of layer 1 nothing could ever be confirmed, and the daemon refuses
//!   to start. What the channel gave is written to
//!   `--state/andra-kanalen.json` for `blindfold status`. The entries both
//!   witnesses have confirmed are saved in
//!   `--state/andra-kanalen-bekraftat.json` and read again at start, so the
//!   channel is fetched once per new version, and at a start only when
//!   nothing is saved; a restart without the network keeps layer 2 for a
//!   version already confirmed. A saved file that cannot be used is moved
//!   aside and the daemon starts without it.
//!
//! - Without `--listen`: `127.0.0.1:53` and `[::1]:53`.
//! - Without `--lager3`: `/usr/local/lib/blindfold/lager3-standard.json` if
//!   that file exists, else layer 3 is off.
//! - The local copy (layer 1) is the one in `--state`. With `--server` the
//!   daemon syncs it there itself (right after start, then every 6 hours,
//!   and at once when the server has a version the copy does not know yet)
//!   with the checks of `blindfold sync`; until the first sync, a lookup
//!   that needs layer 1 goes on to layer 2.
//! - A stored copy that cannot be read or verified (another public key, a
//!   broken file, a format this version cannot read) never keeps the daemon
//!   from starting: a line in the journal says so, the copy is moved to
//!   `--state/undanlagd-*` (nothing is deleted), the daemon starts as
//!   without a copy and the sync fetches a new one.
//! - `--reserv-vanlig-dns`: plain DNS for layer 3 transport failures. Off by
//!   default.
//!
//! On port 53 the computer's own DNS may point at the daemon, so the daemon
//! never uses the system resolver. `--server` and a `--witness` URL name
//! their host as an IP address or as a host name. A host name is resolved
//! by the daemon itself (`blindfold_client::serverhost`): through layer 1
//! when the name is there, else through layer 3 with DNSSEC validation,
//! never through layer 2 and never through the system. `localhost` is
//! 127.0.0.1 and ::1 without any lookup. Any other name needs a `--lager3`
//! list (or the standard list), and layer 3 is then on for ordinary lookups
//! too; without a list the daemon refuses to start, and it refuses another
//! local name such as `nas.lan`. The answer is kept for its TTL
//! (60 s to 1 h), resolved again after a failed connection (at most once
//! per 30 s), and TLS is checked against the host name. An unsigned answer
//! is used and the journal says "serverns adress är osignerad". When the
//! name cannot be resolved, the daemon answers from layers 1 and 3 as when
//! the server is down. What is known of the server's name is in
//! `server.json` in `--state`, which `blindfold status` shows.
//!
//! The PIR client is set up (`Client::refresh_header`) before any port is
//! opened, within 5 s in all: a server that does not answer never holds up
//! layer 1 and the local answers longer than that. Logs go to stderr (the
//! journal) and never contain a name.
//!
//! Background jobs ([`blindfold_daemon::jobs`]) start once the daemon
//! listens: sync of layer 1, the server's header every 30 minutes, the
//! layer 3 pair measurement at once and then every hour, and the statistics
//! every minute. Hidden flags for tests set their intervals in seconds:
//! `--sync-every`, `--header-every`, `--probe-every`, `--flush-every`,
//! `--stale-window` (how long a stale layer 2 may send lookups on to layer
//! 3, default 120 s), `--pending-retry` (the next sync after one that waits
//! for the second channel, default 5 min) and `--vittne2-every` (how often
//! the second channel is fetched again while an entry is missing, default
//! 60 s).
//!
//! SIGTERM and SIGINT are blocked in every thread and taken by `sigwait` in
//! a thread of their own. On the first: the statistics are written, then
//! the service and the jobs stop, and the process ends with exit code 0.
//! Stopping gets at most 15 s in all (a lookup in layer 2 may wait far
//! longer for its server); after that `run` returns anyway and the process
//! ends with exit code 0. A second signal ends it at once, also with 0. På Windows gäller
//! samma sak för Ctrl-C och Ctrl-Break i ett konsolfönster och för
//! tjänsthanterarens stopp (se [`blindfold_daemon::platform`]).
//!
//! Statistics without names: `stats.json` in `--state` holds numbers only;
//! the secret key and the registers of the unique-name sketch stay in
//! `--runtime` (default `/run/blindfold`, a tmpfs emptied when the computer
//! restarts), both `0600`. They are written every minute and on stop, and
//! `blindfold status` reads `stats.json`. Statistics never keep the daemon
//! from starting: when they cannot be written, they are off and a line in
//! the journal says so.
//!
//! På Windows kan programmet också köras som tjänsten `blindfold`: med
//! `--service` först bland flaggorna lämnas starten till Windows
//! tjänsthanterare, journalens rader går till händelseloggen och stoppet
//! kommer från tjänsthanteraren (se `blindfold_daemon::platform::scm`).
//! Utan `--service` körs programmet i ett konsolfönster som på Linux.
//!
//! På Windows finns ingen runtime-katalog för statistiken och flaggan
//! `--runtime` avvisas: nyckeln och registren finns bara i minnet och
//! räkningen av unika namn börjar om när tjänsten startar. `stats.json` i
//! `--state` skrivs som på Linux.
//!
//! På macOS kör tjänsten som launchd-tjänsten `se.404haven.blindfold`
//! (`deploy/macos/`). En process utan root får där inte binda port 53 till
//! 127.0.0.1 eller ::1, så med `--launchd` binder launchd uttagen (UDP och
//! TCP på båda adresserna, `Sockets` med namnet `Blindfold` i plisten) och
//! lämnar över dem; daemonen binder då inget själv och `--listen` avvisas.
//! Varje överlämnat uttag måste vara bundet till en loopbackadress. macOS
//! har ingen tmpfs, så utan `--runtime` finns statistikens nyckel och
//! register bara i minnet, som på Windows. `--launchd` finns bara på macOS.

use blindfold_client::serverhost::{is_localhost, write_server_file, HostStatus, SERVER_FILE};
use blindfold_client::stats::Stats;
use blindfold_client::second::{write_status, CONFIRMED_FILE, DEFAULT_URL, STATUS_FILE};
use blindfold_client::{resolve_pubkey, Client, ClientConfig, DnssecStatus, HostResolver, SecondChannel};
use blindfold_daemon::jobs::{spawn_jobs, JobCfg};
use blindfold_daemon::platform;
use blindfold_daemon::server::{list, serve, serve_sockets, ServeOpts};
use blindfold_daemon::{layer3_opts, log, url_host_name};
use blindfold_l3::{Layer3, PairPool, ServerList, TrustAnchors};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_LAGER3: &str = "/usr/local/lib/blindfold/lager3-standard.json";
const DEFAULT_LISTEN: [&str; 2] = ["127.0.0.1:53", "[::1]:53"];
/// The runtime directory (systemd's `RuntimeDirectory=blindfold`). None on
/// macOS: no tmpfs, the key stays in memory.
const DEFAULT_RUNTIME: Option<&str> = if cfg!(target_os = "macos") { None } else { Some("/run/blindfold") };
/// The name of the sockets in the launchd plist (`Sockets`), for `--launchd`.
#[cfg(target_os = "macos")]
const LAUNCHD_SOCKETS: &str = "Blindfold";
/// Upper bound for the `--lager3` list and the `--trust-anchor` file.
const MAX_L3_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Entries of the in-memory answer cache.
const CACHE_ENTRIES: usize = 100_000;
/// Most time the header fetch at start may take before the ports open.
const START_HEADER_LIMIT: Duration = Duration::from_secs(5);

const USAGE: &str = "användning: blindfold-daemon [--listen ADRESS:PORT ...] --state KATALOG [--server URL] \
     [--pubkey HEX] [--witness URL|FIL] [--vittne2 URL|av] [--lager3 FIL] [--trust-anchor FIL] [--reserv-vanlig-dns ADRESS:PORT] \
     [--runtime KATALOG] [--launchd]";

struct Args {
    listen: Vec<SocketAddr>,
    /// `--launchd` (macOS): the sockets come from launchd, not `listen`.
    launchd: bool,
    state: PathBuf,
    /// `None`: the statistics key stays in memory.
    runtime: Option<PathBuf>,
    server: Option<String>,
    pubkey: Option<String>,
    witness: Option<String>,
    /// `--vittne2`: an address, `av`, or not given.
    vittne2: Option<String>,
    /// Hidden `--vittne2-every`: how often a missing entry is fetched again.
    vittne2_every: Option<Duration>,
    lager3: Option<String>,
    trust_anchor: Option<String>,
    fallback: Option<SocketAddr>,
    jobs: JobCfg,
}

/// A hidden interval flag: seconds, decimals allowed, more than 0.
fn interval(flag: &str, v: &str) -> Result<Duration, String> {
    v.parse::<f64>()
        .ok()
        .filter(|s| s.is_finite() && *s > 0.0 && *s < 1e9)
        .map(Duration::from_secs_f64)
        .ok_or_else(|| format!("{flag}: {v} är inget antal sekunder"))
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut listen = Vec::new();
    let (mut state, mut server, mut pubkey, mut witness, mut lager3, mut anchor, mut fallback) =
        (None, None, None, None, None, None, None);
    let (mut vittne2, mut vittne2_every) = (None, None);
    let mut runtime = None;
    let mut launchd = false;
    let mut jobs = JobCfg::default();
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        if flag == "--launchd" {
            if cfg!(not(target_os = "macos")) {
                return Err("--launchd finns bara på macOS, där launchd binder port 53 åt tjänsten".into());
            }
            launchd = true;
            continue;
        }
        let mut val = || it.next().filter(|v| !v.starts_with("--")).cloned().ok_or_else(|| USAGE.to_string());
        match flag.as_str() {
            "--listen" => {
                let v = val()?;
                listen.push(v.parse().map_err(|_| format!("--listen: {v} är ingen adress med port"))?);
            }
            "--state" => state = Some(PathBuf::from(val()?)),
            "--runtime" => runtime = Some(PathBuf::from(val()?)),
            "--server" => server = Some(val()?.trim_end_matches('/').to_string()),
            "--pubkey" => pubkey = Some(val()?),
            "--witness" => witness = Some(val()?),
            "--vittne2" => vittne2 = Some(val()?),
            "--vittne2-every" => vittne2_every = Some(interval(flag, &val()?)?),
            "--lager3" => lager3 = Some(val()?),
            "--trust-anchor" => anchor = Some(val()?),
            "--reserv-vanlig-dns" => {
                let v = val()?;
                fallback = Some(v.parse().map_err(|_| format!("--reserv-vanlig-dns: {v} är ingen adress med port"))?);
            }
            // Hidden: the intervals of the background jobs, for tests.
            "--sync-every" => jobs.sync_every = interval(flag, &val()?)?,
            "--header-every" => jobs.header_every = interval(flag, &val()?)?,
            "--probe-every" => jobs.probe_every = interval(flag, &val()?)?,
            "--flush-every" => jobs.flush_every = interval(flag, &val()?)?,
            "--stale-window" => jobs.stale_window = interval(flag, &val()?)?,
            "--pending-retry" => jobs.pending_retry = interval(flag, &val()?)?,
            "--service" => {
                return Err("--service ska stå först och finns bara på Windows, för tjänsthanteraren".into())
            }
            _ => return Err(USAGE.into()),
        }
    }
    let state = state.ok_or_else(|| USAGE.to_string())?;
    if cfg!(not(unix)) && runtime.is_some() {
        return Err("--runtime finns inte på Windows: där finns statistikens nyckel bara i minnet".into());
    }
    let runtime = runtime.or_else(|| DEFAULT_RUNTIME.map(PathBuf::from));
    if launchd && !listen.is_empty() {
        return Err("--listen och --launchd går inte ihop: med --launchd binder launchd uttagen".into());
    }
    if listen.is_empty() && !launchd {
        listen = DEFAULT_LISTEN.iter().map(|a| a.parse().expect("fixed address")).collect();
    }
    Ok(Args { listen, launchd, state, runtime, server, pubkey, witness, vittne2, vittne2_every, lager3, trust_anchor: anchor, fallback, jobs })
}

fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// The host names of `--server` and a `--witness` URL, which the daemon
/// resolves itself (never through the system resolver). Empty: only IP
/// literals.
fn host_names(a: &Args) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    if let Some(s) = &a.server {
        names.extend(url_host_name(s, "servern (--server)")?);
    }
    if let Some(w) = a.witness.as_deref().filter(|w| is_url(w)) {
        names.extend(url_host_name(w, "vittnet (--witness)")?);
    }
    names.dedup();
    Ok(names)
}

/// The host name of the second channel, resolved as the server's (never
/// through the system resolver). `None`: the channel is off or named by an
/// IP literal. A local name is refused, as for the server.
fn channel_host(a: &Args) -> Result<Option<String>, String> {
    match second_channel_url(a)? {
        Some(u) => url_host_name(&u, "den andra kanalen (--vittne2)"),
        None => Ok(None),
    }
}

/// The first name that needs layer 3: `localhost` needs no lookup at all.
fn first_needing_layer3(names: &[String]) -> Option<&str> {
    names.iter().map(String::as_str).find(|n| !is_localhost(n))
}

/// The refusal when a host name needs layer 3 and there is no list.
fn layer3_needed(name: &str) -> String {
    format!(
        "{name} är ett värdnamn, och daemonen löser upp det själv genom lager 3 (aldrig genom datorns DNS), \
         men ingen lista för lager 3 finns. Ange listan med --lager3 FIL, till exempel \
         --lager3 config/lager3-standard.json i repot eller --lager3 {DEFAULT_LAGER3} efter installationen. \
         Annars kan servern anges med IP-adress, till exempel --server http://127.0.0.1:18480, eller som localhost"
    )
}

/// The refusal when the second channel has a host name, layer 3 is off and
/// there is no copy of layer 1: the name could never be looked up, so no
/// version would ever be confirmed and the copy never synced.
fn channel_needs_layer3(name: &str) -> String {
    format!(
        "den andra kanalen (--vittne2) har värdnamnet {name}, som daemonen löser upp själv genom lager 1 och lager 3 \
         (aldrig genom datorns DNS). Lager 3 är avstängt och ingen kopia av lager 1 finns, så namnet kan aldrig slås upp, \
         ingen version kan bekräftas och lager 1 kan aldrig synkas. Ange listan för lager 3 med --lager3 FIL, till exempel \
         --lager3 config/lager3-standard.json i repot eller --lager3 {DEFAULT_LAGER3} efter installationen, \
         ange den andra kanalen med IP-adress, eller stäng av den med --vittne2 av"
    )
}

/// The resolver of the server's, the witness's and the second channel's
/// host names. Every resolution of the server's name is written to
/// `server.json` in the state directory (for `blindfold status`); a change,
/// an unsigned answer and a failure each give a line in the journal,
/// without the name.
fn host_resolver(a: &Args) -> Arc<HostResolver> {
    let hosts = HostResolver::new();
    let state = a.state.clone();
    let server = a.server.clone().unwrap_or_default();
    let server_host = a.server.as_deref().and_then(blindfold_client::serverhost::host_name_of);
    let witness_host = a.witness.as_deref().filter(|w| is_url(w)).and_then(blindfold_client::serverhost::host_name_of);
    let last: Mutex<Option<HostStatus>> = Mutex::new(None);
    hosts.set_observer(Arc::new(move |s: &HostStatus| {
        let is_server = server_host.as_deref() == Some(s.host.as_str());
        let what = if is_server {
            "serverns"
        } else if witness_host.as_deref() == Some(s.host.as_str()) {
            "vittnets"
        } else {
            "andra kanalens"
        };
        if is_server {
            if let Err(e) = write_server_file(&state, &server, s) {
                log(&format!("serverns status kunde inte skrivas: {e}"));
            }
        }
        let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
        let changed = last.as_ref().is_none_or(|l| {
            l.host != s.host || l.addrs != s.addrs || l.layer != s.layer || l.dnssec != s.dnssec || l.error.is_some() != s.error.is_some()
        });
        if changed {
            match &s.error {
                Some(e) if s.addrs.is_empty() => log(&format!("{what} namn kunde inte lösas upp: {e}")),
                Some(e) => log(&format!("{what} namn kunde inte lösas upp igen, de förra adresserna används: {e}")),
                None => {
                    let addrs: Vec<String> = s.addrs.iter().map(|a| a.to_string()).collect();
                    let layer = match s.layer {
                        Some(blindfold_client::Layer::Layer1) => "lager 1",
                        _ => "lager 3",
                    };
                    let dnssec = match s.dnssec {
                        Some(DnssecStatus::Validated) => "validerad med DNSSEC",
                        Some(DnssecStatus::BuilderChecked) => "kontrollerad av byggaren",
                        _ => "osignerad",
                    };
                    let unprotected = if s.layer == Some(blindfold_client::Layer::Layer3) { ", inte skyddat av Blindfold" } else { "" };
                    log(&format!("{what} namn löst upp genom {layer}{unprotected}: {} ({dnssec})", addrs.join(", ")));
                    if s.dnssec == Some(DnssecStatus::Unsigned) {
                        log(&format!("{what} adress är osignerad"));
                    }
                }
            }
        }
        *last = Some(s.clone());
    }));
    hosts
}

/// The address of the second channel (see [`second_channel`]).
fn second_channel_url(a: &Args) -> Result<Option<String>, String> {
    Ok(Some(match (a.vittne2.as_deref().map(str::trim), a.witness.as_deref()) {
        (Some("av"), _) => return Ok(None),
        (Some(""), Some(_)) => DEFAULT_URL.to_string(),
        (Some(""), None) => return Ok(None),
        (Some(_), None) => return Err("--vittne2 kräver --witness: den andra kanalen jämförs med serverns vittne".into()),
        (Some(u), Some(_)) => u.to_string(),
        (None, Some(w)) if is_url(w) => DEFAULT_URL.to_string(),
        (None, _) => return Ok(None),
    }))
}

/// The second channel: on by default with a witness URL, off with `av`, and
/// only together with a witness. An empty value (`BF_VITTNE2=` or a
/// `daemon.env` from before it, which systemd expands to `""`) is the
/// default address with any witness, and nothing without one. Makes no
/// request.
fn second_channel(a: &Args) -> Result<Option<Arc<SecondChannel>>, String> {
    let Some(url) = second_channel_url(a)? else { return Ok(None) };
    let mut ch = SecondChannel::new(&url).map_err(|e| e.to_string())?;
    if let Some(d) = a.vittne2_every {
        ch = ch.with_refetch_after(d);
    }
    Ok(Some(Arc::new(ch)))
}

fn read_l3_file(path: &str, what: &str) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|_| format!("{what} kunde inte läsas"))?;
    let mut buf = Vec::new();
    f.take(MAX_L3_FILE_BYTES + 1).read_to_end(&mut buf).map_err(|_| format!("{what} kunde inte läsas"))?;
    if buf.len() as u64 > MAX_L3_FILE_BYTES {
        return Err(format!("{what} är för stor"));
    }
    Ok(buf)
}

/// Layer 3 from the list and trust anchor, with the daemon's key cache and
/// pair pool (empty until the pair measurement fills it; until then every
/// lookup uses the random pair choice). Local only: nothing is sent.
fn load_layer3(list: &str, anchor: Option<&str>) -> Result<(Layer3, Arc<PairPool>), String> {
    let bytes = read_l3_file(list, "serverlistan för lager 3")?;
    let list = ServerList::from_json(&bytes).map_err(|e| format!("lager 3: {e}"))?;
    let anchors = match anchor {
        None => TrustAnchors::root(),
        Some(p) => {
            let text = String::from_utf8(read_l3_file(p, "förtroendeankaret")?)
                .map_err(|_| "förtroendeankaret är inte text".to_string())?;
            TrustAnchors::from_ds_file(&text).map_err(|e| format!("förtroendeankaret: {e}"))?
        }
    };
    let (opts, pool) = layer3_opts();
    Ok((Layer3::new(list, anchors, opts).map_err(|e| format!("lager 3: {e}"))?, pool))
}

/// The statistics, or `None` (and a line in the journal) when they cannot
/// be written: they never keep the daemon from starting.
fn open_stats(a: &Args) -> Option<Arc<Stats>> {
    match platform::open_stats(&a.state, a.runtime.as_deref()) {
        Ok(s) => {
            for note in s.take_notes() {
                log(&format!("statistiken: {note}"));
            }
            s.set_fallback_enabled(a.fallback.is_some());
            Some(Arc::new(s))
        }
        Err(e) => {
            log(&format!("statistiken är avstängd: {e}"));
            None
        }
    }
}

/// The sockets launchd bound for the service (`--launchd`), as pairs of UDP
/// and TCP on the same loopback address.
#[cfg(target_os = "macos")]
fn launchd_sockets() -> Result<Vec<(std::net::UdpSocket, std::net::TcpListener)>, String> {
    platform::pair_sockets(platform::launchd_sockets(LAUNCHD_SOCKETS)?)
}

/// `--launchd` is refused by `parse_args` outside macOS.
#[cfg(not(target_os = "macos"))]
fn launchd_sockets() -> Result<Vec<(std::net::UdpSocket, std::net::TcpListener)>, String> {
    Err("--launchd finns bara på macOS".into())
}

fn on_off(b: bool) -> &'static str {
    if b {
        "på"
    } else {
        "av"
    }
}

fn run(argv: &[String]) -> Result<(), String> {
    let a = parse_args(argv)?;
    // Before anything is read or fetched.
    let names = host_names(&a)?;
    let chost = channel_host(&a)?;

    let lager3 = match a.lager3.clone() {
        Some(l) => Some(l),
        None if Path::new(DEFAULT_LAGER3).exists() => Some(DEFAULT_LAGER3.to_string()),
        None => None,
    };
    let (l3, pool) = match &lager3 {
        Some(l) => {
            let (l3, pool) = load_layer3(l, a.trust_anchor.as_deref())?;
            (Some(l3), Some(pool))
        }
        None => (None, None),
    };
    let needs_l3 = first_needing_layer3(&names);
    if let (Some(n), None) = (needs_l3, &l3) {
        return Err(layer3_needed(n));
    }
    // The second channel's host goes through the same resolver. With a
    // copy of layer 1 it never makes layer 3 a must: a version it cannot
    // confirm only waits. Without a copy nothing would ever come loose (the
    // sync needs the channel, and the channel's name needs layer 1 or 3), so
    // the daemon refuses to start.
    let hosts = (!names.is_empty() || chost.is_some()).then(|| host_resolver(&a));
    if let (Some(c), None) = (chost.as_deref(), &l3) {
        if !is_localhost(c) {
            if !a.state.join("CURRENT").exists() {
                return Err(channel_needs_layer3(c));
            }
            log("obs: lager 3 är avstängt, så den andra kanalens värdnamn kan bara slås upp i lager 1; \
                 finns det inte där väntar varje ny version på den andra kanalen, medan en version som \
                 redan är bekräftad (sparad i statuskatalogen) används som förut");
        }
    }
    if needs_l3.is_none() {
        // An earlier start with a host name: its status no longer holds.
        let _ = std::fs::remove_file(a.state.join(SERVER_FILE));
    }
    let mut has_copy = a.state.join("CURRENT").exists();
    let has_server = a.server.is_some();
    // A copy that is there needs its key. For the sync a missing key only
    // turns the sync off.
    let pubkey = if has_copy || a.pubkey.is_some() {
        Some(resolve_pubkey(a.pubkey.as_deref()).map_err(|e| e.to_string())?)
    } else if has_server {
        resolve_pubkey(None).ok()
    } else {
        None
    };
    let sync_on = has_server && pubkey.is_some();
    let witness2 = second_channel(&a)?;
    // The entries both witnesses have confirmed before. Never stops the
    // daemon: a file that cannot be used is moved aside.
    if let Some(w2) = &witness2 {
        for note in w2.set_store(&a.state.join(CONFIRMED_FILE)) {
            log(&note);
        }
    }
    // What `blindfold status` shows of the second channel. Never stops the
    // daemon.
    let status_file = a.state.join(STATUS_FILE);
    let written = match &witness2 {
        Some(w2) => w2.set_status_file(&status_file),
        None => write_status(&status_file, None, a.witness.is_some()),
    };
    if let Err(e) = written {
        log(&format!("andra kanalens status kunde inte skrivas: {e}"));
    }
    if has_server && !sync_on {
        log("synk av lager 1 är avstängd: ingen publik nyckel (--pubkey)");
    }
    let (client, unusable) = Client::new_awaiting_sync(ClientConfig {
        server: a.server.clone(),
        state: (has_copy || sync_on).then(|| a.state.clone()),
        pubkey,
        witness: a.witness.clone(),
        witness2: witness2.clone(),
        lager3: l3,
        cache_entries: CACHE_ENTRIES,
        hosts: hosts.clone(),
    })
    .map_err(|e| e.to_string())?;
    if let Some(e) = unusable {
        // Without DNS the computer is worse off than without layer 1, and
        // starting without it sends no name in clear.
        has_copy = false;
        let what = match blindfold_client::set_aside_copy(&a.state) {
            Ok(d) => format!("den är flyttad till {}", d.display()),
            Err(m) => format!("{m}, den ligger kvar"),
        };
        log(&format!(
            "den sparade kopian av lager 1 går inte att använda ({e}); {what}. Daemonen startar utan lager 1{}",
            if sync_on { " tills synken har hämtat en ny kopia" } else { "" }
        ));
    }

    // The PIR client is set up before any port opens, within a short limit.
    // Without the server the daemon starts anyway; the header job and later
    // lookups try again.
    if has_server {
        if let Err(e) = client.refresh_header_within(START_HEADER_LIMIT) {
            log(&format!("obs: versionshuvudet kunde inte hämtas vid start: {e}"));
        }
    }

    let stats = open_stats(&a);
    let client = Arc::new(client);
    let opts = ServeOpts { fallback: a.fallback, stats: stats.clone(), ..ServeOpts::default() };
    let handle = if a.launchd {
        serve_sockets(client.clone(), launchd_sockets()?, opts)?
    } else {
        serve(client.clone(), &a.listen, opts)?
    };
    log(&format!(
        "lyssnar på {} (UDP och TCP); lager 1: {}, lager 2: {}, lager 3: {}, reserv till vanlig DNS: {}, andra kanalen: {}{}",
        list(handle.local_addrs()),
        if has_copy { "på" } else if sync_on { "efter första synken" } else { "av" },
        on_off(has_server),
        on_off(lager3.is_some()),
        a.fallback.map_or_else(|| "av".to_string(), |f| format!("på ({f})")),
        witness2.as_ref().map_or_else(|| "av".to_string(), |w| format!("på ({})", w.url())),
        if needs_l3.is_some() { "; serverns värdnamn löses upp genom lager 1 och lager 3" } else { "" },
    ));

    let mut jobs = a.jobs;
    jobs.sync = sync_on.then(|| ClientConfig {
        server: a.server.clone(),
        state: Some(a.state.clone()),
        pubkey,
        witness: a.witness.clone(),
        witness2: witness2.clone(),
        lager3: None,
        cache_entries: 0,
        // The client's resolver: the sync resolves the names through the
        // client's layers 1 and 3.
        hosts: hosts.clone(),
    });
    let jobs = spawn_jobs(client, stats.clone(), pool, jobs);

    let cause = platform::wait_for_stop()?;
    log(&format!("{cause} mottagen, stoppar"));
    // First, so that the numbers are on disk however the stop goes.
    if let Some(s) = &stats {
        if let Err(e) = s.flush() {
            log(&format!("statistiken kunde inte skrivas vid stopp: {e}"));
        }
    }
    let in_time = platform::stop_within(platform::STOP_LIMIT, move || {
        handle.stop();
        jobs.stop();
    })?;
    if !in_time {
        // `run` returnerar ändå: på Linux avslutas processen med slutkod 0
        // när `main` returnerar, och på Windows rapporterar tjänstens omslag
        // att tjänsten har stoppat.
        log("stoppet tog mer än 15 s (ett uppslag väntar fortfarande på nätet), avslutar ändå");
    }
    Ok(())
}

fn main() -> ExitCode {
    // A panic's message could hold data from a query: the journal gets only
    // where it happened.
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map_or_else(String::new, |l| format!(" vid {}:{}", l.file(), l.line()));
        log(&format!("internt fel{at}"));
    }));
    // Before any thread exists, so that every thread inherits the mask and
    // only the signal thread takes them.
    if let Err(e) = platform::prepare_stop() {
        log(&format!("fel: {e}"));
        return ExitCode::from(1);
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // Startad av Windows tjänsthanterare (tjänstens binPath börjar med
    // --service): journalen går till händelseloggen och stoppet kommer från
    // tjänsthanteraren.
    #[cfg(windows)]
    if argv.first().map(String::as_str) == Some("--service") {
        return match platform::run_as_service(argv[1..].to_vec(), run) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                log(&format!("fel: {e}"));
                ExitCode::from(1)
            }
        };
    }
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&format!("fel: {e}"));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_listen_on_loopback_53_without_fallback() {
        let a = parse_args(&args(&["--state", "/x"])).unwrap();
        assert_eq!(a.listen, vec!["127.0.0.1:53".parse::<SocketAddr>().unwrap(), "[::1]:53".parse().unwrap()]);
        assert_eq!(a.fallback, None);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(a.runtime, Some(PathBuf::from("/run/blindfold")));
        #[cfg(target_os = "macos")]
        assert_eq!(a.runtime, None);
        assert!(!a.launchd);
        let a = parse_args(&args(&["--state", "/x", "--runtime", "/r"])).unwrap();
        assert_eq!(a.runtime, Some(PathBuf::from("/r")));
    }

    #[test]
    fn launchd_only_on_macos_and_never_with_listen() {
        let r = parse_args(&args(&["--state", "/x", "--launchd"]));
        if cfg!(target_os = "macos") {
            let a = r.unwrap();
            assert!(a.launchd);
            assert!(a.listen.is_empty());
            let e = parse_args(&args(&["--state", "/x", "--launchd", "--listen", "127.0.0.1:53"])).err().unwrap();
            assert!(e.contains("går inte ihop"), "{e}");
        } else {
            let e = r.err().unwrap();
            assert!(e.contains("bara på macOS"), "{e}");
        }
    }

    #[test]
    fn flags_need_values_and_state() {
        assert!(parse_args(&args(&["--listen", "127.0.0.1:5353"])).is_err());
        assert!(parse_args(&args(&["--state"])).is_err());
        assert!(parse_args(&args(&["--state", "/x", "--server", "--lager3", "f"])).is_err());
        assert!(parse_args(&args(&["--state", "/x", "--okänd"])).is_err());
        // --service tas bort av main på Windows innan flaggorna läses.
        let e = parse_args(&args(&["--state", "/x", "--service"])).err().unwrap();
        assert!(e.contains("bara på Windows"), "{e}");
        let a = parse_args(&args(&["--state", "/x", "--listen", "127.0.0.1:5353", "--listen", "[::1]:5353", "--reserv-vanlig-dns", "10.64.0.1:53"])).unwrap();
        assert_eq!(a.listen.len(), 2);
        assert_eq!(a.fallback, Some("10.64.0.1:53".parse().unwrap()));
    }

    #[test]
    fn job_intervals_default_and_hidden_flags() {
        let a = parse_args(&args(&["--state", "/x"])).unwrap();
        assert_eq!(a.jobs.sync_every, Duration::from_secs(6 * 3600));
        assert_eq!(a.jobs.header_every, Duration::from_secs(30 * 60));
        assert_eq!(a.jobs.probe_every, Duration::from_secs(3600));
        assert_eq!(a.jobs.flush_every, Duration::from_secs(60));
        let a = parse_args(&args(&["--state", "/x", "--sync-every", "1", "--flush-every", "0.5"])).unwrap();
        assert_eq!(a.jobs.sync_every, Duration::from_secs(1));
        assert_eq!(a.jobs.flush_every, Duration::from_millis(500));
        for bad in ["0", "-1", "x", "inf", "NaN"] {
            assert!(parse_args(&args(&["--state", "/x", "--probe-every", bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn second_channel_default_with_a_witness_url_only() {
        let ch = |v: &[&str]| second_channel(&parse_args(&args(v)).unwrap()).map(|c| c.map(|c| c.url().to_string()));
        assert_eq!(ch(&["--state", "/x", "--witness", "http://127.0.0.1:1/w"]).unwrap().as_deref(), Some(DEFAULT_URL));
        assert_eq!(ch(&["--state", "/x", "--witness", "/etc/vittne.json"]).unwrap(), None);
        assert_eq!(ch(&["--state", "/x"]).unwrap(), None);
        assert_eq!(ch(&["--state", "/x", "--witness", "http://127.0.0.1:1/w", "--vittne2", "av"]).unwrap(), None);
        assert_eq!(
            ch(&["--state", "/x", "--witness", "/w.json", "--vittne2", "http://127.0.0.1:2/w2"]).unwrap().as_deref(),
            Some("http://127.0.0.1:2/w2")
        );
        assert!(ch(&["--state", "/x", "--vittne2", "http://127.0.0.1:2/w2"]).is_err(), "needs --witness");
        // Empty (a daemon.env without BF_VITTNE2): the default, never an error.
        assert_eq!(ch(&["--state", "/x", "--witness", "http://127.0.0.1:1/w", "--vittne2", ""]).unwrap().as_deref(), Some(DEFAULT_URL));
        assert_eq!(ch(&["--state", "/x", "--witness", "/w.json", "--vittne2", ""]).unwrap().as_deref(), Some(DEFAULT_URL));
        assert_eq!(ch(&["--state", "/x", "--vittne2", ""]).unwrap(), None);
        assert!(ch(&["--state", "/x", "--witness", "/w.json", "--vittne2", "http://example.org/w2"]).is_err(), "plain http");
    }

    #[test]
    fn host_names_are_allowed_but_not_local_names() {
        let names = |v: &[&str]| host_names(&parse_args(&args(v)).unwrap());
        assert_eq!(names(&["--state", "/x", "--server", "http://127.0.0.1:8080"]).unwrap(), Vec::<String>::new());
        assert_eq!(names(&["--state", "/x", "--server", "http://[::1]:8080/"]).unwrap(), Vec::<String>::new());
        assert_eq!(
            names(&["--state", "/x", "--server", "https://Blindfold.404haven.se"]).unwrap(),
            vec!["blindfold.404haven.se".to_string()]
        );
        assert_eq!(
            names(&["--state", "/x", "--server", "https://a.example", "--witness", "https://w.example/w.json"]).unwrap(),
            vec!["a.example".to_string(), "w.example".to_string()]
        );
        assert_eq!(
            names(&["--state", "/x", "--server", "https://a.example", "--witness", "https://a.example/w.json"]).unwrap(),
            vec!["a.example".to_string()]
        );
        assert!(names(&["--state", "/x", "--server", "https://a.example", "--witness", "/etc/vittne.json"]).is_ok());
        // localhost: allowed on every port (no lookup at all), as before off port 53.
        for ok in ["http://localhost:8080", "http://LocalHost.:8080/"] {
            assert_eq!(names(&["--state", "/x", "--server", ok]).unwrap(), vec!["localhost".to_string()], "{ok}");
            assert!(names(&["--state", "/x", "--listen", "127.0.0.1:5353", "--server", ok]).is_ok(), "{ok}");
        }
        assert!(names(&["--state", "/x", "--server", "http://127.0.0.1:1", "--witness", "http://localhost/w"]).is_ok());
        // Other local names are in no layer: refused on every port.
        for bad in ["http://server.lan", "http://nas.local", "http://x.test", "http://router", "http://x.localhost"] {
            let e = names(&["--state", "/x", "--server", bad]).err().unwrap();
            assert!(e.contains("lokalt namn"), "{bad}: {e}");
            assert!(names(&["--state", "/x", "--listen", "127.0.0.1:5353", "--server", bad]).is_err(), "{bad}");
        }
        // A public name needs TLS (https://), for the server and a witness URL.
        // localhost and IP literals may use http://.
        for bad in ["http://blindfold.404haven.se", "HTTP://a.example:8080/", "http://a.example."] {
            let e = names(&["--state", "/x", "--server", bad]).err().unwrap();
            assert!(e.contains("kräver https://") && e.contains("servern (--server)"), "{bad}: {e}");
        }
        let e = names(&["--state", "/x", "--server", "https://a.example", "--witness", "http://w.example/w.json"]).err().unwrap();
        assert!(e.contains("kräver https://") && e.contains("vittnet (--witness)"), "{e}");
        assert!(names(&["--state", "/x", "--server", "http://192.0.2.1:18480", "--witness", "http://192.0.2.1:18480/w"]).is_ok());
        // The second channel's host is resolved as the server's, also on
        // port 53. It is on by default with a witness URL, and it never makes
        // layer 3 a must (a host it cannot look up only makes versions wait).
        let ch = |v: &[&str]| channel_host(&parse_args(&args(v)).unwrap());
        let on = ["--state", "/x", "--server", "http://127.0.0.1:1", "--witness", "http://127.0.0.1:1/w"];
        assert_eq!(names(&on).unwrap(), Vec::<String>::new());
        assert_eq!(ch(&on).unwrap().as_deref(), Some("raw.githubusercontent.com"));
        assert_eq!(ch(&["--state", "/x", "--witness", "http://127.0.0.1:1/w", "--vittne2", "av"]).unwrap(), None);
        assert_eq!(ch(&["--state", "/x", "--witness", "/w.json", "--vittne2", "http://127.0.0.1:2/w2"]).unwrap(), None);
        let e = ch(&["--state", "/x", "--witness", "/w.json", "--vittne2", "https://nas.lan/w.json"]).err().unwrap();
        assert!(e.contains("lokalt namn") && e.contains("den andra kanalen (--vittne2)"), "{e}");
    }

    #[test]
    fn a_host_name_needs_layer_3() {
        let dir = std::env::temp_dir().join(format!("bf-daemon-l3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.to_str().unwrap();
        // Without a list (and no standard list on a test machine) the daemon
        // refuses before anything is fetched or a port is opened.
        if !Path::new(DEFAULT_LAGER3).exists() {
            let e = run(&args(&["--state", state, "--listen", "127.0.0.1:0", "--server", "https://blindfold.404haven.se"]))
                .err()
                .unwrap();
            assert!(e.contains("ingen lista för lager 3") && e.contains("--lager3"), "{e}");
        }
        assert!(layer3_needed("blindfold.404haven.se").contains("--lager3 config/lager3-standard.json"));
        // localhost (the old way to name a local server off port 53) needs no list.
        let names = |v: &[&str]| host_names(&parse_args(&args(v)).unwrap()).unwrap();
        assert_eq!(first_needing_layer3(&names(&["--state", "/x", "--listen", "127.0.0.1:5353", "--server", "http://localhost:8080"])), None);
        assert_eq!(
            first_needing_layer3(&names(&["--state", "/x", "--server", "http://localhost:8080", "--witness", "https://w.example/w"])),
            Some("w.example")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
