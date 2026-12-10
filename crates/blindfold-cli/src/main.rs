//! `blindfold`: command line client.
//!
//! ```text
//! blindfold lookup <namn> [--server <url>] [--state <katalog>] [--pubkey <hex>]
//!                  [--witness <url|fil>] [--vittne2 <url>|av] [--lager3 <fil>] [--trust-anchor <fil>]
//! blindfold sync --server <url> --state <katalog> [--pubkey <hex>] [--witness <url|fil>]
//!                [--vittne2 <url>|av] [--lager3 <fil>] [--trust-anchor <fil>]
//! blindfold bench --server <url> --names <fil> [--n 50]
//! blindfold status [--state <katalog>]
//! ```
//!
//! `status` reads the daemon's `stats.json`, `andra-kanalen.json` and
//! `server.json` (default directory `/var/lib/blindfold`) and
//! `/etc/resolv.conf` (and, when that points at systemd-resolved's stub,
//! `/run/systemd/resolve/resolv.conf` with resolved's own servers), nothing
//! else: it sends nothing anywhere.
//! `server.json` is there when the daemon's server is given with a host
//! name: status then shows the name, the address the daemon resolved it to,
//! the layer that gave it and whether it was validated. På Windows är
//! standardkatalogen `%ProgramData%\Blindfold\tillstand` och i stället för
//! resolv.conf läses nätgränssnittens DNS-servrar. På macOS är
//! standardkatalogen `/Library/Application Support/Blindfold/tillstand`.
//!
//! The second channel (`--vittne2`): a version is used only when it is
//! listed with the same checksum in the server's witness and there. On by
//! default with a witness URL ([`blindfold_client::second::DEFAULT_URL`]);
//! `--vittne2 av` turns it off, and the split-view check then rests on the
//! server's witness alone (conditional). A witness file is local, not the
//! server's, so with one the channel is on only when `--vittne2` names it.
//! Its host is looked up in layer 1 and then layer 3 (`--lager3`), never with
//! the system resolver, in the same way as the daemon looks up its server.
//!
//! A thin shell around `blindfold-client`, which holds the lookup flow (shared
//! with the daemon). This file parses arguments, loads the layer 3 list and
//! prints.
//!
//! Privacy: the name is normalized before any network traffic, so an invalid
//! name sends nothing. Error messages never contain the name; the only place a
//! name is printed is the `namn:` line of a successful or missing lookup on
//! stdout, which is the user's own query echoed back.
//!
//! Layers are tried strictly in order, one at a time: layer 1 (the local
//! copy), layer 2 (a blind PIR query to `--server`) and, only after layer 2
//! said "not here" (or without `--server`), layer 3 (an outside resolver via
//! a relay, from the list given with `--lager3`). Layer 3 is off without
//! `--lager3`. Nothing about layer 3 is ever sent to the Blindfold server, and
//! there is no fallback to plain DNS: a layer 3 failure is exit code 5.
//! Local names (one label, `localhost`, `.local`, `.test` and the rest, see
//! `blindfold_client::is_local_name`) never leave the computer: they are
//! answered "does not exist" (exit code 2) without any request.

#[cfg(windows)]
mod dns_windows;

use blindfold_client::layer2::{fetch_header, lookup_with, Timed};
use blindfold_client::{
    http_agent, read_witness, resolve_pubkey, sync_layer1, system_clock, AddrAnswer, Client, ClientConfig, ClientError,
    DnssecStatus, Fetched, Layer, SplitView, Timing, Trace,
};
use blindfold_core::{Core, Outcome};
use blindfold_l3::{Layer3, Layer3Opts, OdohOpts, ServerList, TrustAnchors};
use blindfold_client::second::{read_status, SecondStatus, DEFAULT_URL, STATUS_FILE};
use blindfold_client::stats::StatsView;
use blindfold_client::SecondChannel;
use blindfold_proto::normalize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_NOT_IN_LAYER2: u8 = 2;
const EXIT_INVALID_NAME: u8 = 3;
const EXIT_NOT_WITNESSED: u8 = 4;
const EXIT_LAYER3_FAILED: u8 = 5;

const SECOND_OFF: &str = "andra kanalen: av, så skyddet mot delad vy är villkorat (vittnet kommer bara från Blindfold-servern)";

/// Upper bound for the `--lager3` list and the `--trust-anchor` file.
const MAX_L3_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn usage() -> ExitCode {
    eprintln!(
        "användning:\n  blindfold lookup <namn> [--server <url>] [--state <katalog> --pubkey <hex>] \
         [--witness <url|fil>] [--vittne2 <url>|av] [--lager3 <fil> [--trust-anchor <fil>]]\n    \
         (minst en av --server och --lager3)\n  \
         blindfold sync --server <url> --state <katalog> [--pubkey <hex>] [--witness <url|fil>]\n    \
         [--vittne2 <url>|av] [--lager3 <fil> [--trust-anchor <fil>]]\n  \
         blindfold bench --server <url> --names <fil> [--n 50]\n  \
         blindfold status [--state <katalog>]\n  \
         blindfold --version"
    );
    ExitCode::from(EXIT_ERROR)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// What a failed step prints. Never includes the name.
fn fail(msg: &str) -> ExitCode {
    eprintln!("fel: {msg}");
    ExitCode::from(EXIT_ERROR)
}

/// The status text of the `DNSSEC:` line.
fn dnssec_text(s: Option<DnssecStatus>) -> &'static str {
    match s {
        Some(DnssecStatus::Validated) => "validerat",
        Some(DnssecStatus::BuilderChecked) => "kontrollerat av byggaren",
        Some(DnssecStatus::Unsigned) | None => "osignerat",
    }
}

fn print_addrs(a: &AddrAnswer) {
    for x in &a.a {
        println!("adress:        {x}");
    }
    for x in &a.aaaa {
        println!("adress:        {x}");
    }
}

fn print_times(t: &Timing) {
    println!("kontrollsumma: {}", t.frame_sha8);
    println!("tid fråga:     {:.1} ms", ms(t.prepare));
    println!("tid server:    {:.1} ms", ms(t.server));
    println!("tid avkodning: {:.1} ms", ms(t.decode));
    println!("skickat:       {} byte", t.sent);
    println!("mottaget:      {} byte", t.received);
}

fn parse_server(s: &str) -> String {
    s.trim_end_matches('/').to_string()
}

/// Options shared by `lookup` and `sync`.
struct LayerOpts {
    state: Option<String>,
    pubkey: Option<String>,
    witness: Option<String>,
    /// `--vittne2`: an address, `av`, or not given.
    vittne2: Option<String>,
    lager3: Option<String>,
    trust_anchor: Option<String>,
}

fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// The second channel from `--vittne2` and `--witness`: on by default with
/// a witness URL, off with `av`, and only with a witness. Makes no request.
fn second_channel(opts: &LayerOpts) -> Result<Option<Arc<SecondChannel>>, ExitCode> {
    let url = match (opts.vittne2.as_deref().map(str::trim), opts.witness.as_deref()) {
        (Some("av"), _) => return Ok(None),
        // Empty: the default address (as the daemon does).
        (Some(""), Some(_)) => DEFAULT_URL.to_string(),
        (Some(""), None) => return Ok(None),
        (Some(_), None) => return Err(fail("--vittne2 kräver --witness: den andra kanalen jämförs med serverns vittne")),
        (Some(u), Some(_)) => u.to_string(),
        (None, Some(w)) if is_url(w) => DEFAULT_URL.to_string(),
        (None, _) => return Ok(None),
    };
    SecondChannel::new(&url).map(|c| Some(Arc::new(c))).map_err(|e| fail(&e.to_string()))
}

fn print_second(second: Option<bool>) {
    match second {
        Some(true) => println!("andra kanalen: kontrollerad"),
        Some(false) => println!("andra kanalen: ej kontrollerad (kopian synkades utan den, kör blindfold sync)"),
        None => {}
    }
}

fn read_l3_file(path: &str, what: &str) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|_| format!("{what} kunde inte läsas"))?;
    let mut buf = Vec::new();
    f.take(MAX_L3_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| format!("{what} kunde inte läsas"))?;
    if buf.len() as u64 > MAX_L3_FILE_BYTES {
        return Err(format!("{what} är för stor"));
    }
    Ok(buf)
}

/// Loads the layer 3 server list and trust anchor. Local only: nothing is
/// sent anywhere. A list or anchor that cannot be used is an error before any
/// lookup starts.
fn load_layer3(list: &str, anchor: Option<&str>) -> Result<Layer3, ExitCode> {
    let bytes = read_l3_file(list, "serverlistan för lager 3").map_err(|e| fail(&e))?;
    let list = ServerList::from_json(&bytes).map_err(|e| fail(&format!("lager 3: {e}")))?;
    let anchors = match anchor {
        None => TrustAnchors::root(),
        Some(p) => {
            let b = read_l3_file(p, "förtroendeankaret").map_err(|e| fail(&e))?;
            let text = String::from_utf8(b).map_err(|_| fail("förtroendeankaret är inte text"))?;
            TrustAnchors::from_ds_file(&text).map_err(|e| fail(&format!("förtroendeankaret: {e}")))?
        }
    };
    let opts = Layer3Opts {
        // Plain http only to a relay whose stamp address is loopback (the
        // local test environment); everything else uses https.
        odoh: OdohOpts { allow_plain_http_to_loopback: true },
        ..Layer3Opts::default()
    };
    Layer3::new(list, anchors, opts).map_err(|e| {
        eprintln!("fel: lager 3: {e}");
        ExitCode::from(EXIT_LAYER3_FAILED)
    })
}

/// The exit code for an error, with its message. Never includes the name.
fn error_exit(e: &ClientError) -> ExitCode {
    match e {
        ClientError::InvalidName => {
            println!("ogiltigt namn");
            ExitCode::from(EXIT_INVALID_NAME)
        }
        ClientError::NotWitnessed(_) | ClientError::AwaitingSecondChannel(_) => {
            eprintln!("fel: {e}");
            ExitCode::from(EXIT_NOT_WITNESSED)
        }
        ClientError::Layer3(_) => {
            eprintln!("fel: {e}");
            ExitCode::from(EXIT_LAYER3_FAILED)
        }
        ClientError::Layer1(m) | ClientError::Layer2(m) => fail(m),
        // `main` allows a missing server only together with --lager3, and a
        // layer 2 miss without layer 3 is printed by `lookup`.
        ClientError::NoLayer3 => usage(),
    }
}

fn print_split(v: SplitView) {
    println!(
        "delad vy: {}",
        if v == SplitView::Checked { "kontrollerad" } else { "ej kontrollerad" }
    );
}

/// The answer as `blindfold lookup` prints it.
fn print_answer(norm: &str, a: &AddrAnswer, t: &Trace) -> ExitCode {
    let ttl = t.ttl.unwrap_or(a.os_ttl);
    println!("namn:          {norm}");
    match a.layer {
        // A local name: answered here, nothing was sent.
        None => {
            println!("lager:         lokalt (lämnar inte datorn)");
            println!("svar:          namnet finns inte");
            ExitCode::from(EXIT_NOT_IN_LAYER2)
        }
        Some(Layer::Layer1) => {
            println!("lager:         1 (lokal kopia)");
            print_addrs(a);
            println!("TTL:           {ttl} s");
            println!("DNSSEC:        {}", dnssec_text(a.dnssec));
            if let Some(s) = t.split {
                print_split(s);
            }
            print_second(t.second);
            ExitCode::from(EXIT_OK)
        }
        Some(Layer::Layer2) => {
            println!("lager:         2 (blind fråga)");
            if let Some(s) = t.split {
                print_split(s);
            }
            print_second(t.second);
            print_addrs(a);
            println!("TTL:           {ttl} s");
            println!("DNSSEC:        {}", dnssec_text(a.dnssec));
            if let Some(l2) = &t.layer2 {
                print_times(l2);
            }
            ExitCode::from(EXIT_OK)
        }
        Some(Layer::Layer3) => {
            println!("lager:         3 (inte skyddat av Blindfold)");
            if let (Some(r), Some(s)) = (&a.relay, &a.resolver) {
                println!("ombud:         {} ({})", r.0, r.1);
                println!("resolver:      {} ({})", s.0, s.1);
            }
            if let (Some(s), Some(l2)) = (t.split, &t.layer2) {
                print_split(s);
                println!("kontrollsumma: {}", l2.frame_sha8);
            }
            if t.layer3_nx {
                // "Does not exist" for NXDOMAIN (proven when DNSSEC says
                // "validerat", the resolver's response code when "osignerat");
                // NODATA (the name exists without addresses) says "no addresses".
                // Exit code 2 either way.
                println!("svar:          {}", if a.nxdomain { "namnet finns inte" } else { "inga adresser" });
            }
            print_addrs(a);
            println!("TTL:           {ttl} s");
            println!("DNSSEC:        {}", dnssec_text(a.dnssec));
            println!("tid lager 3:   {:.1} ms", ms(t.layer3_time.unwrap_or_default()));
            ExitCode::from(if t.layer3_nx { EXIT_NOT_IN_LAYER2 } else { EXIT_OK })
        }
    }
}

fn lookup(name: &str, server: Option<&str>, opts: &LayerOpts) -> ExitCode {
    // Validate before any request, including the header fetch. The name is
    // normalized once here; the client normalizes it again the same way.
    let Ok(norm) = normalize(name) else {
        println!("ogiltigt namn");
        return ExitCode::from(EXIT_INVALID_NAME);
    };
    let l3 = match opts.lager3.as_deref() {
        Some(list) => match load_layer3(list, opts.trust_anchor.as_deref()) {
            Ok(l) => Some(l),
            Err(code) => return code,
        },
        None => None,
    };
    // Everything local is loaded and verified before the network is touched.
    // A URL witness is fetched only after a layer 1 miss, so a hit makes no
    // request at all. A file witness is local and checked up front, before the
    // public key (as before the flow moved into blindfold-client). The file
    // is read once, here.
    let witness = match read_witness(opts.witness.as_deref()) {
        Ok(w) => w,
        Err(e) => return error_exit(&e),
    };
    let witness2 = match second_channel(opts) {
        Ok(w) => w,
        Err(code) => return code,
    };
    let pubkey = match &opts.state {
        Some(_) => match resolve_pubkey(opts.pubkey.as_deref()) {
            Ok(k) => Some(k),
            Err(e) => return error_exit(&e),
        },
        None => None,
    };
    let client = match Client::from_parts(ClientConfig {
        server: server.map(parse_server),
        state: opts.state.as_ref().map(PathBuf::from),
        pubkey,
        witness: opts.witness.clone(),
        witness2,
        lager3: l3,
        // One lookup per run: nothing to cache.
        cache_entries: 0,
        hosts: None,
    }, witness, system_clock()) {
        Ok(c) => c,
        Err(e) => return error_exit(&e),
    };
    let mut trace = Trace::default();
    let r = client.resolve_addr_traced(&norm, &mut trace);
    if trace.layer2.as_ref().is_some_and(|t| t.transport_failed) {
        eprintln!("obs: servern gav inget användbart svar");
    }
    if trace.awaiting_second {
        eprintln!("obs: serverns versionshuvud finns inte ännu i den andra kanalen, så lager 2 användes inte");
    }
    match r {
        Ok(a) => print_answer(&norm, &a, &trace),
        Err(ClientError::NoLayer3) if trace.layer2.is_some() => {
            println!("namn:          {norm}");
            println!("inte i lager 2 (lager 3 är inte påslaget)");
            if let Some(s) = trace.split {
                print_split(s);
            }
            if let Some(l2) = &trace.layer2 {
                print_times(l2);
            }
            ExitCode::from(EXIT_NOT_IN_LAYER2)
        }
        Err(e) => error_exit(&e),
    }
}

fn sync(server: &str, state: &str, opts: &LayerOpts) -> ExitCode {
    let pubkey = match resolve_pubkey(opts.pubkey.as_deref()) {
        Ok(k) => k,
        Err(e) => return error_exit(&e),
    };
    let witness2 = match second_channel(opts) {
        Ok(w) => w,
        Err(code) => return code,
    };
    // A client without a server, only so that the second channel's host is
    // looked up in the stored copy (layer 1) and then layer 3, never with
    // the system resolver. It must live as long as the sync.
    let _resolver = match &witness2 {
        Some(w2) => {
            let l3 = match opts.lager3.as_deref() {
                Some(list) => match load_layer3(list, opts.trust_anchor.as_deref()) {
                    Ok(l) => Some(l),
                    Err(code) => return code,
                },
                None => None,
            };
            match Client::new_awaiting_sync(ClientConfig {
                server: None,
                state: Some(PathBuf::from(state)),
                pubkey: Some(pubkey),
                witness: None,
                witness2: Some(w2.clone()),
                lager3: l3,
                cache_entries: 0,
                hosts: None,
            }) {
                Ok((c, _)) => Some(c),
                Err(e) => return error_exit(&e),
            }
        }
        None => None,
    };
    let cfg = ClientConfig {
        server: Some(parse_server(server)),
        state: Some(PathBuf::from(state)),
        pubkey: Some(pubkey),
        witness: opts.witness.clone(),
        witness2,
        lager3: None,
        cache_entries: 0,
        hosts: None,
    };
    let rep = match sync_layer1(&cfg) {
        Ok(r) => r,
        Err(e) => return error_exit(&e),
    };
    println!("version:       {}", rep.version);
    println!("poster:        {}", rep.entries);
    match rep.fetched {
        Fetched::Current => println!("hämtat:        redan aktuell"),
        Fetched::Deltas(n) => println!("hämtat:        deltor ({n} st)"),
        Fetched::Full => println!("hämtat:        hel ögonblicksbild"),
    }
    println!(
        "vittne:        {}",
        if rep.witnessed { "kontrollerad" } else { "ej kontrollerad" }
    );
    match rep.second {
        Some(_) => println!("andra kanalen: kontrollerad"),
        None if rep.witnessed => println!("{SECOND_OFF}"),
        None => {}
    }
    ExitCode::from(EXIT_OK)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[idx]
}

fn summarize(label: &str, mut v: Vec<f64>) {
    v.sort_by(|a, b| a.total_cmp(b));
    println!(
        "{label:<16} min {:.1}  median {:.1}  p95 {:.1}  max {:.1} ms",
        v[0],
        percentile(&v, 0.5),
        percentile(&v, 0.95),
        v[v.len() - 1]
    );
}

/// Load test: one header fetch, one core, `n` lookups of random names from a
/// file (one name per line). Prints aggregate numbers only, never names.
fn bench(server: &str, names_file: &str, n: usize) -> ExitCode {
    let text = match std::fs::read_to_string(names_file) {
        Ok(t) => t,
        Err(_) => return fail("kunde inte läsa namnfilen"),
    };
    let names: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if names.is_empty() || n == 0 {
        return fail("inga namn att slå upp");
    }
    let server = parse_server(server);
    let agent = http_agent();
    let t = Instant::now();
    let (header, header_raw) = match fetch_header(&agent, &server) {
        Ok(h) => h,
        Err(e) => return fail(&e),
    };
    let header_bytes = header_raw.len();
    let header_time = t.elapsed();
    let t = Instant::now();
    let core = match Core::new(header) {
        Ok(c) => Mutex::new(Some(c)),
        Err(_) => return fail("versionshuvudet från servern går inte att använda"),
    };
    let setup_time = t.elapsed();

    let (mut total, mut prepare, mut server_t, mut decode) = (vec![], vec![], vec![], vec![]);
    let (mut answers, mut missing, mut failed) = (0usize, 0usize, 0usize);
    let (mut sent, mut received) = (0usize, 0usize);
    for _ in 0..n {
        let mut r = [0u8; 8];
        if getrandom::getrandom(&mut r).is_err() {
            return fail("ingen slumpkälla");
        }
        let name = names[(u64::from_le_bytes(r) % names.len() as u64) as usize];
        let Ok(norm) = normalize(name) else {
            return fail("ogiltigt namn i namnfilen");
        };
        let Timed { outcome, timing: t, .. } = match lookup_with(&core, &agent, &server, &norm) {
            Ok(t) => t,
            Err(e) => return fail(&e.to_string()),
        };
        if t.transport_failed {
            eprintln!("obs: servern gav inget användbart svar");
        }
        match outcome {
            Outcome::Answer { .. } => answers += 1,
            // A transport or HTTP failure is not a "not in layer 2" answer.
            _ if t.transport_failed => failed += 1,
            _ => missing += 1,
        }
        sent = t.sent;
        received = t.received;
        total.push(ms(t.prepare + t.server + t.decode));
        prepare.push(ms(t.prepare));
        server_t.push(ms(t.server));
        decode.push(ms(t.decode));
    }
    println!("uppslag:         {n}");
    println!("svar:            {answers}");
    println!("inte i lager 2:  {missing}");
    println!("överföringsfel:  {failed}");
    println!(
        "versionshuvud:   {header_bytes} byte, hämtat på {:.1} ms",
        ms(header_time)
    );
    println!("klientuppsättning: {:.1} ms", ms(setup_time));
    println!("skickat per uppslag:  {sent} byte");
    println!("mottaget per uppslag: {received} byte");
    println!("första uppslaget: {:.1} ms (totalt)", total[0]);
    summarize("totalt", total);
    summarize("fråga", prepare);
    summarize("server", server_t);
    summarize("avkodning", decode);
    if failed > 0 {
        eprintln!("fel: {failed} av {n} förfrågningar fick inget användbart svar från servern");
        return ExitCode::from(EXIT_ERROR);
    }
    ExitCode::from(EXIT_OK)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        return usage();
    };
    let rest: Vec<String> = args.collect();
    // A flag without a value is a usage error, never silently ignored.
    for f in [
        "--server",
        "--state",
        "--pubkey",
        "--witness",
        "--vittne2",
        "--lager3",
        "--trust-anchor",
        "--names",
        "--n",
        "--resolv-conf",
        "--resolved-conf",
    ] {
        if let Some(i) = rest.iter().position(|a| a == f) {
            if rest.get(i + 1).is_none_or(|v| v.starts_with("--")) {
                return usage();
            }
        }
    }
    let flag = |name: &str| -> Option<String> {
        rest.iter()
            .position(|a| a == name)
            .and_then(|i| rest.get(i + 1))
            .cloned()
    };
    let opts = || LayerOpts {
        state: flag("--state"),
        pubkey: flag("--pubkey"),
        witness: flag("--witness"),
        vittne2: flag("--vittne2"),
        lager3: flag("--lager3"),
        trust_anchor: flag("--trust-anchor"),
    };
    match cmd.as_str() {
        // The Windows installation reads this for the entry in Settings, Apps.
        "--version" | "version" => {
            println!("blindfold {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        "lookup" => {
            let Some(name) = rest.first().filter(|a| !a.starts_with("--")) else {
                return usage();
            };
            let server = flag("--server");
            let opts = opts();
            // Something must be able to answer a layer 1 miss.
            if server.is_none() && opts.lager3.is_none() {
                return usage();
            }
            lookup(name, server.as_deref(), &opts)
        }
        "sync" => {
            let (Some(server), Some(state)) = (flag("--server"), flag("--state")) else {
                return usage();
            };
            sync(&server, &state, &opts())
        }
        "bench" => {
            let (Some(server), Some(names)) = (flag("--server"), flag("--names")) else {
                return usage();
            };
            let n = flag("--n").map_or(Some(50), |s| s.parse().ok());
            match n {
                Some(n) => bench(&server, &names, n),
                None => usage(),
            }
        }
        "status" => {
            let state = flag("--state").map_or_else(default_state, PathBuf::from);
            // Hidden: the tests name their own file instead of the real one.
            // `--resolved-conf` names the file where systemd-resolved lists
            // its own servers (read only when resolv.conf points at its
            // stub); a test that leaves it out has no such file.
            let dns = match flag("--resolv-conf") {
                Some(r) => DnsSource::ResolvConf(PathBuf::from(r), flag("--resolved-conf").map(PathBuf::from)),
                None => DnsSource::system(),
            };
            status(&state, &dns)
        }
        _ => usage(),
    }
}

/// The daemon's state directory, where `stats.json` is. På macOS den
/// katalog som `deploy/macos/installera.sh` skapar åt tjänsten.
#[cfg(all(unix, not(target_os = "macos")))]
const DEFAULT_STATE: &str = "/var/lib/blindfold";
#[cfg(target_os = "macos")]
const DEFAULT_STATE: &str = "/Library/Application Support/Blindfold/tillstand";
/// På macOS skriver systemet själv filen (en länk till
/// /var/run/resolv.conf) med de DNS-servrar som gäller just nu.
#[cfg(unix)]
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The servers systemd-resolved itself sends to, the global ones first (its
/// "uplink" file). Read only when resolv.conf points at resolved's stub.
#[cfg(unix)]
const RESOLVED_CONF: &str = "/run/systemd/resolve/resolv.conf";

/// När räkningen av unika namn börjar om: nyckeln ligger i /run/blindfold
/// på Linux, som systemd tömmer när tjänsten stoppas (DynamicUser utan
/// RuntimeDirectoryPreserve, se blindfold-daemon.service), och bara i
/// tjänstens minne på Windows och macOS.
const UNIQUE_RESTART: &str = "räkningen av unika namn börjar om när tjänsten eller datorn startas om";

/// Tjänstens statuskatalog: `/var/lib/blindfold` på Linux,
/// `/Library/Application Support/Blindfold/tillstand` på macOS och
/// `%ProgramData%\Blindfold\tillstand` på Windows (som installationen skapar;
/// tjänsten får bara skriva där).
fn default_state() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from(DEFAULT_STATE)
    }
    #[cfg(not(unix))]
    {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("Blindfold").join("tillstand")
    }
}

/// Var `status` ser vilken DNS datorn använder.
enum DnsSource {
    /// En resolv.conf (Linux och Mac, och testerna på alla system), och
    /// filen där systemd-resolved listar sina egna servrar.
    ResolvConf(PathBuf, Option<PathBuf>),
    /// Nätgränssnittens DNS-servrar (Windows).
    #[cfg(windows)]
    Interfaces,
}

impl DnsSource {
    fn system() -> Self {
        #[cfg(windows)]
        {
            DnsSource::Interfaces
        }
        #[cfg(not(windows))]
        {
            DnsSource::ResolvConf(PathBuf::from(RESOLV_CONF), Some(PathBuf::from(RESOLVED_CONF)))
        }
    }
}

/// True when there is at least one server and every one is 127.0.0.1 or
/// ::1, the daemon's addresses. Windows anger `fec0:0:0:ffff::1` och dess
/// grannar när ingen DNS för IPv6 är inställd; de räknas som andra servrar.
#[cfg_attr(not(windows), allow(dead_code))]
fn servers_point_at_daemon(servers: &[std::net::IpAddr]) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    !servers.is_empty()
        && servers.iter().all(|s| *s == IpAddr::V4(Ipv4Addr::LOCALHOST) || *s == IpAddr::V6(Ipv6Addr::LOCALHOST))
}

/// Ett nätgränssnitt som är uppe och dess DNS-servrar (Windows).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct IfaceDns {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) servers: Vec<std::net::IpAddr>,
}

/// Vad nätgränssnittens DNS-servrar säger om vägen till daemonen.
#[derive(Debug, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum IfaceCheck {
    /// Alla gränssnitt med DNS-servrar har bara 127.0.0.1 och ::1.
    Daemon,
    /// Mullvads tunnel har bara 127.0.0.1 och ::1 (`mullvad dns set custom
    /// 127.0.0.1 ::1`); de namngivna gränssnitten har andra servrar, som
    /// Mullvad stoppar medan den är ansluten.
    ViaMullvad(Vec<String>),
    /// De namngivna gränssnitten har andra servrar (tom: ingen server alls).
    Other(Vec<String>),
}

/// Gränssnitt utan DNS-server räknas inte. Mullvads tunnel känns igen på
/// namnet eller beskrivningen.
#[cfg_attr(not(windows), allow(dead_code))]
fn check_interfaces(ifaces: &[IfaceDns]) -> IfaceCheck {
    let with_dns: Vec<&IfaceDns> = ifaces.iter().filter(|i| !i.servers.is_empty()).collect();
    if with_dns.is_empty() {
        return IfaceCheck::Other(Vec::new());
    }
    let other: Vec<String> =
        with_dns.iter().filter(|i| !servers_point_at_daemon(&i.servers)).map(|i| i.name.clone()).collect();
    if other.is_empty() {
        return IfaceCheck::Daemon;
    }
    let is_mullvad = |i: &IfaceDns| {
        i.name.to_lowercase().contains("mullvad") || i.description.to_lowercase().contains("mullvad")
    };
    if with_dns.iter().any(|i| is_mullvad(i) && servers_point_at_daemon(&i.servers)) {
        IfaceCheck::ViaMullvad(other)
    } else {
        IfaceCheck::Other(other)
    }
}

/// "nätgränssnittet "A"" eller "nätgränssnitten "A", "B" och "C"".
#[cfg_attr(not(windows), allow(dead_code))]
fn name_list(names: &[String]) -> String {
    let q: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    match q.len() {
        0 => String::new(),
        1 => format!("nätgränssnittet {}", q[0]),
        n => format!("nätgränssnitten {} och {}", q[..n - 1].join(", "), q[n - 1]),
    }
}

/// Raden i `status` för nätgränssnitten, eller ingen när allt pekar på daemonen.
#[cfg_attr(not(windows), allow(dead_code))]
fn interface_line(check: &IfaceCheck) -> Option<String> {
    match check {
        IfaceCheck::Daemon => None,
        IfaceCheck::ViaMullvad(other) => Some(format!(
            "obs: DNS går genom Mullvads tunnel till 127.0.0.1 och ::1. {} har kvar andra DNS-servrar, \
             som Mullvad stoppar medan Mullvad är ansluten. När Mullvad inte är ansluten går datorns DNS-frågor inte genom Blindfold",
            {
                let l = name_list(other);
                let mut c = l.chars();
                c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
            }
        )),
        IfaceCheck::Other(other) if other.is_empty() => Some(
            "varning: inget nätgränssnitt har någon DNS-server, så det går inte att se om datorns DNS-frågor går genom Blindfold"
                .to_string(),
        ),
        IfaceCheck::Other(other) => Some(format!(
            "varning: {} har andra DNS-servrar än 127.0.0.1 och ::1, så datorns DNS-frågor går inte bara genom Blindfold. \
             Ett nätgränssnitt som har tillkommit efter installationen tas med när installera.ps1 körs igen",
            name_list(other)
        )),
    }
}

/// A `stats.json` older than this means the daemon is not running (it
/// writes the file every minute).
const STATS_MAX_AGE_SECS: u64 = 180;

/// A share in percent with one decimal and a decimal comma.
fn percent(part: u64, whole: u64) -> String {
    let p = if whole == 0 { 0.0 } else { part as f64 * 100.0 / whole as f64 };
    format!("{p:.1} %").replace('.', ",")
}

/// `2026-11-27 12:00 UTC` for a Unix time.
fn utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

/// True when `text` (a resolv.conf) names at least one name server and
/// every one of them is 127.0.0.1 or ::1, the daemon's addresses.
fn resolv_points_at_daemon(text: &str) -> bool {
    let servers = resolv_servers(text);
    !servers.is_empty() && servers.iter().all(|s| matches!(*s, "127.0.0.1" | "::1"))
}

/// The name servers in `text` (a resolv.conf), in order.
fn resolv_servers(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next().unwrap_or(""))
        })
        .collect()
}

/// True when `text` (a resolv.conf) names only systemd-resolved's stub
/// addresses, 127.0.0.53 and 127.0.0.54.
fn resolv_points_at_resolved_stub(text: &str) -> bool {
    let servers = resolv_servers(text);
    !servers.is_empty() && servers.iter().all(|s| matches!(*s, "127.0.0.53" | "127.0.0.54"))
}

/// The line about systemd-resolved's own servers (`text` is its uplink
/// file, read from `path`), or None when every one is the daemon's. The
/// global servers come first in that file. The installation sets them to
/// 127.0.0.1 and ::1 with the routing domain `~.`, so another server there
/// only gets names under its own link's domains: a note, not a warning, as
/// long as the daemon is there too.
fn resolved_line(text: &str, path: &Path) -> Option<String> {
    let servers = resolv_servers(text);
    let ours = |s: &&str| matches!(*s, "127.0.0.1" | "::1");
    if servers.iter().any(ours) {
        let others: Vec<&str> = servers.iter().filter(|s| !ours(s)).copied().collect();
        if others.is_empty() {
            return None;
        }
        return Some(format!(
            "obs: datorns DNS går genom systemd-resolved till Blindfold, men resolved känner också till {} ({}). \
             Med installationens inställning (Domains=~.) får de bara frågor för namn under sina nätkorts egna domäner. \
             Kontrollera med: resolvectl domain",
            others.join(" "),
            path.display()
        ));
    }
    Some(format!(
        "varning: resolv.conf pekar på systemd-resolved, som inte skickar frågorna till 127.0.0.1 eller ::1 ({}), så datorns DNS-frågor går inte genom Blindfold",
        path.display()
    ))
}

/// What `blindfold status` says of the second channel, from the file the
/// daemon writes. Reads that file only.
fn second_status(path: &Path, now: u64) {
    let (on, witness, s) = match read_status(path) {
        Ok(v) => v,
        Err(_) if !path.exists() => {
            println!(
                "andra kanalen: okänt, daemonen har inte skrivit {} (en äldre daemon kontrollerar ingen andra kanal)",
                path.display()
            );
            return;
        }
        Err(e) => {
            println!("andra kanalen: okänt, {e}");
            return;
        }
    };
    if !on {
        if witness {
            println!("{SECOND_OFF}");
        } else {
            println!("andra kanalen: av, och daemonen kontrollerar inget vittne, så skyddet mot delad vy saknas");
        }
        return;
    }
    print_second_on(&s, now);
}

fn print_second_on(s: &SecondStatus, now: u64) {
    println!("andra kanalen: på ({})", s.url);
    match s.last_ok_unix {
        Some(t) => println!("andra kanalen nåddes senast: {}", utc(t)),
        None => println!("andra kanalen har inte nåtts sedan daemonen startade"),
    }
    if let (Some(t), Some(e)) = (s.last_try_unix, &s.last_error) {
        println!("senaste försöket att nå andra kanalen ({}) misslyckades: {e}", utc(t));
    }
    if s.waiting.is_empty() {
        println!("inga versioner väntar på andra kanalen");
    }
    for w in &s.waiting {
        let what = match w.kind.as_str() {
            "snapshot" => "ögonblicksbild",
            "delta" => "delta",
            "pir-header" => "versionshuvud",
            _ => "post",
        };
        let mins = now.saturating_sub(w.since_unix) / 60;
        println!(
            "väntar på andra kanalen: {what} version {} (sedan {}, {mins} minuter)",
            w.version,
            utc(w.since_unix)
        );
        if w.conflict {
            println!(
                "varning: {what} version {} finns i andra kanalen med en annan kontrollsumma än i serverns vittne, så servern kan visa den här datorn en egen version",
                w.version
            );
        }
    }
    if s.shrunk {
        println!("varning: vittnet i andra kanalen saknar poster som fanns där tidigare, fast det bara ska växa");
    }
}

/// The lines of `blindfold status` about the server's host name, from the
/// daemon's `server.json`. Nothing when the file is not there (the server is
/// given with an IP address, or no daemon has run).
fn server_status(state: &Path) {
    use blindfold_client::serverhost::{read_server_file, SERVER_FILE};
    let path = state.join(SERVER_FILE);
    if !path.exists() {
        return;
    }
    let f = match read_server_file(&path) {
        Ok(f) => f,
        Err(e) => {
            println!("varning: {e}");
            return;
        }
    };
    let s = &f.status;
    println!("server: {} (värdnamn {})", f.server, s.host);
    if s.addrs.is_empty() {
        println!("serverns adress: okänd, namnet kunde inte lösas upp");
    } else {
        let addrs: Vec<String> = s.addrs.iter().map(|a| a.to_string()).collect();
        let layer = match s.layer {
            Some(Layer::Layer1) => "lager 1",
            Some(Layer::Layer2) => "lager 2",
            _ => "lager 3, inte skyddat av Blindfold",
        };
        let dnssec = match s.dnssec {
            Some(DnssecStatus::Validated) => "validerad med DNSSEC",
            Some(DnssecStatus::BuilderChecked) => "kontrollerad av byggaren",
            _ => "osignerad, inte validerad",
        };
        println!("serverns adress: {} (ur {layer}, {dnssec})", addrs.join(", "));
        if let Some(t) = s.resolved_unix {
            let until = s.keep_until_unix.map_or_else(String::new, |u| format!(", används till {}", utc(u)));
            println!("serverns adress löstes upp: {}{until}", utc(t));
        }
    }
    if let Some(e) = &s.error {
        println!("varning: serverns namn kunde inte lösas upp senast ({e})");
    }
    println!(
        "Serverns värdnamn löses upp av daemonen själv, genom lager 1 och annars lager 3, aldrig genom lager 2 \
         eller datorns DNS. Ett värdnamn kräver därför lager 3, och lager 3 är då påslaget också för andra uppslag \
         som varken finns i lager 1 eller lager 2."
    );
}

/// `blindfold status`: the shares per layer from `stats.json` and the
/// warnings. Reads two local files and sends nothing.
fn status(state: &Path, dns: &DnsSource) -> ExitCode {
    server_status(state);
    let path = state.join(blindfold_client::stats::STATS_FILE);
    if !path.exists() {
        return fail(&format!(
            "det finns ingen statistik i {} (daemonen skriver den varje minut medan den kör)",
            path.display()
        ));
    }
    let v = match StatsView::load(&path) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let total = v.lookups_total();
    let get = |k: &str| v.per_layer.get(k).cloned().unwrap_or_default();

    println!("statistik sedan: {} (senast skriven {})", utc(v.since_unix), utc(v.updated_unix));
    println!("unika namn sedan: {} ({UNIQUE_RESTART})", utc(v.session_since_unix));
    println!("frågor: {total}, cirka {} unika namn", v.unique_total);
    for (label, key) in [("lager 1", "lager1"), ("lager 2", "lager2"), ("lager 3", "lager3")] {
        let c = get(key);
        println!(
            "{label}: {} av alla frågor, {} av unika namn ({} frågor, varav {} ur cachen, cirka {} unika namn)",
            percent(c.lookups, total),
            percent(c.unique_estimate, v.unique_total),
            c.lookups,
            c.via_cache,
            c.unique_estimate
        );
    }
    for (label, key) in [("lokalt", "lokalt"), ("vanlig DNS", "vanlig-dns"), ("fel", "fel")] {
        let c = get(key);
        println!(
            "{label}: {} av alla frågor, {} av unika namn ({} frågor, cirka {} unika namn)",
            percent(c.lookups, total),
            percent(c.unique_estimate, v.unique_total),
            c.lookups,
            c.unique_estimate
        );
    }
    let https = get("https-lokalt");
    println!("HTTPS och SVCB: {} frågor (webbläsarens följdfrågor, besvaras lokalt)", https.lookups);
    println!("Andelarna av unika namn är räknade var för sig: samma namn kan förekomma i flera lager.");
    let cache = get("cache");
    println!("ur cachen: {} av alla frågor ({} frågor, räknade ovan under sitt lager)", percent(cache.lookups, total), cache.lookups);
    println!(
        "skyddade: {} av alla frågor ({} frågor ur lager 1, lager 2 eller lokalt; lager 3 och vanlig DNS räknas som oskyddade)",
        percent(v.protected, total),
        v.protected
    );
    println!("lokalt betyder lokala namn, PTR och frågor som inte stöds, besvarade utan att något lämnar datorn.");
    println!(
        "Det som räknas är frågor till daemonen, inte uppslag: A och AAAA för samma namn är två frågor. \
         HTTPS och SVCB ingår inte i andelarna."
    );

    match dns {
        DnsSource::ResolvConf(resolv, upstream) => match std::fs::read_to_string(resolv) {
            Ok(t) if resolv_points_at_daemon(&t) => {}
            Ok(t) if resolv_points_at_resolved_stub(&t) => match upstream.as_ref().map(|u| (u, std::fs::read_to_string(u))) {
                Some((u, Ok(text))) => {
                    if let Some(line) = resolved_line(&text, u) {
                        println!("{line}");
                    }
                }
                Some((u, Err(e))) => println!(
                    "varning: resolv.conf ({}) pekar på systemd-resolved, men {} kunde inte läsas ({}), så det går inte att se om datorns DNS-frågor går genom Blindfold",
                    resolv.display(),
                    u.display(),
                    blindfold_client::stats::io_text(&e)
                ),
                None => println!(
                    "varning: resolv.conf ({}) pekar på systemd-resolved, och det går inte att se vart den skickar frågorna",
                    resolv.display()
                ),
            },
            Ok(_) => println!(
                "varning: resolv.conf ({}) pekar inte på 127.0.0.1 eller ::1, så datorns DNS-frågor går inte genom Blindfold",
                resolv.display()
            ),
            Err(e) => println!(
                "varning: resolv.conf ({}) kunde inte läsas ({}), så det går inte att se om datorns DNS-frågor går genom Blindfold",
                resolv.display(),
                blindfold_client::stats::io_text(&e)
            ),
        },
        #[cfg(windows)]
        DnsSource::Interfaces => match dns_windows::interface_dns_servers() {
            Ok(ifaces) => {
                if let Some(line) = interface_line(&check_interfaces(&ifaces)) {
                    println!("{line}");
                }
            }
            Err(e) => println!(
                "varning: {e}, så det går inte att se om datorns DNS-frågor går genom Blindfold"
            ),
        },
    }
    let age = now.saturating_sub(v.updated_unix);
    if age > STATS_MAX_AGE_SECS {
        println!(
            "varning: statistiken är äldre än 3 minuter (skrevs för {} minuter sedan), så daemonen kör troligen inte",
            age / 60
        );
    }
    if v.fallback_enabled {
        println!(
            "varning: reserven till vanlig DNS är påslagen, så en fråga går i klartext till vanlig DNS när lager 3 inte når fram"
        );
    }
    second_status(&state.join(STATUS_FILE), now);
    println!(
        "Om webbläsaren använder sin egen DNS över HTTPS (DoH) går dess DNS-frågor förbi Blindfold, och det går inte att upptäcka härifrån. Stäng av den i webbläsarens inställningar."
    );
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnssec_line_texts() {
        assert_eq!(dnssec_text(Some(DnssecStatus::Unsigned)), "osignerat");
        assert_eq!(dnssec_text(Some(DnssecStatus::BuilderChecked)), "kontrollerat av byggaren");
        assert_eq!(dnssec_text(Some(DnssecStatus::Validated)), "validerat");
    }

    #[test]
    fn utc_dates_and_percent() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_795_780_800), "2026-11-27 12:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(percent(1, 3), "33,3 %");
        assert_eq!(percent(0, 0), "0,0 %");
    }

    #[test]
    fn resolv_conf_must_point_only_at_loopback() {
        assert!(resolv_points_at_daemon("nameserver 127.0.0.1\n"));
        assert!(resolv_points_at_daemon("# x\nnameserver ::1\nnameserver 127.0.0.1\nsearch lan\n"));
        assert!(!resolv_points_at_daemon(""));
        assert!(!resolv_points_at_daemon("nameserver 127.0.0.53\n"));
        assert!(!resolv_points_at_daemon("nameserver 127.0.0.1\nnameserver 10.64.0.1\n"));
        assert!(!resolv_points_at_daemon("# nameserver 127.0.0.1\n"));
    }

    /// Linux med systemd-resolved: resolv.conf pekar på stubben, och
    /// resolveds egna servrar avgör.
    #[test]
    fn resolved_stub_and_its_servers() {
        assert!(resolv_points_at_resolved_stub("nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"));
        assert!(!resolv_points_at_resolved_stub("nameserver 127.0.0.53\nnameserver 10.0.2.3\n"));
        assert!(!resolv_points_at_resolved_stub("nameserver 127.0.0.1\n"));
        assert!(!resolv_points_at_resolved_stub(""));
        let p = Path::new("/run/systemd/resolve/resolv.conf");
        assert_eq!(resolved_line("nameserver 127.0.0.1\nnameserver ::1\n", p), None);
        let obs = resolved_line("nameserver 127.0.0.1\nnameserver ::1\nnameserver 10.0.2.3\n", p).unwrap();
        assert!(obs.starts_with("obs: ") && obs.contains("10.0.2.3"), "{obs}");
        let varning = resolved_line("nameserver 10.0.2.3\n", p).unwrap();
        assert!(varning.starts_with("varning: "), "{varning}");
        let tom = resolved_line("", p).unwrap();
        assert!(tom.starts_with("varning: "), "{tom}");
    }

    /// Windows: DNS-servrarna från nätgränssnitten ska alla vara daemonens.
    #[test]
    fn interface_dns_must_point_only_at_loopback() {
        let ip = |v: &[&str]| v.iter().map(|s| s.parse().unwrap()).collect::<Vec<std::net::IpAddr>>();
        assert!(servers_point_at_daemon(&ip(&["127.0.0.1"])));
        assert!(servers_point_at_daemon(&ip(&["127.0.0.1", "::1"])));
        assert!(!servers_point_at_daemon(&ip(&[])));
        assert!(!servers_point_at_daemon(&ip(&["127.0.0.1", "192.168.122.1"])));
        assert!(!servers_point_at_daemon(&ip(&["127.0.0.2"])));
        // Windows platshållare för IPv6 när inget är inställt.
        assert!(!servers_point_at_daemon(&ip(&["127.0.0.1", "fec0:0:0:ffff::1"])));
    }

    /// Windows: per gränssnitt, med Mullvads tunnel och namnen i raden.
    #[test]
    fn interface_check_names_other_interfaces_and_knows_mullvad() {
        let i = |name: &str, desc: &str, v: &[&str]| IfaceDns {
            name: name.into(),
            description: desc.into(),
            servers: v.iter().map(|s| s.parse().unwrap()).collect(),
        };
        let lo = &["127.0.0.1", "::1"];
        assert_eq!(check_interfaces(&[i("Ethernet", "", lo), i("vEthernet", "", &[])]), IfaceCheck::Daemon);
        assert_eq!(check_interfaces(&[]), IfaceCheck::Other(vec![]));
        assert_eq!(check_interfaces(&[i("Ethernet", "", &[])]), IfaceCheck::Other(vec![]));
        assert_eq!(
            check_interfaces(&[i("Ethernet", "", lo), i("Ethernet 2", "", &["192.168.122.1"])]),
            IfaceCheck::Other(vec!["Ethernet 2".into()])
        );
        // Mullvads tunnel pekar på daemonen, det fysiska gränssnittet på routern.
        assert_eq!(
            check_interfaces(&[i("Wi-Fi", "", &["192.168.1.1"]), i("Mullvad", "Mullvad Tunnel", lo)]),
            IfaceCheck::ViaMullvad(vec!["Wi-Fi".into()])
        );
        assert_eq!(
            check_interfaces(&[i("Wi-Fi", "", &["192.168.1.1"]), i("WG", "Mullvad Wintun Adapter", lo)]),
            IfaceCheck::ViaMullvad(vec!["Wi-Fi".into()])
        );
        // Mullvad med en annan DNS räknas inte.
        assert_eq!(
            check_interfaces(&[i("Wi-Fi", "", &["192.168.1.1"]), i("Mullvad", "", &["10.64.0.1"])]),
            IfaceCheck::Other(vec!["Wi-Fi".into(), "Mullvad".into()])
        );
        assert_eq!(interface_line(&IfaceCheck::Daemon), None);
        let w = interface_line(&IfaceCheck::Other(vec!["A".into(), "B".into(), "C".into()])).unwrap();
        assert!(w.starts_with("varning: nätgränssnitten \"A\", \"B\" och \"C\" har andra DNS-servrar"), "{w}");
        let w1 = interface_line(&IfaceCheck::Other(vec!["Ethernet 2".into()])).unwrap();
        assert!(w1.starts_with("varning: nätgränssnittet \"Ethernet 2\" har andra"), "{w1}");
        let m = interface_line(&IfaceCheck::ViaMullvad(vec!["Wi-Fi".into()])).unwrap();
        assert!(m.starts_with("obs: DNS går genom Mullvads tunnel till 127.0.0.1 och ::1. Nätgränssnittet \"Wi-Fi\" har kvar"), "{m}");
        assert!(interface_line(&IfaceCheck::Other(vec![])).unwrap().starts_with("varning: inget nätgränssnitt"));
    }

    #[test]
    fn default_state_dir() {
        if cfg!(windows) {
            assert!(default_state().ends_with(r"Blindfold\tillstand"));
        } else if cfg!(target_os = "macos") {
            assert_eq!(default_state(), PathBuf::from("/Library/Application Support/Blindfold/tillstand"));
        } else {
            assert_eq!(default_state(), PathBuf::from("/var/lib/blindfold"));
        }
    }
}
