use blindfold_builder::extra::{run_extra, ExtraConfig};
use blindfold_builder::lager3list::{run_lager3_list, FixtureNet, Lager3ListConfig, Net, Source, SystemNet};
use blindfold_builder::plaindns::PlainUpstream;
use blindfold_builder::tranco::{run_tranco, Pacer, TrancoConfig};
use blindfold_builder::{parse_key_hex, run, snapshot, Config};
use blindfold_l3::{TrustAnchors, Upstream};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         blindfold-builder [pir] (--input <names.csv> | --synthetic N) --rows R --cols C --out <dir> \
         [--pird <path>] [--reuse-header <header.json> | --hash-key <32 hex>] [--exclude <names.csv>]... \
         [--max-fill <percent>] [--min-db-version N]\n  \
         blindfold-builder keygen --out <keyfile>\n  \
         blindfold-builder snapshot --input <csv>... --key <keyfile> --out <dir> [--prev <dir>] \
         [--pir-header <header.json>] [--witness <witness.json>] [--min-version N]\n  \
         blindfold-builder lager3-list --resolvers <public-resolvers.md> --relays <relays.md> \
         --odoh-servers <odoh-servers.md> --odoh-relays <odoh-relays.md> --minisign-key <key|file.pub> \
         [--deny-operator <name>]... --out <lager3.json> [--net-fixture <net.json>]\n  \
         blindfold-builder tranco --list <tranco.csv> --from N --to M --upstream <IP:PORT> \
         --rate <queries/s> --workers N --out <names.csv> [--trust-anchor <ds-file>] [--names-only]\n  \
         blindfold-builder extra --tranco <tranco.csv> --tranco-to N [--umbrella <top-1m.csv>] \
         [--crux <crux.csv>] [--max N] --out <extra.csv>"
    );
    std::process::exit(2)
}

fn fail(e: String) -> ! {
    eprintln!("error: {e}");
    std::process::exit(1)
}

fn keygen_cmd(args: impl Iterator<Item = String>) {
    let mut out = None;
    let mut args = args;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            _ => usage(),
        }
    }
    let Some(out) = out else { usage() };
    match snapshot::keygen(&out) {
        Ok(pk) => println!("{}", hex::encode(pk)),
        Err(e) => fail(e),
    }
}

fn snapshot_cmd(args: impl Iterator<Item = String>) {
    let (mut inputs, mut key, mut out, mut prev, mut hdr, mut witness) =
        (Vec::new(), None, None, None, None, None);
    let mut min_version = None;
    let mut args = args;
    while let Some(a) = args.next() {
        let mut val = || PathBuf::from(args.next().unwrap_or_else(|| usage()));
        match a.as_str() {
            "--min-version" => {
                min_version = Some(val().to_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| usage()))
            }
            "--input" => inputs.push(val()),
            "--key" => key = Some(val()),
            "--out" => out = Some(val()),
            "--prev" => prev = Some(val()),
            "--pir-header" => hdr = Some(val()),
            "--witness" => witness = Some(val()),
            _ => usage(),
        }
    }
    let (Some(key), Some(out_dir)) = (key, out) else { usage() };
    let cfg = snapshot::SnapshotConfig { inputs, key, out_dir, prev, pir_header: hdr, witness, min_version };
    match snapshot::run_snapshot(&cfg) {
        Ok(s) => eprintln!(
            "snapshot {}: {} entries, removed {}, upserted {}, skipped {}, deltas listed {}",
            s.version, s.entries, s.removed, s.upserts, s.skipped, s.deltas_listed
        ),
        Err(e) => fail(e),
    }
}

/// `lager3-list`. `--net-fixture` replaces host lookups and the odohconfigs
/// fetch with a JSON file, for tests: then the command makes no network calls.
fn lager3_list_cmd(args: impl Iterator<Item = String>) {
    let mut lists = Vec::new();
    let (mut key, mut out, mut net_fixture, mut deny) = (None, None, None, Vec::new());
    let mut args = args;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--resolvers" => lists.push((Source::Resolvers, PathBuf::from(val()))),
            "--relays" => lists.push((Source::Relays, PathBuf::from(val()))),
            "--odoh-servers" => lists.push((Source::OdohServers, PathBuf::from(val()))),
            "--odoh-relays" => lists.push((Source::OdohRelays, PathBuf::from(val()))),
            "--minisign-key" => key = Some(val()),
            "--deny-operator" => deny.push(val()),
            "--out" => out = Some(PathBuf::from(val())),
            "--net-fixture" => net_fixture = Some(PathBuf::from(val())),
            _ => usage(),
        }
    }
    let (Some(minisign_key), Some(out)) = (key, out) else { usage() };
    for s in [Source::Resolvers, Source::Relays, Source::OdohServers, Source::OdohRelays] {
        if lists.iter().filter(|(k, _)| *k == s).count() != 1 {
            usage();
        }
    }
    let net: Box<dyn Net> = match net_fixture {
        Some(p) => {
            let bytes = std::fs::read(&p).unwrap_or_else(|e| fel(format!("{}: {e}", p.display())));
            Box::new(FixtureNet::from_json(&bytes).unwrap_or_else(|e| fel(e)))
        }
        None => Box::new(SystemNet),
    };
    let cfg = Lager3ListConfig { lists, minisign_key, deny_operators: deny, out: out.clone() };
    match run_lager3_list(&cfg, net.as_ref()) {
        Ok(r) => {
            for (entry, reason) in &r.skipped {
                eprintln!("hoppar över {entry}: {reason}");
            }
            for d in &r.deny_unmatched {
                eprintln!("varning: --deny-operator {d} träffar ingen post");
            }
            eprintln!(
                "lager3-list: skrev {} (byggd {}): DNSCrypt {} resolvrar och {} ombud, ODoH {} mål och {} ombud; \
                 par: DNSCrypt {}, ODoH {}; hoppade över {} poster",
                out.display(),
                r.built,
                r.dnscrypt_resolvers,
                r.dnscrypt_relays,
                r.odoh_targets,
                r.odoh_relays,
                r.pairs_dnscrypt,
                r.pairs_odoh,
                r.skipped.len()
            );
            for (reason, n) in r.skip_counts() {
                eprintln!("  {n:5}  {reason}");
            }
            eprintln!("operatörer i listan:");
            for (op, n) in &r.operators {
                eprintln!(
                    "  {op}: DNSCrypt {} resolvrar och {} ombud, ODoH {} mål och {} ombud",
                    n[0], n[1], n[2], n[3]
                );
            }
        }
        Err(e) => fel(e),
    }
}

/// `tranco`: looks up the names of places `--from..=--to` of a Tranco list
/// through plain DNS to `--upstream` (an IP literal: no system lookup) with
/// the DNSSEC chain walked from the root or `--trust-anchor`.
fn tranco_cmd(args: impl Iterator<Item = String>) {
    let (mut list, mut from, mut to, mut upstream, mut rate, mut workers, mut out, mut anchor) =
        (None, None, None, None, None, None, None, None);
    let mut names_only = false;
    let mut args = args;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--list" => list = Some(PathBuf::from(val())),
            "--from" => from = Some(val().parse::<u64>().unwrap_or_else(|_| fel("--from är inget heltal".into()))),
            "--to" => to = Some(val().parse::<u64>().unwrap_or_else(|_| fel("--to är inget heltal".into()))),
            "--upstream" => {
                upstream = Some(
                    val()
                        .parse::<SocketAddr>()
                        .unwrap_or_else(|_| fel("--upstream måste vara IP:PORT (inget värdnamn)".into())),
                )
            }
            "--rate" => rate = Some(val().parse::<f64>().unwrap_or_else(|_| fel("--rate är inget tal".into()))),
            "--workers" => {
                workers = Some(val().parse::<usize>().unwrap_or_else(|_| fel("--workers är inget heltal".into())))
            }
            "--out" => out = Some(PathBuf::from(val())),
            "--trust-anchor" => anchor = Some(PathBuf::from(val())),
            "--names-only" => names_only = true,
            _ => usage(),
        }
    }
    let (Some(list), Some(from), Some(to), Some(upstream), Some(rate), Some(workers), Some(out)) =
        (list, from, to, upstream, rate, workers, out)
    else {
        usage()
    };
    let anchors = match anchor {
        Some(p) => {
            let text = std::fs::read_to_string(&p).unwrap_or_else(|e| fel(format!("{}: {e}", p.display())));
            TrustAnchors::from_ds_file(&text).unwrap_or_else(|e| fel(format!("{}: {e}", p.display())))
        }
        None => TrustAnchors::root(),
    };
    let cfg = TrancoConfig { list, from, to, rate, workers, out, anchors, names_only };
    let make = |p: &Arc<Pacer>| -> Box<dyn Upstream + Send> { Box::new(PlainUpstream::new(upstream, p.clone())) };
    match run_tranco(&cfg, &make) {
        Ok(s) => eprint!("{}", s.report(from, to)),
        Err(e) => fel(e),
    }
}

/// `extra`: merges the Umbrella and CrUX lists into one ranked list of
/// extra host names in the Tranco format (see `extra.rs`).
fn extra_cmd(args: impl Iterator<Item = String>) {
    let (mut tranco, mut tranco_to, mut umbrella, mut crux, mut max, mut out) = (None, None, None, None, None, None);
    let mut args = args;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--tranco" => tranco = Some(PathBuf::from(val())),
            "--tranco-to" => {
                tranco_to = Some(val().parse::<u64>().unwrap_or_else(|_| fel("--tranco-to är inget heltal".into())))
            }
            "--umbrella" => umbrella = Some(PathBuf::from(val())),
            "--crux" => crux = Some(PathBuf::from(val())),
            "--max" => max = Some(val().parse::<u64>().unwrap_or_else(|_| fel("--max är inget heltal".into()))),
            "--out" => out = Some(PathBuf::from(val())),
            _ => usage(),
        }
    }
    let (Some(tranco), Some(tranco_to), Some(out)) = (tranco, tranco_to, out) else { usage() };
    let cfg = ExtraConfig { tranco, tranco_to, umbrella, crux, max, out };
    match run_extra(&cfg) {
        Ok(s) => eprint!("{}", s.report()),
        Err(e) => fel(e),
    }
}

/// Error exit for lager3-list, in Swedish like the rest of its output.
fn fel(e: String) -> ! {
    eprintln!("fel: {e}");
    std::process::exit(1)
}

fn default_pird() -> PathBuf {
    if let Some(p) = std::env::var_os("BLINDFOLD_PIRD") {
        return p.into();
    }
    // crates/blindfold-builder -> repo root
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../native/bazel-bin/pird/pird")
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    match args.peek().map(String::as_str) {
        Some("keygen") => {
            args.next();
            return keygen_cmd(args);
        }
        Some("snapshot") => {
            args.next();
            return snapshot_cmd(args);
        }
        Some("lager3-list") => {
            args.next();
            return lager3_list_cmd(args);
        }
        Some("tranco") => {
            args.next();
            return tranco_cmd(args);
        }
        Some("extra") => {
            args.next();
            return extra_cmd(args);
        }
        Some("pir") => {
            args.next();
        }
        _ => {}
    }
    let mut hash_key = None;
    let mut input = None;
    let mut synthetic: Option<usize> = None;
    let (mut rows, mut cols) = (None, None);
    let (mut out_dir, mut pird, mut reuse_header) = (None, None, None);
    let (mut exclude, mut max_fill, mut min_db_version) = (Vec::new(), None, None);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--input" => input = Some(PathBuf::from(val())),
            "--synthetic" => synthetic = Some(val().parse().unwrap_or_else(|_| usage())),
            "--rows" => rows = val().parse::<u64>().ok(),
            "--cols" => cols = val().parse::<u64>().ok(),
            "--out" => out_dir = Some(PathBuf::from(val())),
            "--pird" => pird = Some(PathBuf::from(val())),
            "--hash-key" => hash_key = Some(parse_key_hex(&val()).unwrap_or_else(|e| fail(e))),
            "--reuse-header" => reuse_header = Some(PathBuf::from(val())),
            "--exclude" => exclude.push(PathBuf::from(val())),
            "--max-fill" => max_fill = Some(val().parse::<f64>().unwrap_or_else(|_| usage())),
            "--min-db-version" => min_db_version = Some(val().parse::<u64>().unwrap_or_else(|_| usage())),
            _ => usage(),
        }
    }
    let (Some(rows), Some(cols), Some(out_dir)) = (rows, cols, out_dir) else {
        usage()
    };
    let cfg = Config { input, synthetic, rows, cols, out_dir, pird: pird.unwrap_or_else(default_pird), reuse_header, hash_key, exclude, max_fill, min_db_version };
    match run(&cfg) {
        Ok(s) => {
            eprintln!(
                "db_version {}: placed {}, overflow {}, duplicates dropped {}, skipped {}",
                s.db_version, s.placed, s.overflow, s.duplicates, s.skipped
            );
            eprintln!(
                "slots {}, filled {:.2} %, excluded {}, cut by --max-fill {}",
                s.slots,
                s.placed as f64 * 100.0 / s.slots as f64,
                s.excluded,
                s.cut
            );
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
