//! `blindfold status`: reads `stats.json` only, prints the shares per layer
//! and warns. The real `/etc/resolv.conf` is never read: every test names
//! its own file with the hidden `--resolv-conf`.

use blindfold_client::stats::Stats;
use blindfold_client::{Answer, Layer, Rcode};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(tag: &str) -> Dir {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("bf-status-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn answer(layer: Option<Layer>, from_cache: bool) -> Answer {
    Answer {
        records: Vec::new(),
        rcode: Rcode::NoError,
        layer,
        dnssec: None,
        os_ttl: 30,
        protected: layer != Some(Layer::Layer3),
        from_cache,
    }
}

/// 10 lookups: 4 in layer 1 (2 names, one lookup from the cache), 2 in
/// layer 2, 1 in layer 3, 1 local, 1 fallback and 1 error; and 2 HTTPS
/// follow-ups answered locally. The runtime files go next to `d`.
fn fill(d: &Path, fallback: bool) {
    // A fixed key, so that the 8 names never share a register and the
    // estimates are exact on every run.
    let run = d.with_file_name("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join("stats.key"), [3u8; 32]).unwrap();
    let s = Stats::open(d, &run).unwrap();
    for (n, c) in [("a.se", false), ("a.se", true), ("b.se", false), ("b.se", false)] {
        s.record(n, &answer(Some(Layer::Layer1), c));
    }
    s.record("c.se", &answer(Some(Layer::Layer2), false));
    s.record("d.se", &answer(Some(Layer::Layer2), false));
    s.record("e.se", &answer(Some(Layer::Layer3), false));
    s.record("f.se", &answer(None, false));
    s.record_https_local();
    s.record_https_local();
    s.record_fallback("g.se");
    s.record_error(Some("h.se"));
    s.set_fallback_enabled(fallback);
    s.flush().unwrap();
}

fn resolv(d: &Path, text: &str) -> PathBuf {
    let p = d.join("resolv.conf");
    std::fs::write(&p, text).unwrap();
    p
}

fn status(state: &Path, resolv: &Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .arg("status")
        .arg("--state")
        .arg(state)
        .arg("--resolv-conf")
        .arg(resolv)
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn line<'a>(out: &'a str, start: &str) -> &'a str {
    out.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("no line {start:?} in:\n{out}"))
}

fn no_dashes(out: &str) {
    for bad in ['—', '–', '…'] {
        assert!(!out.contains(bad), "{bad:?} in:\n{out}");
    }
}

#[test]
fn status_prints_shares_per_layer_and_warnings() {
    let d = dir("warn");
    let state = d.0.join("state");
    fill(&state, true);
    // Make the file look 10 minutes old.
    let path = state.join("stats.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let old = v["updated_unix"].as_u64().unwrap() - 600;
    v["updated_unix"] = old.into();
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let r = resolv(&d.0, "# från Mullvad\nnameserver 10.64.0.1\n");

    let (ok, out, err) = status(&state, &r);
    assert!(ok, "{out}{err}");
    no_dashes(&out);
    // 8 unique names: a b c d e f g h.
    assert_eq!(line(&out, "lager 1:"), "lager 1: 40,0 % av alla frågor, 25,0 % av unika namn (4 frågor, varav 1 ur cachen, cirka 2 unika namn)");
    assert_eq!(line(&out, "lager 2:"), "lager 2: 20,0 % av alla frågor, 25,0 % av unika namn (2 frågor, varav 0 ur cachen, cirka 2 unika namn)");
    assert!(line(&out, "lager 3:").starts_with("lager 3: 10,0 % av alla frågor, 12,5 % av unika namn"));
    assert!(line(&out, "lokalt:").starts_with("lokalt: 10,0 % av alla frågor, 12,5 % av unika namn"));
    assert!(line(&out, "vanlig DNS:").starts_with("vanlig DNS: 10,0 % av alla frågor, 12,5 % av unika namn"));
    assert!(line(&out, "fel:").starts_with("fel: 10,0 % av alla frågor"));
    // 4 + 2 + 1 of 10.
    assert!(line(&out, "skyddade:").starts_with("skyddade: 70,0 % av alla frågor"), "{out}");
    assert!(line(&out, "statistik sedan:").contains("UTC"), "{out}");
    assert!(line(&out, "unika namn sedan:").contains("UTC"), "{out}");
    assert_eq!(line(&out, "HTTPS och SVCB:"), "HTTPS och SVCB: 2 frågor (webbläsarens följdfrågor, besvaras lokalt)");
    assert!(out.lines().any(|l| l.contains("samma namn kan förekomma i flera lager")), "{out}");
    assert!(out.lines().any(|l| l.contains("frågor") && l.contains("inte uppslag")), "{out}");
    // "frågor" everywhere; "uppslag" only where the help line sets them apart.
    for l in out.lines().filter(|l| l.contains("uppslag")) {
        assert!(l.contains("inte uppslag"), "{l}");
    }

    let warnings: Vec<&str> = out.lines().filter(|l| l.starts_with("varning:")).collect();
    assert_eq!(warnings.len(), 3, "{out}");
    assert!(warnings.iter().any(|w| w.contains("resolv.conf") && w.contains("127.0.0.1") && w.contains("::1")), "{out}");
    assert!(warnings.iter().any(|w| w.contains("äldre än 3 minuter")), "{out}");
    assert!(warnings.iter().any(|w| w.contains("reserven till vanlig DNS är påslagen")), "{out}");
}

#[test]
fn status_without_warnings_when_all_is_well() {
    let d = dir("ok");
    let state = d.0.join("state");
    fill(&state, false);
    for text in ["nameserver 127.0.0.1\n", "nameserver ::1\nnameserver 127.0.0.1\noptions edns0\n"] {
        let (ok, out, err) = status(&state, &resolv(&d.0, text));
        assert!(ok, "{out}{err}");
        assert!(!out.contains("varning:"), "{text}\n{out}");
    }
    // A loopback address that is not the daemon's (systemd-resolved).
    let (_, out, _) = status(&state, &resolv(&d.0, "nameserver 127.0.0.53\n"));
    assert!(out.lines().any(|l| l.starts_with("varning:") && l.contains("resolv.conf")), "{out}");
    // No file at all: a warning of its own.
    let (_, out, _) = status(&state, &d.0.join("finns-inte"));
    assert!(
        out.lines().any(|l| l.starts_with("varning:") && l.contains("resolv.conf") && l.contains("kunde inte läsas")),
        "{out}"
    );
}

#[test]
fn status_says_browser_doh_is_not_detected() {
    let d = dir("doh");
    let state = d.0.join("state");
    fill(&state, false);
    let (ok, out, _) = status(&state, &resolv(&d.0, "nameserver 127.0.0.1\n"));
    assert!(ok);
    assert!(
        out.lines().any(|l| l.contains("DNS över HTTPS") && l.contains("webbläsare") && l.contains("går inte att upptäcka")),
        "{out}"
    );
}

#[test]
fn status_without_statistics_is_an_error() {
    let d = dir("none");
    let (ok, out, err) = status(&d.0.join("tom"), &resolv(&d.0, "nameserver 127.0.0.1\n"));
    assert!(!ok);
    assert!(err.contains("stats.json"), "{out}{err}");
    no_dashes(&err);
}

#[test]
fn status_errors_are_swedish() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("errors");
    let state = d.0.join("state");
    fill(&state, false);
    let r = resolv(&d.0, "nameserver 127.0.0.1\n");
    let path = state.join("stats.json");
    std::fs::write(&path, b"{trasig").unwrap();
    let (ok, _, err) = status(&state, &r);
    assert!(!ok);
    assert!(err.contains("går inte att läsa"), "{err}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (ok, _, err) = status(&state, &r);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!ok);
    assert!(err.contains("behörighet saknas"), "{err}");
    assert!(!err.contains("denied") && !err.contains("os error"), "{err}");
}

/// The second channel as the daemon wrote it to `andra-kanalen.json`.
#[test]
fn status_shows_the_second_channel() {
    use blindfold_client::second::{write_status, SecondStatus, WaitingEntry, DEFAULT_URL, STATUS_FILE};
    let d = dir("vittne2");
    let state = d.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    fill(&state, false);
    let r = resolv(&d.0, "nameserver 127.0.0.1\n");

    // A daemon from before: no file.
    let (ok, out, _) = status(&state, &r);
    assert!(ok);
    assert!(line(&out, "andra kanalen:").contains("okänt"), "{out}");

    // Off: the conditional mode.
    write_status(&state.join(STATUS_FILE), None, true).unwrap();
    let (_, out, _) = status(&state, &r);
    assert!(line(&out, "andra kanalen:").contains("av, så skyddet mot delad vy är villkorat"), "{out}");
    write_status(&state.join(STATUS_FILE), None, false).unwrap();
    let (_, out, _) = status(&state, &r);
    assert!(line(&out, "andra kanalen:").contains("inget vittne"), "{out}");

    // On, reached, with a header waiting and one listed with another checksum.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let s = SecondStatus {
        url: DEFAULT_URL.into(),
        last_ok_unix: Some(1_795_780_800),
        last_try_unix: Some(1_795_780_860),
        last_error: Some("den andra kanalen kunde inte nås".into()),
        waiting: vec![
            WaitingEntry { kind: "pir-header".into(), version: 5, since_unix: now - 600, conflict: false },
            WaitingEntry { kind: "snapshot".into(), version: 6, since_unix: now - 60, conflict: true },
        ],
        shrunk: false,
    };
    write_status(&state.join(STATUS_FILE), Some(&s), true).unwrap();
    let (ok, out, _) = status(&state, &r);
    assert!(ok);
    assert_eq!(line(&out, "andra kanalen:"), format!("andra kanalen: på ({DEFAULT_URL})"), "{out}");
    assert_eq!(line(&out, "andra kanalen nåddes senast:"), "andra kanalen nåddes senast: 2026-11-27 12:00 UTC");
    assert!(line(&out, "senaste försöket").contains("2026-11-27 12:01 UTC") && out.contains("kunde inte nås"), "{out}");
    assert!(out.contains("väntar på andra kanalen: versionshuvud version 5") && out.contains("10 minuter"), "{out}");
    assert!(out.contains("väntar på andra kanalen: ögonblicksbild version 6"), "{out}");
    assert!(line(&out, "varning: ögonblicksbild version 6").contains("annan kontrollsumma"), "{out}");
    no_dashes(&out);

    // Nothing waiting, never reached yet.
    let s = SecondStatus { url: DEFAULT_URL.into(), ..SecondStatus::default() };
    write_status(&state.join(STATUS_FILE), Some(&s), true).unwrap();
    let (_, out, _) = status(&state, &r);
    assert!(out.contains("andra kanalen har inte nåtts sedan daemonen startade"), "{out}");
    assert!(out.contains("inga versioner väntar på andra kanalen"), "{out}");
}

/// `blindfold --version`: one line with the crate version, exit code 0. The
/// Windows installation reads it for DisplayVersion in Settings, Apps.
#[test]
fn version_is_one_line_with_the_crate_version() {
    for arg in ["--version", "version"] {
        let o = Command::new(env!("CARGO_BIN_EXE_blindfold")).arg(arg).output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{arg}");
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            format!("blindfold {}\n", env!("CARGO_PKG_VERSION")),
            "{arg}"
        );
    }
}
