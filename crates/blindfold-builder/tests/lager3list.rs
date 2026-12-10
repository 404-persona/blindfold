//! `blindfold-builder lager3-list`: the curated layer 3 list from signed DNSCrypt lists.
//!
//! The fixtures in `fixtures/l3/` are small lists in the DNSCrypt v3 format,
//! signed with a test key (`test-minisign.pub`). Host lookups and the ODoH
//! configuration fetch come from a `--net-fixture` file, so no test touches
//! the network.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blindfold_builder::lager3list::operator_from_description;
use blindfold_l3::{parse_stamp, Protocol, ServerList, StampKind};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LISTS: [&str; 4] = ["public-resolvers.md", "relays.md", "odoh-servers.md", "odoh-relays.md"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures() -> PathBuf {
    repo_root().join("fixtures/l3")
}

/// A scratch directory that is removed when the test ends.
struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let d = std::env::temp_dir().join(format!("bfl3list-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Scratch(d)
}

/// Copies the four lists and their signatures into `d`.
fn copy_lists(d: &Path) {
    for f in LISTS {
        for name in [f.to_string(), format!("{f}.minisig")] {
            std::fs::copy(fixtures().join(&name), d.join(&name)).unwrap();
        }
    }
}

/// ObliviousDoHConfigs bytes with one config per (version, kem, kdf, aead).
fn odoh_configs(entries: &[(u16, u16, u16, u16)]) -> Vec<u8> {
    let mut body = Vec::new();
    for &(version, kem, kdf, aead) in entries {
        let mut contents = Vec::new();
        for v in [kem, kdf, aead, 32] {
            contents.extend_from_slice(&v.to_be_bytes());
        }
        // The key bytes follow from the suite, so a config is the same wherever it stands.
        contents.extend_from_slice(&[0x10 + aead as u8; 32]);
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        body.extend_from_slice(&contents);
    }
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

const GOOD_SUITE: (u16, u16, u16, u16) = (0x0001, 0x0020, 0x0001, 0x0001);
const OTHER_SUITE: (u16, u16, u16, u16) = (0x0001, 0x0020, 0x0001, 0x0003);

/// Host lookups and odohconfigs for the fixtures. `gone.example` and the
/// configuration of `nocfg.example` are missing on purpose.
fn write_net(d: &Path) -> PathBuf {
    let net = serde_json::json!({
        "lookup": {
            "relay.kappa.example": ["2001:db8:5::10", "192.0.2.10"],
            "cfrelay.example": ["192.0.2.20", "104.16.5.5"],
            "relay.theta.example": ["192.0.2.30"],
            "odoh.theta.example": ["192.0.2.40"],
            "badsuite.example": ["192.0.2.41"],
            "nocfg.example": ["192.0.2.42"],
            "nu.odoh.example": ["104.16.9.9"],
            "logs.odoh.example": ["192.0.2.43"],
            "relay.private.example": ["192.168.1.10"],
            "relay.split.example": ["192.0.2.51", "10.0.0.9"],
            "private.odoh.example": ["10.1.1.1"],
            "filter.odoh.example": ["192.0.2.44"]
        },
        "odohconfigs": {
            "odoh.theta.example": STANDARD.encode(odoh_configs(&[OTHER_SUITE, GOOD_SUITE])),
            "badsuite.example": STANDARD.encode(odoh_configs(&[OTHER_SUITE])),
            "nu.odoh.example": STANDARD.encode(odoh_configs(&[GOOD_SUITE])),
            "logs.odoh.example": STANDARD.encode(odoh_configs(&[GOOD_SUITE])),
            "private.odoh.example": STANDARD.encode(odoh_configs(&[GOOD_SUITE])),
            "filter.odoh.example": STANDARD.encode(odoh_configs(&[GOOD_SUITE]))
        }
    });
    let p = d.join("net.json");
    std::fs::write(&p, serde_json::to_vec_pretty(&net).unwrap()).unwrap();
    p
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Runs lager3-list on the lists in `d` with the test key and `--deny-operator Cloudflare`.
fn run(d: &Path, extra: &[&str]) -> Output {
    let net = write_net(d);
    let key = fixtures().join("test-minisign.pub");
    let out = d.join("lager3.json");
    let mut args: Vec<String> = vec!["lager3-list".into()];
    for (flag, f) in ["--resolvers", "--relays", "--odoh-servers", "--odoh-relays"].iter().zip(LISTS) {
        args.push(flag.to_string());
        args.push(s(&d.join(f)).to_string());
    }
    for a in ["--minisign-key", s(&key), "--deny-operator", "Cloudflare", "--out", s(&out), "--net-fixture", s(&net)] {
        args.push(a.to_string());
    }
    args.extend(extra.iter().map(|a| a.to_string()));
    Command::new(env!("CARGO_BIN_EXE_blindfold-builder")).args(&args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn ok(o: &Output) {
    assert!(o.status.success(), "lager3-list failed:\n{}", stderr(o));
}

/// The skip reason printed for `name`, if it was skipped.
fn skip_reason(o: &Output, name: &str) -> Option<String> {
    let prefix = "hoppar över ";
    stderr(o).lines().find_map(|l| {
        let rest = l.strip_prefix(prefix)?;
        let (entry, reason) = rest.split_once(": ")?;
        (entry.rsplit('/').next() == Some(name)).then(|| reason.to_string())
    })
}

fn output(d: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(d.join("lager3.json")).unwrap()).unwrap()
}

fn names(v: &serde_json::Value) -> Vec<String> {
    v["servers"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect()
}

fn server<'a>(v: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    v["servers"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("{name} missing"))
}

#[test]
fn refuses_list_with_bad_signature() {
    // A changed byte in a signed list.
    let d = scratch("badsig");
    copy_lists(&d);
    let p = d.join("relays.md");
    let mut text = std::fs::read_to_string(&p).unwrap();
    text = text.replacen("operated by Alpha DNS", "operated by Alpha DNZ", 1);
    std::fs::write(&p, text).unwrap();
    let o = run(&d, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("relays.md"), "{}", stderr(&o));
    assert!(stderr(&o).contains("signatur"), "{}", stderr(&o));
    assert!(!d.join("lager3.json").exists(), "no output file after a bad signature");

    // A missing .minisig.
    let d = scratch("nosig");
    copy_lists(&d);
    std::fs::remove_file(d.join("odoh-relays.md.minisig")).unwrap();
    let o = run(&d, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("odoh-relays.md.minisig"), "{}", stderr(&o));
    assert!(!d.join("lager3.json").exists());

    // A valid signature by another key (the real DNSCrypt key does not sign the fixtures).
    let d = scratch("otherkey");
    copy_lists(&d);
    let o = run(&d, &["--minisign-key", "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"]);
    assert!(!o.status.success());
    assert!(!d.join("lager3.json").exists());

    // A signature of one list put next to another list.
    let d = scratch("swapped");
    copy_lists(&d);
    std::fs::copy(d.join("relays.md.minisig"), d.join("odoh-relays.md.minisig")).unwrap();
    let o = run(&d, &[]);
    assert!(!o.status.success());
    assert!(!d.join("lager3.json").exists());

    // A validly signed list renamed, with its .minisig, to another list's name:
    // the signature verifies, but its trusted comment names relays.md.
    let d = scratch("renamed");
    copy_lists(&d);
    std::fs::copy(d.join("relays.md"), d.join("odoh-relays.md")).unwrap();
    std::fs::copy(d.join("relays.md.minisig"), d.join("odoh-relays.md.minisig")).unwrap();
    let o = run(&d, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("signaturen gäller relays.md, inte odoh-relays.md"), "{}", stderr(&o));
    assert!(!d.join("lager3.json").exists());

    // An output file left from an earlier run is not replaced either.
    let d = scratch("keepold");
    copy_lists(&d);
    std::fs::write(d.join("lager3.json"), "old").unwrap();
    std::fs::write(d.join("public-resolvers.md"), "## tampered\n").unwrap();
    let o = run(&d, &[]);
    assert!(!o.status.success());
    assert_eq!(std::fs::read_to_string(d.join("lager3.json")).unwrap(), "old");
}

#[test]
fn operator_is_taken_from_description() {
    assert_eq!(operator_from_description("Operated by Alpha DNS. Service page: https://alpha.example/").as_deref(), Some("Alpha DNS"));
    assert_eq!(operator_from_description("Non-logging, maintained by Beta Org (@beta) and hosted by X.").as_deref(), Some("Beta Org"));
    assert_eq!(operator_from_description("Anonymized DNS relay operated by CryptoStorm. https://cryptostorm.is/").as_deref(), Some("CryptoStorm"));
    assert_eq!(operator_from_description("Operated by dnscry.pt. No query logs").as_deref(), Some("dnscry.pt"));
    assert_eq!(operator_from_description("Operated by dnscry.pt.").as_deref(), Some("dnscry.pt"));
    assert_eq!(operator_from_description("Operated by CZ.NIC. Service page").as_deref(), Some("CZ.NIC"));
    assert_eq!(operator_from_description("relay operated by [Zeta Net](https://zeta.example/).").as_deref(), Some("Zeta Net"));
    assert_eq!(operator_from_description("Operated by https://www.ekinao.com").as_deref(), Some("ekinao.com"));
    assert_eq!(operator_from_description("maintained by Frank Denis <j @ dnscrypt [.] info>").as_deref(), Some("Frank Denis"));
    assert_eq!(operator_from_description("Maintained by Frank Denis (@jedisct1).").as_deref(), Some("Frank Denis"));
    assert_eq!(operator_from_description("Maintained by id-gmail / Tiarap. Service page").as_deref(), Some("id-gmail"));
    assert_eq!(operator_from_description("Operated by the DNS4EU consortium led by Whalebone. Service").as_deref(), Some("Whalebone"));
    assert_eq!(operator_from_description("Operated by a consortium led by Whalebone.").as_deref(), Some("Whalebone"));
    assert_eq!(operator_from_description("operated by jlongua and hosted on Vultr in Miami").as_deref(), Some("jlongua"));
    assert_eq!(operator_from_description("Operated by Yandex with malware filtering.").as_deref(), Some("Yandex"));
    assert_eq!(operator_from_description("Operated by the Canadian Internet Registration Authority for Canadian users on Canadian-hosted servers.").as_deref(), Some("Canadian Internet Registration Authority"));
    assert_eq!(operator_from_description("Operated by the Foundation for Applied Privacy (https://appliedprivacy.net).").as_deref(), Some("Foundation for Applied Privacy"));
    assert_eq!(operator_from_description("Operated by MOKLAV GLOBAL GK (AS154448), Tokyo, Japan.").as_deref(), Some("MOKLAV GLOBAL GK"));
    assert_eq!(operator_from_description("Operated by Internet Initiative Japan in Tokyo. Blocks").as_deref(), Some("Internet Initiative Japan"));
    // The first operator line wins.
    assert_eq!(operator_from_description("Hosted by X.\nMaintained by id-gmail. No logs.\nMaintained by id-gmail / Tiarap.").as_deref(), Some("id-gmail"));
    // Hosting is not operating, and an empty name is no operator.
    assert_eq!(operator_from_description("Hosted by Snowstorm. No logs."), None);
    assert_eq!(operator_from_description("Run by the Numa project on Hetzner."), None);
    assert_eq!(operator_from_description("Operated by ."), None);
    assert_eq!(operator_from_description("Public DNSCrypt anonymized relay."), None);

    let d = scratch("operator");
    copy_lists(&d);
    let o = run(&d, &[]);
    ok(&o);
    let v = output(&d);
    assert_eq!(server(&v, "alpha-resolver")["operator"], "Alpha DNS");
    assert_eq!(server(&v, "beta-resolver-ipv6")["operator"], "Beta Org");
    assert_eq!(server(&v, "anon-alpha")["operator"], "Alpha DNS");
    assert_eq!(server(&v, "anon-zeta-ipv6")["operator"], "Zeta Net");
    assert_eq!(server(&v, "odohrelay-kappa")["operator"], "Kappa");
    for n in ["anonymous-resolver", "anon-nobody"] {
        assert!(!names(&v).contains(&n.to_string()), "{n} has no operator and must be left out");
        assert_eq!(skip_reason(&o, n).as_deref(), Some("ingen operatör i beskrivningen"), "{}", stderr(&o));
    }
}

#[test]
fn excludes_cloudflare_and_denied_operators() {
    let d = scratch("cloudflare");
    copy_lists(&d);
    let o = run(&d, &["--deny-operator", "denied org"]);
    ok(&o);
    let v = output(&d);
    let kept = names(&v);
    let expect = [
        ("edge-resolver", "Cloudflare (operatör)"),
        ("delta-resolver", "Cloudflare (nämns i beskrivningen)"),
        ("gamma-resolver", "Cloudflare (värdnamn eller adress)"),
        ("anon-eta", "Cloudflare (värdnamn eller adress)"),
        ("odoh-iota", "Cloudflare (värdnamn eller adress)"),
        ("odoh-nu", "Cloudflare (värdnamn eller adress)"),
        ("odohrelay-lambda", "Cloudflare (värdnamn eller adress)"),
        ("denied-resolver", "nekad operatör"),
    ];
    for (n, reason) in expect {
        assert!(!kept.contains(&n.to_string()), "{n} must be left out");
        assert_eq!(skip_reason(&o, n).as_deref(), Some(reason), "{n}:\n{}", stderr(&o));
    }
    let deny: Vec<&str> = v["deny_operators"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(deny, ["Cloudflare", "denied org"]);
    for srv in v["servers"].as_array().unwrap() {
        let op = srv["operator"].as_str().unwrap().to_lowercase();
        assert!(!op.contains("cloudflare") && op != "denied org", "{srv}");
    }

    // A deny rule that matches no entry is warned about, and the build goes on.
    let d = scratch("denymiss");
    copy_lists(&d);
    let o = run(&d, &["--deny-operator", "Nobody At All"]);
    ok(&o);
    assert!(stderr(&o).contains("varning: --deny-operator Nobody At All träffar ingen post"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("varning: --deny-operator Cloudflare"), "{}", stderr(&o));

    // Without the extra deny the denied org is kept, so the rule comes from the flag.
    let d = scratch("nodeny");
    copy_lists(&d);
    let o = run(&d, &[]);
    ok(&o);
    assert_eq!(server(&output(&d), "denied-resolver")["operator"], "Denied Org");
}

#[test]
fn keeps_only_dnssec_nolog_nofilter_resolvers() {
    let d = scratch("dnssec");
    copy_lists(&d);
    let o = run(&d, &[]);
    ok(&o);
    let v = output(&d);
    let kept = names(&v);
    for (n, reason) in [
        ("no-dnssec-resolver", "saknar DNSSEC-biten"),
        ("logging-resolver", "saknar biten för inga loggar"),
        ("odoh-logs", "saknar biten för inga loggar"),
        ("filtering-resolver", "saknar biten för ingen filtrering"),
        ("odoh-filtering", "saknar biten för ingen filtrering"),
    ] {
        assert!(!kept.contains(&n.to_string()), "{n} must be left out");
        assert_eq!(skip_reason(&o, n).as_deref(), Some(reason), "{n}:\n{}", stderr(&o));
    }
    for srv in v["servers"].as_array().unwrap().iter().filter(|s| s["role"] == "resolver") {
        let st = parse_stamp(srv["stamp"].as_str().unwrap()).unwrap();
        assert_eq!(st.props & 7, 7, "{srv}");
    }
    // Other protocols than DNSCrypt and ODoH are left out.
    assert!(skip_reason(&o, "alpha-doh").unwrap().starts_with("protokollet stöds inte"), "{}", stderr(&o));
}

#[test]
fn output_loads_with_serverlist_and_has_pairs() {
    let d = scratch("pairs");
    copy_lists(&d);
    let o = run(&d, &["--deny-operator", "Denied Org"]);
    ok(&o);
    let bytes = std::fs::read(d.join("lager3.json")).unwrap();
    let list = ServerList::from_json(&bytes).expect("the client loads the list");
    let pairs = list.pairs();
    let dnscrypt: Vec<_> = pairs.iter().filter(|p| p.protocol == Protocol::DnsCrypt).collect();
    let odoh: Vec<_> = pairs.iter().filter(|p| p.protocol == Protocol::Odoh).collect();
    // alpha+zeta, beta+alpha, beta+zeta; alpha+alpha has one operator.
    assert_eq!(dnscrypt.len(), 3, "{pairs:#?}");
    assert_eq!(odoh.len(), 1, "{pairs:#?}");
    assert_eq!(odoh[0].relay.name, "odohrelay-kappa");
    assert_eq!(odoh[0].resolver.name, "odoh-theta");

    // Every server in the list is part of a pair.
    let v = output(&d);
    for n in names(&v) {
        assert!(pairs.iter().any(|p| p.relay.name == n || p.resolver.name == n), "{n} is in no pair");
    }
    assert_eq!(v["format"], 1);
    assert!(v["built"].as_str().unwrap().ends_with('Z'), "{}", v["built"]);

    // The ODoH relay got the looked up IPv4 address and the port of its host name.
    let relay = parse_stamp(server(&v, "odohrelay-kappa")["stamp"].as_str().unwrap()).unwrap();
    assert_eq!(relay.kind, StampKind::OdohRelay);
    assert_eq!(relay.addr, Some("192.0.2.10:8443".parse().unwrap()));
    assert_eq!(relay.hostname, "relay.kappa.example:8443");
    assert_eq!(relay.path, "/proxy");

    // The pinned config holds only the suite odoh-rs supports.
    let cfg = STANDARD.decode(server(&v, "odoh-theta")["odoh_config"].as_str().unwrap()).unwrap();
    assert_eq!(cfg, odoh_configs(&[GOOD_SUITE]));
    assert_eq!(odoh[0].resolver.odoh_config.as_deref(), Some(&cfg[..]));

    for (n, reason) in [
        ("odoh-badsuite", "ingen användbar ODoH-konfiguration"),
        ("odoh-nocfg", "ingen användbar ODoH-konfiguration"),
        ("odohrelay-mu", "värdnamnet gick inte att slå upp"),
        ("odohrelay-theta", "ingen partner med annan operatör och annat nät"),
    ] {
        assert!(!names(&v).contains(&n.to_string()), "{n} must be left out");
        assert!(skip_reason(&o, n).unwrap_or_default().starts_with(reason), "{n}:\n{}", stderr(&o));
    }
    // The summary line counts servers and pairs per protocol.
    assert!(stderr(&o).contains("par: DNSCrypt 3, ODoH 1"), "{}", stderr(&o));
    // The operator table lists every kept operator per role and protocol.
    let err = stderr(&o);
    let table: Vec<&str> = err.lines().skip_while(|l| *l != "operatörer i listan:").skip(1).take_while(|l| l.starts_with("  ")).collect();
    assert_eq!(
        table,
        [
            "  Alpha DNS: DNSCrypt 1 resolvrar och 1 ombud, ODoH 0 mål och 0 ombud",
            "  Beta Org: DNSCrypt 1 resolvrar och 0 ombud, ODoH 0 mål och 0 ombud",
            "  Kappa: DNSCrypt 0 resolvrar och 0 ombud, ODoH 0 mål och 1 ombud",
            "  Theta: DNSCrypt 0 resolvrar och 0 ombud, ODoH 1 mål och 0 ombud",
            "  Zeta Net: DNSCrypt 0 resolvrar och 1 ombud, ODoH 0 mål och 0 ombud",
        ],
        "{err}"
    );
    // Both deny rules hit an entry, so there is no warning.
    assert!(!err.contains("varning:"), "{err}");
}

/// Regenerates the fixture signatures with the test key (seed below):
/// `scripts/test-capped.sh -p blindfold-builder --test lager3list -- --ignored regenerate`.
#[test]
#[ignore]
fn regenerate_fixture_signatures() {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let key_id = *b"bfl3test";
    let mut pk = b"Ed".to_vec();
    pk.extend_from_slice(&key_id);
    pk.extend_from_slice(sk.verifying_key().as_bytes());
    std::fs::write(
        fixtures().join("test-minisign.pub"),
        format!("untrusted comment: Blindfold test key for fixtures/l3, never for real lists\n{}\n", STANDARD.encode(&pk)),
    )
    .unwrap();
    for f in LISTS {
        let data = std::fs::read(fixtures().join(f)).unwrap();
        let sig = sk.sign(&data).to_bytes();
        let mut bin1 = b"Ed".to_vec();
        bin1.extend_from_slice(&key_id);
        bin1.extend_from_slice(&sig);
        let trusted = format!("timestamp:1795000000\tfile:{f}");
        let mut global = sig.to_vec();
        global.extend_from_slice(trusted.as_bytes());
        let gsig = sk.sign(&global).to_bytes();
        std::fs::write(
            fixtures().join(format!("{f}.minisig")),
            format!(
                "untrusted comment: signature from the Blindfold test key\n{}\ntrusted comment: {trusted}\n{}\n",
                STANDARD.encode(&bin1),
                STANDARD.encode(gsig)
            ),
        )
        .unwrap();
    }
}

/// The checked in standard list (built from the real signed lists) loads in the client.
#[test]
fn standard_list_loads_with_serverlist() {
    let bytes = std::fs::read(repo_root().join("config/lager3-standard.json")).unwrap();
    let list = ServerList::from_json(&bytes).expect("config/lager3-standard.json loads");
    let pairs = list.pairs();
    let n_dnscrypt = pairs.iter().filter(|p| p.protocol == Protocol::DnsCrypt).count();
    let n_odoh = pairs.iter().filter(|p| p.protocol == Protocol::Odoh).count();
    eprintln!("standard list pairs: DNSCrypt {n_dnscrypt}, ODoH {n_odoh}");
    assert!(n_dnscrypt > 0 && n_odoh > 0);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Every server is still part of a pair under the client's current rules.
    for srv in v["servers"].as_array().unwrap() {
        let n = srv["name"].as_str().unwrap();
        let st = parse_stamp(srv["stamp"].as_str().unwrap()).unwrap();
        assert!(
            pairs.iter().any(|p| (p.relay.name == n && p.relay.stamp == st) || (p.resolver.name == n && p.resolver.stamp == st)),
            "{n} is in no pair"
        );
    }
    assert!(v["deny_operators"].as_array().unwrap().iter().any(|d| d == "Cloudflare"));
    assert_eq!(v["source"]["minisign_key"], "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3");
}

/// Addresses that do not reach a server on the public internet are refused,
/// in stamps and in what the build machine's lookup returned for an ODoH
/// host name (split horizon, a captive portal or DNS rebinding could hand a
/// private address to the build).
#[test]
fn refuses_non_global_addresses() {
    let d = scratch("nonglobal");
    copy_lists(&d);
    let o = run(&d, &[]);
    ok(&o);
    let v = output(&d);
    let kept = names(&v);
    for (n, reason) in [
        ("private-resolver", "adressen i stämpeln är inte publik"),
        ("mapped-loopback-resolver", "adressen i stämpeln är inte publik"),
        ("anon-loopback", "adressen i stämpeln är inte publik"),
        ("anon-cgnat", "adressen i stämpeln är inte publik"),
        ("odohrelay-ula", "adressen i stämpeln är inte publik"),
        ("odohrelay-private", "värdnamnet pekar på en adress som inte är publik"),
        ("odohrelay-split", "värdnamnet pekar på en adress som inte är publik"),
        ("odoh-private", "värdnamnet pekar på en adress som inte är publik"),
    ] {
        assert!(!kept.contains(&n.to_string()), "{n} must be left out");
        assert_eq!(skip_reason(&o, n).as_deref(), Some(reason), "{n}:\n{}", stderr(&o));
    }
    for srv in v["servers"].as_array().unwrap() {
        let st = parse_stamp(srv["stamp"].as_str().unwrap()).unwrap();
        if let Some(a) = st.addr {
            assert!(!blindfold_l3::is_non_global(a.ip()), "{srv}");
        }
    }
}
