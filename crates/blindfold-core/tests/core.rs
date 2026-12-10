//! Core behaviour that needs a real header (public parameters) but no server:
//! the selective-failure paths of `finish` and `replace_header`.

use blindfold_core::{Core, CoreError, Outcome};
use blindfold_proto::Header;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Builds `pird` with Bazel once per test process (same command as the other
/// crates' tests), unless `BLINDFOLD_PIRD` points at one. Bazel serializes
/// concurrent builds, and a finished build is a no-op.
fn pird() -> PathBuf {
    static PIRD: OnceLock<PathBuf> = OnceLock::new();
    PIRD.get_or_init(|| {
        if let Ok(p) = std::env::var("BLINDFOLD_PIRD") {
            return p.into();
        }
        let native = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native");
        let bazel = std::env::var("BLINDFOLD_BAZEL")
            .unwrap_or_else(|_| format!("{}/.local/bin/bazelisk", std::env::var("HOME").unwrap()));
        let st = Command::new(bazel)
            .current_dir(&native)
            .env("CC", "clang")
            .env("CXX", "clang++")
            .args([
                "build",
                "--jobs=8",
                "-c",
                "opt",
                "--copt=-march=native",
                "--copt=-Wno-c2y-extensions",
                "--config=static",
                "//pird:pird",
            ])
            .status()
            .expect("run bazel");
        assert!(st.success(), "bazel build of pird failed");
        native.join("bazel-bin/pird/pird")
    })
    .clone()
}

/// Two headers with different fresh seeds (LWE and LinPIR), each generated once
/// per test process by `pird --gen-header`. One run of that command peaks at
/// about 1.1 GB, so a run per test (19 tests, run in parallel) could exhaust the
/// machine's memory. Tests that need two different parameter sets use slot 1.
fn header(slot: usize, db_version: u64) -> Header {
    static HEADERS: OnceLock<[Header; 2]> = OnceLock::new();
    let hs = HEADERS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("bfc-headers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let make = |name: &str| {
            let out = dir.join(name);
            let st = Command::new(pird())
                .args(["--gen-header", "--rows", "128", "--cols", "64", "--out"])
                .arg(&out)
                .status()
                .expect("run pird");
            assert!(st.success());
            let mut h: Header = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
            h.hash_key_hex = "07".repeat(16);
            h
        };
        let hs = [make("a.json"), make("b.json")];
        let _ = std::fs::remove_dir_all(&dir);
        hs
    });
    let mut h = hs[slot].clone();
    h.db_version = db_version;
    h
}

/// A header with the shared parameter set (slot 0). The tag only documents the
/// call site.
fn gen_header(_tag: &str, db_version: u64) -> Header {
    header(0, db_version)
}

#[test]
fn invalid_name_is_an_error_not_a_request() {
    let mut core = Core::new(gen_header("inv", 1)).unwrap();
    for bad in ["", ".", "räk.se", &"a".repeat(254), &"a".repeat(64), "a..b", "a\\.b"] {
        assert_eq!(core.prepare(bad).unwrap_err(), CoreError::InvalidName);
    }
    // The longest name: 253 bytes in labels of at most 63.
    assert!(core.prepare(&format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61))).is_ok());
}

#[test]
fn prepare_normalizes_and_uses_header_key_and_version() {
    let h = gen_header("prep", 5);
    let mut core = Core::new(h.clone()).unwrap();
    let a = core.prepare("WWW.Example.SE.").unwrap();
    let b = core.prepare("www.example.se").unwrap();
    assert_eq!((a.column, a.tag), (b.column, b.tag));
    assert_eq!(a.request.len(), h.request_len as usize);
    let key = [7u8; 16];
    assert_eq!(
        a.column,
        blindfold_proto::column_of(&key, "www.example.se", 64)
    );
    assert_eq!(a.tag, blindfold_proto::tag_of(&key, "www.example.se"));
    // Frame layout: "BFQ1", u32 version, u64 db_version.
    assert_eq!(&a.request[0..4], b"BFQ1");
    assert_eq!(u64::from_le_bytes(a.request[8..16].try_into().unwrap()), 5);
}

#[test]
fn finish_without_response_is_not_in_layer2() {
    let mut core = Core::new(gen_header("none", 1)).unwrap();
    let p = core.prepare("example.se").unwrap();
    assert_eq!(core.finish(&p, None), Outcome::NotInLayer2);
}

#[test]
fn finish_with_wrong_length_is_not_in_layer2() {
    let h = gen_header("len", 1);
    let n = h.response_len as usize;
    let mut core = Core::new(h).unwrap();
    let p = core.prepare("example.se").unwrap();
    assert_eq!(core.finish(&p, Some(&[])), Outcome::NotInLayer2);
    assert_eq!(
        core.finish(&p, Some(&vec![0u8; n - 1])),
        Outcome::NotInLayer2
    );
    assert_eq!(
        core.finish(&p, Some(&vec![0u8; n + 1])),
        Outcome::NotInLayer2
    );
}

#[test]
fn finish_with_garbage_of_right_length_is_not_in_layer2() {
    let h = gen_header("garbage", 1);
    let n = h.response_len as usize;
    let mut core = Core::new(h).unwrap();
    let p = core.prepare("example.se").unwrap();
    assert_eq!(core.finish(&p, Some(&vec![0xAB; n])), Outcome::NotInLayer2);
    assert_eq!(core.finish(&p, Some(&vec![0u8; n])), Outcome::NotInLayer2);
}

#[test]
fn new_rejects_header_with_wrong_lengths_or_params() {
    let mut h = gen_header("badlen", 1);
    h.request_len += 1;
    assert!(Core::new(h).is_err());
    let mut h = gen_header("badparams", 1);
    h.public_params_b64 = "AAAA".into();
    assert!(Core::new(h).is_err());
    let mut h = gen_header("badkey", 1);
    h.hash_key_hex = "zz".into();
    assert!(Core::new(h).is_err());
}

#[test]
fn replace_header_keeps_client_when_params_equal() {
    let h1 = gen_header("keep", 1);
    let mut core = Core::new(h1.clone()).unwrap();
    assert_eq!(core.client_builds(), 1);
    let mut h2 = h1.clone();
    h2.db_version = 2;
    core.replace_header(h2).unwrap();
    assert_eq!(
        core.client_builds(),
        1,
        "same public params must keep the client"
    );
    let p = core.prepare("example.se").unwrap();
    assert_eq!(u64::from_le_bytes(p.request[8..16].try_into().unwrap()), 2);
}

#[test]
fn replace_header_rebuilds_client_when_params_differ() {
    let h1 = gen_header("swap1", 1);
    let h2 = header(1, 2);
    assert_ne!(h1.public_params_b64, h2.public_params_b64);
    let mut core = Core::new(h1).unwrap();
    let fp1 = core.params_fingerprint();
    core.replace_header(h2).unwrap();
    assert_eq!(core.client_builds(), 2);
    assert_ne!(core.params_fingerprint(), fp1);
}

#[test]
fn failed_replace_header_leaves_core_usable_and_unchanged() {
    let h1 = gen_header("fail", 1);
    let mut core = Core::new(h1).unwrap();
    let mut bad = gen_header("fail2", 9);
    bad.public_params_b64 = "AAAA".into();
    assert!(core.replace_header(bad).is_err());
    let p = core.prepare("example.se").unwrap();
    assert_eq!(u64::from_le_bytes(p.request[8..16].try_into().unwrap()), 1);
}

#[test]
fn earlier_prepared_stays_pending_after_later_prepare() {
    // Each query carries its own secret, so A stays decodable after B was
    // prepared. A correct interleaved finish with real responses is checked
    // against pird (blindfold-pir) and in the blindfold-client flow test.
    let h = gen_header("gen", 1);
    let n = h.response_len as usize;
    let mut core = Core::new(h).unwrap();
    let a = core.prepare("a.example.se").unwrap();
    let b = core.prepare("b.example.se").unwrap();
    assert!(core.is_pending(&a));
    assert!(core.is_pending(&b));
    assert_eq!(core.finish(&a, Some(&vec![0u8; n])), Outcome::NotInLayer2);
    // A finish does not consume another query's state.
    assert!(core.is_pending(&b));
    assert_eq!(core.finish(&b, Some(&vec![1u8; n])), Outcome::NotInLayer2);
}

#[test]
fn rebuilding_the_client_invalidates_pending_prepared() {
    let mut core = Core::new(gen_header("inv1", 1)).unwrap();
    let a = core.prepare("a.example.se").unwrap();
    assert!(core.is_pending(&a));
    core.replace_header(header(1, 2)).unwrap();
    assert!(!core.is_pending(&a));
    // Same params: the client is kept, so a pending query stays valid.
    let b = core.prepare("b.example.se").unwrap();
    let mut same = core.header().clone();
    same.db_version = 3;
    core.replace_header(same).unwrap();
    assert!(core.is_pending(&b));
}

#[test]
fn debug_output_is_redacted() {
    let mut core = Core::new(gen_header("dbg", 1)).unwrap();
    let p = core.prepare("example.se").unwrap();
    let s = format!("{p:?}");
    assert_eq!(
        s,
        format!("Prepared {{ request_len: {}, .. }}", p.request.len())
    );
    let rec = blindfold_proto::Record {
        tag: [9; 8],
        ttl: 60,
        unsigned: true,
        a: vec![[192, 0, 2, 77]],
        aaaa: vec![],
    };
    let o = Outcome::Answer {
        record: rec,
        layer: blindfold_core::Layer::Layer2,
    };
    let s = format!("{o:?}");
    assert!(!s.contains("192") && !s.contains("77") && !s.contains('9'));
}

#[test]
fn adopt_invalidates_pending_and_keeps_client_reports_params() {
    let mut core = Core::new(header(0, 1)).unwrap();
    assert!(core.keeps_client(&header(0, 2)));
    assert!(!core.keeps_client(&header(1, 2)));
    let a = core.prepare("a.example.se").unwrap();
    core.adopt(Core::new(header(1, 2)).unwrap());
    assert!(!core.is_pending(&a));
    assert_eq!(core.client_builds(), 2);
    assert_eq!(core.header().db_version, 2);
    let b = core.prepare("b.example.se").unwrap();
    assert!(core.is_pending(&b));
}
