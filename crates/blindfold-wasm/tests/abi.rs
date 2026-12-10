//! The C ABI of the wasm client, exercised natively with a real header (public
//! parameters from `pird --gen-header`, made once per test process). The same
//! functions are called from JavaScript in the wasm build
//! (`tests/node/roundtrip.mjs` checks that build against a real server).

use blindfold_proto::Header;
use blindfold_wasm::*;
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Builds `pird` with Bazel once per test process (same command as the other
/// crates' tests), unless `BLINDFOLD_PIRD` points at one.
fn pird() -> PathBuf {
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
    native.join("bazel-out/k8-opt/bin/pird/pird")
}

/// The header JSON, generated once per test process: one `pird --gen-header`
/// peaks at about 1.1 GB, so it must not run once per test.
fn header_json() -> &'static [u8] {
    static H: OnceLock<Vec<u8>> = OnceLock::new();
    H.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("bfw-header-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("h.json");
        let st = Command::new(pird())
            .args(["--gen-header", "--rows", "128", "--cols", "64", "--out"])
            .arg(&out)
            .status()
            .expect("run pird");
        assert!(st.success());
        let mut h: Header = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        h.hash_key_hex = "07".repeat(16);
        let _ = std::fs::remove_dir_all(&dir);
        serde_json::to_vec(&h).unwrap()
    })
}

fn header() -> Header {
    serde_json::from_slice(header_json()).unwrap()
}

fn new_handle() -> *mut BfHandle {
    let j = header_json();
    // SAFETY: valid slice.
    let h = unsafe { bf_new(j.as_ptr(), j.len()) };
    assert!(!h.is_null(), "bf_new failed: {}", bf_error());
    h
}

fn prepare(h: *mut BfHandle, name: &str) -> *mut BfPrepared {
    // SAFETY: live handle and valid slice.
    unsafe { bf_prepare(h, name.as_ptr(), name.len()) }
}

fn request(p: *const BfPrepared) -> Vec<u8> {
    let mut len = 0usize;
    // SAFETY: live prepared handle; the frame stays valid while it lives.
    unsafe {
        let ptr = bf_request(p, &mut len);
        assert!(!ptr.is_null());
        std::slice::from_raw_parts(ptr, len).to_vec()
    }
}

/// Takes ownership of a string returned by the ABI.
fn take(s: *mut c_char) -> serde_json::Value {
    assert!(!s.is_null(), "null string, error {}", bf_error());
    // SAFETY: NUL-terminated string from the ABI, freed exactly once.
    let v = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
    unsafe { bf_free_str(s) };
    serde_json::from_str(&v).unwrap()
}

#[test]
fn valid_name_follows_normalize() {
    let check = |n: &str| unsafe { bf_valid_name(n.as_ptr(), n.len()) };
    assert_eq!(check("example.se"), 1);
    assert_eq!(check("EXAMPLE.SE."), 1);
    assert_eq!(check(&"a".repeat(254)), 0);
    assert_eq!(check("räksmörgås.se"), 0);
    assert_eq!(check(""), 0);
    // Not UTF-8.
    let bad = [0xffu8, 0x2e, 0x73, 0x65];
    assert_eq!(unsafe { bf_valid_name(bad.as_ptr(), bad.len()) }, 0);
}

#[test]
fn bad_header_gives_no_handle() {
    for j in [&b"{}"[..], b"not json", b""] {
        let h = unsafe { bf_new(j.as_ptr(), j.len()) };
        assert!(h.is_null());
        assert_eq!(bf_error(), BF_ERR_HEADER);
    }
}

#[test]
fn invalid_name_gives_no_query() {
    let h = new_handle();
    for name in ["a".repeat(254), "räksmörgås.se".to_string(), String::new()] {
        let p = prepare(h, &name);
        assert!(p.is_null(), "{name}");
        assert_eq!(bf_error(), BF_ERR_INVALID_NAME);
    }
    unsafe { bf_free(h) };
}

#[test]
fn request_has_the_header_length_and_its_checksums() {
    let h = new_handle();
    let p = prepare(h, "example.se");
    assert!(!p.is_null(), "{}", bf_error());
    let frame = request(p);
    assert_eq!(frame.len() as u64, header().request_len);
    let info = take(unsafe { bf_request_info(p) });
    assert_eq!(info["bytes"].as_u64(), Some(frame.len() as u64));
    // The first 32 hex digits of the encrypted part: after the frame's
    // fixed 16-byte header ("BFQ1", version, db_version).
    assert_eq!(
        info["hex32"].as_str(),
        Some(hex::encode(&frame[16..32]).as_str())
    );
    let sha8 = hex::encode(&Sha256::digest(&frame)[..4]);
    assert_eq!(info["sha8"].as_str(), Some(sha8.as_str()));
    unsafe { bf_free_prepared(p) };
    unsafe { bf_free(h) };
}

#[test]
fn every_query_is_fresh() {
    let h = new_handle();
    let (a, b) = (prepare(h, "example.se"), prepare(h, "EXAMPLE.SE."));
    assert!(!a.is_null() && !b.is_null());
    assert_ne!(
        request(a),
        request(b),
        "two frames for one name must differ"
    );
    unsafe {
        bf_free_prepared(a);
        bf_free_prepared(b);
        bf_free(h);
    }
}

#[test]
fn finish_without_usable_response_is_not_found() {
    let h = new_handle();
    // No response at all.
    let p = prepare(h, "example.se");
    let r = take(unsafe { bf_finish(h, p, std::ptr::null(), 0) });
    assert_eq!(
        r,
        serde_json::json!({"svar": "finns_inte", "a": [], "aaaa": []})
    );
    // A response of the wrong length.
    let p = prepare(h, "example.se");
    let junk = [7u8; 100];
    let r = take(unsafe { bf_finish(h, p, junk.as_ptr(), junk.len()) });
    assert_eq!(r["svar"], "finns_inte");
    // A response of the right length that does not decode to the tag.
    let p = prepare(h, "example.se");
    let zero = vec![0u8; header().response_len as usize];
    let r = take(unsafe { bf_finish(h, p, zero.as_ptr(), zero.len()) });
    assert_eq!(r["svar"], "finns_inte");
    unsafe { bf_free(h) };
}

#[test]
fn null_handles_are_refused() {
    let n = "example.se";
    assert!(unsafe { bf_prepare(std::ptr::null_mut(), n.as_ptr(), n.len()) }.is_null());
    assert_eq!(bf_error(), BF_ERR_ARG);
    let mut len = 9usize;
    assert!(unsafe { bf_request(std::ptr::null(), &mut len) }.is_null());
    assert_eq!(len, 0);
    assert!(unsafe { bf_request_info(std::ptr::null()) }.is_null());
    assert!(unsafe {
        bf_finish(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            0,
        )
    }
    .is_null());
    assert_eq!(bf_error(), BF_ERR_ARG);
    unsafe {
        bf_free(std::ptr::null_mut());
        bf_free_prepared(std::ptr::null_mut());
        bf_free_str(std::ptr::null_mut());
    }
}

#[test]
fn alloc_and_dealloc_round_trip() {
    for len in [0usize, 1, 4096] {
        let p = bf_alloc(len);
        assert!(!p.is_null());
        unsafe {
            std::ptr::write_bytes(p, 0xab, len);
            bf_dealloc(p, len);
        }
    }
}
