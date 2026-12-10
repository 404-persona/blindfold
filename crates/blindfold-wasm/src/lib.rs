//! Blindfold's PIR client for the browser test page.
//!
//! A C ABI over [`blindfold_core::Core`], built for `wasm32-unknown-emscripten`
//! by `scripts/bygg-wasm.sh` and driven by `blindfold.mjs`. The split is fixed:
//! JavaScript does all transport (`fetch` of `/v1/header` and `/v1/pir`), this
//! crate does only crypto and formats. There is no network code here.
//!
//! The name is normalized with `blindfold_proto::normalize` inside wasm; an
//! invalid name gives no query at all. Nothing returned to JavaScript contains
//! the name, and the query's secret state never leaves wasm memory: it lives
//! in the [`BfPrepared`] and is wiped when that is freed (by `bf_finish` or
//! `bf_free_prepared`).
//!
//! Memory protocol: buffers passed in are allocated with `bf_alloc` and freed
//! with `bf_dealloc` by the caller. Strings returned (JSON, NUL-terminated)
//! are freed with `bf_free_str`. Handles are freed with `bf_free` and
//! `bf_free_prepared`. Every function accepts NULL handles and then fails
//! with `BF_ERR_ARG`; the last error is read with `bf_error`.

use blindfold_core::{Core, CoreError, Outcome, Prepared};
use blindfold_proto::{normalize, Header};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::ffi::CString;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::c_char;

/// No error.
pub const BF_OK: i32 = 0;
/// The name is not a valid DNS name after normalization. No query was made.
pub const BF_ERR_INVALID_NAME: i32 = 1;
/// The header could not be parsed or does not fit its parameters.
pub const BF_ERR_HEADER: i32 = 2;
/// The PIR client failed.
pub const BF_ERR_PIR: i32 = 3;
/// A NULL handle or buffer.
pub const BF_ERR_ARG: i32 = 4;

thread_local! {
    static LAST_ERROR: Cell<i32> = const { Cell::new(BF_OK) };
}

fn set_error(code: i32) {
    LAST_ERROR.with(|e| e.set(code));
}

/// A client for one header (one set of public parameters). The LWE pad
/// (the "matrix") is built on the first query and kept for the next ones.
pub struct BfHandle {
    core: Core,
}

/// One prepared query: the request frame and the query's secret state.
pub struct BfPrepared {
    prepared: Prepared,
}

/// The answer as the JSON object `{"svar":..,"a":[..],"aaaa":[..]}`, where
/// `svar` is `finns`, `finns_inte` or `ogiltigt`.
pub fn result_json(outcome: &Outcome) -> String {
    let (svar, a, aaaa): (&str, Vec<String>, Vec<String>) = match outcome {
        Outcome::Answer { record, .. } => ("finns", v4(&record.a), v6(&record.aaaa)),
        Outcome::Local { entry } => ("finns", v4(&entry.a), v6(&entry.aaaa)),
        Outcome::NotInLayer2 => ("finns_inte", vec![], vec![]),
        Outcome::InvalidName => ("ogiltigt", vec![], vec![]),
    };
    serde_json::json!({ "svar": svar, "a": a, "aaaa": aaaa }).to_string()
}

fn v4(a: &[[u8; 4]]) -> Vec<String> {
    a.iter().map(|x| Ipv4Addr::from(*x).to_string()).collect()
}

fn v6(a: &[[u8; 16]]) -> Vec<String> {
    a.iter().map(|x| Ipv6Addr::from(*x).to_string()).collect()
}

/// Length of the request frame's fixed header: "BFQ1", u32 version and u64
/// db_version (`native/wire/wire.h`). The same for every query.
const FRAME_HEADER_LEN: usize = 16;

/// What the page shows about a frame: its size, the first 32 hex digits of
/// its encrypted part (right after the fixed header, so they differ for
/// every query) and its checksum (first 8 hex digits of SHA-256 over the
/// whole frame, the same as `sha8` in `/v1/seen`), as
/// `{"bytes":..,"hex32":"..","sha8":".."}`. All of it is derived from the
/// encrypted frame, never from the name.
pub fn request_info_json(frame: &[u8]) -> String {
    let encrypted = frame.get(FRAME_HEADER_LEN..).unwrap_or_default();
    let head = &encrypted[..encrypted.len().min(16)];
    serde_json::json!({
        "bytes": frame.len(),
        "hex32": hex::encode(head),
        "sha8": hex::encode(&Sha256::digest(frame)[..4]),
    })
    .to_string()
}

fn into_c_string(s: String) -> *mut c_char {
    // JSON from serde_json never contains a NUL byte.
    CString::new(s).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// # Safety
/// `ptr` must be valid for `len` bytes (or `len` is 0).
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        // SAFETY: the caller guarantees `ptr` is valid for `len` bytes.
        Some(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

/// Allocates `len` zeroed bytes for an input buffer. Never NULL.
#[no_mangle]
pub extern "C" fn bf_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// Frees a buffer from `bf_alloc` with the same `len`.
///
/// # Safety
/// `ptr` must come from `bf_alloc(len)` and not be freed yet, or be NULL.
#[no_mangle]
pub unsafe extern "C" fn bf_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` and `len` describe a boxed slice from `bf_alloc`.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
}

/// 1 if the name (UTF-8) is a valid DNS name after normalization, else 0.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bf_valid_name(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: forwarded from the caller.
    let ok = unsafe { bytes(ptr, len) }
        .and_then(|b| std::str::from_utf8(b).ok())
        .is_some_and(|n| normalize(n).is_ok());
    i32::from(ok)
}

/// Builds a client from the header JSON (the body of `GET /v1/header`).
/// NULL on failure (`BF_ERR_HEADER` or `BF_ERR_PIR`).
///
/// # Safety
/// `header_ptr` must be valid for `header_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bf_new(header_ptr: *const u8, header_len: usize) -> *mut BfHandle {
    // SAFETY: forwarded from the caller.
    let Some(json) = (unsafe { bytes(header_ptr, header_len) }) else {
        set_error(BF_ERR_ARG);
        return std::ptr::null_mut();
    };
    let Ok(header) = serde_json::from_slice::<Header>(json) else {
        set_error(BF_ERR_HEADER);
        return std::ptr::null_mut();
    };
    match Core::new(header) {
        Ok(core) => {
            set_error(BF_OK);
            Box::into_raw(Box::new(BfHandle { core }))
        }
        Err(CoreError::Pir(_)) => {
            set_error(BF_ERR_PIR);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(BF_ERR_HEADER);
            std::ptr::null_mut()
        }
    }
}

/// Frees a client. Accepts NULL.
///
/// # Safety
/// `h` must come from `bf_new` and not be freed yet, or be NULL.
#[no_mangle]
pub unsafe extern "C" fn bf_free(h: *mut BfHandle) {
    if !h.is_null() {
        // SAFETY: `h` came from `Box::into_raw` in `bf_new`.
        drop(unsafe { Box::from_raw(h) });
    }
}

/// The error of the last failed call (`BF_OK` after a successful
/// `bf_new` or `bf_prepare`).
#[no_mangle]
pub extern "C" fn bf_error() -> i32 {
    LAST_ERROR.with(Cell::get)
}

/// Normalizes the name (UTF-8) and builds its query. NULL for an invalid
/// name (`BF_ERR_INVALID_NAME`, nothing is built) or a PIR failure.
/// The first query of a client builds the LWE pad.
///
/// # Safety
/// `h` must be a live client, `name_ptr` valid for `name_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bf_prepare(
    h: *mut BfHandle,
    name_ptr: *const u8,
    name_len: usize,
) -> *mut BfPrepared {
    // SAFETY: a live client from `bf_new`, used by one caller at a time.
    let Some(h) = (unsafe { h.as_mut() }) else {
        set_error(BF_ERR_ARG);
        return std::ptr::null_mut();
    };
    // SAFETY: forwarded from the caller.
    let Some(name) = (unsafe { bytes(name_ptr, name_len) }) else {
        set_error(BF_ERR_ARG);
        return std::ptr::null_mut();
    };
    let Ok(name) = std::str::from_utf8(name) else {
        set_error(BF_ERR_INVALID_NAME);
        return std::ptr::null_mut();
    };
    match h.core.prepare(name) {
        Ok(prepared) => {
            set_error(BF_OK);
            Box::into_raw(Box::new(BfPrepared { prepared }))
        }
        Err(CoreError::InvalidName) => {
            set_error(BF_ERR_INVALID_NAME);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(BF_ERR_PIR);
            std::ptr::null_mut()
        }
    }
}

/// The request frame of a prepared query: returns its address and writes its
/// length to `*out_len`. The frame stays valid until the query is freed.
/// NULL (and length 0) for a NULL query.
///
/// # Safety
/// `p` must be a live query or NULL; `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn bf_request(p: *const BfPrepared, out_len: *mut usize) -> *const u8 {
    // SAFETY: a live query from `bf_prepare`, or NULL.
    let p = unsafe { p.as_ref() };
    let (ptr, len) = match p {
        Some(p) => (p.prepared.request.as_ptr(), p.prepared.request.len()),
        None => {
            set_error(BF_ERR_ARG);
            (std::ptr::null(), 0)
        }
    };
    if !out_len.is_null() {
        // SAFETY: the caller guarantees `out_len` is writable.
        unsafe { *out_len = len };
    }
    ptr
}

/// `{"bytes":..,"hex32":"..","sha8":".."}` for the query's frame (see
/// [`request_info_json`]). Free with `bf_free_str`.
///
/// # Safety
/// `p` must be a live query or NULL.
#[no_mangle]
pub unsafe extern "C" fn bf_request_info(p: *const BfPrepared) -> *mut c_char {
    // SAFETY: a live query from `bf_prepare`, or NULL.
    match unsafe { p.as_ref() } {
        Some(p) => into_c_string(request_info_json(&p.prepared.request)),
        None => {
            set_error(BF_ERR_ARG);
            std::ptr::null_mut()
        }
    }
}

/// Decodes the response (NULL or length 0: no response) and frees the query,
/// wiping its secret. Returns the answer JSON (see [`result_json`]); every
/// unusable response is `finns_inte`. Free the string with `bf_free_str`.
///
/// # Safety
/// `h` must be the live client that prepared `p`; `p` is consumed and must
/// not be used afterwards; `resp_ptr` must be valid for `resp_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bf_finish(
    h: *mut BfHandle,
    p: *mut BfPrepared,
    resp_ptr: *const u8,
    resp_len: usize,
) -> *mut c_char {
    if p.is_null() {
        set_error(BF_ERR_ARG);
        return std::ptr::null_mut();
    }
    // SAFETY: `p` came from `Box::into_raw` in `bf_prepare`; it is consumed here.
    let p = unsafe { Box::from_raw(p) };
    // SAFETY: a live client, or NULL.
    let Some(h) = (unsafe { h.as_mut() }) else {
        set_error(BF_ERR_ARG);
        return std::ptr::null_mut();
    };
    // SAFETY: forwarded from the caller.
    let response = if resp_len == 0 {
        None
    } else {
        unsafe { bytes(resp_ptr, resp_len) }
    };
    let outcome = h.core.finish(&p.prepared, response);
    drop(p);
    into_c_string(result_json(&outcome))
}

/// Frees a query without decoding (wipes its secret). Accepts NULL.
///
/// # Safety
/// `p` must come from `bf_prepare` and not be freed yet, or be NULL.
#[no_mangle]
pub unsafe extern "C" fn bf_free_prepared(p: *mut BfPrepared) {
    if !p.is_null() {
        // SAFETY: `p` came from `Box::into_raw` in `bf_prepare`.
        drop(unsafe { Box::from_raw(p) });
    }
}

/// Frees a string returned by this ABI. Accepts NULL.
///
/// # Safety
/// `s` must come from this ABI and not be freed yet, or be NULL.
#[no_mangle]
pub unsafe extern "C" fn bf_free_str(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: `s` came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Emscripten's libunwind has no `_Unwind_Backtrace`, but glog's stack-trace
/// code (in the C++ client's dependencies) calls it from a static
/// initializer, and Rust's std refers to it for backtraces. Both only want
/// stack traces for diagnostics: an empty one is correct here.
/// `_URC_END_OF_STACK` is 5.
#[cfg(target_os = "emscripten")]
mod unwind_stubs {
    use std::os::raw::{c_int, c_void};

    #[no_mangle]
    pub extern "C" fn _Unwind_Backtrace(_trace: *mut c_void, _arg: *mut c_void) -> c_int {
        5
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blindfold_core::Layer;
    use blindfold_proto::Record;

    #[test]
    fn answer_json_lists_both_families() {
        let o = Outcome::Answer {
            record: Record {
                tag: [1; 8],
                ttl: 300,
                unsigned: true,
                a: vec![[192, 0, 2, 10], [192, 0, 2, 11]],
                aaaa: vec![[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
                ]],
            },
            layer: Layer::Layer2,
        };
        let v: serde_json::Value = serde_json::from_str(&result_json(&o)).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "svar": "finns",
                "a": ["192.0.2.10", "192.0.2.11"],
                "aaaa": ["2001:db8::10"]
            })
        );
    }

    #[test]
    fn misses_and_invalid_names_have_empty_lists() {
        for (o, svar) in [
            (Outcome::NotInLayer2, "finns_inte"),
            (Outcome::InvalidName, "ogiltigt"),
        ] {
            let v: serde_json::Value = serde_json::from_str(&result_json(&o)).unwrap();
            assert_eq!(v, serde_json::json!({ "svar": svar, "a": [], "aaaa": [] }));
        }
    }

    #[test]
    fn request_info_is_derived_from_the_frame() {
        let frame: Vec<u8> = (0u8..40).collect();
        let v: serde_json::Value = serde_json::from_str(&request_info_json(&frame)).unwrap();
        assert_eq!(v["bytes"], 40);
        // Bytes 16..32: the encrypted part, not the fixed frame header.
        assert_eq!(v["hex32"], "101112131415161718191a1b1c1d1e1f");
        assert_eq!(
            v["sha8"].as_str().unwrap(),
            &hex::encode(Sha256::digest(&frame))[..8]
        );
    }
}
