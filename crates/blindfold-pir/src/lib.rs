//! Safe wrapper around the C HintlessPIR client (`native/capi/bf_pir_client.h`).

use std::fmt;
use std::os::raw::c_int;

#[repr(C)]
struct BfClient {
    _private: [u8; 0],
}

extern "C" {
    fn bf_client_new(
        rows: i64,
        cols: i64,
        public_params: *const u8,
        public_params_len: usize,
        out: *mut *mut BfClient,
    ) -> c_int;
    fn bf_client_free(c: *mut BfClient);
    fn bf_client_request_len(c: *const BfClient) -> usize;
    fn bf_client_response_len(c: *const BfClient) -> usize;
    fn bf_client_params_fingerprint(c: *const BfClient, out: *mut u8) -> c_int;
    fn bf_client_query(
        c: *mut BfClient,
        column: i64,
        db_version: u64,
        out: *mut u8,
        out_len: usize,
    ) -> c_int;
    fn bf_client_decode_column(
        c: *mut BfClient,
        response: *const u8,
        response_len: usize,
        out_rows: *mut u8,
        out_len: usize,
    ) -> c_int;
    fn bf_client_query_state(
        c: *mut BfClient,
        column: i64,
        db_version: u64,
        out: *mut u8,
        out_len: usize,
        state_out: *mut u8,
        state_cap: usize,
        state_len: *mut usize,
    ) -> c_int;
    fn bf_client_decode_column_state(
        c: *mut BfClient,
        state: *const u8,
        state_len: usize,
        response: *const u8,
        response_len: usize,
        out_rows: *mut u8,
        out_len: usize,
    ) -> c_int;
}

/// `BF_QUERY_STATE_MAX` in `bf_pir_client.h`.
const QUERY_STATE_MAX: usize = 128;

/// The secret state of one query (its column and the LinPIR secret key seed).
/// It decrypts the response, so it stays in memory, is never printed and is
/// wiped when dropped. Neither `Clone` nor `PartialEq`, so no stray copy exists.
pub struct QueryState(Vec<u8>);

impl Drop for QueryState {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Redacting: prints nothing of the state.
impl fmt::Debug for QueryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QueryState(..)")
    }
}

fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: `x` is a valid, aligned `u8` in a live slice.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Errors from the PIR client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PirError {
    /// Invalid argument (C code -1), including out-of-range column or shape.
    InvalidArg,
    /// A buffer or frame had the wrong length (C code -2).
    WrongLen,
    /// The response could not be decoded (C code -3).
    Decode,
    /// Internal error in the C++ library (C code -4).
    Internal,
    /// Unknown code from the C library.
    Unknown(i32),
}

impl PirError {
    fn from_code(code: c_int) -> PirError {
        match code {
            -1 => PirError::InvalidArg,
            -2 => PirError::WrongLen,
            -3 => PirError::Decode,
            -4 => PirError::Internal,
            other => PirError::Unknown(other),
        }
    }
}

impl fmt::Display for PirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PirError::InvalidArg => write!(f, "invalid argument"),
            PirError::WrongLen => write!(f, "wrong length"),
            PirError::Decode => write!(f, "response could not be decoded"),
            PirError::Internal => write!(f, "internal PIR error"),
            PirError::Unknown(c) => write!(f, "unknown PIR error code {c}"),
        }
    }
}

impl std::error::Error for PirError {}

fn check(code: c_int) -> Result<(), PirError> {
    if code == 0 {
        Ok(())
    } else {
        Err(PirError::from_code(code))
    }
}

/// A PIR client for one database shape and one set of public parameters.
///
/// With [`query`](Self::query) and [`decode_column`](Self::decode_column), one
/// query must be followed by its decode before the next query. With
/// [`query_with_state`](Self::query_with_state) and
/// [`decode_column_with_state`](Self::decode_column_with_state) each query
/// carries its own secret state, so several can be pending at once. Not
/// thread-safe: it is `Send` but not `Sync`, and all calls take `&mut self`.
pub struct PirClient {
    ptr: *mut BfClient,
    rows: u64,
    cols: u64,
    request_len: usize,
    response_len: usize,
}

// SAFETY: the C client has no thread affinity; it is only unsafe to use from
// several threads at once, which `&mut self` plus the absence of `Sync` rule out.
unsafe impl Send for PirClient {}

impl PirClient {
    /// Creates a client for a `rows` x `cols` database of one-byte records.
    pub fn new(rows: u64, cols: u64, public_params: &[u8]) -> Result<Self, PirError> {
        let (r, c) = match (i64::try_from(rows), i64::try_from(cols)) {
            (Ok(r), Ok(c)) if r > 0 && c > 0 => (r, c),
            _ => return Err(PirError::InvalidArg),
        };
        let mut ptr: *mut BfClient = std::ptr::null_mut();
        // SAFETY: the slice pointer and length are valid; `ptr` is a valid out slot.
        check(unsafe {
            bf_client_new(r, c, public_params.as_ptr(), public_params.len(), &mut ptr)
        })?;
        if ptr.is_null() {
            return Err(PirError::Internal);
        }
        // SAFETY: `ptr` is a live client.
        let (request_len, response_len) =
            unsafe { (bf_client_request_len(ptr), bf_client_response_len(ptr)) };
        Ok(PirClient {
            ptr,
            rows,
            cols,
            request_len,
            response_len,
        })
    }

    /// Exact length of a request frame.
    pub fn request_len(&self) -> usize {
        self.request_len
    }

    /// Exact length of a response frame.
    pub fn response_len(&self) -> usize {
        self.response_len
    }

    /// Builds the request frame for `column`.
    pub fn query(&mut self, column: u64, db_version: u64) -> Result<Vec<u8>, PirError> {
        if column >= self.cols {
            return Err(PirError::InvalidArg);
        }
        let mut out = vec![0u8; self.request_len];
        // SAFETY: `out` has exactly `request_len` bytes.
        check(unsafe {
            bf_client_query(
                self.ptr,
                column as i64,
                db_version,
                out.as_mut_ptr(),
                out.len(),
            )
        })?;
        Ok(out)
    }

    /// Decodes the response to the last query into `rows` bytes.
    pub fn decode_column(&mut self, response: &[u8]) -> Result<Vec<u8>, PirError> {
        if response.len() != self.response_len {
            return Err(PirError::WrongLen);
        }
        let mut out = vec![0u8; self.rows as usize];
        // SAFETY: `response` has response_len bytes and `out` has `rows` bytes.
        check(unsafe {
            bf_client_decode_column(
                self.ptr,
                response.as_ptr(),
                response.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        })?;
        Ok(out)
    }

    /// Builds the request frame for `column` and returns it with the query's
    /// secret state, which [`decode_column_with_state`](Self::decode_column_with_state)
    /// needs to decode the response, whatever other queries are made meanwhile.
    pub fn query_with_state(
        &mut self,
        column: u64,
        db_version: u64,
    ) -> Result<(Vec<u8>, QueryState), PirError> {
        if column >= self.cols {
            return Err(PirError::InvalidArg);
        }
        let mut out = vec![0u8; self.request_len];
        let mut state = QueryState(vec![0u8; QUERY_STATE_MAX]);
        let mut state_len = 0usize;
        // SAFETY: `out` has exactly `request_len` bytes, the state buffer has
        // QUERY_STATE_MAX bytes and `state_len` is a valid out slot.
        check(unsafe {
            bf_client_query_state(
                self.ptr,
                column as i64,
                db_version,
                out.as_mut_ptr(),
                out.len(),
                state.0.as_mut_ptr(),
                state.0.len(),
                &mut state_len,
            )
        })?;
        if state_len == 0 || state_len > QUERY_STATE_MAX {
            return Err(PirError::Internal);
        }
        // Shrinking keeps the allocation, so the tail is wiped on drop too.
        wipe(&mut state.0[state_len..]);
        state.0.truncate(state_len);
        Ok((out, state))
    }

    /// Decodes `response` to the query that produced `state` into `rows` bytes.
    pub fn decode_column_with_state(
        &mut self,
        state: &QueryState,
        response: &[u8],
    ) -> Result<Vec<u8>, PirError> {
        if response.len() != self.response_len {
            return Err(PirError::WrongLen);
        }
        let mut out = vec![0u8; self.rows as usize];
        // SAFETY: the state slice, `response` (response_len bytes) and `out`
        // (`rows` bytes) are valid for their lengths.
        check(unsafe {
            bf_client_decode_column_state(
                self.ptr,
                state.0.as_ptr(),
                state.0.len(),
                response.as_ptr(),
                response.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        })?;
        Ok(out)
    }

    /// SHA-256 of the public parameters given to `new`.
    pub fn params_fingerprint(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: `out` has 32 bytes and `ptr` is live.
        let code = unsafe { bf_client_params_fingerprint(self.ptr, out.as_mut_ptr()) };
        debug_assert_eq!(code, 0);
        out
    }
}

impl Drop for PirClient {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from bf_client_new and is freed exactly once.
        unsafe { bf_client_free(self.ptr) };
    }
}
