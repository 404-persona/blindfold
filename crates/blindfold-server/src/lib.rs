//! Blindfold public HTTP front.
//!
//! Serves the version header, forwards fixed-length PIR frames to `pird` over
//! a Unix socket and keeps a minute-granular "what the server saw" ring.
//! Nothing here logs client addresses, headers or frame bytes.
//!
//! pird connections: a fresh Unix-socket connection per request (simplicity
//! first; the socket is local, so connect cost is negligible next to PIR).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use blindfold_proto::Header;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

/// Maximum number of entries kept for `/v1/seen`.
pub const SEEN_MAX_ENTRIES: usize = 500;
/// How long an entry stays visible, in seconds.
pub const SEEN_WINDOW_SECS: i64 = 15 * 60;
/// Maximum time to receive the request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const PIRD_TIMEOUT: Duration = Duration::from_secs(60);
/// Concurrent forwards to pird; matches pird's own worker limit.
pub const PIRD_CONCURRENCY: usize = 8;
/// How long a request waits for a free pird slot before a 503.
const QUEUE_WAIT: Duration = Duration::from_secs(10);

/// The page's Content Security Policy (plan, global constraints) plus the
/// Web Worker that runs the lookup.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; img-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; worker-src 'self'";

/// Every permissions-policy feature Chromium 147 recognizes, all turned off
/// except `clipboard-write=(self)`: the copy buttons on the install page
/// (web/kopiera.js) put a command on the clipboard when they are clicked.
/// Reading the clipboard stays off.
/// Names Chromium does not know (it warns about them in the console) are
/// left out, and so are retired ones such as `interest-cohort` and the
/// client-hint names (`ch-*`), which delegate hints rather than features.
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), attribution-reporting=(), autoplay=(), browsing-topics=(), camera=(), captured-surface-control=(), clipboard-read=(), clipboard-write=(self), compute-pressure=(), cross-origin-isolated=(), deferred-fetch=(), digital-credentials-get=(), display-capture=(), encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), identity-credentials-get=(), idle-detection=(), join-ad-interest-group=(), keyboard-map=(), local-fonts=(), magnetometer=(), microphone=(), midi=(), otp-credentials=(), payment=(), picture-in-picture=(), private-state-token-issuance=(), private-state-token-redemption=(), publickey-credentials-create=(), publickey-credentials-get=(), run-ad-auction=(), screen-wake-lock=(), serial=(), shared-storage=(), shared-storage-select-url=(), storage-access=(), sync-xhr=(), unload=(), usb=(), window-management=(), xr-spatial-tracking=()";

/// Headers on every answer of the server: pages, API, errors.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-embedder-policy", "require-corp"),
    ("cross-origin-resource-policy", "same-origin"),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("permissions-policy", PERMISSIONS_POLICY),
];

/// One line of the "what the server saw" list.
#[derive(Debug, Clone, Serialize)]
pub struct SeenEntry {
    /// RFC 3339 UTC, truncated to the minute.
    pub minute: String,
    /// Request frame length in bytes.
    pub bytes: u64,
    /// First 8 hex characters of SHA-256 of the frame.
    pub sha8: String,
    #[serde(skip)]
    minute_ts: i64,
}

/// Per-minute counters, drained by the logging task in `main`.
#[derive(Debug, Default)]
pub struct Counters {
    pub ok: AtomicU64,
    pub rejected: AtomicU64,
    pub unavailable: AtomicU64,
    /// Static-file downloads per file type (counts only, no client data).
    pub manifest: AtomicU64,
    pub snapshot: AtomicU64,
    pub delta: AtomicU64,
    pub witness: AtomicU64,
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Clone)]
pub struct AppState {
    header: Arc<Header>,
    header_bytes: Arc<Vec<u8>>,
    snapshot_dir: Option<Arc<PathBuf>>,
    witness_file: Option<Arc<PathBuf>>,
    web_dir: Option<Arc<PathBuf>>,
    pird_socket: Arc<PathBuf>,
    seen: Arc<Mutex<VecDeque<SeenEntry>>>,
    clock: Clock,
    pird_slots: Arc<Semaphore>,
    queue_wait: Duration,
    pub counters: Arc<Counters>,
}

fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl AppState {
    pub fn new(header: Header, pird_socket: PathBuf) -> Self {
        Self::with_clock(header, pird_socket, Arc::new(system_clock))
    }

    /// Like [`AppState::new`] with an injected clock (unix seconds), for tests.
    pub fn with_clock(header: Header, pird_socket: PathBuf, clock: Clock) -> Self {
        let header_bytes = serde_json::to_vec(&header).expect("header serializes");
        AppState {
            header: Arc::new(header),
            header_bytes: Arc::new(header_bytes),
            snapshot_dir: None,
            witness_file: None,
            web_dir: None,
            pird_socket: Arc::new(pird_socket),
            seen: Arc::new(Mutex::new(VecDeque::new())),
            clock,
            pird_slots: Arc::new(Semaphore::new(PIRD_CONCURRENCY)),
            queue_wait: QUEUE_WAIT,
            counters: Arc::new(Counters::default()),
        }
    }

    /// Override how long a request waits for a pird slot before a 503.
    pub fn with_pir_queue_wait(mut self, wait: Duration) -> Self {
        self.queue_wait = wait;
        self
    }

    /// Serve exactly these bytes on `/v1/header` (the header file as read at
    /// startup), so `pir_header_sha256` in the manifest can be checked.
    pub fn with_header_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.header_bytes = Arc::new(bytes);
        self
    }

    /// Serve the builder's output directory on `/v1/manifest.*` and
    /// `/v1/files/<name>`. Without it those routes answer 404.
    pub fn with_snapshot_dir(mut self, dir: PathBuf) -> Self {
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        self.snapshot_dir = Some(Arc::new(dir));
        self
    }

    /// Serve this file on `/v1/witness.json`. Without it that route answers
    /// 404. The path is kept as given, not canonicalized: it is opened anew
    /// on every request, so a path through a link such as `aktuell` follows
    /// the link to the build it points at now, and the night's new witness
    /// is served without a restart.
    pub fn with_witness_file(mut self, path: PathBuf) -> Self {
        self.witness_file = Some(Arc::new(path));
        self
    }

    /// Serve the web pages from `dir` (`/` is `index.html`). Without it,
    /// `/` is the built-in page and every other static path answers 404.
    pub fn with_web_dir(mut self, dir: PathBuf) -> Self {
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        self.web_dir = Some(Arc::new(dir));
        self
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    fn prune(&self, q: &mut VecDeque<SeenEntry>) {
        let cutoff = (self.clock)() - SEEN_WINDOW_SECS;
        while q.front().is_some_and(|e| e.minute_ts < cutoff) {
            q.pop_front();
        }
        while q.len() > SEEN_MAX_ENTRIES {
            q.pop_front();
        }
    }

    fn record(&self, frame: &[u8]) {
        let minute_ts = (self.clock)() / 60 * 60;
        let minute = DateTime::<Utc>::from_timestamp(minute_ts, 0)
            .expect("valid timestamp")
            .format("%Y-%m-%dT%H:%M:00Z")
            .to_string();
        let sha8 = hex::encode(&Sha256::digest(frame)[..4]);
        let mut q = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(SeenEntry {
            minute,
            bytes: frame.len() as u64,
            sha8,
            minute_ts,
        });
        self.prune(&mut q);
    }

    fn seen_snapshot(&self) -> Vec<SeenEntry> {
        let mut q = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut q);
        q.iter().cloned().collect()
    }
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/v1/header", get(get_header))
        .route("/v1/manifest.json", get(get_manifest_json))
        .route("/v1/manifest.sig", get(get_manifest_sig))
        .route("/v1/files/{name}", get(get_file))
        .route("/v1/witness.json", get(get_witness))
        .route("/v1/pir", post(post_pir))
        .route("/v1/seen", get(get_seen))
        .fallback(web_fallback)
        .layer(axum::middleware::map_response(security_headers))
        .with_state(state)
}

async fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    for (k, v) in SECURITY_HEADERS {
        h.insert(
            header::HeaderName::from_static(k),
            header::HeaderValue::from_static(v),
        );
    }
    resp
}

/// The built-in `/` without `--web`. No inline style or script: the page is
/// served under the same CSP as everything else.
const INDEX_HTML: &str = r#"<!doctype html>
<html lang="sv">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blindfold: vad servern ser</title>
</head>
<body>
<h1>Vad servern ser</h1>
<p>Blindfold är en DNS-tjänst där leverantören inte kan se vilka namn du slår upp.
Din enhet krypterar frågan innan den lämnar den, och servern räknar på den krypterade frågan.</p>
<h2>Det här ser servern aldrig</h2>
<ul>
<li>Namnet du slår upp. Det är krypterat så att servern inte kan läsa det, inte ens om den vill.</li>
</ul>
<p>Namnskyddet gäller även mot en fientlig server, med de skydd som designen beskriver. Ett av dem, skydd mot delad vy, är inte byggt ännu.</p>
<h2>Det här ser servern men sparar inte</h2>
<ul>
<li>Din IP-adress.</li>
<li>Den exakta tidpunkten medan frågan behandlas.</li>
</ul>
<p>Servern sparar inte adresser, rubriker eller frågans innehåll. Det enda som sparas är de tre uppgifterna i listan nedan, i högst 15 minuter.</p>
<h2>Det här visar listan</h2>
<p>Listan över de senaste 15 minuternas frågor, högst 500 poster, finns på
<a href="/v1/seen"><code>/v1/seen</code></a>. Varje post har bara tre uppgifter:</p>
<ul>
<li>Minuten frågan kom, utan sekunder.</li>
<li>Frågans storlek i byte. Den är alltid lika stor, oavsett vilket namn du söker.</li>
<li>Kontrollsumma: de första 8 tecknen av SHA-256 över den krypterade frågan.</li>
</ul>
<p>Du kan själv kontrollera en fråga du skickat: räkna SHA-256 över exakt de byte du skickade,
ta de första 8 hex-tecknen och leta efter dem i listan.</p>
</body>
</html>
"#;

async fn index(State(s): State<AppState>, method: Method, headers: HeaderMap) -> Response {
    if s.web_dir.is_some() {
        return serve_web(&s, "/index.html", &method, &headers).await;
    }
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
        .into_response()
}

async fn get_header(State(s): State<AppState>) -> Response {
    // no-store: a header cached by a browser or by Cloudflare would pair an old
    // db_version with a new pird after the nightly rebuild.
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        s.header_bytes.as_ref().clone(),
    )
        .into_response()
}

async fn get_seen(State(s): State<AppState>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(s.seen_snapshot()),
    )
        .into_response()
}

enum PirdError {
    /// pird answered status 1 or 2.
    BadFrame,
    /// pird answered status 3, or socket failure.
    Unavailable,
    /// pird answered OK with a payload of the wrong length.
    BadGateway,
}

async fn call_pird(
    socket: &PathBuf,
    frame: &[u8],
    response_len: u64,
) -> Result<Vec<u8>, PirdError> {
    let io = async {
        let mut c = UnixStream::connect(socket).await?;
        c.write_all(&(frame.len() as u32).to_le_bytes()).await?;
        c.write_all(frame).await?;
        let mut head = [0u8; 8];
        c.read_exact(&mut head).await?;
        let status = u32::from_le_bytes(head[..4].try_into().unwrap());
        let len = u32::from_le_bytes(head[4..].try_into().unwrap()) as u64;
        if status != 0 {
            return Ok::<_, std::io::Error>((status, Vec::new(), len));
        }
        // Never allocate more than the advertised response length.
        if len != response_len {
            return Ok((status, Vec::new(), len));
        }
        let mut payload = vec![0u8; len as usize];
        c.read_exact(&mut payload).await?;
        Ok((status, payload, len))
    };
    match tokio::time::timeout(PIRD_TIMEOUT, io).await {
        Ok(Ok((0, payload, len))) if len == response_len => Ok(payload),
        Ok(Ok((0, _, _))) => Err(PirdError::BadGateway),
        Ok(Ok((1, _, _))) | Ok(Ok((2, _, _))) => Err(PirdError::BadFrame),
        Ok(Ok(_)) => Err(PirdError::Unavailable),
        Ok(Err(_)) | Err(_) => Err(PirdError::Unavailable),
    }
}

async fn post_pir(State(s): State<AppState>, body: Body) -> Response {
    let mut resp = post_pir_inner(s, body).await;
    // Every answer on this path, errors included, must stay out of caches.
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

async fn post_pir_inner(s: AppState, body: Body) -> Response {
    let want = s.header.request_len as usize;
    // Read at most want + 1 bytes: anything longer is rejected without
    // buffering the rest.
    let frame = match tokio::time::timeout(BODY_TIMEOUT, to_bytes(body, want + 1)).await {
        Ok(Ok(b)) if b.len() == want => b,
        Err(_) => {
            s.counters.rejected.fetch_add(1, Ordering::Relaxed);
            return StatusCode::REQUEST_TIMEOUT.into_response();
        }
        _ => {
            s.counters.rejected.fetch_add(1, Ordering::Relaxed);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    s.record(&frame);
    // At most PIRD_CONCURRENCY frames in flight; others wait a bounded time.
    let _permit =
        match tokio::time::timeout(s.queue_wait, s.pird_slots.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => {
                s.counters.unavailable.fetch_add(1, Ordering::Relaxed);
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
    match call_pird(&s.pird_socket, &frame, s.header.response_len).await {
        Ok(payload) => {
            s.counters.ok.fetch_add(1, Ordering::Relaxed);
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                payload,
            )
                .into_response()
        }
        Err(PirdError::BadFrame) => {
            s.counters.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::BAD_REQUEST.into_response()
        }
        Err(PirdError::Unavailable) => {
            s.counters.unavailable.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Err(PirdError::BadGateway) => {
            s.counters.unavailable.fetch_add(1, Ordering::Relaxed);
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// Which kind of static file a request names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Manifest,
    ManifestSig,
    Snapshot,
    Delta,
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Exactly `^(snapshot-\d+\.bfs|delta-\d+-\d+\.bfd)$` with ASCII digits.
fn classify_file_name(name: &str) -> Option<FileKind> {
    if let Some(v) = name
        .strip_prefix("snapshot-")
        .and_then(|r| r.strip_suffix(".bfs"))
    {
        return all_digits(v).then_some(FileKind::Snapshot);
    }
    if let Some(v) = name
        .strip_prefix("delta-")
        .and_then(|r| r.strip_suffix(".bfd"))
    {
        let (a, b) = v.split_once('-')?;
        return (all_digits(a) && all_digits(b)).then_some(FileKind::Delta);
    }
    None
}

const FILE_CHUNK: usize = 64 * 1024;

fn file_body(file: tokio::fs::File) -> Body {
    let stream = futures_util::stream::unfold(Some(file), |f| async move {
        let mut f = f?;
        let mut buf = vec![0u8; FILE_CHUNK];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(axum::body::Bytes::from(buf)), Some(f)))
            }
            Err(e) => Some((Err(e), None)),
        }
    });
    Body::from_stream(stream)
}

/// Stream one regular file from the snapshot directory. `name` must be a
/// constant or have passed [`classify_file_name`]. Symlinks are never
/// followed (O_NOFOLLOW) and only regular files are served.
async fn serve_static(s: &AppState, name: &str, kind: FileKind) -> Response {
    let not_found = || StatusCode::NOT_FOUND.into_response();
    let Some(dir) = s.snapshot_dir.as_ref() else {
        return not_found();
    };
    let Ok(file) = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(name))
        .await
    else {
        return not_found();
    };
    let Ok(meta) = file.metadata().await else {
        return not_found();
    };
    if !meta.is_file() {
        return not_found();
    }
    let (ctype, cache, counter) = match kind {
        FileKind::Manifest => ("application/json", "no-cache", &s.counters.manifest),
        FileKind::ManifestSig => ("application/octet-stream", "no-cache", &s.counters.manifest),
        FileKind::Snapshot => (
            "application/octet-stream",
            "public, max-age=31536000, immutable",
            &s.counters.snapshot,
        ),
        FileKind::Delta => (
            "application/octet-stream",
            "public, max-age=31536000, immutable",
            &s.counters.delta,
        ),
    };
    counter.fetch_add(1, Ordering::Relaxed);
    (
        [
            (header::CONTENT_TYPE, ctype.to_string()),
            (header::CACHE_CONTROL, cache.to_string()),
            (header::CONTENT_LENGTH, meta.len().to_string()),
        ],
        file_body(file),
    )
        .into_response()
}

async fn get_manifest_json(State(s): State<AppState>) -> Response {
    serve_static(&s, "manifest.json", FileKind::Manifest).await
}

async fn get_manifest_sig(State(s): State<AppState>) -> Response {
    serve_static(&s, "manifest.sig", FileKind::ManifestSig).await
}

async fn get_file(State(s): State<AppState>, Path(name): Path<String>) -> Response {
    match classify_file_name(&name) {
        Some(kind @ (FileKind::Snapshot | FileKind::Delta)) => serve_static(&s, &name, kind).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Largest witness the server hands out; the client refuses anything larger
/// (`MAX_WITNESS_BYTES` in blindfold-client).
pub const MAX_WITNESS_BYTES: u64 = 16 * 1024 * 1024;

/// `/v1/witness.json`: the witness file, read on every request. The ETag is
/// the SHA-256 of what was read, so it changes exactly when the content does,
/// and `no-cache` makes every client ask again. The last path component must
/// be a regular file, not a symbolic link (O_NOFOLLOW); links earlier in the
/// path, such as `aktuell`, are followed.
async fn get_witness(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let not_found = || StatusCode::NOT_FOUND.into_response();
    let Some(path) = s.witness_file.as_ref() else {
        return not_found();
    };
    let Ok(file) = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.as_ref())
        .await
    else {
        return not_found();
    };
    let Ok(meta) = file.metadata().await else {
        return not_found();
    };
    if !meta.is_file() || meta.len() > MAX_WITNESS_BYTES {
        return not_found();
    }
    let mut body = Vec::with_capacity(meta.len() as usize);
    if file
        .take(MAX_WITNESS_BYTES + 1)
        .read_to_end(&mut body)
        .await
        .is_err()
        || body.len() as u64 > MAX_WITNESS_BYTES
    {
        return not_found();
    }
    s.counters.witness.fetch_add(1, Ordering::Relaxed);
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(&body)));
    let mut h = HeaderMap::new();
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    if let Ok(v) = header::HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|list| etag_matches(list, &etag));
    if not_modified {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    (h, body).into_response()
}

// ---- the web pages (`--web DIR`) ----

/// Content type for the page's file types; anything else is not served.
fn web_content_type(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1;
    Some(match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "wasm" => "application/wasm",
        _ => return None,
    })
}

/// `name.<8 or more hex>.ext`: the name carries a checksum of the content,
/// so the file never changes under that name.
fn has_checksum_in_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() >= 3
        && !parts[0].is_empty()
        && parts[parts.len() - 2].len() >= 8
        && parts[parts.len() - 2]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict percent-decoding of one path segment; a broken escape is None.
fn percent_decode(seg: &str) -> Option<Vec<u8>> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = hex_val(*b.get(i + 1)?)?;
            let lo = hex_val(*b.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Maps a request path to a regular file inside `root` (canonical), or
/// None. Every segment must be a plain name: not empty (so no directory
/// paths), not starting with a dot (no `.`, `..` or hidden files, also not
/// percent-encoded), and without `/`, `\` or NUL after decoding. The joined
/// path is then canonicalized and must still lie inside `root`, which also
/// refuses symbolic links that lead out of it.
async fn resolve_web_path(
    root: &std::path::Path,
    path: &str,
) -> Option<(PathBuf, &'static str, bool)> {
    use std::os::unix::ffi::OsStrExt;
    let rel = path.strip_prefix('/')?;
    let mut joined = root.to_path_buf();
    let mut last = String::new();
    for seg in rel.split('/') {
        let dec = percent_decode(seg)?;
        if dec.is_empty()
            || dec[0] == b'.'
            || dec.iter().any(|&c| c == b'/' || c == b'\\' || c == 0)
        {
            return None;
        }
        last = String::from_utf8(dec.clone()).ok()?;
        joined.push(std::ffi::OsStr::from_bytes(&dec));
    }
    let ctype = web_content_type(&last)?;
    let real = tokio::fs::canonicalize(&joined).await.ok()?;
    if !real.starts_with(root) || real == root {
        return None;
    }
    Some((real, ctype, has_checksum_in_name(&last)))
}

fn http_date(t: std::time::SystemTime) -> Option<(String, i64)> {
    let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
    let d = DateTime::<Utc>::from_timestamp(secs, 0)?;
    Some((d.format("%a, %d %b %Y %H:%M:%S GMT").to_string(), secs))
}

/// Weak comparison of an If-None-Match list with our ETag.
fn etag_matches(list: &str, etag: &str) -> bool {
    let bare = |t: &str| t.trim().trim_start_matches("W/").to_string();
    list.split(',')
        .any(|t| t.trim() == "*" || bare(t) == bare(etag))
}

async fn serve_web(s: &AppState, path: &str, method: &Method, req: &HeaderMap) -> Response {
    let not_found = || StatusCode::NOT_FOUND.into_response();
    let Some(root) = s.web_dir.as_ref() else {
        return not_found();
    };
    if method != Method::GET && method != Method::HEAD {
        return not_found();
    }
    let Some((real, ctype, immutable)) = resolve_web_path(root, path).await else {
        return not_found();
    };
    // The canonical path has no symbolic links left; O_NOFOLLOW keeps a
    // link swapped in since then from being followed.
    let Ok(file) = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&real)
        .await
    else {
        return not_found();
    };
    let Ok(meta) = file.metadata().await else {
        return not_found();
    };
    if !meta.is_file() {
        return not_found();
    }
    let cache = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let modified = meta.modified().ok();
    let nanos = modified
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let etag = format!("\"{:x}-{:x}\"", meta.len(), nanos);
    let last_modified = modified.and_then(http_date);

    let mut h = HeaderMap::new();
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static(cache),
    );
    if let Ok(v) = header::HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    if let Some((lm, _)) = &last_modified {
        if let Ok(v) = header::HeaderValue::from_str(lm) {
            h.insert(header::LAST_MODIFIED, v);
        }
    }

    // If-None-Match decides when present; If-Modified-Since only otherwise.
    let not_modified = match req.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        Some(list) => etag_matches(list, &etag),
        None => match (
            req.get(header::IF_MODIFIED_SINCE)
                .and_then(|v| v.to_str().ok()),
            &last_modified,
        ) {
            (Some(ims), Some((_, secs))) => DateTime::parse_from_rfc2822(ims)
                .map(|t| *secs <= t.timestamp())
                .unwrap_or(false),
            _ => false,
        },
    };
    if not_modified {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(ctype),
    );
    h.insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from(meta.len()),
    );
    if method == Method::HEAD {
        return (h, Body::empty()).into_response();
    }
    (h, file_body(file)).into_response()
}

async fn web_fallback(
    State(s): State<AppState>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    serve_web(&s, uri.path(), &method, &headers).await
}
