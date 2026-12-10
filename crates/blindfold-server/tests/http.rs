use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use blindfold_proto::Header;
use blindfold_server::{app, AppState};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tower::ServiceExt;

const REQ_LEN: usize = 32;
const RESP_LEN: usize = 16;

fn header() -> Header {
    Header {
        format: 1,
        method: "hintless-v1".into(),
        region: "eu".into(),
        db_version: 7,
        built_at: "2026-11-27T10:00:00Z".into(),
        rows: 128,
        cols: 64,
        slot_bytes: 64,
        hash_key_hex: "00".repeat(16),
        public_params_b64: "AAAA".into(),
        db_sha256: "ab".repeat(32),
        request_len: REQ_LEN as u64,
        response_len: RESP_LEN as u64,
    }
}

static N: AtomicU64 = AtomicU64::new(0);

struct Fake {
    path: std::path::PathBuf,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Fake pird: replies with `status` and `payload` for every frame.
fn fake_pird(status: u32, payload: Vec<u8>) -> Fake {
    let path = std::env::temp_dir().join(format!(
        "bfs{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let f2 = frames.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            let f3 = f2.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                let mut l = [0u8; 4];
                if c.read_exact(&mut l).await.is_err() {
                    return;
                }
                let mut frame = vec![0u8; u32::from_le_bytes(l) as usize];
                c.read_exact(&mut frame).await.unwrap();
                f3.lock().unwrap().push(frame);
                c.write_all(&status.to_le_bytes()).await.unwrap();
                c.write_all(&(payload.len() as u32).to_le_bytes())
                    .await
                    .unwrap();
                c.write_all(&payload).await.unwrap();
            });
        }
    });
    Fake { path, frames }
}

/// Fake pird that reads the frame, records it and then waits for a permit on
/// `gate` before replying with status 0 and `payload`.
fn gated_pird(payload: Vec<u8>, gate: Arc<tokio::sync::Semaphore>) -> Fake {
    let path = std::env::temp_dir().join(format!(
        "bfs{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let f2 = frames.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            let f3 = f2.clone();
            let payload = payload.clone();
            let gate = gate.clone();
            tokio::spawn(async move {
                let mut l = [0u8; 4];
                if c.read_exact(&mut l).await.is_err() {
                    return;
                }
                let mut frame = vec![0u8; u32::from_le_bytes(l) as usize];
                c.read_exact(&mut frame).await.unwrap();
                f3.lock().unwrap().push(frame);
                gate.acquire().await.unwrap().forget();
                let _ = c.write_all(&0u32.to_le_bytes()).await;
                let _ = c.write_all(&(payload.len() as u32).to_le_bytes()).await;
                let _ = c.write_all(&payload).await;
            });
        }
    });
    Fake { path, frames }
}

fn state_for(f: &Fake) -> AppState {
    AppState::new(header(), f.path.clone())
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>, Option<String>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let ct = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string());
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body, ct)
}

fn post(body: Vec<u8>) -> Request<Body> {
    Request::post("/v1/pir").body(Body::from(body)).unwrap()
}
fn get(p: &str) -> Request<Body> {
    Request::get(p).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn pir_forwards_and_returns_bytes() {
    let reply = vec![0xabu8; RESP_LEN];
    let f = fake_pird(0, reply.clone());
    let a = app(state_for(&f));
    let frame = vec![7u8; REQ_LEN];
    let (st, body, ct) = call(&a, post(frame.clone())).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/octet-stream"));
    assert_eq!(body, reply);
    assert_eq!(f.frames.lock().unwrap().as_slice(), &[frame]);
}

#[tokio::test]
async fn wrong_length_is_400_without_forwarding() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    for len in [0, REQ_LEN - 1, REQ_LEN + 1] {
        let (st, _, _) = call(&a, post(vec![1u8; len])).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "len {len}");
    }
    assert!(f.frames.lock().unwrap().is_empty());
    // Rejected frames are not recorded either.
    let (_, body, _) = call(&a, get("/v1/seen")).await;
    assert_eq!(body, b"[]");
}

#[tokio::test]
async fn oversized_body_rejected_without_forwarding() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    let (st, _, _) = call(&a, post(vec![1u8; 4 * 1024 * 1024])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(f.frames.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pird_status_mapping() {
    for (status, want) in [
        (1, StatusCode::BAD_REQUEST),
        (2, StatusCode::BAD_REQUEST),
        (3, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let f = fake_pird(status, Vec::new());
        let a = app(state_for(&f));
        let (st, _, _) = call(&a, post(vec![1u8; REQ_LEN])).await;
        assert_eq!(st, want, "pird status {status}");
    }
}

#[tokio::test]
async fn wrong_response_length_is_502() {
    let f = fake_pird(0, vec![0; RESP_LEN + 1]);
    let a = app(state_for(&f));
    let (st, _, _) = call(&a, post(vec![1u8; REQ_LEN])).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn unreachable_pird_is_503() {
    let path = std::env::temp_dir().join("bfs-missing.sock");
    let a = app(AppState::new(header(), path));
    let (st, _, _) = call(&a, post(vec![1u8; REQ_LEN])).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn seen_lists_size_and_sha8_but_no_ip() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let clock = Arc::new(AtomicI64::new(1_795_000_037)); // not on a minute boundary
    let c2 = clock.clone();
    let a = app(AppState::with_clock(
        header(),
        f.path.clone(),
        Arc::new(move || c2.load(Ordering::Relaxed)),
    ));
    let frame = vec![9u8; REQ_LEN];
    let mut req = post(frame.clone());
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
    call(&a, req).await;
    let (st, body, ct) = call(&a, get("/v1/seen")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/json"));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    let e = &arr[0];
    assert_eq!(e["bytes"], REQ_LEN);
    let want_sha: String = {
        use sha2::{Digest, Sha256};
        hex::encode(&Sha256::digest(&frame)[..4])
    };
    assert_eq!(e["sha8"], want_sha);
    let minute = e["minute"].as_str().unwrap();
    assert!(minute.ends_with(":00Z"), "{minute}");
    assert_eq!(e.as_object().unwrap().len(), 3);
    let text = String::from_utf8(body).unwrap();
    assert!(!text.contains("203.0.113.9") && !text.contains("127.0.0.1"));
}

#[tokio::test]
async fn seen_drops_entries_older_than_15_minutes() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let clock = Arc::new(AtomicI64::new(1_795_000_000));
    let c2 = clock.clone();
    let a = app(AppState::with_clock(
        header(),
        f.path.clone(),
        Arc::new(move || c2.load(Ordering::Relaxed)),
    ));
    call(&a, post(vec![1u8; REQ_LEN])).await;
    clock.fetch_add(10 * 60, Ordering::Relaxed);
    call(&a, post(vec![2u8; REQ_LEN])).await;
    let count = |b: Vec<u8>| {
        serde_json::from_slice::<serde_json::Value>(&b)
            .unwrap()
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(count(call(&a, get("/v1/seen")).await.1), 2);
    clock.fetch_add(6 * 60, Ordering::Relaxed); // first is now 16 min old
    assert_eq!(count(call(&a, get("/v1/seen")).await.1), 1);
    clock.fetch_add(10 * 60, Ordering::Relaxed);
    assert_eq!(count(call(&a, get("/v1/seen")).await.1), 0);
}

#[tokio::test]
async fn seen_is_capped_at_500() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    for i in 0..510u32 {
        let mut frame = vec![0u8; REQ_LEN];
        frame[..4].copy_from_slice(&i.to_le_bytes());
        let (st, _, _) = call(&a, post(frame)).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (_, body, _) = call(&a, get("/v1/seen")).await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 500);
}

#[tokio::test]
async fn header_served() {
    let f = fake_pird(0, vec![]);
    let a = app(state_for(&f));
    let (st, body, ct) = call(&a, get("/v1/header")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/json"));
    let h: Header = serde_json::from_slice(&body).unwrap();
    assert_eq!(h, header());
}

#[tokio::test]
async fn index_is_swedish_page_linking_seen() {
    let f = fake_pird(0, vec![]);
    let a = app(state_for(&f));
    let (st, body, ct) = call(&a, get("/")).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.unwrap().starts_with("text/html"));
    let t = String::from_utf8(body).unwrap();
    assert!(t.contains("href=\"/v1/seen\"") && t.contains("Vad servern ser"));
    assert!(t.contains("ser servern aldrig") && t.contains("sparar inte"));
    assert!(t.contains("Det här visar listan"));
    assert!(!t.contains("tillsammans med frågorna"));
    assert!(t.contains("Servern sparar inte adresser, rubriker eller frågans innehåll."));
    assert!(t.contains("i högst 15 minuter"));
    assert!(t.contains("fientlig server"));
    assert!(t.contains("skydd mot delad vy") && t.contains("inte byggt ännu"));
    assert!(!t.contains("Cloudflare") && !t.contains("Caddy"));
    for bad in ['\u{2014}', '\u{2013}', '\u{2026}'] {
        assert!(!t.contains(bad));
    }
    assert!(!t
        .to_lowercase()
        .split(|c: char| !c.is_alphabetic())
        .any(|w| w == "hen"));
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
    type Writer = Buf;
    fn make_writer(&'a self) -> Buf {
        self.clone()
    }
}

#[tokio::test]
async fn logs_contain_no_frame_bytes_or_ip() {
    let buf = Buf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        // Same ceiling as main: axum::serve logs peer addresses at TRACE.
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _g = tracing::subscriber::set_default(sub);
    // Real listener so a real client address (127.0.0.1) exists.
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app(state_for(&f));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let frame: Vec<u8> = (0..REQ_LEN as u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(0x5c))
        .collect();
    // Minimal HTTP/1.1 client over a raw socket.
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/pir HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        frame.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&frame).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200"));
    let logged = String::from_utf8_lossy(&buf.0.lock().unwrap()).to_string();
    assert!(!logged.contains("127.0.0.1"), "{logged}");
    assert!(!logged.contains(&hex::encode(&frame)), "{logged}");
    assert!(
        !logged.contains(&addr.port().to_string()) || addr.port() < 1000,
        "{logged}"
    );
}

#[tokio::test]
async fn responses_are_no_store() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    // /v1/header too: a cached header would pair an old db_version with a new pird.
    for req in [post(vec![1u8; REQ_LEN]), get("/v1/seen"), get("/v1/header")] {
        let r = a.clone().oneshot(req).await.unwrap();
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_body_times_out_with_408() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    let stream = futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>();
    let body = Body::from_stream(stream);
    let (st, _, _) = call(&a, Request::post("/v1/pir").body(body).unwrap()).await;
    assert_eq!(st, StatusCode::REQUEST_TIMEOUT);
    assert!(f.frames.lock().unwrap().is_empty());
}

#[tokio::test]
async fn every_pir_response_is_no_store() {
    // 200
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    let (f1, f2, f3) = (
        fake_pird(1, Vec::new()),
        fake_pird(0, vec![0; RESP_LEN + 1]),
        fake_pird(3, Vec::new()),
    );
    // 400 wrong length, 400 from pird status 1, 502, 503 (pird status 3), 503 unreachable
    let cases: Vec<(Router, Request<Body>, StatusCode)> = vec![
        (a.clone(), post(vec![1u8; REQ_LEN]), StatusCode::OK),
        (
            a.clone(),
            post(vec![1u8; REQ_LEN - 1]),
            StatusCode::BAD_REQUEST,
        ),
        (
            app(state_for(&f1)),
            post(vec![1u8; REQ_LEN]),
            StatusCode::BAD_REQUEST,
        ),
        (
            app(state_for(&f2)),
            post(vec![1u8; REQ_LEN]),
            StatusCode::BAD_GATEWAY,
        ),
        (
            app(state_for(&f3)),
            post(vec![1u8; REQ_LEN]),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            app(AppState::new(
                header(),
                std::env::temp_dir().join("bfs-none.sock"),
            )),
            post(vec![1u8; REQ_LEN]),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ];
    for (router, req, want) in cases {
        let r = router.oneshot(req).await.unwrap();
        assert_eq!(r.status(), want);
        assert_eq!(
            r.headers().get("cache-control").unwrap(),
            "no-store",
            "{want}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_body_408_is_no_store() {
    let f = fake_pird(0, vec![0; RESP_LEN]);
    let a = app(state_for(&f));
    let body = Body::from_stream(futures_util::stream::pending::<
        Result<Vec<u8>, std::io::Error>,
    >());
    let r = a
        .oneshot(Request::post("/v1/pir").body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
}

async fn wait_for_frames(f: &Fake, n: usize) {
    for _ in 0..200 {
        if f.frames.lock().unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn ninth_concurrent_request_waits_for_a_permit() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let f = gated_pird(vec![0xcd; RESP_LEN], gate.clone());
    let a = app(state_for(&f));
    let mut tasks = Vec::new();
    for i in 0..9u8 {
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            let (st, _, _) = call(&a, post(vec![i; REQ_LEN])).await;
            st
        }));
    }
    wait_for_frames(&f, 8).await;
    // Give a 9th forward every chance to happen.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        f.frames.lock().unwrap().len(),
        8,
        "9th must not be forwarded"
    );
    gate.add_permits(9);
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::OK);
    }
    assert_eq!(f.frames.lock().unwrap().len(), 9);
}

#[tokio::test]
async fn request_waiting_too_long_for_a_permit_is_503_no_store() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let f = gated_pird(vec![0; RESP_LEN], gate.clone());
    let a = app(state_for(&f).with_pir_queue_wait(std::time::Duration::from_millis(200)));
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            call(&a, post(vec![i; REQ_LEN])).await.0
        }));
    }
    wait_for_frames(&f, 8).await;
    let r = a.clone().oneshot(post(vec![99u8; REQ_LEN])).await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(f.frames.lock().unwrap().len(), 8);
    gate.add_permits(8);
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::OK);
    }
}

// ---- static snapshot files and verbatim header ----

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bfsd{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn call_full(app: &Router, p: &str) -> (StatusCode, Vec<u8>, axum::http::HeaderMap) {
    let resp = app.clone().oneshot(get(p)).await.unwrap();
    let st = resp.status();
    let h = resp.headers().clone();
    let b = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (st, b, h)
}

fn hv<'a>(h: &'a axum::http::HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).map(|v| v.to_str().unwrap())
}

fn snap_dir() -> std::path::PathBuf {
    let d = temp_dir("snap");
    std::fs::write(d.join("manifest.json"), b"{\"format\":1}").unwrap();
    std::fs::write(d.join("manifest.sig"), [7u8; 64]).unwrap();
    std::fs::write(d.join("snapshot-12.bfs"), vec![1u8; 100_000]).unwrap();
    std::fs::write(d.join("delta-11-12.bfd"), b"delta-bytes").unwrap();
    std::fs::write(d.join("witness.json"), b"[]").unwrap();
    std::fs::write(d.join("snapshot-12.bfs.lock"), b"").unwrap();
    std::fs::write(d.join(".lock"), b"").unwrap();
    d
}

#[tokio::test]
async fn serves_manifest_and_files_with_cache_headers() {
    let f = fake_pird(0, vec![]);
    let d = snap_dir();
    let a = app(state_for(&f).with_snapshot_dir(d.clone()));

    let (st, body, h) = call_full(&a, "/v1/manifest.json").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"{\"format\":1}");
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_eq!(hv(&h, "content-type"), Some("application/json"));

    let (st, body, h) = call_full(&a, "/v1/manifest.sig").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, vec![7u8; 64]);
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_eq!(hv(&h, "content-type"), Some("application/octet-stream"));

    let imm = "public, max-age=31536000, immutable";
    let (st, body, h) = call_full(&a, "/v1/files/snapshot-12.bfs").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, vec![1u8; 100_000]);
    assert_eq!(hv(&h, "cache-control"), Some(imm));
    assert_eq!(hv(&h, "content-type"), Some("application/octet-stream"));
    assert_eq!(hv(&h, "content-length"), Some("100000"));

    let (st, body, h) = call_full(&a, "/v1/files/delta-11-12.bfd").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"delta-bytes");
    assert_eq!(hv(&h, "cache-control"), Some(imm));
    assert_eq!(hv(&h, "content-type"), Some("application/octet-stream"));

    let (st, _, _) = call_full(&a, "/v1/files/snapshot-99.bfs").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn rejects_traversal_and_unknown_names() {
    let f = fake_pird(0, vec![]);
    let d = snap_dir();
    let a = app(state_for(&f).with_snapshot_dir(d.clone()));
    for p in [
        "/v1/files/..%2Fmanifest.json",
        "/v1/files/%2e%2e%2fmanifest.json",
        "/v1/files/..",
        "/v1/files/snapshot-12.bfs.lock",
        "/v1/files/witness.json",
        "/v1/files/manifest.json",
        "/v1/files/.lock",
        "/v1/files/snapshot-.bfs",
        "/v1/files/snapshot-1a.bfs",
        "/v1/files/snapshot-12.bfs%00",
        "/v1/files/snapshot-12.bfd",
        "/v1/files/delta-11.bfd",
        "/v1/files/delta-11-12.bfs",
        "/v1/files/%2Fetc%2Fpasswd",
        "/v1/files/",
        "/v1/files/snapshot-12.bfs/x",
        "/v1/witness.json",
        "/v1/files/SNAPSHOT-12.bfs",
        "/v1/files/snapshot-\u{0663}.bfs",
    ] {
        let (st, body, _) = call_full(&a, p).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert!(!String::from_utf8_lossy(&body).contains("format"), "{p}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn symlink_leaving_snapshot_dir_is_refused() {
    let f = fake_pird(0, vec![]);
    let d = snap_dir();
    let outside = temp_dir("outside");
    std::fs::write(outside.join("secret"), b"SECRET").unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), d.join("snapshot-5.bfs")).unwrap();
    std::fs::remove_file(d.join("manifest.sig")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), d.join("manifest.sig")).unwrap();
    // A symlink that stays inside the directory is also refused (no
    // symlinks at all keeps the rule simple).
    std::os::unix::fs::symlink(d.join("snapshot-12.bfs"), d.join("snapshot-6.bfs")).unwrap();
    let a = app(state_for(&f).with_snapshot_dir(d.clone()));
    for p in [
        "/v1/files/snapshot-5.bfs",
        "/v1/manifest.sig",
        "/v1/files/snapshot-6.bfs",
    ] {
        let (st, body, _) = call_full(&a, p).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert!(!String::from_utf8_lossy(&body).contains("SECRET"));
    }
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn directory_named_like_a_file_is_not_served() {
    let f = fake_pird(0, vec![]);
    let d = snap_dir();
    std::fs::create_dir(d.join("snapshot-8.bfs")).unwrap();
    let a = app(state_for(&f).with_snapshot_dir(d.clone()));
    let (st, _, _) = call_full(&a, "/v1/files/snapshot-8.bfs").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn no_snapshot_dir_gives_404() {
    let f = fake_pird(0, vec![]);
    let a = app(state_for(&f));
    for p in [
        "/v1/manifest.json",
        "/v1/manifest.sig",
        "/v1/files/snapshot-12.bfs",
        "/v1/files/delta-11-12.bfd",
    ] {
        let (st, _, _) = call_full(&a, p).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
    }
}

#[tokio::test]
async fn missing_manifest_is_404_and_manifest_replacement_is_seen() {
    let f = fake_pird(0, vec![]);
    let d = temp_dir("repl");
    let a = app(state_for(&f).with_snapshot_dir(d.clone()));
    let (st, _, _) = call_full(&a, "/v1/manifest.json").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    std::fs::write(d.join("manifest.json"), b"one").unwrap();
    assert_eq!(call_full(&a, "/v1/manifest.json").await.1, b"one");
    std::fs::write(d.join("manifest.json.tmp"), b"two").unwrap();
    std::fs::rename(d.join("manifest.json.tmp"), d.join("manifest.json")).unwrap();
    assert_eq!(call_full(&a, "/v1/manifest.json").await.1, b"two");
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn header_bytes_are_verbatim() {
    use sha2::{Digest, Sha256};
    let f = fake_pird(0, vec![]);
    // Deliberately not what serde would emit: pretty, odd key order, trailing newline.
    let h = header();
    let mut v = serde_json::to_value(&h).unwrap();
    let obj = v.as_object_mut().unwrap();
    let region = obj.remove("region").unwrap();
    obj.insert("region".into(), region);
    let raw = format!("{}\n\n", serde_json::to_string_pretty(&v).unwrap()).into_bytes();
    let a = app(state_for(&f).with_header_bytes(raw.clone()));
    let (st, body, hd) = call_full(&a, "/v1/header").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, raw);
    assert_eq!(Sha256::digest(&body)[..], Sha256::digest(&raw)[..]);
    assert_eq!(hv(&hd, "content-type"), Some("application/json"));
}

#[tokio::test]
async fn file_serving_logs_nothing_per_request() {
    let buf = Buf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _g = tracing::subscriber::set_default(sub);
    let f = fake_pird(0, vec![]);
    let d = snap_dir();
    let st = state_for(&f).with_snapshot_dir(d.clone());
    let a = app(st.clone());
    call_full(&a, "/v1/files/snapshot-12.bfs").await;
    call_full(&a, "/v1/manifest.json").await;
    call_full(&a, "/v1/files/snapshot-12.bfs").await;
    call_full(&a, "/v1/files/nope").await;
    assert!(buf.0.lock().unwrap().is_empty());
    // Per-minute counters per file type only.
    assert_eq!(st.counters.manifest.load(Ordering::Relaxed), 1);
    assert_eq!(st.counters.snapshot.load(Ordering::Relaxed), 2);
    assert_eq!(st.counters.delta.load(Ordering::Relaxed), 0);
    let _ = std::fs::remove_dir_all(&d);
}
