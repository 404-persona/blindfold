//! The web pages served by blindfold-server itself (`--web DIR`), the
//! security headers on every answer, and the rule that the server's own
//! output never carries a client address.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use blindfold_proto::Header;
use blindfold_server::{app, AppState, PERMISSIONS_POLICY};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tower::ServiceExt;

const REQ_LEN: usize = 32;
const RESP_LEN: usize = 16;

/// Exactly the CSP of the plan (global constraints, line 7) plus the worker.
const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; img-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; worker-src 'self'";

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

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bfweb{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Fake {
    path: PathBuf,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Fake pird in this process: status 0 and RESP_LEN bytes for every frame.
fn fake_pird() -> Fake {
    let path = std::env::temp_dir().join(format!(
        "bfw{}-{}.sock",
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
            tokio::spawn(async move {
                let mut l = [0u8; 4];
                if c.read_exact(&mut l).await.is_err() {
                    return;
                }
                let mut frame = vec![0u8; u32::from_le_bytes(l) as usize];
                c.read_exact(&mut frame).await.unwrap();
                f3.lock().unwrap().push(frame);
                c.write_all(&0u32.to_le_bytes()).await.unwrap();
                c.write_all(&(RESP_LEN as u32).to_le_bytes()).await.unwrap();
                c.write_all(&[0x5a; RESP_LEN]).await.unwrap();
            });
        }
    });
    Fake { path, frames }
}

/// A small copy of the page's files, with a subdirectory like `dist/`.
fn web_dir() -> PathBuf {
    let d = temp_dir("web");
    std::fs::write(d.join("index.html"), b"<!doctype html><p>startsidan").unwrap();
    std::fs::write(d.join("om.html"), b"<!doctype html><p>om").unwrap();
    std::fs::write(d.join("app.js"), b"// app").unwrap();
    std::fs::write(d.join("style.css"), b"p{}").unwrap();
    std::fs::write(d.join("ikon.png"), b"\x89PNG").unwrap();
    std::fs::write(d.join("bild.svg"), b"<svg/>").unwrap();
    std::fs::create_dir(d.join("dist")).unwrap();
    std::fs::write(d.join("dist/blindfold.mjs"), b"export {}").unwrap();
    std::fs::write(d.join("dist/blindfold.wasm"), b"\0asm\x01\0\0\0").unwrap();
    std::fs::write(d.join("dist/blindfold.0123abcd.wasm"), b"\0asm\x01\0\0\0").unwrap();
    std::fs::write(d.join("app.deadbeef00.js"), b"// hashed").unwrap();
    d
}

async fn call(a: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>, HeaderMap) {
    let resp = a.clone().oneshot(req).await.unwrap();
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

fn get(p: &str) -> Request<Body> {
    Request::get(p).body(Body::empty()).unwrap()
}

fn hv<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).map(|v| v.to_str().unwrap())
}

fn assert_security_headers(h: &HeaderMap, what: &str) {
    assert_eq!(hv(h, "content-security-policy"), Some(CSP), "{what}");
    assert_eq!(
        hv(h, "cross-origin-opener-policy"),
        Some("same-origin"),
        "{what}"
    );
    assert_eq!(
        hv(h, "cross-origin-embedder-policy"),
        Some("require-corp"),
        "{what}"
    );
    assert_eq!(
        hv(h, "cross-origin-resource-policy"),
        Some("same-origin"),
        "{what}"
    );
    assert_eq!(hv(h, "referrer-policy"), Some("no-referrer"), "{what}");
    assert_eq!(hv(h, "x-content-type-options"), Some("nosniff"), "{what}");
    assert_eq!(
        hv(h, "permissions-policy"),
        Some(PERMISSIONS_POLICY),
        "{what}"
    );
    // One value of each, never two copies that a browser would merge.
    for k in [
        "content-security-policy",
        "permissions-policy",
        "cache-control",
    ] {
        assert!(h.get_all(k).iter().count() <= 1, "{what}: two {k}");
    }
}

#[tokio::test]
async fn serves_web_with_security_headers() {
    let f = fake_pird();
    let d = web_dir();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));

    let (st, body, h) = call(&a, get("/")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"<!doctype html><p>startsidan");
    assert_eq!(hv(&h, "content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_security_headers(&h, "/");

    // Every kind of answer carries the same headers: pages, the API, errors.
    let pir_ok = Request::post("/v1/pir")
        .body(Body::from(vec![1u8; REQ_LEN]))
        .unwrap();
    let pir_bad = Request::post("/v1/pir")
        .body(Body::from(vec![1u8; 3]))
        .unwrap();
    let head = Request::head("/om.html").body(Body::empty()).unwrap();
    for (req, want) in [
        (get("/index.html"), StatusCode::OK),
        (get("/om.html"), StatusCode::OK),
        (head, StatusCode::OK),
        (get("/app.js"), StatusCode::OK),
        (get("/dist/blindfold.wasm"), StatusCode::OK),
        (get("/v1/header"), StatusCode::OK),
        (get("/v1/seen"), StatusCode::OK),
        (pir_ok, StatusCode::OK),
        (pir_bad, StatusCode::BAD_REQUEST),
        (get("/v1/pir"), StatusCode::METHOD_NOT_ALLOWED),
        (get("/finns-inte.html"), StatusCode::NOT_FOUND),
        (get("/v1/manifest.json"), StatusCode::NOT_FOUND),
        (get("/../etc/passwd"), StatusCode::NOT_FOUND),
    ] {
        let what = format!("{} {}", req.method(), req.uri());
        let (st, _, h) = call(&a, req).await;
        assert_eq!(st, want, "{what}");
        assert_security_headers(&h, &what);
    }

    // The Permissions-Policy turns everything off: every entry is `x=()`,
    // except `clipboard-write=(self)` for the copy buttons on the install
    // page; the usual ones are there and the retired FLoC name is not.
    let entries: Vec<&str> = PERMISSIONS_POLICY.split(", ").collect();
    for e in &entries {
        let (name, allow) = e.split_once('=').expect("name=()");
        let want = if name == "clipboard-write" { "(self)" } else { "()" };
        assert_eq!(allow, want, "{e}");
        assert!(
            name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
            "{e}"
        );
    }
    for must in [
        "accelerometer",
        "autoplay",
        "camera",
        "clipboard-read",
        "clipboard-write",
        "display-capture",
        "fullscreen",
        "geolocation",
        "gyroscope",
        "hid",
        "magnetometer",
        "microphone",
        "midi",
        "payment",
        "publickey-credentials-get",
        "serial",
        "usb",
        "xr-spatial-tracking",
    ] {
        assert!(
            entries.iter().any(|e| e.split('=').next() == Some(must)),
            "{must} missing"
        );
    }
    assert!(!PERMISSIONS_POLICY.contains("interest-cohort"));
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn wasm_has_correct_content_type() {
    let f = fake_pird();
    let d = web_dir();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));
    for (p, ct) in [
        ("/dist/blindfold.wasm", "application/wasm"),
        ("/dist/blindfold.mjs", "text/javascript; charset=utf-8"),
        ("/app.js", "text/javascript; charset=utf-8"),
        ("/style.css", "text/css; charset=utf-8"),
        ("/ikon.png", "image/png"),
        ("/bild.svg", "image/svg+xml"),
        ("/om.html", "text/html; charset=utf-8"),
    ] {
        let (st, body, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::OK, "{p}");
        assert_eq!(hv(&h, "content-type"), Some(ct), "{p}");
        assert_eq!(body, std::fs::read(d.join(&p[1..])).unwrap(), "{p}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The page's English copy in `en/` and its pictures in `bilder/`: files in
/// subdirectories are served with their type and every security header, but
/// a directory itself (with or without a slash) is never a page.
#[tokio::test]
async fn serves_subdirectories_en_and_bilder() {
    let f = fake_pird();
    let d = web_dir();
    std::fs::create_dir(d.join("en")).unwrap();
    std::fs::write(d.join("en/index.html"), b"<!doctype html><p>start page").unwrap();
    std::fs::write(d.join("en/om.html"), b"<!doctype html><p>about").unwrap();
    std::fs::create_dir(d.join("bilder")).unwrap();
    std::fs::write(
        d.join("bilder/uppslag-sv.svg"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    )
    .unwrap();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));
    for (p, ct) in [
        ("/en/index.html", "text/html; charset=utf-8"),
        ("/en/om.html", "text/html; charset=utf-8"),
        ("/bilder/uppslag-sv.svg", "image/svg+xml"),
    ] {
        let (st, body, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::OK, "{p}");
        assert_eq!(hv(&h, "content-type"), Some(ct), "{p}");
        assert_eq!(hv(&h, "cache-control"), Some("no-cache"), "{p}");
        assert_security_headers(&h, p);
        assert_eq!(body, std::fs::read(d.join(&p[1..])).unwrap(), "{p}");
    }
    for p in ["/en", "/en/", "/bilder", "/bilder/"] {
        let (st, _, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert_security_headers(&h, p);
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn cache_rules_and_conditional_get() {
    let f = fake_pird();
    let d = web_dir();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));
    let imm = "public, max-age=31536000, immutable";
    // A name with a checksum (8 or more hex characters) never changes.
    for p in ["/dist/blindfold.0123abcd.wasm", "/app.deadbeef00.js"] {
        let (st, _, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::OK, "{p}");
        assert_eq!(hv(&h, "cache-control"), Some(imm), "{p}");
    }
    // Everything else is checked again on every use, with a validator.
    for p in [
        "/",
        "/index.html",
        "/app.js",
        "/dist/blindfold.mjs",
        "/dist/blindfold.wasm",
    ] {
        let (st, body, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::OK, "{p}");
        assert!(!body.is_empty(), "{p}");
        assert_eq!(hv(&h, "cache-control"), Some("no-cache"), "{p}");
        let etag = hv(&h, "etag").expect("etag").to_string();
        let lm = hv(&h, "last-modified").expect("last-modified").to_string();

        let req = Request::get(p)
            .header("if-none-match", &etag)
            .body(Body::empty())
            .unwrap();
        let (st, body, h2) = call(&a, req).await;
        assert_eq!(st, StatusCode::NOT_MODIFIED, "{p} If-None-Match");
        assert!(body.is_empty(), "{p}");
        assert_eq!(hv(&h2, "etag"), Some(etag.as_str()), "{p}");
        assert_eq!(hv(&h2, "cache-control"), Some("no-cache"), "{p}");
        assert_security_headers(&h2, &format!("304 {p}"));

        let req = Request::get(p)
            .header("if-modified-since", &lm)
            .body(Body::empty())
            .unwrap();
        let (st, _, _) = call(&a, req).await;
        assert_eq!(st, StatusCode::NOT_MODIFIED, "{p} If-Modified-Since");

        // Another validator gives the file again.
        let req = Request::get(p)
            .header("if-none-match", "\"x\"")
            .body(Body::empty())
            .unwrap();
        let (st, body, _) = call(&a, req).await;
        assert_eq!(st, StatusCode::OK, "{p} other etag");
        assert!(!body.is_empty());
    }
    // A changed file gets a new validator.
    let (_, _, h) = call(&a, get("/app.js")).await;
    let before = hv(&h, "etag").unwrap().to_string();
    std::fs::write(d.join("app.js"), b"// app, a longer version").unwrap();
    let (_, body, h) = call(&a, get("/app.js")).await;
    assert_eq!(body, b"// app, a longer version");
    assert_ne!(hv(&h, "etag").unwrap(), before);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn no_directory_listing_and_no_path_traversal() {
    let f = fake_pird();
    let d = web_dir();
    let outside = temp_dir("outside");
    std::fs::write(outside.join("secret.html"), b"SECRET").unwrap();
    std::fs::write(d.join(".dold.html"), b"SECRET").unwrap();
    std::fs::create_dir(d.join("katalog.html")).unwrap();
    // Symbolic links out of the directory, to a file and to a directory.
    std::os::unix::fs::symlink(outside.join("secret.html"), d.join("ut.html")).unwrap();
    std::os::unix::fs::symlink(&outside, d.join("utdir")).unwrap();
    // A link that stays inside is fine: the canonical path is inside.
    std::os::unix::fs::symlink(d.join("om.html"), d.join("inne.html")).unwrap();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));

    let outside_name = outside.file_name().unwrap().to_str().unwrap().to_string();
    let traversal = [
        "/../".to_string(),
        "/..".to_string(),
        format!("/../{outside_name}/secret.html"),
        format!("/dist/../../{outside_name}/secret.html"),
        format!("/%2e%2e/{outside_name}/secret.html"),
        format!("/%2E%2E/{outside_name}/secret.html"),
        format!("/dist/%2e%2e/%2e%2e/{outside_name}/secret.html"),
        format!("/..%2f{outside_name}%2fsecret.html"),
        format!("/%2e%2e%2f{outside_name}%2fsecret.html"),
        "/dist/../index.html".to_string(),
        "/./index.html".to_string(),
        "/%2e/index.html".to_string(),
        "//index.html".to_string(),
        "/dist//blindfold.mjs".to_string(),
        "/index.html%00".to_string(),
        "/index.html%00.png".to_string(),
        "/%5c..%5cindex.html".to_string(),
        "/index.html/".to_string(),
        "/%zz.html".to_string(),
        "/ut.html".to_string(),
        "/utdir/secret.html".to_string(),
        "/.dold.html".to_string(),
        "/%2edold.html".to_string(),
    ];
    for p in &traversal {
        let (st, body, _) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert!(!String::from_utf8_lossy(&body).contains("SECRET"), "{p}");
    }
    // No directory listings, in any spelling.
    for p in [
        "/dist",
        "/dist/",
        "/katalog.html",
        "/katalog.html/",
        "/utdir",
        "/utdir/",
    ] {
        let (st, body, _) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert!(!String::from_utf8_lossy(&body).contains("blindfold"), "{p}");
    }
    // Only known file types; nothing that is not a page file.
    std::fs::write(d.join("anteckning.txt"), b"x").unwrap();
    std::fs::write(d.join("README"), b"x").unwrap();
    for p in ["/anteckning.txt", "/README"] {
        let (st, _, _) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
    }
    // POST to a page file is not served either.
    let req = Request::post("/index.html").body(Body::empty()).unwrap();
    let (st, body, _) = call(&a, req).await;
    assert_ne!(st, StatusCode::OK);
    assert!(body.is_empty());

    let (st, body, _) = call(&a, get("/inne.html")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"<!doctype html><p>om");
    let (st, _, _) = call(&a, get("/dist/blindfold.mjs")).await;
    assert_eq!(st, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn without_web_dir_static_paths_are_404() {
    let f = fake_pird();
    let a = app(AppState::new(header(), f.path.clone()));
    for p in ["/index.html", "/app.js", "/dist/blindfold.wasm", "/om.html"] {
        let (st, _, h) = call(&a, get(p)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p}");
        assert_security_headers(&h, p);
    }
    // `/` stays the built-in page about what the server sees.
    let (st, body, h) = call(&a, get("/")).await;
    assert_eq!(st, StatusCode::OK);
    let t = String::from_utf8_lossy(&body);
    assert!(t.contains("/v1/seen"));
    assert_security_headers(&h, "/ without --web");
    // It works under the same CSP: nothing inline that the CSP would block.
    for inline in ["<style", "style=", "<script", "onclick", "onload"] {
        assert!(!t.contains(inline), "inline {inline} in the built-in page");
    }
}

#[tokio::test]
async fn wrong_size_pir_frame_is_refused_before_pird() {
    let f = fake_pird();
    let d = web_dir();
    let a = app(AppState::new(header(), f.path.clone()).with_web_dir(d.clone()));
    for len in [0, 1, REQ_LEN - 1, REQ_LEN + 1, 2 * REQ_LEN, 1 << 20] {
        let req = Request::post("/v1/pir")
            .body(Body::from(vec![9u8; len]))
            .unwrap();
        let (st, _, h) = call(&a, req).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "len {len}");
        assert_eq!(hv(&h, "cache-control"), Some("no-store"), "len {len}");
        assert_security_headers(&h, &format!("pir len {len}"));
    }
    assert!(f.frames.lock().unwrap().is_empty(), "nothing reached pird");
    let (_, body, _) = call(&a, get("/v1/seen")).await;
    assert_eq!(body, b"[]", "refused frames are not on the list");

    for b in [1u8, 2] {
        let req = Request::post("/v1/pir")
            .body(Body::from(vec![b; REQ_LEN]))
            .unwrap();
        let (st, _, _) = call(&a, req).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(f.frames.lock().unwrap().len(), 2);
    let (_, body, _) = call(&a, get("/v1/seen")).await;
    let seen: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(seen.len(), 2);
    for e in &seen {
        assert_eq!(
            e["bytes"], REQ_LEN as u64,
            "the size on the list is always the fixed one"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the real binary: no client address in its output ----

/// One request over a fresh connection to `server` from the loopback
/// address of the same family. Returns the status line and the client's
/// local address.
/// Visitor addresses as a proxy in front of the server would forward them
/// (documentation ranges, RFC 5737 and RFC 3849).
const FORWARDED_V4: &str = "203.0.113.77";
const FORWARDED_V6: &str = "2001:db8::77";

fn raw_request(server: SocketAddr, method: &str, path: &str, body: &[u8]) -> (String, SocketAddr) {
    let mut s = TcpStream::connect_timeout(&server, Duration::from_secs(5)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let local = s.local_addr().unwrap();
    assert_eq!(
        local.ip(),
        server.ip(),
        "the client is on the loopback address"
    );
    // Behind Caddy the TCP peer is Caddy, and the visitor's address only
    // arrives in these headers: they must never reach the output either.
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {server}\r\nX-Forwarded-For: {FORWARDED_V4}\r\nCF-Connecting-IP: {FORWARDED_V6}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    (text.lines().next().unwrap_or("").to_string(), local)
}

fn free_port(ip: &str) -> u16 {
    TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Server {
    child: Child,
    out: Arc<Mutex<Vec<u8>>>,
    readers: Vec<std::thread::JoinHandle<()>>,
}

fn spawn_server(listen: SocketAddr, sock: &Path, hdr: &Path, web: &Path) -> Server {
    let mut child = Command::new(env!("CARGO_BIN_EXE_blindfold-server"))
        .arg("--listen")
        .arg(listen.to_string())
        .arg("--pird-socket")
        .arg(sock)
        .arg("--header")
        .arg(hdr)
        .arg("--web")
        .arg(web)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start blindfold-server");
    let out = Arc::new(Mutex::new(Vec::new()));
    let mut readers = Vec::new();
    let pipes: Vec<Box<dyn Read + Send>> = vec![
        Box::new(child.stdout.take().unwrap()),
        Box::new(child.stderr.take().unwrap()),
    ];
    for mut p in pipes {
        let o = out.clone();
        readers.push(std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = p.read(&mut buf) {
                if n == 0 {
                    break;
                }
                o.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        }));
    }
    // Owned by `srv` from here on, so a panic below still stops it.
    let mut srv = Server {
        child,
        out,
        readers,
    };
    let end = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect_timeout(&listen, Duration::from_millis(200)).is_err() {
        if let Some(st) = srv.child.try_wait().unwrap() {
            panic!(
                "blindfold-server exited: {st}: {}",
                String::from_utf8_lossy(&srv.out.lock().unwrap())
            );
        }
        assert!(Instant::now() < end, "blindfold-server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    srv
}

impl Server {
    /// Stops the process by its PID and returns stdout and stderr.
    fn stop(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for r in self.readers.drain(..) {
            r.join().unwrap();
        }
        let out = String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned();
        out
    }
}

impl Drop for Server {
    /// A failing test leaves no process behind either.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The client's address may not appear in `out` in any place but the
/// server's own listening address (`listen`, as the server prints it).
fn assert_no_client_ip(out: &str, ip: &str, listen: &str) {
    let rest = out.replace(listen, "<listen>");
    assert!(
        !rest.contains(ip),
        "client address {ip} in server output: {out}"
    );
}

/// No client port as a number of its own (digits on neither side).
fn assert_no_port(out: &str, port: u16) {
    let needle = port.to_string();
    let b = out.as_bytes();
    let mut from = 0;
    while let Some(i) = out[from..].find(&needle).map(|i| i + from) {
        let before = i
            .checked_sub(1)
            .map(|j| b[j].is_ascii_digit())
            .unwrap_or(false);
        let after = b.get(i + needle.len()).is_some_and(|c| c.is_ascii_digit());
        assert!(
            before || after,
            "client port {port} in server output: {out}"
        );
        from = i + needle.len();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_output_has_no_client_address_after_100_requests() {
    let f = fake_pird();
    let d = web_dir();
    let hdr = d
        .join("..")
        .join(format!("bfweb-header-{}.json", std::process::id()));
    std::fs::write(&hdr, serde_json::to_vec(&header()).unwrap()).unwrap();

    let mut families = vec!["127.0.0.1"];
    if TcpListener::bind("[::1]:0").is_ok() {
        families.push("::1");
    } else {
        eprintln!("note: ::1 is not available here, testing 127.0.0.1 only");
    }
    for ip in families {
        let port = free_port(ip);
        let listen: SocketAddr = match ip {
            "::1" => format!("[::1]:{port}").parse().unwrap(),
            _ => format!("{ip}:{port}").parse().unwrap(),
        };
        let srv = {
            let (l, s, h, w) = (listen, f.path.clone(), hdr.clone(), d.clone());
            tokio::task::spawn_blocking(move || spawn_server(l, &s, &h, &w))
                .await
                .unwrap()
        };
        let frames_before = f.frames.lock().unwrap().len();
        let mut ports = Vec::new();
        let mut statuses = Vec::new();
        for i in 0..100 {
            let (method, path, body): (&str, &str, Vec<u8>) = match i % 10 {
                0 => ("GET", "/", vec![]),
                1 => ("GET", "/app.js", vec![]),
                2 => ("GET", "/dist/blindfold.wasm", vec![]),
                3 => ("GET", "/v1/header", vec![]),
                4 => ("POST", "/v1/pir", vec![i as u8; REQ_LEN]),
                5 => ("POST", "/v1/pir", vec![i as u8; REQ_LEN + 1]),
                6 => ("POST", "/v1/pir", vec![i as u8; 1]),
                7 => ("GET", "/v1/seen", vec![]),
                8 => ("GET", "/finns-inte.html", vec![]),
                _ => ("GET", "/../etc/passwd", vec![]),
            };
            let (status, local) =
                tokio::task::spawn_blocking(move || raw_request(listen, method, path, &body))
                    .await
                    .unwrap();
            statuses.push((i % 10, status));
            ports.push(local.port());
        }
        let out = tokio::task::spawn_blocking(move || srv.stop())
            .await
            .unwrap();

        // The requests did reach the server and pird.
        for (kind, status) in &statuses {
            let want = match kind {
                0..=4 | 7 => "200",
                5 | 6 => "400",
                _ => "404",
            };
            assert!(status.contains(want), "kind {kind}: {status}");
        }
        assert_eq!(
            f.frames.lock().unwrap().len() - frames_before,
            10,
            "ten frames forwarded"
        );
        // The output was captured (the startup line) ...
        assert!(out.contains("listening"), "no output captured: {out}");
        // ... and holds no client address and no client port.
        assert_no_client_ip(&out, ip, &listen.to_string());
        // ... nor the forwarded visitor addresses, in any spelling.
        for fwd in [FORWARDED_V4, FORWARDED_V6, "2001:0db8", "203.0.113"] {
            assert!(
                !out.to_ascii_lowercase().contains(fwd),
                "forwarded address {fwd} in server output: {out}"
            );
        }
        for p in &ports {
            assert_no_port(&out, *p);
        }
        eprintln!(
            "{ip}: 100 requests, {} bytes of server output, no client address",
            out.len()
        );
    }
    let _ = std::fs::remove_file(&hdr);
    let _ = std::fs::remove_dir_all(&d);
}
