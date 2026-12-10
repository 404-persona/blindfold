//! `/v1/witness.json` (`--witness FILE`): the witness for installed test
//! clients, read anew on every request through the `aktuell` link.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use blindfold_proto::Header;
use blindfold_server::{app, AppState, CONTENT_SECURITY_POLICY, PERMISSIONS_POLICY};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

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
        request_len: 32,
        response_len: 16,
    }
}

static N: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bfwit{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// pird is never contacted on these routes; the socket need not exist.
fn state() -> AppState {
    AppState::new(header(), PathBuf::from("/nonexistent/pird.sock"))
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
    assert_eq!(
        hv(h, "content-security-policy"),
        Some(CONTENT_SECURITY_POLICY),
        "{what}"
    );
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
    for k in [
        "content-security-policy",
        "permissions-policy",
        "cache-control",
        "content-type",
    ] {
        assert!(h.get_all(k).iter().count() <= 1, "{what}: two {k}");
    }
}

const W1: &[u8] = br#"[{"kind":"snapshot","version":1,"sha256":"aa"}]"#;
const W2: &[u8] =
    br#"[{"kind":"snapshot","version":1,"sha256":"aa"},{"kind":"snapshot","version":2,"sha256":"bb"}]"#;

fn etag_of(b: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(b)))
}

#[tokio::test]
async fn witness_has_json_no_cache_and_security_headers() {
    let d = temp_dir("hdr");
    let w = d.join("witness.json");
    std::fs::write(&w, W1).unwrap();
    let st = state().with_witness_file(w);
    let a = app(st.clone());

    let (code, body, h) = call(&a, get("/v1/witness.json")).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, W1);
    assert_eq!(hv(&h, "content-type"), Some("application/json"));
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_eq!(hv(&h, "etag"), Some(etag_of(W1).as_str()));
    assert_security_headers(&h, "200");

    // HEAD gives the same headers and no body.
    let head = Request::head("/v1/witness.json")
        .body(Body::empty())
        .unwrap();
    let (code, body, h) = call(&a, head).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_security_headers(&h, "HEAD");

    // A matching ETag gives 304 with the same cache rule and headers.
    let req = Request::get("/v1/witness.json")
        .header("if-none-match", etag_of(W1))
        .body(Body::empty())
        .unwrap();
    let (code, body, h) = call(&a, req).await;
    assert_eq!(code, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());
    assert_eq!(hv(&h, "cache-control"), Some("no-cache"));
    assert_eq!(hv(&h, "etag"), Some(etag_of(W1).as_str()));
    assert_security_headers(&h, "304");

    // Counted per minute, nothing else.
    assert_eq!(st.counters.witness.load(Ordering::Relaxed), 3);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn changed_witness_is_seen_at_once() {
    let d = temp_dir("chg");
    let w = d.join("witness.json");
    std::fs::write(&w, W1).unwrap();
    let a = app(state().with_witness_file(w.clone()));
    assert_eq!(call(&a, get("/v1/witness.json")).await.1, W1);

    // Replaced the way the builder does it: a new file renamed over the old.
    std::fs::write(d.join("witness.json.tmp"), W2).unwrap();
    std::fs::rename(d.join("witness.json.tmp"), &w).unwrap();
    let (code, body, h) = call(&a, get("/v1/witness.json")).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, W2);
    assert_eq!(hv(&h, "etag"), Some(etag_of(W2).as_str()));

    // The old ETag no longer matches: the client gets the new witness.
    let req = Request::get("/v1/witness.json")
        .header("if-none-match", etag_of(W1))
        .body(Body::empty())
        .unwrap();
    let (code, body, _) = call(&a, req).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, W2);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn witness_follows_the_aktuell_link_without_restart() {
    // bygg/aktuell -> version-1, then the nightly build switches it to version-2.
    let bygg = temp_dir("bygg");
    std::fs::create_dir(bygg.join("version-1")).unwrap();
    std::fs::create_dir(bygg.join("version-2")).unwrap();
    std::fs::write(bygg.join("version-1/witness.json"), W1).unwrap();
    std::fs::write(bygg.join("version-2/witness.json"), W2).unwrap();
    std::os::unix::fs::symlink("version-1", bygg.join("aktuell")).unwrap();
    let a = app(state().with_witness_file(bygg.join("aktuell/witness.json")));
    assert_eq!(call(&a, get("/v1/witness.json")).await.1, W1);

    std::os::unix::fs::symlink("version-2", bygg.join("aktuell.ny")).unwrap();
    std::fs::rename(bygg.join("aktuell.ny"), bygg.join("aktuell")).unwrap();
    assert_eq!(call(&a, get("/v1/witness.json")).await.1, W2);
    let _ = std::fs::remove_dir_all(&bygg);
}

#[tokio::test]
async fn no_witness_flag_gives_404() {
    let d = temp_dir("none");
    // Even with layer 1 served and a witness lying next to it.
    std::fs::write(d.join("witness.json"), W1).unwrap();
    std::fs::write(d.join("manifest.json"), b"{}").unwrap();
    let a = app(state().with_snapshot_dir(d.clone()));
    let (code, body, h) = call(&a, get("/v1/witness.json")).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(body.is_empty());
    assert_security_headers(&h, "404");
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn missing_symlinked_or_directory_witness_is_404() {
    let d = temp_dir("bad");
    let outside = temp_dir("outside");
    std::fs::write(outside.join("secret"), b"SECRET").unwrap();

    // Missing file (the flag was given, the file is gone).
    let a = app(state().with_witness_file(d.join("witness.json")));
    assert_eq!(
        call(&a, get("/v1/witness.json")).await.0,
        StatusCode::NOT_FOUND
    );

    // The last component is a symbolic link: refused.
    std::os::unix::fs::symlink(outside.join("secret"), d.join("witness.json")).unwrap();
    let (code, body, _) = call(&a, get("/v1/witness.json")).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(!String::from_utf8_lossy(&body).contains("SECRET"));

    // A directory is not a file.
    std::fs::create_dir(d.join("katalog")).unwrap();
    let a = app(state().with_witness_file(d.join("katalog")));
    assert_eq!(
        call(&a, get("/v1/witness.json")).await.0,
        StatusCode::NOT_FOUND
    );

    // Only GET and HEAD.
    let a = app(state().with_witness_file(outside.join("secret")));
    let post = Request::post("/v1/witness.json")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&a, post).await.0, StatusCode::METHOD_NOT_ALLOWED);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&outside);
}
