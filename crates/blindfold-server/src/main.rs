use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use blindfold_proto::Header;
use blindfold_server::{app, AppState};

fn usage() -> ! {
    eprintln!("usage: blindfold-server --listen ADDR --pird-socket PATH --header FILE [--snapshot-dir DIR] [--witness FILE] [--web DIR]");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    // INFO ceiling is load-bearing: axum::serve logs peer addresses at TRACE.
    // No env filter, so RUST_LOG cannot raise it.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .init();
    let mut listen: Option<SocketAddr> = None;
    let mut sock: Option<PathBuf> = None;
    let mut hdr: Option<PathBuf> = None;
    let mut snap: Option<PathBuf> = None;
    let mut witness: Option<PathBuf> = None;
    let mut web: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--listen" => listen = Some(v.parse().unwrap_or_else(|_| usage())),
            "--pird-socket" => sock = Some(v.into()),
            "--header" => hdr = Some(v.into()),
            "--snapshot-dir" => snap = Some(v.into()),
            "--witness" => witness = Some(v.into()),
            "--web" => web = Some(v.into()),
            _ => usage(),
        }
    }
    let (Some(listen), Some(sock), Some(hdr)) = (listen, sock, hdr) else {
        usage()
    };
    // Keep the raw bytes: /v1/header serves exactly these, never a re-encoding.
    let raw = std::fs::read(&hdr).unwrap_or_else(|e| {
        eprintln!("cannot read header: {e}");
        std::process::exit(1)
    });
    let header: Header = serde_json::from_slice(&raw).unwrap_or_else(|e| {
        eprintln!("invalid header: {e}");
        std::process::exit(1)
    });
    tracing::info!(db_version = header.db_version, "header loaded");
    let mut state = AppState::new(header, sock).with_header_bytes(raw);
    if let Some(dir) = snap {
        if !dir.is_dir() {
            eprintln!("--snapshot-dir is not a directory");
            std::process::exit(1)
        }
        state = state.with_snapshot_dir(dir);
    }
    if let Some(file) = witness {
        // Checked once here; every request opens the path again, so the
        // file the link points at after the nightly build is the one served.
        if !file.is_file() {
            eprintln!("--witness is not a file");
            std::process::exit(1)
        }
        state = state.with_witness_file(file);
    }
    if let Some(dir) = web {
        if !dir.is_dir() {
            eprintln!("--web is not a directory");
            std::process::exit(1)
        }
        state = state.with_web_dir(dir);
    }
    let counters = state.counters.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        t.tick().await;
        loop {
            t.tick().await;
            tracing::info!(
                ok = counters.ok.swap(0, Ordering::Relaxed),
                rejected = counters.rejected.swap(0, Ordering::Relaxed),
                unavailable = counters.unavailable.swap(0, Ordering::Relaxed),
                manifest = counters.manifest.swap(0, Ordering::Relaxed),
                snapshot = counters.snapshot.swap(0, Ordering::Relaxed),
                delta = counters.delta.swap(0, Ordering::Relaxed),
                witness = counters.witness.swap(0, Ordering::Relaxed),
                "last minute"
            );
        }
    });
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .unwrap_or_else(|e| {
            eprintln!("cannot listen: {e}");
            std::process::exit(1)
        });
    tracing::info!(addr = %listen, "listening");
    // No ConnectInfo: client addresses are never read.
    axum::serve(listener, app(state)).await.unwrap();
}
