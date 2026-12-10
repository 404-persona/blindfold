//! Runs the real `pird` worker and queries it through the C client wrapper.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use blindfold_pir::PirClient;
use blindfold_proto::Header;

const ROWS: u64 = 128;
const COLS: u64 = 64;

struct Guard {
    child: Option<Child>,
    dir: PathBuf,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn native_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native")
}

fn pird_binary() -> PathBuf {
    if let Ok(p) = std::env::var("BLINDFOLD_PIRD") {
        return PathBuf::from(p);
    }
    let bazel = std::env::var("BLINDFOLD_BAZEL")
        .unwrap_or_else(|_| format!("{}/.local/bin/bazelisk", std::env::var("HOME").unwrap()));
    let status = Command::new(&bazel)
        .current_dir(native_dir())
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
    assert!(status.success(), "bazel build of pird failed");
    native_dir().join("bazel-bin/pird/pird")
}

fn roundtrip(socket: &Path, frame: &[u8], response_len: usize) -> Vec<u8> {
    let mut s = UnixStream::connect(socket).expect("connect");
    s.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
    s.write_all(frame).unwrap();
    let mut head = [0u8; 8];
    s.read_exact(&mut head).unwrap();
    let status = u32::from_le_bytes(head[0..4].try_into().unwrap());
    let len = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
    assert_eq!(status, 0, "pird returned status {status}");
    assert_eq!(len, response_len);
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).unwrap();
    payload
}

#[test]
fn query_column_matches_database() {
    let pird = pird_binary();
    let dir = std::env::temp_dir().join(format!("bfp{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut guard = Guard {
        child: None,
        dir: dir.clone(),
    };

    // Deterministic pseudo-random database.
    let mut x: u32 = 12345;
    let db: Vec<u8> = (0..ROWS * COLS)
        .map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 24) as u8
        })
        .collect();
    let db_path = dir.join("db.bin");
    std::fs::write(&db_path, &db).unwrap();
    let header_path = dir.join("header.json");
    let st = Command::new(&pird)
        .args([
            "--gen-header",
            "--rows",
            &ROWS.to_string(),
            "--cols",
            &COLS.to_string(),
        ])
        .arg("--out")
        .arg(&header_path)
        .status()
        .expect("gen-header");
    assert!(st.success());

    let socket = dir.join("s.sock");
    let socket_len = socket.as_os_str().len();
    assert!(socket_len < 107, "socket path too long: {socket_len}");
    guard.child = Some(
        Command::new(&pird)
            .arg("--db")
            .arg(&db_path)
            .arg("--header")
            .arg(&header_path)
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn pird"),
    );

    let deadline = Instant::now() + Duration::from_secs(120);
    while UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "pird did not start");
        std::thread::sleep(Duration::from_millis(100));
    }

    let header: Header = serde_json::from_slice(&std::fs::read(&header_path).unwrap()).unwrap();
    let params = base64::engine::general_purpose::STANDARD
        .decode(&header.public_params_b64)
        .unwrap();
    let mut client = PirClient::new(header.rows, header.cols, &params).unwrap();
    assert_eq!(client.request_len() as u64, header.request_len);
    assert_eq!(client.response_len() as u64, header.response_len);

    let q9 = client.query(9, header.db_version).unwrap();
    assert_eq!(q9.len(), header.request_len as usize);
    let r9 = roundtrip(&socket, &q9, header.response_len as usize);
    let col9 = client.decode_column(&r9).unwrap();
    let expected: Vec<u8> = (0..ROWS).map(|r| db[(r * COLS + 9) as usize]).collect();
    assert_eq!(col9, expected);

    let q20 = client.query(20, header.db_version).unwrap();
    assert_eq!(q20.len(), q9.len());
    let r20 = roundtrip(&socket, &q20, header.response_len as usize);
    let col20 = client.decode_column(&r20).unwrap();
    let expected: Vec<u8> = (0..ROWS).map(|r| db[(r * COLS + 20) as usize]).collect();
    assert_eq!(col20, expected);

    // Several queries pending at once, decoded in reverse order with their
    // own state, with an old-style query in between.
    let cols = [3u64, 41, 0, COLS - 1];
    let pending: Vec<_> = cols
        .iter()
        .map(|&c| {
            let (q, st) = client.query_with_state(c, header.db_version).unwrap();
            assert_eq!(q.len(), header.request_len as usize);
            (c, st, roundtrip(&socket, &q, header.response_len as usize))
        })
        .collect();
    let _ = client.query(7, header.db_version).unwrap();
    for (c, st, r) in pending.iter().rev() {
        let col = client.decode_column_with_state(st, r).unwrap();
        let expected: Vec<u8> = (0..ROWS).map(|row| db[(row * COLS + c) as usize]).collect();
        assert_eq!(col, expected, "column {c}");
    }
    assert!(client.decode_column_with_state(&pending[0].1, &r9[1..]).is_err());
    assert_eq!(format!("{:?}", pending[0].1), "QueryState(..)");

    // Argument and length validation never reaches C with bad lengths.
    assert!(client.query(COLS, header.db_version).is_err());
    assert!(client.decode_column(&r9[1..]).is_err());
    assert_eq!(client.params_fingerprint().len(), 32);
    assert!(PirClient::new(ROWS, COLS, &params[..10]).is_err());
}
