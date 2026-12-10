//! End to end: builder -> pird -> blindfold-server -> `blindfold` CLI.
//!
//! The test builds what it needs:
//! - `blindfold` comes from cargo (`CARGO_BIN_EXE_blindfold`);
//! - the builder and the server are other crates, so the test runs
//!   `cargo build -p blindfold-builder -p blindfold-server` into the same
//!   target directory and profile as the test itself;
//! - `pird` is built with Bazel (static) unless `BLINDFOLD_PIRD` points at one.
//!
//! Scratch files live under `std::env::temp_dir()` (TMPDIR on this machine),
//! ports are picked free, and a guard kills every child on any exit path.

use blindfold_proto::{column_of, normalize, Header};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Guard {
    children: Vec<Child>,
    dir: PathBuf,
}

impl Drop for Guard {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn pird_binary() -> PathBuf {
    if let Ok(p) = std::env::var("BLINDFOLD_PIRD") {
        return PathBuf::from(p);
    }
    let native = repo_root().join("native");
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
}

/// Builds `blindfold-builder` and `blindfold-server` next to this test's own
/// binaries and returns their paths.
fn sibling_binaries() -> (PathBuf, PathBuf) {
    // The CLI binary sits in target/<profile>/, next to where cargo puts the
    // other crates' binaries. (The test executable itself may live elsewhere
    // with newer cargo build-dir layouts, so it is not used for this.)
    let profile_dir = Path::new(env!("CARGO_BIN_EXE_blindfold"))
        .parent()
        .unwrap()
        .to_path_buf();
    let target_dir = profile_dir.parent().unwrap().to_path_buf();
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(repo_root())
        .args([
            "build",
            "-q",
            "-p",
            "blindfold-builder",
            "-p",
            "blindfold-server",
        ])
        .arg("--target-dir")
        .arg(&target_dir);
    if profile_dir.file_name().unwrap() == "release" {
        cmd.arg("--release");
    }
    assert!(
        cmd.status().expect("run cargo").success(),
        "cargo build failed"
    );
    (
        profile_dir.join("blindfold-builder"),
        profile_dir.join("blindfold-server"),
    )
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn lookup(server: &str, name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .args(["lookup", name, "--server", server])
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn seen(server: &str) -> Vec<serde_json::Value> {
    let body = ureq::get(&format!("{server}/v1/seen"))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    serde_json::from_str(&body).unwrap()
}

/// The lines of a successful answer that do not depend on timing.
fn stable_lines(s: &str) -> Vec<String> {
    s.lines()
        .filter(|l| l.starts_with("adress:") || l.starts_with("TTL:") || l.starts_with("lager:"))
        .map(str::to_string)
        .collect()
}

#[test]
fn first_blind_lookup_end_to_end() {
    let pird = pird_binary();
    let (builder, server_bin) = sibling_binaries();
    let dir = std::env::temp_dir().join(format!("bfe{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut guard = Guard {
        children: vec![],
        dir: dir.clone(),
    };

    // 1. Database from the fixture, 256 x 64 (four slots per column). The hash
    // key is fixed so the column layout, and thus the test, is reproducible.
    let out = dir.join("db");
    let st = Command::new(&builder)
        .arg("--input")
        .arg(repo_root().join("fixtures/names-small.csv"))
        .args(["--rows", "256", "--cols", "64", "--hash-key", "000102030405060708090a0b0c0d0e0f", "--out"])
        .arg(&out)
        .arg("--pird")
        .arg(&pird)
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("run {}: {e}", builder.display()));
    assert!(st.success(), "builder failed");
    let header: Header =
        serde_json::from_slice(&std::fs::read(out.join("header.json")).unwrap()).unwrap();

    // 2. pird on a short socket path.
    let socket = dir.join("p.sock");
    assert!(socket.as_os_str().len() < 107);
    let pird_err = dir.join("pird.err");
    guard.children.push(
        Command::new(&pird)
            .arg("--db")
            .arg(out.join("db.bin"))
            .arg("--header")
            .arg(out.join("header.json"))
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&pird_err).unwrap())
            .spawn()
            .unwrap(),
    );
    wait_until("pird socket", 60, || socket.exists());

    // 3. The public server on a free port.
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server_err = dir.join("server.err");
    guard.children.push(
        Command::new(&server_bin)
            .args(["--listen", &addr.to_string(), "--pird-socket"])
            .arg(&socket)
            .arg("--header")
            .arg(out.join("header.json"))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&server_err).unwrap())
            .spawn()
            .unwrap(),
    );
    wait_until("server", 30, || TcpStream::connect(addr).is_ok());
    let url = format!("http://{addr}");

    // 4a. A known name gives the fixture's addresses.
    let r = lookup(&url, "example.se");
    let s = text(&r);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{s}{}",
        String::from_utf8_lossy(&r.stderr)
    );
    for want in [
        "192.0.2.10",
        "192.0.2.11",
        "2001:db8::10",
        "2001:db8::11",
        "300 s",
    ] {
        assert!(s.contains(want), "missing {want} in:\n{s}");
    }
    for want in [
        "tid fråga:",
        "tid server:",
        "tid avkodning:",
        "skickat:",
        "mottaget:",
        "lager:",
        "DNSSEC:        osignerat",
    ] {
        assert!(s.contains(want), "missing {want} in:\n{s}");
    }

    // 4b. Upper case with a trailing dot gives the same answer.
    let r2 = lookup(&url, "EXAMPLE.SE.");
    assert_eq!(r2.status.code(), Some(0));
    assert_eq!(stable_lines(&text(&r2)), stable_lines(&s));

    // 4c. An absent name is not in layer 2: exit 2, no fallback.
    let r3 = lookup(&url, "finns-inte.se");
    assert_eq!(r3.status.code(), Some(2));
    assert!(text(&r3).contains("inte i lager 2 (lager 3 är inte påslaget)"));

    // 4d. An absent name in the same column as a present one gives no false hit.
    let key: [u8; 16] = hex::decode(&header.hash_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let col = column_of(&key, "example.se", header.cols);
    let twin = (0..)
        // Not under .test: those names are local and never sent.
        .map(|i| format!("twin{i}.example.org"))
        .find(|n| column_of(&key, &normalize(n).unwrap(), header.cols) == col)
        .unwrap();
    let r4 = lookup(&url, &twin);
    assert_eq!(r4.status.code(), Some(2), "{}", text(&r4));
    assert!(text(&r4).contains("inte i lager 2 (lager 3 är inte påslaget)"), "{}", text(&r4));

    // 4e. A bad frame is a 400 and the server keeps working.
    match ureq::post(&format!("{url}/v1/pir")).send_bytes(&[1, 2, 3]) {
        Err(ureq::Error::Status(400, _)) => {}
        other => panic!("expected HTTP 400, got {other:?}"),
    }
    let before = seen(&url).len();
    assert_eq!(before, 4, "only the four valid lookups reach the server");

    // 4f. An invalid name (254 bytes) exits 3 and sends nothing.
    let long = "a".repeat(254);
    let r5 = lookup(&url, &long);
    assert_eq!(r5.status.code(), Some(3));
    assert!(text(&r5).contains("ogiltigt namn"));
    assert_eq!(
        seen(&url).len(),
        before,
        "invalid name must not reach the server"
    );
    let r6 = lookup(&url, "räksmörgås.se");
    assert_eq!(r6.status.code(), Some(3));
    assert_eq!(seen(&url).len(), before);

    // 4g. All frames the server saw have the same size.
    let entries = seen(&url);
    let sizes: Vec<u64> = entries
        .iter()
        .map(|e| e["bytes"].as_u64().unwrap())
        .collect();
    assert!(
        sizes
            .iter()
            .all(|&b| b == sizes[0] && b == header.request_len),
        "{sizes:?}"
    );

    // 4g1. The `kontrollsumma:` line of each lookup equals the sha8 the server
    // listed for that frame (frame bytes, not the name), in the same order.
    let sums: Vec<String> = [&s, &text(&r2), &text(&r3), &text(&r4)]
        .iter()
        .map(|o| {
            o.lines()
                .find_map(|l| l.strip_prefix("kontrollsumma:"))
                .unwrap_or_else(|| panic!("no kontrollsumma line in:\n{o}"))
                .trim()
                .to_string()
        })
        .collect();
    let listed: Vec<String> = entries
        .iter()
        .map(|e| e["sha8"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(sums, listed);
    assert!(sums
        .iter()
        .all(|x| x.len() == 8 && x.chars().all(|c| c.is_ascii_hexdigit())));

    // 4g2. No request at all for an invalid name: nothing listens on port 1.
    let r7 = lookup("http://127.0.0.1:1", &long);
    assert_eq!(
        r7.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&r7.stderr)
    );

    // 4g3. Only the latest prepare can finish: prepare(A), prepare(B), then B's
    // response must not be decoded for A, and must decode correctly for B.
    {
        let mut core = blindfold_core::Core::new(header.clone()).unwrap();
        let a = core.prepare("www.example.se").unwrap();
        let b = core.prepare("example.se").unwrap();
        let resp = ureq::post(&format!("{url}/v1/pir"))
            .send_bytes(&b.request)
            .unwrap();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_reader(), &mut body).unwrap();
        assert_eq!(
            core.finish(&a, Some(&body)),
            blindfold_core::Outcome::NotInLayer2
        );
        match core.finish(&b, Some(&body)) {
            blindfold_core::Outcome::Answer { record, .. } => {
                assert_eq!(record.a, vec![[192, 0, 2, 10], [192, 0, 2, 11]]);
            }
            other => panic!("{other:?}"),
        }
    }

    // 4h. Neither the server nor pird has seen or logged any test name.
    for f in [&server_err, &pird_err] {
        let log = std::fs::read_to_string(f).unwrap().to_lowercase();
        for n in [
            "example.se",
            "finns-inte",
            "twin",
            "räksmörgås",
            &long,
            "example.org",
        ] {
            assert!(!log.contains(n), "{} contains {n}", f.display());
        }
    }
}

// ---- selective failure with a fake server ----

#[derive(Clone, Copy)]
enum Fake {
    Status500,
    Oversized,
    Truncated,
    WrongLengthNoContentLength,
}

fn gen_header_json(pird: &Path, dir: &Path) -> (Header, String) {
    let out = dir.join("gen.json");
    let st = Command::new(pird)
        .args(["--gen-header", "--rows", "128", "--cols", "64", "--out"])
        .arg(&out)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    let mut h: Header = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    h.hash_key_hex = "07".repeat(16);
    let json = serde_json::to_string(&h).unwrap();
    (h, json)
}

/// Serves `/v1/header` honestly and answers every `POST /v1/pir` with `mode`.
fn fake_server(
    header_json: String,
    response_len: usize,
    mode: Fake,
) -> (SocketAddr, std::thread::JoinHandle<usize>) {
    fake_server_rounds(header_json, response_len, mode, 1)
}

/// `rounds` times a header fetch plus one query (a client that retries with
/// a fresh header makes two rounds). The thread returns how many connections
/// it served; it stops waiting for the next one after 30 s, so a client that
/// makes fewer rounds makes the test fail instead of hang.
fn fake_server_rounds(
    header_json: String,
    response_len: usize,
    mode: Fake,
    rounds: usize,
) -> (SocketAddr, std::thread::JoinHandle<usize>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        // Header fetch plus one query per round, then done.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut served = 0;
        for _ in 0..2 * rounds {
            let mut sock = loop {
                match listener.accept() {
                    Ok((sock, _)) => break sock,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return served,
                }
            };
            sock.set_nonblocking(false).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            served += 1;
            let mut rd = BufReader::new(sock.try_clone().unwrap());
            let mut first = String::new();
            rd.read_line(&mut first).unwrap();
            let mut len = 0usize;
            loop {
                let mut l = String::new();
                rd.read_line(&mut l).unwrap();
                if l.trim().is_empty() {
                    break;
                }
                if let Some(v) = l.to_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut sink = vec![0u8; len];
            rd.read_exact(&mut sink).unwrap();
            if first.starts_with("GET /v1/header") {
                let b = header_json.as_bytes();
                write!(sock, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len()).unwrap();
                sock.write_all(b).unwrap();
                continue;
            }
            match mode {
                Fake::Status500 => {
                    sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
                Fake::Oversized => {
                    let n = response_len + 100;
                    write!(
                        sock,
                        "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                    let _ = sock.write_all(&vec![0u8; n]);
                }
                Fake::Truncated => {
                    write!(sock, "HTTP/1.1 200 OK\r\nContent-Length: {response_len}\r\nConnection: close\r\n\r\n").unwrap();
                    let _ = sock.write_all(&vec![0u8; response_len / 2]);
                }
                Fake::WrongLengthNoContentLength => {
                    sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                        .unwrap();
                    let _ = sock.write_all(&vec![0u8; response_len - 1]);
                }
            }
        }
        served
    });
    (addr, handle)
}

#[test]
fn unusable_responses_are_not_in_layer2_not_errors() {
    let pird = pird_binary();
    let dir = std::env::temp_dir().join(format!("bff{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = Guard {
        children: vec![],
        dir: dir.clone(),
    };
    let (h, json) = gen_header_json(&pird, &dir);
    // A body that is there but does not decode is "not in layer 2".
    for mode in [Fake::Oversized, Fake::WrongLengthNoContentLength] {
        let (addr, handle) = fake_server(json.clone(), h.response_len as usize, mode);
        let r = lookup(&format!("http://{addr}"), "example.se");
        assert_eq!(
            r.status.code(),
            Some(2),
            "{}{}",
            text(&r),
            String::from_utf8_lossy(&r.stderr)
        );
        assert!(text(&r).contains("inte i lager 2 (lager 3 är inte påslaget)"));
        assert!(!String::from_utf8_lossy(&r.stderr).contains("example.se"));
        handle.join().unwrap();
    }
}

#[test]
fn no_usable_http_answer_is_an_error_after_one_retry() {
    // A non-200 or a body that breaks off says nothing about the name: one
    // fresh header and one more try, then an error (exit 1), never "not in
    // layer 2" (which would send the name on to layer 3).
    let pird = pird_binary();
    let dir = std::env::temp_dir().join(format!("bfr{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = Guard {
        children: vec![],
        dir: dir.clone(),
    };
    let (h, json) = gen_header_json(&pird, &dir);
    for mode in [Fake::Status500, Fake::Truncated] {
        let (addr, handle) = fake_server_rounds(json.clone(), h.response_len as usize, mode, 2);
        let r = lookup(&format!("http://{addr}"), "example.se");
        let err = String::from_utf8_lossy(&r.stderr).into_owned();
        assert_eq!(r.status.code(), Some(1), "{}{err}", text(&r));
        assert!(err.contains("fel: servern gav inget användbart svar på den blinda frågan"), "{err}");
        assert!(!text(&r).contains("inte i lager 2"), "{}", text(&r));
        assert!(!err.contains("example.se"));
        // Both rounds (header and query, twice) were used.
        assert_eq!(handle.join().unwrap(), 4, "the client did not retry with a fresh header");
    }
}

#[test]
fn bench_counts_transport_failures_and_exits_nonzero() {
    let pird = pird_binary();
    let dir = std::env::temp_dir().join(format!("bfb{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = Guard {
        children: vec![],
        dir: dir.clone(),
    };
    let (h, json) = gen_header_json(&pird, &dir);
    let names = dir.join("names.txt");
    std::fs::write(&names, "example.se\n").unwrap();
    // The fake serves the header and exactly one query: n = 1.
    let (addr, handle) = fake_server(json, h.response_len as usize, Fake::Status500);
    let o = Command::new(env!("CARGO_BIN_EXE_blindfold"))
        .args(["bench", "--server", &format!("http://{addr}"), "--names"])
        .arg(&names)
        .args(["--n", "1"])
        .output()
        .unwrap();
    handle.join().unwrap();
    let out = text(&o);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let line = |key: &str| {
        out.lines()
            .find(|l| l.starts_with(key))
            .unwrap_or_else(|| panic!("no {key} line in:\n{out}"))
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .to_string()
    };
    assert_eq!(line("överföringsfel"), "1");
    assert_eq!(line("inte i lager 2"), "0");
    assert_eq!(line("svar"), "0");
}

// ---- layered lookup: local copy first, then blind PIR ----

struct Layered {
    _guard: Guard,
    url: String,
    dir: PathBuf,
    pubkey: String,
    server_idx: usize,
    witness_full: PathBuf,
    witness_no_header: PathBuf,
}

fn layered_env(tag: &str) -> Layered {
    layered_env_with(tag, false)
}

/// `bad_pin`: the signed manifest pins a header that differs from the one served.
fn layered_env_with(tag: &str, bad_pin: bool) -> Layered {
    let pird = pird_binary();
    let (builder, server_bin) = sibling_binaries();
    let dir = std::env::temp_dir().join(format!("bfl-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut guard = Guard { children: vec![], dir: dir.clone() };
    let out = dir.join("db");
    let st = Command::new(&builder)
        .arg("--input")
        .arg(repo_root().join("fixtures/names-small.csv"))
        .args(["--rows", "256", "--cols", "64", "--hash-key", "000102030405060708090a0b0c0d0e0f", "--out"])
        .arg(&out)
        .arg("--pird")
        .arg(&pird)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    // Signed local copy with the PIR header pinned and witnessed.
    let key = dir.join("sign.key");
    let o = Command::new(&builder).args(["keygen", "--out"]).arg(&key).output().unwrap();
    assert!(o.status.success());
    let pubkey = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let pubd = dir.join("pub");
    let pinned_header = if bad_pin {
        let p = dir.join("other-header.json");
        let mut b = std::fs::read(out.join("header.json")).unwrap();
        b.push(b'\n');
        std::fs::write(&p, b).unwrap();
        p
    } else {
        out.join("header.json")
    };
    let witness_full = dir.join("witness.json");
    let st = Command::new(&builder)
        .arg("snapshot")
        .arg("--input")
        .arg(repo_root().join("fixtures/lager1-small.csv"))
        .arg("--key")
        .arg(&key)
        .arg("--out")
        .arg(&pubd)
        .arg("--pir-header")
        .arg(&pinned_header)
        .arg("--witness")
        .arg(&witness_full)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    let mut w: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&witness_full).unwrap()).unwrap();
    w.retain(|e| e["kind"] != "pir-header");
    let witness_no_header = dir.join("witness-no-header.json");
    std::fs::write(&witness_no_header, serde_json::to_vec(&w).unwrap()).unwrap();

    let socket = dir.join("p.sock");
    guard.children.push(
        Command::new(&pird)
            .arg("--db")
            .arg(out.join("db.bin"))
            .arg("--header")
            .arg(out.join("header.json"))
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("pird socket", 60, || socket.exists());
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server_idx = guard.children.len();
    guard.children.push(
        Command::new(&server_bin)
            .args(["--listen", &addr.to_string(), "--pird-socket"])
            .arg(&socket)
            .arg("--header")
            .arg(out.join("header.json"))
            .arg("--snapshot-dir")
            .arg(&pubd)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("server", 30, || TcpStream::connect(addr).is_ok());
    Layered {
        _guard: guard,
        url: format!("http://{addr}"),
        dir,
        pubkey,
        server_idx,
        witness_full,
        witness_no_header,
    }
}

impl Layered {
    fn sync(&self, witness: Option<&Path>) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_blindfold"));
        c.args(["sync", "--server", &self.url, "--state"])
            .arg(self.dir.join("state"))
            .args(["--pubkey", &self.pubkey]);
        if let Some(w) = witness {
            c.arg("--witness").arg(w);
        }
        let o = c.output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
        o
    }

    fn lookup(&self, name: &str, server: &str, witness: Option<&Path>) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_blindfold"));
        c.args(["lookup", name, "--server", server, "--state"])
            .arg(self.dir.join("state"))
            .args(["--pubkey", &self.pubkey]);
        if let Some(w) = witness {
            c.arg("--witness").arg(w);
        }
        c.output().unwrap()
    }
}

#[test]
fn lookup_local_hit_makes_no_request() {
    let mut l = layered_env("nohit");
    l.sync(None);
    // Stop the server: any request, even the header fetch, would now fail.
    l._guard.children[l.server_idx].kill().unwrap();
    l._guard.children[l.server_idx].wait().unwrap();
    let r = l.lookup("alpha.example.net", &l.url, None);
    let s = text(&r);
    assert_eq!(r.status.code(), Some(0), "{s}{}", String::from_utf8_lossy(&r.stderr));
    assert!(s.contains("lager:         1 (lokal kopia)"), "{s}");
    assert!(s.contains("198.51.100.21"), "{s}");
    assert!(s.contains("delad vy: ej kontrollerad"), "{s}");
    assert!(s.contains("DNSSEC:        osignerat"), "{s}");
    assert!(!s.contains("osignerat:"), "{s}");
    assert!(!s.contains("kontrollsumma"), "{s}");
    // Normalization applies to the local hit as well.
    let r = l.lookup("ALPHA.Example.Net.", &l.url, None);
    assert_eq!(r.status.code(), Some(0));
    assert!(text(&r).contains("1 (lokal kopia)"));
}

#[test]
fn lookup_name_in_both_layers_uses_layer1() {
    let l = layered_env("both");
    l.sync(None);
    let before = seen(&l.url).len();
    let r = l.lookup("example.se", &l.url, None);
    let s = text(&r);
    assert_eq!(r.status.code(), Some(0), "{s}");
    assert!(s.contains("lager:         1 (lokal kopia)"), "{s}");
    assert!(!s.contains("blind"), "{s}");
    assert_eq!(seen(&l.url).len(), before, "no PIR request for a layer 1 hit");
}

#[test]
fn unwitnessed_header_no_pir_query() {
    let l = layered_env("unwit");
    l.sync(Some(&l.witness_no_header));
    let before = seen(&l.url).len();
    // mail.example.se is only in layer 2.
    let r = l.lookup("mail.example.se", &l.url, Some(&l.witness_no_header));
    let all = format!("{}{}", text(&r), String::from_utf8_lossy(&r.stderr));
    assert_eq!(r.status.code(), Some(4), "{all}");
    assert!(all.contains("databasversionen finns inte i vittnet"), "{all}");
    assert!(!all.contains("mail.example.se"), "{all}");
    assert_eq!(seen(&l.url).len(), before, "no PIR request with an unwitnessed header");
    // An unreadable witness is a hard error, never a silent fallback.
    let r = l.lookup("mail.example.se", &l.url, Some(&l.dir.join("finns-inte.json")));
    assert_eq!(r.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&r.stderr).contains("vittnet kunde inte läsas"));
    assert_eq!(seen(&l.url).len(), before);
}

#[test]
fn witnessed_header_pir_works() {
    let l = layered_env("wit");
    l.sync(Some(&l.witness_full));
    let before = seen(&l.url).len();
    let r = l.lookup("mail.example.se", &l.url, Some(&l.witness_full));
    let s = text(&r);
    assert_eq!(r.status.code(), Some(0), "{s}{}", String::from_utf8_lossy(&r.stderr));
    assert!(s.contains("lager:         2 (blind fråga)"), "{s}");
    assert!(s.contains("192.0.2.25"), "{s}");
    assert!(s.contains("delad vy: kontrollerad"), "{s}");
    assert!(s.contains("kontrollsumma:"), "{s}");
    assert_eq!(seen(&l.url).len(), before + 1);
    // Without a witness the same lookup works and says so.
    let r = l.lookup("mail.example.se", &l.url, None);
    assert_eq!(r.status.code(), Some(0));
    assert!(text(&r).contains("delad vy: ej kontrollerad"));
}

#[test]
fn header_pin_mismatch_exits_4_without_pir_query() {
    let l = layered_env_with("pin", true);
    l.sync(None);
    let before = seen(&l.url).len();
    let r = l.lookup("mail.example.se", &l.url, None);
    let all = format!("{}{}", text(&r), String::from_utf8_lossy(&r.stderr));
    assert_eq!(r.status.code(), Some(4), "{all}");
    assert!(all.contains("stämmer inte"), "{all}");
    assert_eq!(seen(&l.url).len(), before, "no PIR request on a pin mismatch");
}
