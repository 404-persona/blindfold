//! Runs the Node round trip of the wasm build (`tests/node/roundtrip.mjs`)
//! as an ordinary cargo test, so it goes through `scripts/test-capped.sh`
//! and its lock like every other test:
//!
//!   scripts/test-capped.sh -p blindfold-wasm --test node
//!
//! Skipped (passes with a note) when `web/dist/blindfold.mjs` is missing:
//! build it first with `scripts/bygg-wasm.sh`. The test builds the native
//! binaries it needs (`pird` with Bazel, builder, server and CLI with cargo)
//! and passes `BF_FULL_HEADER` through, so the full-form matrix budget is
//! checked when that header is given. The error paths of `lookup()` (a body
//! cut off halfway, a trap in wasm) are reported one per line, "ok NAME" or
//! "FAIL NAME: why".

mod common;

use std::process::Command;

#[test]
fn node_roundtrip_matches_the_cli() {
    let root = common::repo_root();
    if !root.join("web/dist/blindfold.mjs").exists() {
        eprintln!("skipped: web/dist/blindfold.mjs is missing (run scripts/bygg-wasm.sh)");
        return;
    }
    let pird = common::pird();
    let bins = common::native_bins();
    let node = std::env::var("BF_NODE").unwrap_or_else(|_| "node".into());
    let out = Command::new(node)
        .current_dir(&root)
        .arg(root.join("crates/blindfold-wasm/tests/node/roundtrip.mjs"))
        .env("BF_PIRD", &pird)
        .env("BF_BIN_DIR", &bins)
        .output()
        .expect("run node (set BF_NODE)");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The measurements are part of the result: show them in the test output.
    for line in stdout
        .lines()
        .filter(|l| {
            ["matris", "roundtrip", "ok ", "FAIL "]
                .iter()
                .any(|p| l.starts_with(p))
        })
    {
        println!("{line}");
    }
    assert!(
        out.status.success(),
        "roundtrip.mjs failed ({}):\n{stdout}\n{stderr}",
        out.status
    );
    assert!(stdout.contains("roundtrip: ok"), "{stdout}");
}
