//! Runs the Playwright tests of the test page (`web/tests/sida.spec.mjs`) as
//! an ordinary cargo test, so they go through `scripts/test-capped.sh` and
//! its lock like every other test:
//!
//!   scripts/test-capped.sh -p blindfold-wasm --test sida
//!
//! Skipped (passes with a note) when `web/dist/blindfold.mjs` is missing:
//! build it first with `scripts/bygg-wasm.sh`. Every test of the spec is
//! reported on its own line ("ok NAME" or "FAIL NAME: why"). Set
//! `BF_SKARMDUMPAR` to a directory outside the repository for screenshots.

mod common;

use std::process::Command;

#[test]
fn test_page_in_chromium() {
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
        .arg(root.join("web/tests/sida.spec.mjs"))
        .env("BF_PIRD", &pird)
        .env("BF_BIN_DIR", &bins)
        .output()
        .expect("run node (set BF_NODE)");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for line in stdout
        .lines()
        .filter(|l| l.starts_with("ok ") || l.starts_with("FAIL ") || l.starts_with("sida"))
    {
        println!("{line}");
    }
    assert!(
        out.status.success(),
        "sida.spec.mjs failed ({}):\n{stdout}\n{stderr}",
        out.status
    );
    assert!(stdout.contains("sida: ok"), "{stdout}");
}
