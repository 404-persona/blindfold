//! Shared by the Node and Playwright tests of the wasm build: the native
//! binaries they start on loopback.

use std::path::{Path, PathBuf};
use std::process::Command;

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `pird` with the same Bazel command as the other crates' tests, unless
/// `BLINDFOLD_PIRD` points at one.
pub fn pird() -> PathBuf {
    if let Ok(p) = std::env::var("BLINDFOLD_PIRD") {
        return p.into();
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
    native.join("bazel-out/k8-opt/bin/pird/pird")
}

/// Builds builder, server and CLI (debug) and returns their directory.
pub fn native_bins() -> PathBuf {
    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_root().join("target"));
    let st = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(repo_root())
        .args([
            "build",
            "-q",
            "-p",
            "blindfold-builder",
            "-p",
            "blindfold-server",
            "-p",
            "blindfold-cli",
        ])
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("run cargo");
    assert!(st.success(), "cargo build of the native binaries failed");
    target_dir.join("debug")
}
