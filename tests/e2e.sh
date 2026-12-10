#!/bin/sh
# End-to-end test: builder -> pird -> server -> CLI. Builds pird with Bazel and
# the Rust binaries with cargo as needed. Uses $TMPDIR (never /tmp).
set -eu
cd "$(dirname "$0")/.."
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}" exec "${CARGO:-$HOME/.cargo/bin/cargo}" test -p blindfold-cli --test e2e -- --nocapture
