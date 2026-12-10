#!/usr/bin/env bash
# Korsbygger klienten för Windows (x86_64-pc-windows-gnu) på Linux.
#
#   scripts/bygg-windows.sh [paket ...]      standard: -p blindfold-cli
#
# Zig är C- och C++-kompilatorn: Bazel bygger PIR-klienten med
# --config=windows (via build.rs), och cargo zigbuild länkar med zig, som
# lägger till libc++. Se docs/etapp6-verktyg.md.
#
# Kräver: zig 0.15.2 (katalogen i BLINDFOLD_ZIG_DIR, annars den zig som
# finns i PATH), cargo-zigbuild och
# Rust-målet x86_64-pc-windows-gnu (rust-toolchain.toml).
#
# Bygget är ett tungt jobb: det tar samma lås som scripts/test-capped.sh och
# väntar på det. `flock -o` gör att Bazels bakgrundsserver inte ärver låset.
set -euo pipefail
cd "$(dirname "$0")/.."
export TMPDIR="${TMPDIR:-/tmp}"
zig_dir="${BLINDFOLD_ZIG_DIR:-}"
if [[ -z "$zig_dir" ]] && command -v zig >/dev/null; then
  zig_dir="$(dirname "$(command -v zig)")"
fi
if [[ ! -x "$zig_dir/zig" ]]; then
  echo "bygg-windows: hittar inte zig${zig_dir:+ i $zig_dir} (sätt BLINDFOLD_ZIG_DIR till katalogen med zig 0.15.2)" >&2
  exit 1
fi
pkgs=("$@")
[[ ${#pkgs[@]} -gt 0 ]] || pkgs=(-p blindfold-cli)

status=0
flock -o "$TMPDIR/blindfold-test.lock" \
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% \
  -- env PATH="$zig_dir:$PATH" "$HOME/.cargo/bin/cargo" zigbuild -j 8 --release \
  --target x86_64-pc-windows-gnu "${pkgs[@]}" || status=$?
# Bazels server stannar annars kvar i minnet.
(cd native && "${BLINDFOLD_BAZEL:-$HOME/.local/bin/bazelisk}" shutdown) || true
exit "$status"
