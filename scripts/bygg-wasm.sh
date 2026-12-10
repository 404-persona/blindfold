#!/usr/bin/env bash
# Bygger PIR-klienten för webbläsaren: web/dist/blindfold.wasm och
# web/dist/blindfold.mjs (ES-modul med lookup(namn, serverUrl)).
#
#   scripts/bygg-wasm.sh          # med byggträdens cacher
#   scripts/bygg-wasm.sh --rent   # från början: ny cargo-katalog och ny Bazel-bas
#   scripts/bygg-wasm.sh --stampel  # skriver källraderna i stämpeln för HEAD
#
# Efter bygget skrivs web/dist/byggd-av: om källorna hade ändringar som inte
# var incheckade, git-objektet i HEAD för varje källa (crates, native,
# Cargo.toml, Cargo.lock, rust-toolchain.toml och det här skriptet) och
# sha256 för blindfold.mjs och blindfold.wasm. scripts/bygg-web.sh jämför
# stämpeln med HEAD och filerna, så att web/dist/ inte kan vara byggd av en
# äldre commit.
#
# Sidans filer och SHA256SUMS byggs med scripts/bygg-web.sh, som anropar det
# här skriptet.
#
# Receptet kommer från plattformskontrollen i etapp 0c
# (spikes/etapp0b-hintless/RESULTAT-0c.md): Emscripten 7.0.1. C++-klienten
# byggs med Bazel (--config=wasm i native/.bazelrc, Bazel-modulen emsdk 7.0.1),
# Rust-craten blindfold-wasm för wasm32-unknown-emscripten med emcc från
# emsdk 7.0.1 i ~/.local/share/emsdk (installeras om den saknas), och em++
# länkar ihop dem. Inga trådar (Rusts std för målet har inga atomics) och
# undantag som wasm-undantag på båda sidor.
#
# Fast miljö, så att två byggen ger samma filer:
# - emsdk på en fast commit (EMSDK_COMMIT, taggen 7.0.1) och Emscripten 7.0.1;
# - Rust enligt rust-toolchain.toml, med målet wasm32-unknown-emscripten
#   installerat (kontrolleras);
# - SOURCE_DATE_EPOCH, som standard tiden för senaste commit;
# - sökvägarna till cargo-katalogen och repot skrivs om (--remap-path-prefix),
#   så att filerna inte beror på var repot ligger.
#
# Allt tungt körs under taket (8 GB utan swap, 8 kärnor), ett steg i taget.
#
# Matrisen (klientens slumpmatris, 229 MB vid 2048 x 40960) sparas som i den
# installerade klienten. Uppmätt toppminne och byggtid ligger under gränsen för
# testsidan (512 MB, 5 s): mät med tests/node/roundtrip.mjs (BF_FULL_HEADER)
# och tests/node/matris-chromium.mjs i crates/blindfold-wasm.
#
# Miljövariabler:
#   BF_EMSDK           emsdk-katalog, standard ~/.local/share/emsdk
#   SOURCE_DATE_EPOCH  standard tiden för senaste commit
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
export TMPDIR="${TMPDIR:-/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"

EMSDK_VERSION=7.0.1
EMSDK_COMMIT=a7c808831a666cc903fedb906c171a718cd97341
RUST_TARGET=wasm32-unknown-emscripten
emsdk_dir="${BF_EMSDK:-$HOME/.local/share/emsdk}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

die() { echo "bygg-wasm: $*" >&2; exit 1; }

# Det som bygget av web/dist/ beror på, och stämpelns källrader för HEAD.
KALLOR=(crates native Cargo.toml Cargo.lock rust-toolchain.toml scripts/bygg-wasm.sh)
kallor_stampel() {
  local k h
  for k in "${KALLOR[@]}"; do
    h="$(git -C "$root" rev-parse -q --verify "HEAD:$k" 2>/dev/null || echo saknas)"
    printf 'källa %s %s\n' "$k" "$h"
  done
}

rent=""
case "${1:-}" in
  "") ;;
  --rent) rent=1 ;;
  --stampel) kallor_stampel; exit 0 ;;
  -h|--help) sed -n '2,44p' "$0"; exit 0 ;;
  *) die "okänt argument $1 (se --help)" ;;
esac

capped() {
  systemd-run --user --scope -q \
    -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% -- "$@"
}

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
fi
export SOURCE_DATE_EPOCH
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH är inget heltal"

# 1. emsdk på den fasta commiten, med den version som provades i etapp 0c.
if [[ ! -x "$emsdk_dir/emsdk" ]]; then
  echo "bygg-wasm: hämtar emsdk till $emsdk_dir"
  git clone -q https://github.com/emscripten-core/emsdk.git "$emsdk_dir"
fi
if [[ "$(git -C "$emsdk_dir" rev-parse HEAD)" != "$EMSDK_COMMIT" ]]; then
  git -C "$emsdk_dir" cat-file -e "$EMSDK_COMMIT^{commit}" 2>/dev/null \
    || git -C "$emsdk_dir" fetch -q origin
  git -C "$emsdk_dir" checkout -q "$EMSDK_COMMIT"
fi
[[ "$(git -C "$emsdk_dir" rev-parse HEAD)" == "$EMSDK_COMMIT" ]] \
  || die "emsdk i $emsdk_dir står inte på $EMSDK_COMMIT"
if ! "$emsdk_dir/upstream/emscripten/emcc" --version 2>/dev/null | head -1 | grep -q " $EMSDK_VERSION "; then
  echo "bygg-wasm: installerar Emscripten $EMSDK_VERSION"
  (cd "$emsdk_dir" && capped ./emsdk install "$EMSDK_VERSION" && ./emsdk activate "$EMSDK_VERSION")
fi
# shellcheck disable=SC1091
EMSDK_QUIET=1 source "$emsdk_dir/emsdk_env.sh"
emcc --version | head -1

# 2. Rust enligt rust-toolchain.toml och målet för webbläsaren.
rustup="$cargo_home/bin/rustup"
[[ -x "$rustup" ]] || die "$rustup finns inte"
"$rustup" target list --installed | grep -qx "$RUST_TARGET" \
  || die "Rust-målet $RUST_TARGET är inte installerat (rustup target add $RUST_TARGET)"
"$cargo_home/bin/rustc" --version

# 3. Rust-craten (och via blindfold-pir:s build.rs C++-klienten med Bazel)
# som statiskt bibliotek för wasm32-unknown-emscripten. Med --rent byggs allt
# i en ny cargo-katalog och med en ny Bazel-bas, som tas bort efteråt.
target_dir="${CARGO_TARGET_DIR:-$root/target}"
bazel_base=""
rent_dir=""
stada() {
  if [[ -n "$bazel_base" ]]; then
    (cd "$root/native" && "$HOME/.local/bin/bazelisk" --output_base="$bazel_base" shutdown) >/dev/null 2>&1 || true
  fi
  if [[ -n "$rent_dir" ]]; then
    chmod -R u+w -- "$rent_dir" 2>/dev/null || true
    rm -rf -- "$rent_dir"
  fi
}
trap stada EXIT
if [[ -n "$rent" ]]; then
  rent_dir="$(mktemp -d)"
  target_dir="$rent_dir/target"
  bazel_base="$rent_dir/bazel"
  # --symlink_prefix=/: the fresh base must not move native/bazel-bin and
  # native/bazel-out away from the ordinary build (pird and the host library).
  cat >"$rent_dir/bazelisk" <<EOF
#!/bin/sh
if [ "\$1" = build ]; then
  shift
  exec "$HOME/.local/bin/bazelisk" --output_base="$bazel_base" build --symlink_prefix=/ "\$@"
fi
exec "$HOME/.local/bin/bazelisk" --output_base="$bazel_base" "\$@"
EOF
  chmod 0755 "$rent_dir/bazelisk"
  export BLINDFOLD_BAZEL="$rent_dir/bazelisk"
  echo "bygg-wasm: bygger från början i $rent_dir"
fi
remap="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$root=/blindfold"
CARGO_TARGET_DIR="$target_dir" RUSTFLAGS="$remap" \
  capped "$cargo_home/bin/cargo" rustc -q --release -p blindfold-wasm \
  --target "$RUST_TARGET" --crate-type staticlib
lib="$target_dir/$RUST_TARGET/release/libblindfold_wasm.a"
[[ -f "$lib" ]] || die "$lib saknas"

# 4. Länka med em++ till en ES-modul.
exports=_bf_alloc,_bf_dealloc,_bf_valid_name,_bf_new,_bf_free,_bf_error,_bf_prepare
exports+=,_bf_request,_bf_request_info,_bf_finish,_bf_free_prepared,_bf_free_str
out="$root/web/dist"
mkdir -p "$out"
rm -f "$out/blindfold.mjs" "$out/blindfold.wasm" "$out/byggd-av"
# Etapp 0c behövde -sERROR_ON_UNDEFINED_SYMBOLS=0 för glogs stackspår. Här
# ger blindfold-wasm en tom _Unwind_Backtrace i stället, så att
# varje saknad symbol fortfarande stoppar länkningen.
capped em++ -O3 -fwasm-exceptions -msimd128 "$lib" \
  -o "$out/blindfold.mjs" \
  -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=BlindfoldWasm \
  -sENVIRONMENT=web,node \
  -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=4GB -sSTACK_SIZE=1MB \
  -sABORTING_MALLOC=0 \
  -sDYNAMIC_EXECUTION=0 -sFILESYSTEM=0 \
  -sEXPORTED_FUNCTIONS="$exports" \
  -sEXPORTED_RUNTIME_METHODS=HEAPU8,HEAPU32,UTF8ToString \
  --extern-post-js "$root/crates/blindfold-wasm/js/lookup.mjs"

# 5. Stämpeln (se början av filen).
andrade=nej
[[ -z "$(git -C "$root" status --porcelain --untracked-files=all -- "${KALLOR[@]}")" ]] || andrade=ja
{
  printf 'ändrade-källor %s\n' "$andrade"
  kallor_stampel
  for f in blindfold.mjs blindfold.wasm; do
    printf 'fil %s %s\n' "$f" "$(sha256sum <"$out/$f" | cut -d' ' -f1)"
  done
} >"$out/byggd-av.ny"
mv -f -- "$out/byggd-av.ny" "$out/byggd-av"

ls -l "$out/blindfold.mjs" "$out/blindfold.wasm" "$out/byggd-av"
