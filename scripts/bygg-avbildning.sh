#!/usr/bin/env bash
# Bygger avbildningen blindfold:lokal för den publika testsidan
# (deploy/Dockerfile, deploy/compose.yaml).
#
#   scripts/bygg-avbildning.sh                        # kontext + docker build
#   scripts/bygg-avbildning.sh --bara-kontext KATALOG # bara kontexten, ingen docker
#
# Kontexten är en egen katalog med bara det avbildningen ska innehålla:
#   bin/pird, bin/blindfold-server
#   web/   sidans filer: index.html, installera.html, om.html, sa-fungerar.html, teknik.html,
#          vad-servern-ser.html, samma sidor på engelska i en/, bilderna i
#          bilder/, app.js, worker.js, seen.js, kopiera.js, style.css, ikon.png,
#          dist/blindfold.mjs och dist/blindfold.wasm. Aldrig web/tests.
#   SHA256SUMS  summorna över web/ (kopieras inte in i avbildningen)
# web/ och SHA256SUMS byggs med scripts/bygg-web.sh --utan-wasm, som vägrar
# bygga med ändringar som inte är incheckade. Listan är
# densamma som PAGE_FILES i web/tests/miljo.mjs, vilket scripts/test-deploy.sh
# kontrollerar.
#
# Före bygget:
#   cargo build --release -p blindfold-server     (under taket)
#   pird enligt docs/etapp1-RESULTAT.md
#   scripts/bygg-wasm.sh                          (web/dist/)
#
# Miljövariabler:
#   BF_SERVER_BIN  standard target/release/blindfold-server
#   BF_PIRD        standard native/bazel-out/k8-opt/bin/pird/pird
#   BF_TAGG        standard blindfold:lokal
#   BF_MED_ANDRINGAR  1: bygg ändå med ändringar som inte är incheckade
#                     (bygg-web.sh --med-andringar), till exempel i test
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
export TMPDIR="${TMPDIR:-/tmp}"

server_bin="${BF_SERVER_BIN:-$root/target/release/blindfold-server}"
pird_bin="${BF_PIRD:-$root/native/bazel-out/k8-opt/bin/pird/pird}"
tagg="${BF_TAGG:-blindfold:lokal}"

die() { echo "bygg-avbildning: $*" >&2; exit 1; }

bara_kontext=""
case "${1:-}" in
  "") ;;
  --bara-kontext) bara_kontext="${2:?--bara-kontext KATALOG}" ;;
  -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
  *) die "okänt argument $1 (se --help)" ;;
esac

[[ -f "$server_bin" && -x "$server_bin" ]] || die "$server_bin saknas (cargo build --release -p blindfold-server)"
[[ -f "$pird_bin" && -x "$pird_bin" ]] || die "$pird_bin saknas (bygg pird enligt docs/etapp1-RESULTAT.md)"

# kontext KATALOG: bygger kontexten i en ny, tom katalog.
kontext() {
  local k="$1"
  if [[ -e "$k" ]]; then
    [[ -d "$k" && -z "$(ls -A -- "$k")" ]] || die "$k finns redan och är inte tom"
  fi
  # Sidans filer och SHA256SUMS (kontrollerar web/ och web/dist/ först).
  local -a flaggor=(--utan-wasm)
  [[ "${BF_MED_ANDRINGAR:-}" != 1 ]] || flaggor+=(--med-andringar)
  bash "$root/scripts/bygg-web.sh" "${flaggor[@]}" "$k" >/dev/null || die "bygg-web.sh misslyckades"
  install -d -m 0755 -- "$k/bin"
  install -m 0755 -- "$pird_bin" "$k/bin/pird"
  install -m 0755 -- "$server_bin" "$k/bin/blindfold-server"
}

if [[ -n "$bara_kontext" ]]; then
  kontext "$bara_kontext"
  echo "bygg-avbildning: kontexten ligger i $bara_kontext"
  exit 0
fi

command -v docker >/dev/null || die "docker finns inte"
# The context goes in a new subdirectory of mktemp's own directory (0700),
# which is never removed and recreated: no window for a planted link.
k_root="$(mktemp -d)"
trap 'rm -rf -- "$k_root"' EXIT
k="$k_root/ctx"
kontext "$k"
rev="$(git rev-parse HEAD 2>/dev/null || echo okänd)"
# Bygget kopierar bara filer (inget kompileras, inget hämtas utom basavbildningen
# om den saknas). Klienten körs ändå under taket.
systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% -- \
  docker build -f "$root/deploy/Dockerfile" -t "$tagg" \
  --label "org.opencontainers.image.revision=$rev" "$k"
echo "bygg-avbildning: $tagg byggd från $rev"
