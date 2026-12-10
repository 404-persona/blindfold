#!/usr/bin/env bash
# Mäter renderarens minne i Chromium över många uppslag på testsidan, utan
# DevTools och utan Playwright, i full form.
#
#   scripts/mat-minne.sh --csv NAMN.csv [--uppslag 150] [--rows 2048] [--cols 40960]
#
# Playwright kopplar in DevTools-protokollet, och då växer renderarens minne
# med varje uppslag (scripts/mat-sida.sh). Här startas Chromium direkt i
# headless-läge mot en kopia av sidans filer med scripts/mat-minne.js, som gör
# UPPSLAG uppslag i sidans worker efter varandra. Skriptet följer hur många
# frågor servern har tagit emot (/v1/seen) och skriver renderarens VmRSS
# efter första uppslaget och vart tionde, en JSON-rad per mätpunkt.
#
# Kräver: target/release/blindfold-builder och blindfold-server
# (scripts/mat-sida.sh bygger dem), pird (BF_PIRD, standard
# native/bazel-out/k8-opt/bin/pird/pird), web/dist/ (scripts/bygg-wasm.sh) och
# Playwrights Chromium (sökvägen tas ur den globala playwright-modulen, eller
# BF_CHROMIUM).
#
# Allt körs under taket (8 GB utan swap, 8 kärnor) och tar samma lås som
# scripts/test-capped.sh. Inget lämnar datorn: servern lyssnar på 127.0.0.1,
# och webbläsaren startas med en ny, tom profil. Slutkod 75: en annan körning
# pågår.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
export TMPDIR="${TMPDIR:-/tmp}"

die() { echo "mat-minne: $*" >&2; exit 1; }

csv="" uppslag=150 rows=2048 cols=40960
while [[ $# -gt 0 ]]; do
  case "$1" in
    --csv) csv="${2:?}"; shift 2 ;;
    --uppslag) uppslag="${2:?}"; shift 2 ;;
    --rows) rows="${2:?}"; shift 2 ;;
    --cols) cols="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "okänt argument $1 (se --help)" ;;
  esac
done
[[ -f "$csv" ]] || die "ange --csv NAMN.csv"
[[ "$uppslag" =~ ^[1-9][0-9]*$ && "$uppslag" -le 500 ]] || die "--uppslag 1 till 500 (/v1/seen har högst 500 poster)"

if [[ -z "${MAT_MINNE_INRE:-}" ]]; then
  exec 9>"$TMPDIR/blindfold-test.lock"
  flock -n 9 || { echo "mat-minne: en annan körning pågår redan, avbryter" >&2; exit 75; }
  rc=0
  MAT_MINNE_INRE=1 systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% \
    -- bash "$0" --csv "$csv" --uppslag "$uppslag" --rows "$rows" --cols "$cols" 9>&- || rc=$?
  exit "$rc"
fi

pird_bin="${BF_PIRD:-$repo/native/bazel-out/k8-opt/bin/pird/pird}"
builder="$repo/target/release/blindfold-builder"
server="$repo/target/release/blindfold-server"
for f in "$pird_bin" "$builder" "$server"; do [[ -x "$f" ]] || die "$f saknas"; done
[[ -f web/dist/blindfold.mjs && -f web/dist/blindfold.wasm ]] || die "web/dist/ saknas (scripts/bygg-wasm.sh)"
chrome="${BF_CHROMIUM:-$(node -e '
  const { createRequire } = require("node:module");
  const root = require("node:child_process").execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
  console.log(createRequire(root + "/x.js")("playwright").chromium.executablePath());')}"
[[ -x "$chrome" ]] || die "Chromium saknas: $chrome"

W="$(mktemp -d)"
PIDS=()
stada() {
  local p
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  rm -rf -- "$W"
}
trap stada EXIT

mkdir -p "$W/web/dist"
cp -- web/index.html web/worker.js "$W/web/"
cp -- web/dist/blindfold.mjs web/dist/blindfold.wasm "$W/web/dist/"
cp -- scripts/mat-minne.js "$W/web/"
printf '<!doctype html><html lang="sv"><head><meta charset="utf-8"><title>mätning</title><script type="module" src="mat-minne.js"></script></head><body></body></html>\n' >"$W/web/mat-minne.html"

"$builder" pir --input "$csv" --rows "$rows" --cols "$cols" --out "$W/db" --pird "$pird_bin" >"$W/builder.txt" 2>&1 \
  || { cat "$W/builder.txt" >&2; die "blindfold-builder misslyckades"; }
"$pird_bin" --db "$W/db/db.bin" --header "$W/db/header.json" --socket "$W/p.sock" >"$W/pird.txt" 2>&1 &
PIDS+=("$!")
for _ in $(seq 6000); do [[ -S "$W/p.sock" ]] && break; sleep 0.1; done
[[ -S "$W/p.sock" ]] || die "pird startade inte"
port="$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
"$server" --listen "127.0.0.1:$port" --pird-socket "$W/p.sock" --header "$W/db/header.json" --web "$W/web" >"$W/server.txt" 2>&1 &
PIDS+=("$!")
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$port/v1/header" && break; sleep 0.1; done
curl -sf -o /dev/null "http://127.0.0.1:$port/v1/header" || die "servern svarar inte"

namn="$(grep -v '^\s*\(#\|$\)' "$csv" | cut -d, -f1 | awk 'NR % 4000 == 1' | head -n 20 | paste -sd,)"
"$chrome" --headless=new --user-data-dir="$W/profil" --no-first-run --no-default-browser-check \
  --disable-gpu --disable-extensions --disable-background-networking --disable-component-update \
  "http://127.0.0.1:$port/mat-minne.html?n=$uppslag&namn=$namn" >"$W/chrome.txt" 2>&1 &
CHROME_PID=$!
PIDS+=("$CHROME_PID")

renderare() { # renderarens VmRSS i MB (största renderaren under Chromium)
  python3 -I - "$CHROME_PID" <<'EOF'
import sys
def kids(p):
    try:
        return open(f"/proc/{p}/task/{p}/children").read().split()
    except OSError:
        return []
todo, mb = [sys.argv[1]], 0
while todo:
    p = todo.pop()
    todo += kids(p)
    try:
        if b"--type=renderer" in open(f"/proc/{p}/cmdline", "rb").read():
            for rad in open(f"/proc/{p}/status"):
                if rad.startswith("VmRSS:"):
                    mb = max(mb, int(rad.split()[1]) // 1024)
    except OSError:
        pass
print(mb)
EOF
}

senast=-1
slut=$((SECONDS + 600))
while ((SECONDS < slut)); do
  c="$(curl -s "http://127.0.0.1:$port/v1/seen" | python3 -I -c 'import json, sys; print(len(json.load(sys.stdin)))')"
  if [[ "$c" != "$senast" ]] && { [[ "$c" == 1 ]] || ((c > 0 && c % 10 == 0)); }; then
    printf '{"uppslag":%s,"renderer_rss_mb":%s}\n' "$c" "$(renderare)"
    senast=$c
  fi
  ((c >= uppslag)) && break
  kill -0 "$CHROME_PID" 2>/dev/null || die "Chromium avslutades"
  sleep 0.2
done
((senast >= uppslag)) || die "bara $senast av $uppslag uppslag inom 600 s"
