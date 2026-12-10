#!/usr/bin/env bash
# Mäter testsidan i headless Chromium mot blindfold-server --web och pird på
# 127.0.0.1, i full form.
#
#   scripts/mat-sida.sh --csv NAMN.csv [--rows 2048] [--cols 40960]
#                       [--uppslag 6] [--strypning 4] [--ut KATALOG]
#
# 1. Bygger blindfold-builder och blindfold-server (release) och sidans
#    katalog med scripts/bygg-web.sh --utan-wasm (web/dist/ måste finnas,
#    scripts/bygg-wasm.sh).
# 2. Bygger en PIR-databas av NAMN.csv (raderna name,ttl,a,aaaa[,s|u], som
#    blindfold-builder tranco skriver) i formen ROWS x COLS.
# 3. Startar pird och blindfold-server på 127.0.0.1 och kör scripts/mat-sida.mjs:
#    UPPSLAG namn ur filen (det sista finns inte i databasen) slås upp efter
#    varandra på sidan, och sedan en gång till med huvudtråden strypt
#    STRYPNING gånger (0 hoppar över det steget).
# 4. Stoppar processerna via PID och tar bort databasen.
#
# Tiderna beror på formen, inte på hur många namn filen har. Resultatet skrivs
# till KATALOG (sida.jsonl, strypt.jsonl, logg.txt) om --ut ges.
#
# Allt körs under taket (8 GB utan swap, 8 kärnor) och tar samma lås som
# scripts/test-capped.sh, så att ingen testkörning går samtidigt. Inget lämnar
# datorn: servern lyssnar på 127.0.0.1 och webbläsaren är fristående och
# utloggad. Slutkod 75: en annan körning pågår.
#
# Miljövariabler:
#   BF_PIRD   standard native/bazel-out/k8-opt/bin/pird/pird
#             (bygg den enligt docs/etapp1-RESULTAT.md)
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
export TMPDIR="${TMPDIR:-/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
cap=(systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% --)

die() { echo "mat-sida: $*" >&2; exit 1; }

csv="" rows=2048 cols=40960 uppslag=6 strypning=4 ut=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --csv) csv="${2:?}"; shift 2 ;;
    --rows) rows="${2:?}"; shift 2 ;;
    --cols) cols="${2:?}"; shift 2 ;;
    --uppslag) uppslag="${2:?}"; shift 2 ;;
    --strypning) strypning="${2:?}"; shift 2 ;;
    --ut) ut="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) die "okänt argument $1 (se --help)" ;;
  esac
done
[[ -f "$csv" ]] || die "ange --csv NAMN.csv"
[[ "$uppslag" =~ ^[0-9]+$ && "$uppslag" -ge 3 ]] || die "--uppslag minst 3"
[[ "$strypning" =~ ^[0-9]+$ ]] || die "--strypning är ett heltal"

exec 9>"$TMPDIR/blindfold-test.lock"
flock -n 9 || { echo "mat-sida: en annan körning pågår redan, avbryter" >&2; exit 75; }

pird_bin="${BF_PIRD:-$repo/native/bazel-out/k8-opt/bin/pird/pird}"
[[ -x "$pird_bin" ]] || die "$pird_bin saknas (bygg pird enligt docs/etapp1-RESULTAT.md)"
target_dir="${CARGO_TARGET_DIR:-$repo/target}"
[[ "$target_dir" = /* ]] || target_dir="$repo/$target_dir"

W="$(mktemp -d)"
PIRD_PID="" SRV_PID=""
stada() {
  local p
  for p in "$SRV_PID" "$PIRD_PID"; do
    [[ -n "$p" ]] || continue
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf -- "$W"
}
trap stada EXIT
logg() { echo "mat-sida: $*" | tee -a "$W/logg.txt"; }
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

"${cap[@]}" "$HOME/.cargo/bin/cargo" build -q --release -p blindfold-builder -p blindfold-server
bash "$repo/scripts/bygg-web.sh" --utan-wasm "$W/sida" >/dev/null

logg "databas av $csv ($(grep -cv '^\s*\(#\|$\)' "$csv") rader), form $rows x $cols"
t=$(date +%s%N)
"${cap[@]}" "$target_dir/release/blindfold-builder" pir --input "$csv" \
  --rows "$rows" --cols "$cols" --out "$W/db" --pird "$pird_bin" >"$W/builder.txt" 2>&1 \
  || { cat "$W/builder.txt" >&2; die "blindfold-builder misslyckades"; }
logg "bygget av databasen: $(ms "$t") ms, db.bin $(stat -c %s "$W/db/db.bin") byte"

t=$(date +%s%N)
"${cap[@]}" "$pird_bin" --db "$W/db/db.bin" --header "$W/db/header.json" \
  --socket "$W/pird.sock" >"$W/pird.txt" 2>&1 &
PIRD_PID=$!
for _ in $(seq 6000); do
  [[ -S "$W/pird.sock" ]] && break
  kill -0 "$PIRD_PID" 2>/dev/null || { cat "$W/pird.txt" >&2; die "pird avslutades"; }
  sleep 0.1
done
[[ -S "$W/pird.sock" ]] || die "pird startade inte"
logg "pird läste in databasen: $(ms "$t") ms"

port="$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
"${cap[@]}" "$target_dir/release/blindfold-server" --listen "127.0.0.1:$port" \
  --pird-socket "$W/pird.sock" --header "$W/db/header.json" --web "$W/sida/web" >"$W/server.txt" 2>&1 &
SRV_PID=$!
for _ in $(seq 100); do
  curl -s -o /dev/null "http://127.0.0.1:$port/v1/header" && break
  sleep 0.1
done
curl -sf -o /dev/null "http://127.0.0.1:$port/v1/header" || die "servern svarar inte"

# UPPSLAG-1 namn jämnt utspridda i filen och ett som inte finns.
mapfile -t namn < <(grep -v '^\s*\(#\|$\)' "$csv" | cut -d, -f1 \
  | awk -v n=$((uppslag - 1)) '{a[NR]=$0} END {for (i = 0; i < n; i++) print a[int(1 + i * (NR - 1) / (n > 1 ? n - 1 : 1))]}')
namn+=("finns-inte.blindfold.test")

url="http://127.0.0.1:$port/"
logg "sidan: ${#namn[@]} uppslag"
"${cap[@]}" node "$repo/scripts/mat-sida.mjs" "$url" "${namn[@]}" | tee "$W/sida.jsonl"
if [[ "$strypning" -gt 1 ]]; then
  logg "huvudtråden strypt ${strypning} gånger"
  "${cap[@]}" node "$repo/scripts/mat-sida.mjs" "$url" "${namn[@]}" --strypning "$strypning" | tee "$W/strypt.jsonl"
fi

# Serverns och pirds utdata ska inte innehålla något av namnen.
for n in "${namn[@]}"; do
  ! grep -qiF -- "$n" "$W/server.txt" "$W/pird.txt" || die "namnet $n finns i serverns eller pirds utdata"
done
logg "inget av namnen finns i serverns eller pirds utdata"

if [[ -n "$ut" ]]; then
  mkdir -p -- "$ut"
  cp -- "$W/sida.jsonl" "$W/logg.txt" "$ut/"
  [[ -f "$W/strypt.jsonl" ]] && cp -- "$W/strypt.jsonl" "$ut/"
  cp -- "$W/db/header.json" "$ut/header.json"
fi
