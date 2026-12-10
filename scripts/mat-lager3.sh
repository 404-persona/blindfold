#!/usr/bin/env bash
# Mäter lager 3 i den lokala testmiljön: Anonymized DNSCrypt och ODoH.
#
#   scripts/mat-lager3.sh [N] [CSV]
#
# N uppslag (standard 50) per protokoll och namn, för www.secure.blindfold.example
# (signerad zon) och www.insecure.blindfold.example (bevisat osignerad zon).
# Testzonerna läggs under blindfold.example (bf-testdns --top), eftersom
# klienten besvarar namn under .test lokalt. Varje
# uppslag är ett eget anrop av `blindfold lookup NAMN --lager3 LISTA
# --trust-anchor ANKARE`, alltså utan lager 1 och 2. Skriptet redovisar median
# och p95 för väggklockan runt processen och för klientens egen tid för lager 3
# (raden `tid lager 3:`), och hur många frågor klienten skickade till ombudet per
# uppslag. Råvärdena skrivs till CSV om en sökväg ges.
#
# Allt körs under ett minnestak (systemd-run, 8 GB utan swap, 8 kärnor) och i en
# egen nätverksnamnrymd (unshare -rn) där bara loopback finns. Inget kan alltså
# nå utomstående resolvrar eller ombud. En egen PID-namnrymd gör att alla
# processer i mätningen dör om skriptet dör, även utan att fällan hinner köras.
# Frågorna räknas av en genomkoppling framför ombudet: för DNSCrypt varje
# UDP-datagram och varje TCP-meddelande (certifikatfrågan inräknad), för ODoH
# varje POST till ombudet.
#
# Kräver encrypted-dns i testenv/.bin (testenv/dnscrypt-up.sh installerar det
# första gången, se testenv/README.md). Skriptet bygger själv blindfold-cli
# (release) och testverktygen (debug) under taket.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
export TMPDIR="${TMPDIR:-/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
cap=(systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% --)

target_dir="${CARGO_TARGET_DIR:-$repo/target}"
[[ "$target_dir" = /* ]] || target_dir="$repo/$target_dir"

SECURE=www.secure.blindfold.example
INSECURE=www.insecure.blindfold.example
DNSPORT=5399
ODOH_TARGET=5450
ODOH_RELAY=5451
COUNT_DNSCRYPT=5460
COUNT_ODOH=5461

# Genomkoppling som räknar frågor till ombudet. Läge "dns": UDP och TCP med
# längdprefix. Läge "http": TCP, räknar förfrågningar som börjar med "POST /".
# Antalet skrivs till en fil efter varje fråga, innan frågan skickas vidare.
read -r -d '' COUNTER <<'EOF' || true
import os, socket, sys, threading
mode, lport, uport, cfile = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
up = ("127.0.0.1", uport)
lock = threading.Lock()
n = [0]

def bump(k=1):
    with lock:
        n[0] += k
        with open(cfile + ".tmp", "w") as f:
            f.write(str(n[0]))
        os.replace(cfile + ".tmp", cfile)

def frames(buf):
    while len(buf) >= 2:
        l = int.from_bytes(buf[:2], "big")
        if len(buf) < 2 + l:
            break
        bump()
        buf = buf[2 + l:]
    return buf

def posts(buf):
    k = buf.count(b"POST /")
    if k:
        bump(k)
    return buf[-5:]

def pipe(a, b, count):
    buf = b""
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            if count:
                buf = count(buf + d)
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def conn(c):
    try:
        u = socket.create_connection(up, timeout=10)
    except OSError:
        c.close()
        return
    u.settimeout(None)
    for x in (c, u):
        x.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t = threading.Thread(target=pipe, args=(u, c, None))
    t.start()
    pipe(c, u, frames if mode == "dns" else posts)
    t.join()
    c.close()
    u.close()

def udp(s):
    while True:
        data, src = s.recvfrom(65535)
        bump()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(5)
        try:
            u.sendto(data, up)
            r, _ = u.recvfrom(65535)
            s.sendto(r, src)
        except OSError:
            pass
        finally:
            u.close()

tl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tl.bind(("127.0.0.1", lport))
tl.listen(16)
if mode == "dns":
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(("127.0.0.1", lport))
    threading.Thread(target=udp, args=(us,), daemon=True).start()
bump(0)
while True:
    c, _ = tl.accept()
    threading.Thread(target=conn, args=(c,), daemon=True).start()
EOF

# ODoH-ombudets stämpel (typ 0x85) för ADDR, med ADDR som värdnamn och /proxy som sökväg.
read -r -d '' ODOH_RELAY_STAMP <<'EOF' || true
import base64, sys
addr = sys.argv[1].encode()
def lp(b):
    return bytes([len(b)]) + b
raw = bytes([0x85]) + (3).to_bytes(8, "little") + lp(addr) + b"\x00" + lp(addr) + lp(b"/proxy")
print("sdns://" + base64.urlsafe_b64encode(raw).decode().rstrip("="))
EOF

# Median, p95 (närmaste rang) och intervall per protokoll och namn.
read -r -d '' SUMMARY <<'EOF' || true
import csv, math, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1])))
def p95(v):
    v = sorted(v)
    return v[math.ceil(0.95 * len(v)) - 1]
def fmt(x):
    return f"{x:.1f}".replace(".", ",")
print("| Protokoll | Namn | Uppslag | Väggklocka, median | Väggklocka, p95 | Tid lager 3, median | Tid lager 3, p95 | Tid lager 3, intervall | Frågor per uppslag |")
print("|---|---|---|---|---|---|---|---|---|")
for proto in ("dnscrypt", "odoh"):
    for name in ("www.secure.blindfold.example", "www.insecure.blindfold.example"):
        r = [x for x in rows if x["protokoll"] == proto and x["namn"] == name]
        if not r:
            continue
        w = [float(x["vagg_ms"]) for x in r]
        l = [float(x["lager3_ms"]) for x in r]
        q = sorted({int(x["fragor"]) for x in r})
        qs = str(q[0]) if len(q) == 1 else f"{q[0]} till {q[-1]}"
        print(f"| {proto} | {name} | {len(r)} | {fmt(statistics.median(w))} | {fmt(p95(w))} | "
              f"{fmt(statistics.median(l))} | {fmt(p95(l))} | {fmt(min(l))} till {fmt(max(l))} | {qs} |")
b = [float(x["vagg_ms"]) for x in rows if x["protokoll"] == "grundtid"]
if b:
    print(f"\nProcessens grundtid (`blindfold` utan argument), median av {len(b)}: {fmt(statistics.median(b))} ms")
EOF

# ---- inne i namnrymden ----
inner() {
  # Globala, eftersom cleanup körs vid EXIT efter att funktionen lämnats.
  rundir="$1" n="$2" csv="$3"
  ip link set lo up
  local cli="$target_dir/release/blindfold"
  local dbg="$target_dir/debug"
  pids=()

  cleanup() {
    "$repo/testenv/dnscrypt-down.sh" "$rundir/dnscrypt" > /dev/null 2>&1 || true
    local p i alive
    for p in "${pids[@]}"; do
      kill "$p" 2>/dev/null || true
    done
    # Högst 5 sekunder för SIGTERM, sedan SIGKILL till samma PID (som dnscrypt-down.sh).
    for i in $(seq 1 50); do
      alive=0
      for p in "${pids[@]}"; do
        kill -0 "$p" 2>/dev/null && alive=1
      done
      [[ $alive -eq 0 ]] && break
      sleep 0.1
    done
    for p in "${pids[@]}"; do
      kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null
      wait "$p" 2>/dev/null || true
    done
  }
  trap cleanup EXIT

  wait_for() { # FIL SEKUNDER
    local i
    for i in $(seq 1 $(($2 * 20))); do
      [[ -s "$1" ]] && return 0
      sleep 0.05
    done
    echo "väntade förgäves på $1" >&2
    return 1
  }
  wait_tcp() { # PORT
    local i
    for i in $(seq 1 200); do
      ss -Hltn "sport = :$1" | grep -q "127.0.0.1:$1" && return 0
      sleep 0.05
    done
    echo "ingen lyssnar på 127.0.0.1:$1" >&2
    return 1
  }

  "$dbg/bf-testdns" --listen "127.0.0.1:$DNSPORT" --top blindfold.example --anchor-out "$rundir/anchor.ds" > "$rundir/testdns.log" 2>&1 &
  pids+=($!)
  wait_for "$rundir/anchor.ds" 20

  # Anonymized DNSCrypt: resolver 5443 och ombud 5444, räknare framför ombudet.
  "$repo/testenv/dnscrypt-up.sh" "$rundir/dnscrypt" "$DNSPORT" > "$rundir/dnscrypt-up.log"
  local rstamp
  rstamp="$(python3 -I -c 'import json,sys; print([s["stamp"] for s in json.load(open(sys.argv[1]))["servers"] if s["role"] == "resolver"][0])' "$rundir/dnscrypt/lager3.json")"
  python3 -I -c "$COUNTER" dns "$COUNT_DNSCRYPT" 5444 "$rundir/count-dnscrypt" > "$rundir/count-dnscrypt.log" 2>&1 &
  pids+=($!)
  wait_for "$rundir/count-dnscrypt" 10
  "$dbg/bf-stamp" list --relay "$("$dbg/bf-stamp" relay "127.0.0.1:$COUNT_DNSCRYPT")" --resolver "$rstamp" > "$rundir/dnscrypt.json"

  # ODoH: mål 5450 och ombud 5451, räknare framför ombudet.
  "$dbg/bf-odoh" target --listen "127.0.0.1:$ODOH_TARGET" --upstream "127.0.0.1:$DNSPORT" \
    --config-out "$rundir/odoh-target.stamp" --odoh-config-out "$rundir/odoh-target.cfg" > "$rundir/odoh-target.log" 2>&1 &
  pids+=($!)
  "$dbg/bf-odoh" relay --listen "127.0.0.1:$ODOH_RELAY" --allow-plain-target 127.0.0.1 > "$rundir/odoh-relay.log" 2>&1 &
  pids+=($!)
  python3 -I -c "$COUNTER" http "$COUNT_ODOH" "$ODOH_RELAY" "$rundir/count-odoh" > "$rundir/count-odoh.log" 2>&1 &
  pids+=($!)
  wait_for "$rundir/odoh-target.cfg" 20
  wait_for "$rundir/odoh-target.stamp" 20
  wait_for "$rundir/count-odoh" 10
  wait_tcp "$ODOH_TARGET"
  wait_tcp "$ODOH_RELAY"
  "$dbg/bf-stamp" list --relay "$(python3 -I -c "$ODOH_RELAY_STAMP" "127.0.0.1:$COUNT_ODOH")" \
    --resolver "$(cat "$rundir/odoh-target.stamp")" --odoh-config "$(cat "$rundir/odoh-target.cfg")" > "$rundir/odoh.json"

  echo "protokoll,namn,nr,slutkod,vagg_ms,lager3_ms,fragor,dnssec" > "$csv"
  local fails=0 proto name want i t0 t1 c0 c1 o code l3 dnssec
  for i in $(seq 1 "$n"); do
    t0=$(date +%s%N)
    "$cli" > /dev/null 2>&1 || true
    t1=$(date +%s%N)
    echo "grundtid,,$i,,$(( (t1 - t0) / 1000 )),,," >> "$csv"
  done
  for proto in dnscrypt odoh; do
    for name in "$SECURE" "$INSECURE"; do
      if [[ "$name" == "$SECURE" ]]; then want=validerat; else want=osignerat; fi
      for i in $(seq 1 "$n"); do
        c0=$(cat "$rundir/count-$proto")
        t0=$(date +%s%N)
        code=0
        o="$("$cli" lookup "$name" --lager3 "$rundir/$proto.json" --trust-anchor "$rundir/anchor.ds" 2>&1)" || code=$?
        t1=$(date +%s%N)
        c1=$(cat "$rundir/count-$proto")
        l3="$(sed -n 's/^tid lager 3: *\([0-9.]*\) ms$/\1/p' <<< "$o")"
        dnssec="$(sed -n 's/^DNSSEC: *//p' <<< "$o")"
        if [[ $code -ne 0 || "$dnssec" != "$want" || -z "$l3" ]] || ! grep -q '^lager:         3 (inte skyddat av Blindfold)$' <<< "$o"; then
          echo "uppslag $proto $name nr $i gav slutkod $code:" >&2
          echo "$o" >&2
          fails=$((fails + 1))
          continue
        fi
        echo "$proto,$name,$i,$code,$(( (t1 - t0) / 1000 )),$l3,$((c1 - c0)),$dnssec" >> "$csv"
      done
    done
  done
  # vagg_ms är skriven i mikrosekunder ovan, räknas om till ms här.
  python3 -I -c '
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
for r in rows:
    r["vagg_ms"] = "%.3f" % (int(r["vagg_ms"]) / 1000)
w = csv.DictWriter(open(sys.argv[1], "w", newline=""), fieldnames=rows[0].keys())
w.writeheader()
w.writerows(rows)
' "$csv"
  [[ $fails -eq 0 ]] || { echo "$fails uppslag misslyckades" >&2; return 1; }
}

if [[ "${1:-}" == "--inner" ]]; then
  shift
  inner "$@"
  exit $?
fi

n="${1:-50}"
csv_out="${2:-}"
[[ "$n" =~ ^[0-9]+$ && "$n" -ge 1 ]] || { echo "användning: $0 [N] [CSV]" >&2; exit 2; }
for t in testenv/.bin/bin/encrypted-dns testenv/.bin/loopback/bin/encrypted-dns; do
  [[ -x "$repo/$t" ]] || { echo "$t saknas: kör testenv/dnscrypt-up.sh en gång (se testenv/README.md)" >&2; exit 1; }
done

(cd "$repo" && "${cap[@]}" "$HOME/.cargo/bin/cargo" build -q --release -p blindfold-cli)
(cd "$repo" && "${cap[@]}" "$HOME/.cargo/bin/cargo" build -q -p blindfold-testenv)

rundir="$(mktemp -d "$TMPDIR/bf-mat-lager3.XXXXXX")"
trap 'rm -rf "$rundir"' EXIT
csv="$rundir/matning.csv"
# Egen PID-namnrymd: skriptet inne i namnrymden är dess första process. Dör det,
# även av SIGKILL, dödar kärnan alla processer i namnrymden. --kill-child gör
# samma sak om unshare själv dödas.
"${cap[@]}" unshare -rn --fork --pid --mount-proc --kill-child -- "$0" --inner "$rundir" "$n" "$csv"
python3 -I -c "$SUMMARY" "$csv"
[[ -z "$csv_out" ]] || cp "$csv" "$csv_out"
