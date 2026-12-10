#!/usr/bin/env bash
# Startar en DNSCrypt-resolver (127.0.0.1:5443) och ett Anonymized DNSCrypt-ombud
# (127.0.0.1:5444) för lager 3, allt på loopback.
#
#   testenv/dnscrypt-up.sh RUNDIR DNSPORT
#
# DNSPORT är porten där bf-testdns lyssnar på 127.0.0.1 (resolverns uppström).
# Skriver i RUNDIR: resolver.toml, relay.toml, *.state, *.log, *.pid, lager3.json.
# Stoppa med testenv/dnscrypt-down.sh RUNDIR.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "användning: $0 RUNDIR DNSPORT" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
rundir="$1"
dnsport="$2"
mkdir -p "$rundir"
rundir="$(cd "$rundir" && pwd)"

export TMPDIR="${TMPDIR:-/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
cap=(systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% --)

stock="$here/.bin/bin/encrypted-dns"
# Ombudet kräver en patchad kopia. encrypted-dns 0.9.22 vägrar vidarebefordra till
# icke-globala adresser (anonymized_dns.rs: IpExt::is_global) och har ingen
# inställning för att tillåta loopback. Därför byggs en kopia där den raden
# även släpper igenom ip.is_loopback(). Ändringen finns bara i testmiljön.
loop="$here/.bin/loopback/bin/encrypted-dns"

if [[ ! -x "$stock" ]]; then
  "${cap[@]}" "$HOME/.cargo/bin/cargo" install --locked --root "$here/.bin" encrypted-dns@0.9.22
fi
if [[ ! -x "$loop" ]]; then
  src="$here/.bin/src/encrypted-dns-0.9.22"
  if [[ ! -d "$src" ]]; then
    mkdir -p "$here/.bin/src"
    cp -r "$(ls -d "$HOME"/.cargo/registry/src/*/encrypted-dns-0.9.22 | head -n1)" "$here/.bin/src/"
  fi
  sed -i 's|ensure!(IpExt::is_global(&ip), "Forbidden upstream address");|ensure!(IpExt::is_global(\&ip) \|\| ip.is_loopback(), "Forbidden upstream address");|' "$src/src/anonymized_dns.rs"
  grep -q 'ip.is_loopback()' "$src/src/anonymized_dns.rs" || { echo "patchen för loopback passade inte" >&2; exit 1; }
  grep -q '^\[workspace\]' "$src/Cargo.toml" || printf '\n[workspace]\n' >> "$src/Cargo.toml"
  "${cap[@]}" "$HOME/.cargo/bin/cargo" install --locked --root "$here/.bin/loopback" --path "$src"
fi

# Samma målkatalog som cargo: $CARGO_TARGET_DIR (relativ till repot) eller repo/target.
target_dir="${CARGO_TARGET_DIR:-$repo/target}"
[[ "$target_dir" = /* ]] || target_dir="$repo/$target_dir"
bf_stamp="$target_dir/debug/bf-stamp"
if [[ ! -x "$bf_stamp" ]]; then
  (cd "$repo" && "${cap[@]}" "$HOME/.cargo/bin/cargo" build -p blindfold-testenv)
fi

for n in resolver relay; do
  if [[ -f "$rundir/$n.pid" ]] && kill -0 "$(cat "$rundir/$n.pid")" 2>/dev/null; then
    echo "$n kör redan (pid $(cat "$rundir/$n.pid")), kör dnscrypt-down.sh först" >&2
    exit 1
  fi
done

example="$(ls -d "$HOME"/.cargo/registry/src/*/encrypted-dns-0.9.22 | head -n1)/example-encrypted-dns.toml"

# make_config NAME LOCAL_ADDR PROVIDER ANONYMIZED(true|false)
make_config() {
  awk -v name="$1" -v addr="$2" -v prov="$3" -v anon="$4" -v dir="$rundir" -v up="127.0.0.1:$dnsport" '
    /^\[/ { sect = $0 }
    /^listen_addrs = \[/ { print "listen_addrs = [ { local = \"" addr "\", external = \"" addr "\" } ]"; skip = 1; next }
    skip == 1 { if ($0 ~ /^\]/) { skip = 0 } ; next }
    /^upstream_addrs = / && $0 !~ /^#/ { print "upstream_addrs = [\"" up "\"]"; next }
    /^state_file = / { print "state_file = \"" dir "/" name ".state\""; next }
    /^provider_name = / { print "provider_name = \"" prov "\""; next }
    /^pq_enabled = / { print "pq_enabled = false"; next }
    sect == "[anonymized_dns]" && /^enabled = / { print "enabled = " anon; next }
    { print }
  ' "$example" > "$rundir/$1.toml"
}
# Exemplets listen_addrs är en flerradig lista, därför skip-grenen ovan.
make_config resolver 127.0.0.1:5443 2.dnscrypt-cert.test-resolver false
make_config relay 127.0.0.1:5444 2.dnscrypt-cert.test-relay true

# Resolverns stämpel (skapar också nyckeln i state-filen).
stamp="$("$stock" -c "$rundir/resolver.toml" --dry-run 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/.*DNS Stamp: \(sdns:\/\/[A-Za-z0-9_-]*\).*/\1/p' | head -n1)"
[[ -n "$stamp" ]] || { echo "fick ingen stämpel av encrypted-dns" >&2; exit 1; }
relay_stamp="$("$bf_stamp" relay 127.0.0.1:5444)"
"$bf_stamp" list --relay "$relay_stamp" --resolver "$stamp" > "$rundir/lager3.json"

start() { # NAME BINARY
  nohup "$2" -c "$rundir/$1.toml" > "$rundir/$1.log" 2>&1 &
  echo $! > "$rundir/$1.pid"
}
start resolver "$stock"
start relay "$loop"

# Stoppar en av våra processer via PID-filen (samma kontroll som dnscrypt-down.sh).
stop_one() {
  local f="$rundir/$1.pid" pid
  [[ -f "$f" ]] || return 0
  pid="$(cat "$f")"
  if kill -0 "$pid" 2>/dev/null && [[ "$(cat "/proc/$pid/comm" 2>/dev/null)" == encrypted-dns ]]; then
    kill "$pid"
  fi
  rm -f "$f"
}
fail() {
  echo "$1" >&2
  stop_one resolver
  stop_one relay
  exit 1
}

# Lyssnar processen NAMN (via sin PID-fil) på 127.0.0.1:PORT med protokoll u (UDP) eller t (TCP)?
# Kontrollerar att det är just vår process som äger uttaget, inte något annat.
listening() {
  local pid
  pid="$(cat "$rundir/$3.pid")"
  ss -Hlnp"$1" "sport = :$2" | grep -F "127.0.0.1:$2" | grep -q "pid=$pid,"
}

ready=0
for i in $(seq 1 100); do
  if listening u 5443 resolver && listening t 5443 resolver && listening u 5444 relay && listening t 5444 relay; then
    ready=1
    break
  fi
  for n in resolver relay; do
    kill -0 "$(cat "$rundir/$n.pid")" 2>/dev/null || fail "$n dog under start, se $rundir/$n.log"
  done
  sleep 0.1
done
[[ $ready -eq 1 ]] || fail "resolvern och ombudet lyssnade inte på 127.0.0.1 (5443 och 5444) inom 10 sekunder, se loggarna i $rundir"

echo "resolver  127.0.0.1:5443  pid $(cat "$rundir/resolver.pid")  uppström 127.0.0.1:$dnsport"
echo "ombud     127.0.0.1:5444  pid $(cat "$rundir/relay.pid")"
echo "lista     $rundir/lager3.json"
