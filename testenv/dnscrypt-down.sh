#!/usr/bin/env bash
# Stoppar resolvern och ombudet som dnscrypt-up.sh startade, via PID-filerna.
# Använder aldrig pkill -f.
#
#   testenv/dnscrypt-down.sh RUNDIR
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo "användning: $0 RUNDIR" >&2
  exit 2
fi
rundir="$1"
for n in resolver relay; do
  f="$rundir/$n.pid"
  [[ -f "$f" ]] || continue
  pid="$(cat "$f")"
  # Bara om pid fortfarande är en encrypted-dns (skyddar mot återanvänt pid).
  if kill -0 "$pid" 2>/dev/null && [[ "$(cat "/proc/$pid/comm" 2>/dev/null)" == encrypted-dns ]]; then
    kill "$pid"
    for i in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
    echo "stoppade $n (pid $pid)"
  else
    echo "$n kördes inte längre"
  fi
  rm -f "$f"
done
