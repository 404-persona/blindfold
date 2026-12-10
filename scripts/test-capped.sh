#!/usr/bin/env bash
# Kör cargo test inom ett tak för minne och processor, så att ett test som drar
# för mycket bara dödar sig självt och aldrig fryser datorn.
#
#   scripts/test-capped.sh [cargo test-argument ...] [-- testargument ...]
#
# Tak (kan ändras med miljövariabler):
#   BF_MEM_MAX   minne för hela körningen, standard 8G
#   BF_CPU       processortak i procent, standard 800% (8 kärnor)
#   BF_THREADS   parallella tester per testprogram, standard 4
# Swap är avstängd i taket: hellre att körningen avbryts än att datorn swappar.
#
# Kör aldrig flera sådana körningar samtidigt och aldrig i en loop med &.
set -euo pipefail
cd "$(dirname "$0")/.."
export TMPDIR="${TMPDIR:-/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
mem="${BF_MEM_MAX:-8G}"
cpu="${BF_CPU:-800%}"
threads="${BF_THREADS:-4}"

lock="$TMPDIR/blindfold-test.lock"
exec 9>"$lock"
if ! flock -n 9; then
  echo "test-capped: en annan testkörning pågår redan, avbryter" >&2
  exit 75
fi

cargo_args=()
test_args=()
seen_sep=0
for a in "$@"; do
  if [[ $seen_sep -eq 0 && "$a" == "--" ]]; then seen_sep=1; continue; fi
  if [[ $seen_sep -eq 0 ]]; then cargo_args+=("$a"); else test_args+=("$a"); fi
done

# Låset hålls av det här skalet. Barnen får inte ärva det (9>&-), annars
# håller Bazels bakgrundsserver låset kvar efter körningen.
systemd-run --user --scope -q \
  -p MemoryMax="$mem" -p MemorySwapMax=0 -p CPUQuota="$cpu" \
  -- "$HOME/.cargo/bin/cargo" test "${cargo_args[@]}" -- --test-threads="$threads" "${test_args[@]}" 9>&-
