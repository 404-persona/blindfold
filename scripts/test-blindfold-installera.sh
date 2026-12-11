#!/usr/bin/env bash
# Provar scripts/blindfold-installera.sh i torrkörning, utan nät och utan root.
#
#   scripts/test-blindfold-installera.sh
#
# curl, id och uname ersätts med attrapper först i PATH. curl läser filerna ur en
# falsk release-katalog under $TMPDIR i stället för att hämta något. Arkivens
# installera.sh skriver bara ut sina argument. Fallen: rätt arkiv installeras på
# Linux x86_64, Linux aarch64 och Mac; fel summa, saknad rad, otillåten sökväg i
# arkivet, fel release-adress, inte root och okänd processor stoppas innan
# installera.sh körs.

set -euo pipefail

rot="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
skript="$rot/scripts/blindfold-installera.sh"
arb="$(mktemp -d "${TMPDIR:-/tmp}/test-bf-installera.XXXXXX")"
trap 'rm -rf -- "$arb"' EXIT

fel=0
ok() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FEL  %s\n' "$1"; fel=1; }

mkdir -p "$arb/bin" "$arb/release"
cat > "$arb/bin/curl" <<'EOF'
#!/usr/bin/env bash
# Attrapp: sista argumentet är URL:en, argumentet efter -o är målfilen.
ut=""; url=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) ut="$2"; shift 2 ;; *) url="$1"; shift ;; esac
done
namn="${url##*/}"
[[ -f "$FALSK_RELEASE/$namn" ]] || exit 22
cp -- "$FALSK_RELEASE/$namn" "$ut"
printf '%s\n' "$url" >> "$FALSK_RELEASE/hamtat.log"
EOF
cat > "$arb/bin/id" <<'EOF'
#!/usr/bin/env bash
echo "${FALSK_UID:-0}"
EOF
cat > "$arb/bin/uname" <<'EOF'
#!/usr/bin/env bash
case "$1" in -s) echo "$FALSK_OS" ;; -m) echo "$FALSK_ARCH" ;; esac
EOF
chmod +x "$arb/bin/"*

# Ett arkiv med blindfold/installera.sh som skriver ut sina argument.
gor_arkiv() {
  local namn="$1" k="$arb/bygg-$1"
  mkdir -p "$k/blindfold"
  # shellcheck disable=SC2016 # expanderas av det skrivna skriptet
  printf '#!/usr/bin/env bash\necho "INSTALLERA KÖRD: $*"\necho "LÄGEN: $(stat -c %%a ../.. .. . installera.sh | tr "\\n" " ")"\n' > "$k/blindfold/installera.sh"
  chmod 0600 "$k/blindfold/installera.sh"; chmod 0700 "$k/blindfold"
  tar -czf "$arb/release/$namn" -C "$k" blindfold
}
for a in blindfold-linux-x86_64.tar.gz blindfold-linux-aarch64.tar.gz blindfold-macos.tar.gz; do gor_arkiv "$a"; done
(cd "$arb/release" && sha256sum blindfold-*.tar.gz > SHA256SUMS)

kor() {
  # kor OS ARCH [UID] -- flaggor; skriver utdata till $arb/ut, returnerar slutkoden.
  local os="$1" arch="$2" uid="$3"; shift 3
  set +e
  FALSK_RELEASE="$arb/release" FALSK_OS="$os" FALSK_ARCH="$arch" FALSK_UID="$uid" \
    PATH="$arb/bin:$PATH" bash "$skript" "$@" > "$arb/ut" 2>&1
  local k=$?
  set -e
  return $k
}

for fall in "Linux x86_64 blindfold-linux-x86_64.tar.gz" "Linux aarch64 blindfold-linux-aarch64.tar.gz" \
            "Darwin arm64 blindfold-macos.tar.gz" "Darwin x86_64 blindfold-macos.tar.gz"; do
  read -r os arch arkiv <<< "$fall"
  : > "$arb/release/hamtat.log"
  if kor "$os" "$arch" 0 --server https://exempel.invalid && grep -q "INSTALLERA KÖRD: --server https://exempel.invalid" "$arb/ut" \
     && grep -q "/latest/download/$arkiv\$" "$arb/release/hamtat.log"; then
    ok "$os $arch: hämtar $arkiv, kontrollerar och kör installera.sh med flaggorna"
  else
    fail "$os $arch"; cat "$arb/ut"
  fi
done

# installera.sh på Linux läser paketet som den som körde sudo: allt ska gå
# att läsa för andra (en katalog från mktemp är annars 0700).
kor Linux x86_64 0 >/dev/null || true
if grep -q "^LÄGEN: 755 755 755 644 \$" "$arb/ut"; then
  ok "paketet går att läsa för den som körde sudo"
else
  fail "lägena"; cat "$arb/ut"
fi

kor Linux x86_64 0 --release https://github.com/404-persona/blindfold/releases/download/v9.9.9 >/dev/null || true
if grep -q "INSTALLERA KÖRD" "$arb/ut" && grep -q "/releases/download/v9.9.9/blindfold-linux-x86_64.tar.gz" "$arb/release/hamtat.log"; then
  ok "--release väljer en annan release"
else
  fail "--release"; cat "$arb/ut"
fi

stoppas() {
  # stoppas BESKRIVNING MÖNSTER OS ARCH UID [flaggor]
  local beskr="$1" monster="$2"; shift 2
  if kor "$@"; then fail "$beskr: slutkod 0"; cat "$arb/ut"; return; fi
  if grep -q "INSTALLERA KÖRD" "$arb/ut"; then fail "$beskr: installera.sh kördes"; cat "$arb/ut"; return; fi
  if grep -q -- "$monster" "$arb/ut"; then ok "$beskr stoppas"; else fail "$beskr: fel meddelande"; cat "$arb/ut"; fi
}

stoppas "inte root" "kör skriptet som root" Linux x86_64 1000
stoppas "okänd processor" "stöds inte" Linux riscv64 0
stoppas "Windows" "stöds inte" MINGW64_NT x86_64 0
stoppas "release utanför github.com" "måste börja med https://github.com/" Linux x86_64 0 --release https://github.com.ond.example/x
stoppas "release över http" "måste börja med https://github.com/" Linux x86_64 0 --release http://github.com/404-persona/blindfold/releases/latest/download

cp "$arb/release/SHA256SUMS" "$arb/SHA256SUMS.bra"
# Första tecknet i summan byts alltid mot ett annat (0 mot 1, annat mot 0).
awk '/blindfold-linux-x86_64/ { $1 = (substr($1, 1, 1) == "0" ? "1" : "0") substr($1, 2) } { print }' \
  "$arb/SHA256SUMS.bra" > "$arb/release/SHA256SUMS"
cmp -s "$arb/SHA256SUMS.bra" "$arb/release/SHA256SUMS" && { echo "summan ändrades inte"; exit 1; }
stoppas "fel SHA-256" "SHA-256 stämmer inte" Linux x86_64 0
grep -v linux-x86_64 "$arb/SHA256SUMS.bra" > "$arb/release/SHA256SUMS"
stoppas "saknad rad i SHA256SUMS" "ingen giltig rad" Linux x86_64 0

# Ett arkiv med ../ i en sökväg, med rätt summa.
mkdir -p "$arb/ond/blindfold"
printf 'x\n' > "$arb/ond/blindfold/installera.sh"
printf 'x\n' > "$arb/ond/utanfor"
(cd "$arb/ond/blindfold" && tar -P -czf "$arb/release/blindfold-linux-x86_64.tar.gz" installera.sh ../utanfor)
(cd "$arb/release" && sha256sum blindfold-*.tar.gz > SHA256SUMS)
stoppas "arkiv med ../" "otillåten sökväg" Linux x86_64 0

if shellcheck "$skript" "$rot/scripts/test-blindfold-installera.sh"; then ok "shellcheck"; else fail "shellcheck"; fi

if [[ $fel == 0 ]]; then echo "Alla kontroller gick igenom"; else echo "Något gick fel"; exit 1; fi
