#!/usr/bin/env bash
# Bygger testsidans katalog: exakt sidans filer och de två filerna i
# web/dist/, och SHA256SUMS över dem.
#
#   scripts/bygg-web.sh UTKATALOG               # bygger wasm (bygg-wasm.sh) och katalogen
#   scripts/bygg-web.sh --rent UTKATALOG        # som ovan, wasm från början (bygg-wasm.sh --rent)
#   scripts/bygg-web.sh --utan-wasm UTKATALOG   # bara katalogen, av befintliga web/dist/
#   scripts/bygg-web.sh --med-andringar ...     # tillåt ändringar som inte är incheckade
#
# Resultat:
#   UTKATALOG/web/          sidorna index.html, installera.html, om.html, sa-fungerar.html,
#                           teknik.html och vad-servern-ser.html, samma sidor
#                           på engelska i en/, bilderna i bilder/ (NAMN-sv.svg
#                           och NAMN-en.svg), app.js, worker.js, seen.js,
#                           kopiera.js, style.css, ikon.png, dist/blindfold.mjs och
#                           dist/blindfold.wasm. Inga andra filer ur web/dist/
#                           (en kvarglömd fil där skulle annars levereras), och
#                           aldrig web/tests.
#   UTKATALOG/SHA256SUMS    sha256sum över filerna i web/, sorterade (LC_ALL=C).
#
# Listan är densamma som PAGE_FILES i web/tests/miljo.mjs, vilket
# scripts/test-deploy.sh kontrollerar. scripts/bygg-avbildning.sh bygger
# avbildningens web/ med det här skriptet (--utan-wasm).
#
# Filerna får läget 0644 (kataloger 0755) och tiden SOURCE_DATE_EPOCH, som
# standard tiden för senaste commit. Två byggen av samma commit ska ge samma
# SHA256SUMS: jämför med `diff` eller `cmp`.
#
# web/dist/ ska vara byggd av källorna i HEAD: stämpeln web/dist/byggd-av som
# scripts/bygg-wasm.sh skriver ska stämma med HEAD (bygg-wasm.sh --stampel)
# och med filerna. Annars vägrar skriptet, också med --utan-wasm.
#
# Skriptet vägrar bygga när web/, crates/, native/ eller scripts/ har
# ändringar som inte är incheckade (även nya filer som git inte ignorerar).
# Byggd ur sådana filer gäller summorna inte commiten, och servern kan ge en
# ändrad fil samma ETag (storlek och tid) som den gamla, så att webbläsaren
# behåller den gamla. Med --med-andringar byggs katalogen ändå, med en
# varning i utdata.
#
# UTKATALOG får inte finnas, eller vara en tom katalog.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
export TMPDIR="${TMPDIR:-/tmp}"

SIDOR=(index.html installera.html om.html sa-fungerar.html teknik.html vad-servern-ser.html)
BILDER=(
  uppslag tre-lager blind-fraga servern-ser efterat
  arkitektur lager1 lager2 lager3 sa-fungerar-blindfold
)
SIDFILER=(app.js worker.js seen.js kopiera.js style.css ikon.png)
for s in "${SIDOR[@]}"; do SIDFILER+=("$s" "en/$s"); done
for b in "${BILDER[@]}"; do SIDFILER+=("bilder/$b-sv.svg" "bilder/$b-en.svg"); done
# Underkatalogerna i web/ som sidans filer ligger i (utom dist/).
SIDKATALOGER=(en bilder)

# Det enda ur web/dist/ som sidan hämtar (worker.js importerar blindfold.mjs,
# som hämtar blindfold.wasm).
DISTFILER=(blindfold.mjs blindfold.wasm)

die() { echo "bygg-web: $*" >&2; exit 1; }

wasm=1
wasm_flagga=()
med_andringar=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --utan-wasm) wasm=""; shift ;;
    --rent) wasm_flagga=(--rent); shift ;;
    --med-andringar) med_andringar=1; shift ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    -*) die "okänt argument $1 (se --help)" ;;
    *) break ;;
  esac
done
[[ $# -eq 1 ]] || die "ange en UTKATALOG (se --help)"
ut="$1"
[[ -z "$wasm" && ${#wasm_flagga[@]} -gt 0 ]] && die "--rent och --utan-wasm går inte ihop"

if [[ -e "$ut" || -L "$ut" ]]; then
  [[ -d "$ut" && ! -L "$ut" && -z "$(ls -A -- "$ut")" ]] || die "$ut finns redan och är inte en tom katalog"
fi

andringar="$(git -C "$root" status --porcelain --untracked-files=all -- web crates native scripts)"
if [[ -n "$andringar" ]]; then
  if [[ -z "$med_andringar" ]]; then
    printf '%s\n' "$andringar" >&2
    die "ändringar som inte är incheckade (ovan): checka in dem, eller bygg med --med-andringar"
  fi
  echo "bygg-web: VARNING: byggt med ändringar som inte är incheckade; SHA256SUMS gäller inte commiten $(git -C "$root" rev-parse --short HEAD), och en ändrad fil kan få samma ETag som förut" >&2
fi

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
fi
export SOURCE_DATE_EPOCH
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH är inget heltal"

if [[ -n "$wasm" ]]; then
  bash "$root/scripts/bygg-wasm.sh" "${wasm_flagga[@]}"
fi

for d in "${SIDKATALOGER[@]}"; do
  [[ -d "web/$d" && ! -L "web/$d" ]] || die "web/$d saknas eller är en länk"
done
for f in "${SIDFILER[@]}"; do
  [[ -f "web/$f" && ! -L "web/$f" ]] || die "web/$f saknas eller är en länk"
done
[[ -f web/dist/blindfold.mjs && -f web/dist/blindfold.wasm ]] \
  || die "web/dist/ saknar blindfold.mjs eller blindfold.wasm (scripts/bygg-wasm.sh)"
[[ -d web/dist && ! -L web/dist && ! -L web/dist/blindfold.mjs && ! -L web/dist/blindfold.wasm ]] \
  || die "web/dist/ eller filerna i den är länkar"

# Stämpeln: web/dist/ byggd av källorna i HEAD, utan ändringar, och filerna
# är de som byggdes.
stampel_fel=""
if [[ ! -f web/dist/byggd-av || -L web/dist/byggd-av ]]; then
  stampel_fel="web/dist/byggd-av saknas"
else
  vantad="$(
    printf 'ändrade-källor nej\n'
    bash "$root/scripts/bygg-wasm.sh" --stampel
    for f in "${DISTFILER[@]}"; do
      printf 'fil %s %s\n' "$f" "$(sha256sum <"web/dist/$f" | cut -d' ' -f1)"
    done
  )"
  if [[ "$(cat web/dist/byggd-av)" != "$vantad" ]]; then
    stampel_fel="web/dist/ är inte byggd av källorna i HEAD $(git -C "$root" rev-parse --short HEAD), eller filerna är ändrade efter bygget"
  fi
fi
if [[ -n "$stampel_fel" ]]; then
  [[ -n "$med_andringar" ]] || die "$stampel_fel: kör scripts/bygg-wasm.sh (eller bygg-web.sh utan --utan-wasm)"
  echo "bygg-web: VARNING: $stampel_fel" >&2
fi

install -d -m 0755 -- "$ut" "$ut/web" "$ut/web/dist"
for d in "${SIDKATALOGER[@]}"; do
  install -d -m 0755 -- "$ut/web/$d"
done
for f in "${SIDFILER[@]}"; do
  install -m 0644 -- "web/$f" "$ut/web/$f"
done
for f in "${DISTFILER[@]}"; do
  install -m 0644 -- "web/dist/$f" "$ut/web/dist/$f"
done

(cd "$ut" && find web -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) >"$ut/SHA256SUMS"
chmod 0644 "$ut/SHA256SUMS"
find "$ut/web" "$ut/SHA256SUMS" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

echo "bygg-web: $ut/web och $ut/SHA256SUMS (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
