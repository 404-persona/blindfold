#!/usr/bin/env bash
# Hämtar Blindfold för den här datorn från GitHub och installerar det.
#
#   curl -fsSL https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh | sudo bash
#
# eller, för den som vill läsa skriptet först:
#
#   curl -fsSLO https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh
#   less blindfold-installera.sh
#   sudo bash blindfold-installera.sh
#
# Skriptet gör fyra saker och inget annat:
#   1. tar reda på om datorn är Linux eller Mac och vilken processor den har;
#   2. hämtar rätt arkiv (blindfold-linux-x86_64.tar.gz, blindfold-linux-aarch64.tar.gz
#      eller blindfold-macos.tar.gz) och listan SHA256SUMS från samma release på
#      GitHub, över https;
#   3. kontrollerar arkivets SHA-256 mot listan och stannar om summan inte stämmer;
#   4. packar upp arkivet i en ny tillfällig katalog och kör installera.sh därifrån,
#      med de flaggor som gavs till det här skriptet. Den tillfälliga katalogen tas
#      bort efteråt.
#
# Arkiven och SHA256SUMS byggs av GitHub Actions från den publika koden i
# github.com/404-persona/blindfold, och varje arkiv har ett intyg om var och hur det
# byggdes. Det går att kontrollera med GitHubs kommandoradsverktyg:
#
#   gh attestation verify blindfold-linux-x86_64.tar.gz --repo 404-persona/blindfold
#
# Flaggor till det här skriptet (före alla andra):
#   --release URL   hämta från en annan release än den senaste, till exempel
#                   https://github.com/404-persona/blindfold/releases/download/v1.0.0
#   --behall        behåll den uppackade katalogen och skriv var den ligger
# Alla andra flaggor går vidare till installera.sh (se dess --help).
#
# Ta bort Blindfold igen: sudo /usr/local/lib/blindfold/avinstallera.sh

set -euo pipefail
umask 077

RELEASE="https://github.com/404-persona/blindfold/releases/latest/download"
behall=""

die() { printf 'blindfold-installera: fel: %s\n' "$*" >&2; exit 1; }
info() { printf 'blindfold-installera: %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      [[ $# -ge 2 ]] || die "--release behöver en URL"
      RELEASE="${2%/}"
      shift 2 ;;
    --behall) behall=1; shift ;;
    *) break ;;
  esac
done

# Bara https till github.com eller GitHubs nedladdningsvärd, så att en felskriven
# flagga inte kan peka hämtningen någon annanstans utan kryptering.
case "$RELEASE" in
  https://github.com/*) ;;
  *) die "--release måste börja med https://github.com/, fick: $RELEASE" ;;
esac

[[ "$(id -u)" == 0 ]] || die "kör skriptet som root, till exempel: curl -fsSL URL | sudo bash"

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux)
    case "$arch" in
      x86_64|amd64) arkiv="blindfold-linux-x86_64.tar.gz" ;;
      aarch64|arm64) arkiv="blindfold-linux-aarch64.tar.gz" ;;
      *) die "processorn $arch stöds inte på Linux (bara x86_64 och aarch64)" ;;
    esac ;;
  Darwin)
    # Ett arkiv för både Intel och Apple Silicon (universell binär).
    arkiv="blindfold-macos.tar.gz" ;;
  *) die "operativsystemet $os stöds inte av det här skriptet. Windows: se https://blindfold.404haven.se/installera.html" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl saknas"
command -v tar >/dev/null 2>&1 || die "tar saknas"
if command -v sha256sum >/dev/null 2>&1; then
  summa() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  summa() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "varken sha256sum eller shasum finns, så arkivet går inte att kontrollera"
fi

katalog="$(mktemp -d "${TMPDIR:-/tmp}/blindfold-installera.XXXXXX")"
stada() {
  if [[ -n "$behall" ]]; then
    info "den uppackade katalogen finns kvar: $katalog"
  else
    rm -rf -- "$katalog"
  fi
}
trap stada EXIT

hamta() {
  # --proto =https: följ aldrig en omdirigering till http.
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --connect-timeout 20 --max-time 600 -o "$2" "$1"
}

info "hämtar $arkiv från $RELEASE"
hamta "$RELEASE/$arkiv" "$katalog/$arkiv" || die "kunde inte hämta $RELEASE/$arkiv"
hamta "$RELEASE/SHA256SUMS" "$katalog/SHA256SUMS" || die "kunde inte hämta $RELEASE/SHA256SUMS"

# Raden för just det här arkivet, exakt filnamnet i andra kolumnen.
vantad="$(awk -v f="$arkiv" '$2 == f || $2 == "*" f { print $1 }' "$katalog/SHA256SUMS")"
[[ "$vantad" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS har ingen giltig rad för $arkiv"
fick="$(summa "$katalog/$arkiv")"
[[ "$fick" == "$vantad" ]] || die "SHA-256 stämmer inte för $arkiv (väntad $vantad, fick $fick). Inget är installerat."
info "SHA-256 stämmer: $fick"

mkdir "$katalog/uppackat"
# Arkivet ska bara innehålla katalogen blindfold/. Kontrollera innan uppackning
# att inga sökvägar är absoluta eller går uppåt.
if tar -tzf "$katalog/$arkiv" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  die "arkivet innehåller en otillåten sökväg"
fi
tar -xzf "$katalog/$arkiv" -C "$katalog/uppackat" --no-same-owner
[[ -f "$katalog/uppackat/blindfold/installera.sh" ]] || die "arkivet saknar blindfold/installera.sh"

# installera.sh på Linux läser paketets filer med rättigheterna hos den som
# körde sudo. Paketet är publikt och ägs av root: katalogerna får läsas av
# alla, men bara root kan ändra något.
chmod 0755 "$katalog" "$katalog/uppackat"
chmod -R u=rwX,go=rX "$katalog/uppackat/blindfold"

info "kör installationen"
cd "$katalog/uppackat/blindfold"
bash ./installera.sh "$@"
