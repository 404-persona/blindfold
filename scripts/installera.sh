#!/usr/bin/env bash
# Installerar Blindfold som datorns DNS.
#
#   sudo ./installera.sh [FLAGGOR]
#
# Utan flaggor används Blindfolds publika tjänst. Skriptet hittar programmen
# blindfold-daemon och blindfold i sin egen katalog (det uppackade paketet),
# annars i ../target/release/ (repot), eller där --binarer pekar.
#
# Det här görs, i ordning. Ett fel i steg 3 till 6 backar allt till läget
# före installationen:
#   0. Kontrollerar datorn innan något ändras: root, systemd, att port 53 på
#      127.0.0.1 och ::1 är ledig, och hur datorns DNS sköts:
#        mullvad         Mullvad VPN är installerat: mullvad dns set custom
#        resolved        systemd-resolved, med eller utan NetworkManager
#        networkmanager  NetworkManager utan systemd-resolved
#        resolvconf      en vanlig /etc/resolv.conf
#   1. Sparar det som ska ändras i /etc/blindfold/ (Mullvads inställning,
#      /etc/resolv.conf) och skriver ner vad som upptäcktes i
#      /etc/blindfold/installerat.
#   2. Kopierar blindfold-daemon och blindfold till /usr/local/bin/ och
#      lager3-standard.json, avinstallera.sh och gemensamt.sh till /usr/local/lib/blindfold/,
#      skriver /etc/blindfold/daemon.env och
#      /etc/systemd/system/blindfold-daemon.service och startar tjänsten.
#      Tjänsten kör som en tillfällig systemanvändare (DynamicUser) med
#      statuskatalogen /var/lib/blindfold.
#   3. Väntar på att daemonen svarar på 127.0.0.1:53 och [::1]:53, att det är
#      daemonens process som håller port 53 och att provnamnet får svar.
#   4. Växlar datorns DNS till daemonen. Varje del skrivs först i
#      /etc/blindfold/installerat, så att den alltid går att backa:
#        mullvad:        mullvad dns set custom 127.0.0.1 ::1
#        networkmanager: /etc/NetworkManager/conf.d/99-blindfold.conf
#                        (dns=none, systemd-resolved=false) och omläsning,
#                        så att NetworkManager varken skriver resolv.conf
#                        eller ger systemd-resolved nätkortens DNS-servrar
#        resolved:       /etc/systemd/resolved.conf.d/99-blindfold.conf
#                        (DNS=127.0.0.1 ::1, Domains=~.) och omläsning, och
#                        resolvectl revert för nätkort med andra DNS-servrar
#        resolvfil:      en egen /etc/resolv.conf med bara 127.0.0.1 och ::1
#        dhclient:       /etc/dhcp/dhclient-enter-hooks.d/blindfold, så att
#                        dhclient inte skriver över resolv.conf
#   5. Kontrollerar att inga DNS-frågor kan gå till någon annan än daemonen.
#   6. Slår upp provnamnet genom datorns vanliga väg (getent).
#
# Flaggor (värdena kan också stå i ~/.config/blindfold/server.env hos den
# som kör sudo, som rader NAMN=VÄRDE):
#   --server URL       Blindfold-servern (BF_SERVER), standard
#                      https://blindfold.404haven.se. https:// och ett
#                      publikt värdnamn, eller http(s) till 127.0.0.1 eller
#                      [::1] som IP-adress. Ett värdnamn löser daemonen upp
#                      själv, aldrig genom datorns DNS.
#   --port PORT        samma som --server http://127.0.0.1:PORT
#   --vittne URL|FIL   vittnet (BF_WITNESS), standard SERVER/v1/witness.json.
#                      En fil kopieras till /etc/blindfold/witness.json.
#   --vittne2 URL|av   den andra kanalen (BF_VITTNE2), standard
#                      https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
#   --pubkey HEX       serverns publika nyckel (BF_PUBKEY), 64 hexadecimala
#                      tecken, standard Blindfolds publika tjänsts nyckel
#   --provnamn NAMN    ett namn ur lager 1 eller lager 2 att pröva med
#                      (BF_PROVNAMN), standard google.com
#   --dns-satt SÄTT    välj själv i stället för att upptäcka: mullvad,
#                      resolved, networkmanager eller resolvconf
#   --tillat-delad-dns gå vidare fast ett nätkort har egna DNS-domäner (namn
#                      under dem går då till nätkortets DNS-server)
#   --prov-behallare NAMN,...|alla
#                      slå upp provnamnet i Docker-behållare före och efter
#                      växlingen (BF_PROV_BEHALLARE). Av som standard.
#   --trots-docker     med Mullvad: växla fast Docker-behållare körs
#   --trots-mullvad-installning
#                      med Mullvad: gå vidare fast Mullvad har egen DNS
#                      eller blockeringsfilter (återställningen slår av dem)
#   --binarer KATALOG  katalogen med blindfold-daemon och blindfold
#   --torrkörning --rot KATALOG
#                      för testet (scripts/test-installera.sh): allt skrivs
#                      under KATALOG, och kommandona i SYSTEMKOMMANDON
#                      (gemensamt.sh) måste vara attrapper.
#
# Avinstallera: sudo /usr/local/lib/blindfold/avinstallera.sh
set -euo pipefail
umask 022

KATALOG="$(cd "$(dirname "$0")" && pwd -P)"
TORR=0
ROT=""
BINARER=""
TROTS_MULLVAD=0
TROTS_DOCKER=0
TILLAT_DELAD=0
F_SERVER="" F_PORT="" F_VITTNE="" F_VITTNE2="" F_PUBKEY="" F_PROVNAMN="" F_PROV="" F_SATT=""
# Blindfolds publika tjänst.
STANDARD_SERVER=https://blindfold.404haven.se
STANDARD_PUBKEY=f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923
# Den andra kanalen: vittnesrepot på GitHub (blindfold_client::second::DEFAULT_URL).
STANDARD_VITTNE2=https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
STANDARD_PROVNAMN=google.com

die() { echo "fel: $*" >&2; exit 1; }
anvandning() {
  echo "användning: sudo ./installera.sh [--server URL | --port PORT] [--vittne URL|FIL] [--vittne2 URL|av] [--pubkey HEX] [--provnamn NAMN] [--dns-satt mullvad|resolved|networkmanager|resolvconf] [--tillat-delad-dns] [--prov-behallare NAMN,...|alla] [--trots-docker] [--trots-mullvad-installning] [--binarer KATALOG]" >&2
  echo "Mer: ./installera.sh --help" >&2
  exit 2
}

while (($#)); do
  case "$1" in
    --torrkörning|--torrkorning) TORR=1 ;;
    --rot) [[ $# -ge 2 ]] || anvandning; ROT="$2"; shift ;;
    --binarer) [[ $# -ge 2 ]] || anvandning; BINARER="$2"; shift ;;
    --trots-mullvad-installning) TROTS_MULLVAD=1 ;;
    --trots-docker) TROTS_DOCKER=1 ;;
    --tillat-delad-dns) TILLAT_DELAD=1 ;;
    --server) [[ $# -ge 2 ]] || anvandning; F_SERVER="$2"; shift ;;
    --port) [[ $# -ge 2 ]] || anvandning; F_PORT="$2"; shift ;;
    --vittne) [[ $# -ge 2 ]] || anvandning; F_VITTNE="$2"; shift ;;
    --vittne2) [[ $# -ge 2 ]] || anvandning; F_VITTNE2="$2"; shift ;;
    --pubkey) [[ $# -ge 2 ]] || anvandning; F_PUBKEY="$2"; shift ;;
    --provnamn) [[ $# -ge 2 ]] || anvandning; F_PROVNAMN="$2"; shift ;;
    --prov-behallare) [[ $# -ge 2 ]] || anvandning; F_PROV="$2"; shift ;;
    --dns-satt) [[ $# -ge 2 ]] || anvandning; F_SATT="$2"; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) anvandning ;;
  esac
  shift
done
[[ -n "$F_SERVER" && -n "$F_PORT" ]] && anvandning
case "$F_SATT" in
  ""|mullvad|resolved|networkmanager|resolvconf) ;;
  *) echo "fel: --dns-satt ska vara mullvad, resolved, networkmanager eller resolvconf" >&2; exit 2 ;;
esac

# gemensamt.sh ligger bredvid skriptet, i paketet och i repot (scripts/).
[[ -f "$KATALOG/gemensamt.sh" ]] || die "gemensamt.sh saknas i $KATALOG"
# shellcheck source=scripts/gemensamt.sh
. "$KATALOG/gemensamt.sh"

# --- Var filerna finns ----------------------------------------------------------
# hitta NAMN KANDIDAT...: den första kandidaten som är en vanlig fil.
hitta() {
  local namn="$1" k
  shift
  for k in "$@"; do
    if [[ -f "$k" ]]; then printf '%s\n' "$k"; return 0; fi
  done
  die "$namn saknas (sökte i: $*)"
}
kalla() { # kalla NAMN: sökvägen till programmet NAMN
  local f
  if [[ -n "$BINARER" ]]; then
    f="$(hitta "$1" "$BINARER/$1")"
  else
    f="$(hitta "$1" "$KATALOG/$1" "$KATALOG/../target/release/$1")"
  fi
  [[ -x "$f" ]] || die "$f är inte körbar. Kör: chmod +x $f"
  printf '%s\n' "$f"
}

# --- Användaren och server.env --------------------------------------------------
# Den som körde sudo. Dess ~/.config/blindfold/server.env läses (om den
# finns) med dess egna rättigheter, och paketets filer kopieras med dem, så
# att en länk i hemkatalogen aldrig får root att läsa något annat.
ANVANDARE=""
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]]; then
  [[ "$SUDO_USER" =~ ^[a-z_][a-z0-9_.-]*[$]?$ ]] || die "SUDO_USER är inget användarnamn: $SUDO_USER"
  ANVANDARE="$SUDO_USER"
fi
hemkatalog() {
  local h
  if [[ -n "$ANVANDARE" ]]; then
    h="$(sys getent passwd "$ANVANDARE" | cut -d: -f6)"
  else
    h="$(sys getent passwd "$(id -u)" | cut -d: -f6)"
  fi
  [[ "$h" == /* ]] || die "hemkatalogen för ${ANVANDARE:-root} går inte att hitta"
  printf '%s\n' "$h"
}
# las_som_anvandare FIL: FIL på stdout, läst med användarens rättigheter.
las_som_anvandare() {
  if [[ -n "$ANVANDARE" ]]; then
    sys runuser -u "$ANVANDARE" -- cat -- "$1"
  else
    cat -- "$1"
  fi
}

# Läser server.env utan att köra den: bara rader NAMN=VÄRDE med BF_-namn.
# Filen får saknas. Serverns egna nycklar (installera-server.sh) godtas och
# används inte här.
las_server_env() {
  BF_SERVER="" BF_PUBKEY="" BF_WITNESS="" BF_VITTNE2="" BF_PROVNAMN="" BF_PROV_BEHALLARE=""
  local f="$1" text rad k v
  if [[ -n "$ANVANDARE" ]]; then
    sys runuser -u "$ANVANDARE" -- test -e "$f" || return 0
  else
    [[ -e "$f" ]] || return 0
  fi
  text="$(las_som_anvandare "$f")" || die "$f går inte att läsa"
  while IFS= read -r rad || [[ -n "$rad" ]]; do
    [[ "$rad" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "$rad" =~ ^(BF_[A-Z0-9_]+)=(.*)$ ]] || die "$f: raden går inte att läsa: $rad"
    k="${BASH_REMATCH[1]}"; v="${BASH_REMATCH[2]}"
    case "$k" in
      BF_SERVER|BF_PUBKEY|BF_WITNESS|BF_VITTNE2|BF_PROVNAMN|BF_PROV_BEHALLARE) printf -v "$k" '%s' "$v" ;;
      BF_PIRD_DB|BF_PIRD_HEADER|BF_SNAPSHOT_DIR|BF_SERVER_PORT) ;;
      *) die "$f: okänt namn $k" ;;
    esac
  done <<<"$text"
}

ar_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (($1 < 65536)); }

# loopback_url URL [MED_SÖKVÄG]: http eller https med värden 127.0.0.1 (hela
# 127.0.0.0/8) eller [::1] som IP-adress, eventuellt med port. Med
# MED_SÖKVÄG=1 ska en sökväg följa, annars högst ett avslutande /.
loopback_url() {
  local u="$1" sokvag="${2:-0}" rest okt
  [[ "$u" =~ ^https?://(127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})|\[::1\])(:[0-9]{1,5})?(/.*)?$ ]] || return 1
  for okt in "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    [[ -z "$okt" ]] || ((10#$okt <= 255)) || return 1
  done
  rest="${BASH_REMATCH[6]}"
  if [[ -n "${BASH_REMATCH[5]}" ]]; then ar_port "${BASH_REMATCH[5]#:}" || return 1; fi
  [[ "$u" != *[[:space:]]* ]] || return 1
  if ((sokvag)); then [[ -n "$rest" && "$rest" != / ]]; else [[ -z "$rest" || "$rest" == / ]]; fi
}

# Namn som daemonen svarar på lokalt och aldrig slår upp (som is_local_name i
# blindfold-client).
lokalt_namn() {
  local n="${1,,}" z
  n="${n%.}"
  [[ "$n" == *.* ]] || return 0
  for z in localhost local localdomain lan home.arpa internal invalid test onion alt in-addr.arpa ip6.arpa; do
    [[ "$n" == "$z" || "$n" == *".$z" ]] && return 0
  done
  return 1
}

# namn_url URL [MED_SÖKVÄG]: https:// och ett publikt värdnamn (inte ett
# lokalt namn och ingen IP-adress), eventuellt med port. Daemonen löser upp
# namnet själv genom lager 1 och lager 3, aldrig genom datorns DNS, och TLS
# mot namnet visar att den upplösta adressen är rätt. Skriptet slår aldrig
# upp namnet och skickar inget dit.
namn_url() {
  local u="$1" sokvag="${2:-0}" vard rest
  [[ "$u" =~ ^https://([A-Za-z0-9.-]+)(:[0-9]{1,5})?(/[^[:space:]]*)?$ ]] || return 1
  vard="${BASH_REMATCH[1]}"
  rest="${BASH_REMATCH[3]}"
  if [[ -n "${BASH_REMATCH[2]}" ]]; then ar_port "${BASH_REMATCH[2]#:}" || return 1; fi
  [[ ! "$vard" =~ ^[0-9.]+$ ]] || return 1
  [[ "$vard" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] || return 1
  lokalt_namn "$vard" && return 1
  if ((sokvag)); then [[ -n "$rest" && "$rest" != / ]]; else [[ -z "$rest" || "$rest" == / ]]; fi
}

# Daemonens inställningar: flaggorna, sedan server.env, sedan standardvärdena.
# Sätter D_SERVER, D_SERVER_NAMN (1 för ett värdnamn), D_VITTNE, D_VITTNE_FIL
# (1 för en fil), D_VITTNE_NAMN (1 för en URL med värdnamn), D_VITTNE2
# (adressen eller av), D_PUBKEY, D_PROVNAMN och D_PROV (behållarna för
# provet: tomt för inget prov, alla, eller namn).
daemonens_installning() {
  local std="$STANDARD_SERVER"
  # Only in the dry run: the test's own server stands in for the default.
  if ((TORR)) && [[ -n "${BLINDFOLD_TORR_STANDARDSERVER:-}" ]]; then std="$BLINDFOLD_TORR_STANDARDSERVER"; fi
  if [[ -n "$F_PORT" ]]; then
    ar_port "$F_PORT" || die "--port är ingen port: $F_PORT"
    D_SERVER="http://127.0.0.1:$F_PORT"
  else
    D_SERVER="${F_SERVER:-${BF_SERVER:-$std}}"
  fi
  D_SERVER="${D_SERVER%/}"
  D_SERVER_NAMN=0
  if ! loopback_url "$D_SERVER" 0; then
    namn_url "$D_SERVER" 0 \
      || die "servern ska vara https:// och ett publikt värdnamn (till exempel https://blindfold.404haven.se), eller en URL med värden 127.0.0.1 eller [::1] som IP-adress, utan sökväg: $D_SERVER"
    D_SERVER_NAMN=1
  fi
  D_VITTNE="${F_VITTNE:-${BF_WITNESS:-$D_SERVER/v1/witness.json}}"
  D_VITTNE_NAMN=0
  if [[ "$D_VITTNE" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]]; then
    D_VITTNE_FIL=0
    if ! loopback_url "$D_VITTNE" 1; then
      namn_url "$D_VITTNE" 1 \
        || die "vittnet ska vara en https-adress med ett publikt värdnamn och en sökväg, en URL med värden 127.0.0.1 eller [::1] som IP-adress och en sökväg, eller en absolut sökväg till en fil: $D_VITTNE"
      D_VITTNE_NAMN=1
    fi
  else
    D_VITTNE_FIL=1
    [[ "$D_VITTNE" == /* && "$D_VITTNE" != *[[:space:]]* ]] \
      || die "vittnet ska vara en URL eller en absolut sökväg utan mellanslag: $D_VITTNE"
  fi
  D_VITTNE2="${F_VITTNE2:-${BF_VITTNE2:-$STANDARD_VITTNE2}}"
  if [[ "$D_VITTNE2" != av ]]; then
    [[ "$D_VITTNE2" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^[:space:]]+$ ]] || loopback_url "$D_VITTNE2" 1 \
      || die "den andra kanalen (--vittne2 eller BF_VITTNE2) ska vara av, en https-adress med en sökväg, eller http till 127.0.0.1 eller [::1]: $D_VITTNE2"
  fi
  D_PUBKEY="${F_PUBKEY:-${BF_PUBKEY:-$STANDARD_PUBKEY}}"
  [[ "$D_PUBKEY" =~ ^[0-9a-fA-F]{64}$ ]] || die "den publika nyckeln (--pubkey eller BF_PUBKEY) ska vara 64 hexadecimala tecken"
  D_PROVNAMN="${F_PROVNAMN:-${BF_PROVNAMN:-$STANDARD_PROVNAMN}}"
  [[ "$D_PROVNAMN" =~ ^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$ ]] && ! lokalt_namn "$D_PROVNAMN" \
    || die "provnamnet (--provnamn eller BF_PROVNAMN) ska vara ett publikt namn med minst en punkt: $D_PROVNAMN"
  D_PROV="${F_PROV:-$BF_PROV_BEHALLARE}"
  D_PROV="${D_PROV//,/ }"
  # av: the earlier word for no test.
  [[ "$D_PROV" =~ ^[[:space:]]*av[[:space:]]*$ ]] && D_PROV=""
  local b
  for b in $D_PROV; do
    [[ "$b" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] \
      || die "behållarna för provet (--prov-behallare eller BF_PROV_BEHALLARE) ska vara alla eller namn åtskilda med kommatecken: $b"
  done
  if [[ " $D_PROV " == *" alla "* && ! "$D_PROV" =~ ^[[:space:]]*alla[[:space:]]*$ ]]; then
    die "alla väljer behållarna själv och står ensamt: $D_PROV"
  fi
}

# --- Kopior i en katalog som bara root kan skriva i ---------------------------
# Root läser aldrig en fil ur användarens kataloger efter en kontroll som kan
# hinnas före. Varje fil som behövs kopieras först till KOPIOR, en ny katalog
# i /run, med användarens rättigheter (runuser ... cat), och installationen
# använder sedan bara kopiorna. KOPIOR tas bort när skriptet slutar.
KOPIOR=""
skapa_kopior() {
  local d="$ROT/run"
  ((TORR)) && mkdir -p "$d"
  KOPIOR="$(mktemp -d "$d/blindfold-installera.XXXXXX")" || die "kan inte skapa en katalog i $d"
  chmod 0700 "$KOPIOR"
}
# kopia KÄLLA NAMN: KÄLLA till KOPIOR/NAMN, läst med användarens rättigheter.
kopia() {
  local mal="$KOPIOR/$2"
  las_som_anvandare "$1" >"$mal" || die "kan inte läsa $1"
  [[ -s "$mal" ]] || die "$1 är tom"
}
stada_kopior() {
  if [[ -n "$KOPIOR" && "$KOPIOR" == */blindfold-installera.* && -d "$KOPIOR" ]]; then
    rm -rf -- "$KOPIOR"
  fi
}

# --- Prov utan python: DNS över UDP och HTTP över TCP med bash -----------------
# dns_fraga ADRESS:PORT NAMN: en A-fråga över UDP med bash egna
# /dev/udp. Sätter FRAGA (frågan) och SVAR (svaret) som hexadecimala byte
# åtskilda med mellanslag. Slutkod 1 utan svar.
dns_fraga() {
  local adr="$1" namn="$2" vard port id fmt e etiketter
  vard="${adr%:*}"; port="${adr##*:}"; vard="${vard#[}"; vard="${vard%]}"
  id=$(((RANDOM << 1 ^ RANDOM) & 0xffff))
  printf -v fmt '\\x%02x\\x%02x\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00' $((id >> 8)) $((id & 255))
  IFS=. read -ra etiketter <<<"$namn"
  for e in "${etiketter[@]}"; do
    [[ "$e" =~ ^[A-Za-z0-9-]{1,63}$ ]] || return 2
    fmt+="$(printf '\\x%02x' "${#e}")$e"
  done
  fmt+='\x00\x00\x01\x00\x01'
  # shellcheck disable=SC2059 # the format is the query, built above from checked labels
  FRAGA="$(printf "$fmt" | od -An -v -tx1 | tr -s ' \n' '  ')"
  SVAR="$(timeout 3 bash -c 'exec 3<>"/dev/udp/$1/$2" || exit 1
    printf "$3" | dd bs=512 count=1 iflag=fullblock status=none >&3 || exit 1
    dd bs=4096 count=1 status=none <&3' _ "$vard" "$port" "$fmt" 2>/dev/null | od -An -v -tx1 | tr -s ' \n' '  ')" || true
  [[ -n "${SVAR// /}" ]]
}

# dns_svar_ar LÄGE: svaret på frågan är rätt. LÄGE svar: NOERROR med minst
# ett svar. LÄGE lokalt: NXDOMAIN utan svar och med frågan exakt som den
# ställdes (Blindfold svarar så själv på namn under .invalid).
dns_svar_ar() {
  local q r
  read -ra q <<<"$FRAGA"
  read -ra r <<<"$SVAR"
  ((${#r[@]} >= 12)) || return 1
  [[ "${r[0]}${r[1]}" == "${q[0]}${q[1]}" ]] || return 1
  ((0x${r[2]} & 0x80)) || return 1
  local rcode=$((0x${r[3]} & 0x0f)) qd=$((0x${r[4]}${r[5]})) an=$((0x${r[6]}${r[7]}))
  case "$1" in
    svar) ((rcode == 0 && an >= 1)) ;;
    lokalt)
      ((rcode == 3 && qd == 1 && an == 0)) || return 1
      ((${#r[@]} >= ${#q[@]})) || return 1
      [[ "${r[*]:12:${#q[@]}-12}" == "${q[*]:12}" ]] ;;
    *) return 1 ;;
  esac
}

slumpetikett() {
  local b=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ s="" i
  for ((i = 0; i < 16; i++)); do s+="${b:RANDOM % 52:1}"; done
  printf '%s\n' "$s"
}

# prov_dns ADRESS:PORT svar NAMN SEK | prov_dns ADRESS:PORT lokalt - SEK:
# försöker varje sekund tills svaret är rätt eller tiden har gått.
prov_dns() {
  local adr="$1" lage="$2" namn="$3" slut=$((SECONDS + $4))
  while :; do
    [[ "$lage" == lokalt ]] && namn="$(slumpetikett).BlindFold-Prov.invalid"
    if dns_fraga "$adr" "$namn" && dns_svar_ar "$lage"; then return 0; fi
    ((SECONDS < slut)) || return 1
    sleep 1
  done
}

# http_hamta URL: kroppen på stdout när svaret är 200. Bara loopback
# (loopback_url), aldrig genom en proxy. curl om det finns, annars bash
# egna /dev/tcp (bara http).
http_hamta() {
  local u="$1" vard port sokvag text
  if finns_kommando curl; then
    curl -sSf --noproxy '*' --max-time 3 -- "$u" 2>/dev/null
    return $?
  fi
  [[ "$u" =~ ^http://(127\.[0-9.]+|\[::1\])(:([0-9]+))?(/.*)?$ ]] || return 1
  vard="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-80}"; sokvag="${BASH_REMATCH[4]:-/}"
  vard="${vard#[}"; vard="${vard%]}"
  text="$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 1
    printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3
    cat <&3' _ "$vard" "$port" "$sokvag" 2>/dev/null)" || return 1
  [[ "$text" =~ ^HTTP/1\.[01]\ 200 ]] || return 1
  printf '%s\n' "${text#*$'\r\n\r\n'}"
}

# prov_http URL header|vittne SEK: versionshuvudet (ett JSON-objekt) eller
# vittnet (en JSON-lista) svarar.
prov_http() {
  local u="$1" slag="$2" slut=$((SECONDS + $3)) kropp tecken
  [[ "$slag" == header ]] && u="${u%/}/v1/header"
  while :; do
    if kropp="$(http_hamta "$u")"; then
      kropp="${kropp#"${kropp%%[![:space:]]*}"}"
      tecken="${kropp:0:1}"
      if [[ "$slag" == header && "$tecken" == "{" ]] || [[ "$slag" == vittne && "$tecken" == "[" ]]; then
        return 0
      fi
    fi
    ((SECONDS < slut)) || return 1
    sleep 1
  done
}

# --- Port 53 ------------------------------------------------------------------
# lyssnare53: rader "ADRESS PID PROGRAM" för lyssnare på port 53 som krockar
# med daemonen: 127.0.0.1, ::1 och jokeradresserna. En lyssnare bunden till
# ett gränssnitt (ADRESS%if:53) räknas som ADRESS:53. systemd-resolved på
# 127.0.0.53 och 127.0.0.54 krockar inte.
lyssnare53() {
  local rad tok adr toks pids p prog
  while IFS= read -r rad; do
    adr=""
    read -ra toks <<<"$rad"
    for tok in "${toks[@]}"; do
      if [[ "$tok" =~ ^(.+)%[^%:]+:53$ ]]; then tok="${BASH_REMATCH[1]}:53"; fi
      case "$tok" in
        127.0.0.1:53|'[::1]:53'|0.0.0.0:53|'*:53'|'[::]:53'|'[::ffff:127.0.0.1]:53') adr="${tok%:53}" ;;
      esac
    done
    [[ -n "$adr" ]] || continue
    pids="$(grep -o 'pid=[0-9]*' <<<"$rad" | sort -u)"
    prog="$(sed -n 's/.*(("\([^"]*\)".*/\1/p' <<<"$rad")"
    [[ -n "$pids" ]] || pids="pid=0"
    for p in $pids; do
      printf '%s %s %s\n' "$adr" "${p#pid=}" "${prog:-okänt}"
    done
  done < <(sys ss -H -l -n -u -t -p)
}

# daemonens_pid: blindfold-daemon.service huvudprocess, eller 0.
daemonens_pid() {
  local pid
  pid="$(sys systemctl show -p MainPID --value blindfold-daemon.service 2>/dev/null)" || pid=0
  [[ "$pid" =~ ^[0-9]+$ ]] || pid=0
  printf '%s\n' "$pid"
}

# port53_ledig: ingen annan än en redan installerad daemon lyssnar där
# daemonen ska lyssna.
port53_ledig() {
  local egen adr pid prog
  egen="$(daemonens_pid)"
  while read -r adr pid prog; do
    [[ -n "$adr" ]] || continue
    [[ "$pid" != 0 && "$pid" == "$egen" ]] && continue
    die "port 53 på $adr används redan av $prog (pid $pid). Blindfold behöver 127.0.0.1:53 och [::1]:53. Stäng av det programmets DNS-tjänst först"
  done < <(lyssnare53)
}

# daemonen_ager_port53: varje lyssnare på port 53 för 127.0.0.1, ::1 och
# jokeradresserna är daemonens process, och 127.0.0.1:53 och [::1]:53 finns.
daemonen_ager_port53() {
  local pid adr p prog v4=0 v6=0
  pid="$(daemonens_pid)"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || { echo "daemonen har ingen process" >&2; return 1; }
  while read -r adr p prog; do
    [[ -n "$adr" ]] || continue
    if [[ "$p" != "$pid" ]]; then
      echo "port 53 ($adr) hålls av en annan process än daemonen: $prog" >&2
      return 1
    fi
    [[ "$adr" == 127.0.0.1 ]] && v4=1
    [[ "$adr" == '[::1]' ]] && v6=1
  done < <(lyssnare53)
  ((v4 && v6)) || { echo "daemonen lyssnar inte på både 127.0.0.1:53 och [::1]:53" >&2; return 1; }
}

# --- Mullvad ------------------------------------------------------------------
# mullvad_lage UTDATA: utdata från mullvad dns get som ett ord:
#   standard  Mullvads egen DNS utan blockeringsfilter
#   var       egen DNS som är exakt 127.0.0.1 och ::1 (en tidigare installation)
#   annat     egen DNS, ett blockeringsfilter eller något som inte går att läsa
mullvad_lage() {
  local rad egen="" servrar=() i_servrar=0 block=0 okand=0
  while IFS= read -r rad || [[ -n "$rad" ]]; do
    rad="${rad#"${rad%%[![:space:]]*}"}"
    rad="${rad%"${rad##*[![:space:]]}"}"
    case "${rad,,}" in
      "custom dns: no") egen=nej; i_servrar=0 ;;
      "custom dns: yes") egen=ja; i_servrar=0 ;;
      "servers:") i_servrar=1 ;;
      block*:*true|block*:*yes|block*:*on) block=1; i_servrar=0 ;;
      block*:*false|block*:*no|block*:*off) i_servrar=0 ;;
      "") ;;
      *) if ((i_servrar)); then servrar+=("$rad"); else okand=1; fi ;;
    esac
  done <<<"$1"
  if ((okand)); then
    echo annat
  elif [[ "$egen" == nej ]] && ((!block)); then
    echo standard
  elif [[ "$egen" == ja ]] && ((!block)) && [[ "${servrar[*]}" == "127.0.0.1 ::1" || "${servrar[*]}" == "::1 127.0.0.1" ]]; then
    echo var
  else
    echo annat
  fi
}

# mullvad_pekar_pa_daemonen: med Mullvad pekar resolv.conf bara på
# 127.0.0.1 och ::1, eller (när systemd-resolved sköter resolv.conf) har
# Mullvads nätkort bara 127.0.0.1 och ::1 och routningsdomänen ~. Mullvads
# brandvägg släpper då bara DNS till dem.
mullvad_pekar_pa_daemonen() {
  resolv_pekar_pa_daemonen && return 0
  resolv_skots_av_resolved || return 1
  finns_kommando resolvectl || return 1
  local dns doman rad namn s ok
  dns="$(resolved_lista dns)" || return 1
  doman="$(resolved_lista domain)" || return 1
  while IFS= read -r rad; do
    namn="${rad%%|*}"
    [[ "$namn" != Global && -n "${rad#*|}" ]] || continue
    ok=1
    for s in ${rad#*|}; do ar_daemonens_adress "$s" || ok=0; done
    ((ok)) || continue
    [[ " $(rad_for "$namn" "$doman") " == *" ~. "* ]] && return 0
  done <<<"$dns"
  return 1
}

# --- Provet i behållare (tillval) ---------------------------------------------
# Med --prov-behallare slås provnamnet upp i några behållare före och efter
# växlingen. Bara docker ps, docker inspect och docker exec med ett uppslag
# körs; behållarnas inställningar ändras aldrig.
PROV_VALDA=()
MULLVAD_DNS=10.64.0.1

vag_i() {
  local text v
  if ! text="$(resolv_i "$1")"; then
    echo "okänd, /etc/resolv.conf gick inte att läsa"
    return 0
  fi
  v="$(uppstrom "$text")"
  if mot_loopback "$text"; then
    echo "$v (genom daemonen)"
  else
    echo "$v (inte genom daemonen)"
  fi
}
uppslag_i() {
  case "$2" in
    getent) dk exec "$1" getent hosts "$D_PROVNAMN" ;;
    nslookup) dk exec "$1" nslookup "$D_PROVNAMN" ;;
    python3) dk exec "$1" python3 -I -c 'import socket,sys; socket.getaddrinfo(sys.argv[1], 443)' "$D_PROVNAMN" ;;
    *) return 127 ;;
  esac >/dev/null 2>&1
}
prova_behallare() {
  local v k
  for v in getent nslookup python3; do
    k=0
    uppslag_i "$1" "$v" || k=$?
    case "$k" in
      0) VERKTYG="$v"; return 0 ;;
      126|127) ;;
      *) VERKTYG="$v"; return 1 ;;
    esac
  done
  return 2
}
prova() {
  local k=0
  prova_behallare "$2" || k=$?
  case "$k" in
    0) echo "  $1: $2 ($VERKTYG) svarar, väg: $(vag_i "$2")"; PROV_VALDA+=("$2 $VERKTYG"); return 0 ;;
    1) echo "  $1: $2 ($VERKTYG) svarar inte heller före växlingen och räknas inte" ;;
    *) echo "  $1: $2 hoppas över, den har varken getent, nslookup eller python3" ;;
  esac
  return 1
}
prova_kategori() {
  local rubrik="$1" n i=0
  shift
  for n in "$@"; do
    ((i < 5)) || break
    i=$((i + 1))
    prova "$rubrik" "$n" && return 0
  done
  if ((i == 0)); then
    echo "  $rubrik: ingen sådan behållare kör"
  else
    echo "  $rubrik: ingen behållare att prova med"
  fi
}
behallare_fore() {
  PROV_VALDA=()
  [[ -n "${D_PROV// /}" ]] || return 0
  if ! har_docker; then
    echo "  Docker finns inte på datorn: inget prov i behållare."
    return 0
  fi
  local namn n
  namn="$(dk ps --format '{{.Names}}')" || die "docker ps misslyckades"
  local lista=()
  mapfile -t lista < <(grep -E '^[A-Za-z0-9][A-Za-z0-9_.-]*$' <<<"$namn" | sort)
  if [[ ! "$D_PROV" =~ ^[[:space:]]*alla[[:space:]]*$ ]]; then
    for n in $D_PROV; do
      if printf '%s\n' "${lista[@]}" | grep -qxF -- "$n"; then
        prova "behållaren" "$n" || true
      else
        echo "  behållaren: $n kör inte och hoppas över"
      fi
    done
    return 0
  fi
  if ((${#lista[@]} == 0)); then
    echo "  Inga behållare kör."
    return 0
  fi
  local rader mode dns brygga=() eget=() dns_mullvad=() dns_annan=()
  rader="$(dk inspect --format '{{.Name}}|{{.HostConfig.NetworkMode}}|{{json .HostConfig.Dns}}' "${lista[@]}")" \
    || die "docker inspect misslyckades"
  while IFS='|' read -r n mode dns; do
    n="${n#/}"
    [[ "$n" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || continue
    case "$mode" in host|none|container:*) continue ;; esac
    if [[ -n "$dns" && "$dns" != null && "$dns" != "[]" ]]; then
      if [[ "$dns" == *"\"$MULLVAD_DNS\""* ]]; then dns_mullvad+=("$n"); else dns_annan+=("$n"); fi
    elif [[ "$mode" == bridge || "$mode" == default ]]; then
      brygga+=("$n")
    else
      eget+=("$n")
    fi
  done <<<"$rader"
  prova_kategori "standardbryggan" "${brygga[@]}"
  prova_kategori "eget nät" "${eget[@]}"
  prova_kategori "uttrycklig DNS" "${dns_mullvad[@]}" "${dns_annan[@]}"
}
behallare_efter() {
  if ((${#PROV_VALDA[@]} == 0)); then
    [[ -z "${D_PROV// /}" ]] || echo "  Ingen behållare att prova."
    return 0
  fi
  local post n v i ok
  for post in "${PROV_VALDA[@]}"; do
    n="${post% *}"
    v="${post##* }"
    ok=0
    for i in 1 2 3; do
      if uppslag_i "$n" "$v"; then ok=1; break; fi
      ((i == 3)) || sleep 1
    done
    ((ok)) || die "uppslaget i behållaren $n fungerade före växlingen men inte efter. Behållarnas inställningar är orörda. Se Docker i docs/testare/linux.md"
    echo "  $n: svarar efter växlingen, väg: $(vag_i "$n")"
  done
}

# antal_behallare: hur många Docker-behållare som kör (0 utan Docker).
antal_behallare() {
  har_docker || { echo 0; return 0; }
  local namn
  namn="$(dk ps --format '{{.Names}}' 2>/dev/null)" || { echo okänt; return 0; }
  grep -c . <<<"$namn" || true
}

# Med Mullvad växlas DNS aldrig medan behållare körs, utom med --trots-docker:
# Mullvads brandvägg släpper bara DNS till 127.0.0.1 och ::1, och behållare
# som redan kör frågar sina gamla uppströms.
vagra_om_behallare_kor() {
  ((TROTS_DOCKER)) && return 0
  local antal
  antal="$(antal_behallare)"
  [[ "$antal" == 0 ]] && return 0
  [[ "$antal" == okänt ]] && die "docker ps misslyckades, så det går inte att se om behållare körs. Kör med --trots-docker om datorn inte har några behållare som behöver DNS"
  {
    echo "Docker-behållare körs ($antal st). DNS växlas inte, eftersom växlingen gäller hela datorn:"
    echo "  - Behållare som redan kör har sina uppströms från när de startade (till exempel 10.64.0.1)."
    echo "    Med egen DNS släpper Mullvads brandvägg bara DNS till 127.0.0.1 och ::1, så de förlorar sina uppslag."
    echo "  - Behållare som startar efter växlingen pekar på daemonen och står utan DNS efter en backning"
    echo "    eller avinstallation, tills de startas om."
    echo "Kör med --trots-docker för att växla ändå."
  } >&2
  exit 1
}

# docker_obs: vad växlingen betyder för Docker utan Mullvad. Ändrar inget.
docker_obs() {
  har_docker || return 0
  local antal
  antal="$(antal_behallare)"
  cat <<EOF

Docker finns på datorn ($antal behållare kör). Så här påverkas behållarnas DNS:
  - Behållare som redan kör frågar samma DNS-servrar som när de startade, förbi Blindfold,
    tills de startas om.
  - Behållare på egna nät (docker network create, docker compose) som startar nu frågar
    Dockers inbyggda resolver, som skickar vidare till Blindfold på 127.0.0.1 från datorn.
  - Behållare på standardbryggan (docker run utan --network) kan inte nå 127.0.0.1. Docker
    ger dem i stället sina egna publika DNS-servrar (8.8.8.8 och 8.8.4.4), förbi Blindfold.
    Kör dem på ett eget nät eller med --network host för att använda Blindfold.
  - Med systemd-resolved läser Docker /run/systemd/resolve/resolv.conf. Står ett nätkorts
    egen server där (från DHCP) bredvid 127.0.0.1, kan behållarna fråga den förbi Blindfold.
    blindfold status visar det på raden som börjar med obs.
  - Efter en avinstallation saknar behållare som startade medan Blindfold var installerat
    DNS tills de startas om. Avinstallationen listar dem.
EOF
}

# --- Hur datorns DNS sköts ----------------------------------------------------
# upptack_satt: sätter SATT och NYA_DELAR (delarna i den ordning de läggs
# till). En tidigare installation behåller sitt sätt.
NYA_DELAR=()
upptack_satt() {
  local resolved=0 nm=0
  tjanst_aktiv systemd-resolved.service && resolved=1
  tjanst_aktiv NetworkManager.service && nm=1
  if [[ -n "$SATT" ]]; then
    [[ -z "$F_SATT" || "$F_SATT" == "$SATT" ]] \
      || die "en tidigare installation växlade DNS med $SATT. Avinstallera först: sudo $LIB/avinstallera.sh"
  elif [[ -n "$F_SATT" ]]; then
    SATT="$F_SATT"
  elif finns_kommando mullvad; then
    SATT=mullvad
  elif ((resolved)) && resolv_skots_av_resolved; then
    SATT=resolved
  elif ((nm)); then
    SATT=networkmanager
  else
    SATT=resolvconf
  fi
  NYA_DELAR=()
  case "$SATT" in
    mullvad)
      finns_kommando mullvad || die "mullvad finns inte på datorn"
      NYA_DELAR=(mullvad) ;;
    resolved)
      ((resolved)) || die "systemd-resolved kör inte"
      ((nm)) && NYA_DELAR+=(networkmanager)
      NYA_DELAR+=(resolved)
      # Only the stub sends programs to resolved. A resolv.conf that lists
      # resolved's servers (or anything else) is read by programs directly,
      # and it becomes Blindfold's own file.
      case "$(resolv_mal)" in
        */stub-resolv.conf|*/systemd/resolv.conf) ;;
        *) NYA_DELAR+=(resolvfil) ;;
      esac ;;
    networkmanager|resolvconf)
      if [[ "$SATT" == networkmanager ]]; then
        ((nm)) || die "NetworkManager kör inte"
        NYA_DELAR+=(networkmanager)
      fi
      # systemd-resolved running beside: programs that ask it (nss-resolve)
      # must reach the daemon too.
      ((resolved)) && NYA_DELAR+=(resolved)
      NYA_DELAR+=(resolvfil)
      [[ -d "$ROT/etc/dhcp/dhclient-enter-hooks.d" ]] && NYA_DELAR+=(dhclient) ;;
  esac
  local d
  for d in "${NYA_DELAR[@]}"; do
    case "$d" in
      resolved) finns_kommando resolvectl || die "resolvectl saknas fast systemd-resolved kör" ;;
      networkmanager) finns_kommando NetworkManager || die "NetworkManager-programmet saknas fast tjänsten kör" ;;
    esac
  done
}

ny_del() { # ny_del NAMN: delen skrivs i installerat innan den görs
  har_del "$1" || { skriv_rad "del=$1"; DELAR+=("$1"); }
}

# egen_fil FIL: FIL saknas eller är Blindfolds egen (märkraden först).
egen_fil() {
  [[ ! -e "$ROT$1" && ! -L "$ROT$1" ]] && return 0
  [[ -f "$ROT$1" && ! -L "$ROT$1" ]] && [[ "$(head -n 1 -- "$ROT$1")" == "$MARKRAD" ]]
}

# skriv_fil MÅL LÄGE: stdin till MÅL (under roten) via en temporärfil i samma
# katalog och ett namnbyte.
skriv_fil() {
  local tmp
  tmp="$(mktemp "$ROT$(dirname "$1")/.blindfold.XXXXXX")" || die "kan inte skriva i $(dirname "$1")"
  if cat >"$tmp" && chmod "$2" "$tmp" && mv -f -T -- "$tmp" "$ROT$1"; then
    return 0
  fi
  rm -f -- "$tmp"
  die "kan inte skriva $1"
}

# spara_fore: det som växlingen ändrar sparas i /etc/blindfold, en gång.
spara_fore() {
  local d f="$ROT/etc/resolv.conf"
  for d in "${NYA_DELAR[@]}"; do
    case "$d" in
      resolvfil)
        if [[ -e "$ROT$RESOLV_LANK" || -e "$ROT$RESOLV_FORE" || -e "$ROT$RESOLV_SAKNADES" ]]; then
          echo "  /etc/resolv.conf är redan sparad från en tidigare installation."
        elif [[ -L "$f" ]]; then
          resolv_mal | skriv_fil "$RESOLV_LANK" 0644
          echo "  /etc/resolv.conf är en länk till $(resolv_mal), sparad i $RESOLV_LANK."
        elif [[ -f "$f" ]]; then
          [[ "$(head -n 1 -- "$f")" != "$MARKRAD" ]] \
            || die "/etc/resolv.conf är Blindfolds egen men originalet finns inte i $ETC. Lägg tillbaka den själv först"
          cp -p -- "$f" "$ROT$RESOLV_FORE" || die "kan inte spara /etc/resolv.conf"
          echo "  /etc/resolv.conf är sparad i $RESOLV_FORE."
        elif [[ ! -e "$f" ]]; then
          : | skriv_fil "$RESOLV_SAKNADES" 0644
          echo "  /etc/resolv.conf finns inte, det är noterat i $RESOLV_SAKNADES."
        else
          die "/etc/resolv.conf är varken en fil eller en länk"
        fi ;;
      resolved)
        if [[ ! -d "$ROT$RESOLVED_KATALOG" ]] && ! printf '%s\n' "${SKAPADE[@]}" | grep -qxF -- "$RESOLVED_KATALOG"; then
          skriv_rad "skapad=$RESOLVED_KATALOG"
          SKAPADE+=("$RESOLVED_KATALOG")
        fi ;;
    esac
  done
}

# --- Växlingen, del för del ----------------------------------------------------
vaxla_networkmanager() {
  echo "  NetworkManager: $NM_FIL (dns=none, systemd-resolved=false)"
  ny_del networkmanager
  {
    printf '%s\n' "$MARKRAD"
    echo "# NetworkManager lämnar datorns DNS åt Blindfold: den skriver inte"
    echo "# /etc/resolv.conf och ger inte systemd-resolved nätkortens DNS-servrar."
    echo "[main]"
    echo "dns=none"
    echo "systemd-resolved=false"
  } | skriv_fil "$NM_FIL" 0644
  local conf main
  conf="$(sys NetworkManager --print-config 2>/dev/null)" || die "NetworkManager --print-config misslyckades"
  main="$(awk '/^\[/ { i = ($0 == "[main]") ; next } i && /^[a-z-]+=/ { print }' <<<"$conf")"
  grep -qx 'dns=none' <<<"$main" && grep -qx 'systemd-resolved=false' <<<"$main" \
    || die "NetworkManager använder inte dns=none och systemd-resolved=false: en annan fil i conf.d går före $NM_FIL (se NetworkManager --print-config)"
  sys systemctl reload NetworkManager.service || die "NetworkManager kunde inte läsas om"
}

vaxla_resolved() {
  echo "  systemd-resolved: $RESOLVED_FIL (DNS=127.0.0.1 ::1, Domains=~.)"
  ny_del resolved
  [[ -d "$ROT$RESOLVED_KATALOG" ]] || mkdir -m 0755 -- "$ROT$RESOLVED_KATALOG" || die "kan inte skapa $RESOLVED_KATALOG"
  {
    printf '%s\n' "$MARKRAD"
    echo "# Alla DNS-frågor går till Blindfold på 127.0.0.1 och ::1. Domains=~. gör"
    echo "# att de här servrarna väljs före nätkortens för alla namn, FallbackDNS="
    echo "# stänger av de inbyggda reservservrarna, och Blindfold svarar utan"
    echo "# DNS över TLS och kontrollerar DNSSEC själv i lager 3."
    echo "[Resolve]"
    echo "DNS=127.0.0.1 ::1"
    echo "Domains=~."
    echo "FallbackDNS="
    echo "DNSOverTLS=no"
    echo "DNSSEC=no"
  } | skriv_fil "$RESOLVED_FIL" 0644
  sys systemctl try-reload-or-restart systemd-resolved.service || die "systemd-resolved kunde inte läsas om"
  # Servers that NetworkManager (or something else) gave a link earlier are
  # kept by resolved over a reload: those links are reverted. A link that
  # systemd-networkd manages gets its own settings back from networkd.
  local rader rad namn s andra
  rader="$(resolved_lista dns)" || die "resolvectl dns gick inte att läsa"
  while IFS= read -r rad; do
    namn="${rad%%|*}"
    [[ -n "$namn" && "$namn" != Global ]] || continue
    andra=0
    for s in ${rad#*|}; do ar_daemonens_adress "$s" || andra=1; done
    if ((andra)); then
      echo "  resolvectl revert $namn (nätkortets egna DNS-servrar: ${rad#*|})"
      sys resolvectl revert "$namn" || die "resolvectl revert $namn misslyckades"
    fi
  done <<<"$rader"
  sys resolvectl flush-caches >/dev/null 2>&1 || true
}

vaxla_resolvfil() {
  echo "  /etc/resolv.conf: bara nameserver 127.0.0.1 och ::1"
  ny_del resolvfil
  local orig=""
  if [[ -f "$ROT$RESOLV_FORE" ]]; then
    orig="$(cat -- "$ROT$RESOLV_FORE")"
  elif [[ -f "$ROT$RESOLV_LANK" ]]; then
    orig="$(resolv_text || true)"
  fi
  {
    printf '%s\n' "$MARKRAD"
    echo "# Originalet ligger i $ETC (resolv.conf.fore eller resolv.conf.lank)."
    echo "nameserver 127.0.0.1"
    echo "nameserver ::1"
    # search and options from before keep working: they never name a server.
    awk '$1 == "search" || $1 == "domain" || $1 == "options"' <<<"$orig" | grep -v '[^[:print:]]' || true
  } | skriv_fil /etc/resolv.conf 0644
}

vaxla_dhclient() {
  echo "  dhclient: $DHCLIENT_KROK"
  ny_del dhclient
  {
    printf '%s\n' "$MARKRAD"
    echo "# dhclient skriver inte /etc/resolv.conf medan Blindfold är datorns DNS."
    echo "make_resolv_conf() { :; }"
  } | skriv_fil "$DHCLIENT_KROK" 0644
}

vaxla_mullvad() {
  echo "  mullvad dns set custom 127.0.0.1 ::1"
  ny_del mullvad
  sys mullvad dns set custom 127.0.0.1 ::1 || die "mullvad dns set custom misslyckades"
}

# --- Kontrollen efter växlingen -------------------------------------------------
# kontrollera_resolved: systemd-resolved skickar bara till daemonen.
#   Globalt: bara 127.0.0.1 och ::1, med domänen ~.
#   Nätkort med andra servrar: inga domäner alls. Då väljs de aldrig, eftersom
#   ~. globalt matchar varje namn. Ett nätkort med ~. får alla namn
#   parallellt, och ett nätkort med egna domäner får namnen under dem.
kontrollera_resolved() {
  local dns doman rad namn s andra global_ok=0 glob_dom
  dns="$(resolved_lista dns)" || { echo "resolvectl dns gick inte att läsa" >&2; return 1; }
  doman="$(resolved_lista domain)" || { echo "resolvectl domain gick inte att läsa" >&2; return 1; }
  while IFS= read -r rad; do
    namn="${rad%%|*}"
    andra=""
    for s in ${rad#*|}; do ar_daemonens_adress "$s" || andra+=" $s"; done
    if [[ "$namn" == Global ]]; then
      [[ -z "$andra" && -n "${rad#*|}" ]] && global_ok=1
      [[ -z "$andra" ]] || { echo "systemd-resolved har andra globala DNS-servrar:$andra" >&2; return 1; }
      continue
    fi
    [[ -n "$andra" ]] || continue
    local dom
    dom="$(rad_for "$namn" "$doman")"
    [[ -n "${dom// /}" ]] || continue
    if [[ " $dom " == *" ~. "* ]] || ((!TILLAT_DELAD)); then
      {
        echo "Nätkortet $namn har egna DNS-servrar ($andra ) och domänerna $dom."
        if [[ " $dom " == *" ~. "* ]]; then
          echo "Med ~. går alla namn till de servrarna också, förbi Blindfold."
        else
          echo "Namn under de domänerna, och namn utan punkt, går till de servrarna, förbi Blindfold."
          echo "Godtar du det (till exempel ett företagsnät), kör igen med --tillat-delad-dns."
        fi
        echo "Ta bort domänerna i nätkortets inställning (systemd-networkd: UseDomains=no) och försök igen."
      } >&2
      return 1
    fi
    echo "  obs: namn under $dom på $namn går till$andra, förbi Blindfold (--tillat-delad-dns)."
  done <<<"$dns"
  ((global_ok)) || { echo "systemd-resolved har inte 127.0.0.1 och ::1 som globala DNS-servrar" >&2; return 1; }
  glob_dom="$(rad_for Global "$doman")"
  [[ " $glob_dom " == *" ~. "* ]] || { echo "systemd-resolved har inte domänen ~. globalt" >&2; return 1; }
}

kontrollera_vaxlingen() {
  local d
  for d in "${NYA_DELAR[@]}"; do
    case "$d" in
      mullvad)
        local slut=$((SECONDS + $(vanta 10)))
        until mullvad_pekar_pa_daemonen; do
          ((SECONDS < slut)) || die "datorns DNS pekar inte på 127.0.0.1 och ::1 efter mullvad dns set custom. Är Mullvad anslutet?"
          sleep 1
        done ;;
      resolved) kontrollera_resolved || die "systemd-resolved skickar inte alla frågor till Blindfold" ;;
      resolvfil) resolv_pekar_pa_daemonen || die "/etc/resolv.conf pekar inte bara på 127.0.0.1 och ::1" ;;
      networkmanager|dhclient) ;;
    esac
  done
  # With resolved and its stub, resolv.conf must still point at the stub.
  if [[ "$SATT" == resolved ]] && ! har_del resolvfil; then
    resolv_servrar | grep -Eqx '127\.0\.0\.5[34]' && ! resolv_servrar | grep -Evqx '127\.0\.0\.5[34]' \
      || die "/etc/resolv.conf pekar inte på systemd-resolved (127.0.0.53)"
  fi
}

# --- Återställning vid fel ------------------------------------------------------
STEG=0
KLAR=0
# 1 once the computer's DNS may point at the daemon.
DNS_VAXLAD=0
aterstall() {
  local dns_ok=1 stoppa=0
  echo "Något gick fel. Datorns DNS läggs tillbaka som den var före installationen:" >&2 || true
  dns_aterstall >&2 || dns_ok=0
  if ((!DNS_VAXLAD)); then
    stoppa=1
  elif ((!dns_ok)); then
    # A part that could not be put back (Mullvad's custom DNS, a file) may
    # point the DNS at the daemon later, even if it does not right now.
    echo "VARNING: allt i datorns DNS kunde inte läggas tillbaka." >&2 || true
  elif vanta_bort_fran_daemonen "$(vanta 10)"; then
    stoppa=1
  else
    echo "VARNING: datorns DNS pekar fortfarande på 127.0.0.1 eller ::1." >&2 || true
  fi
  if ((stoppa)); then
    sys systemctl disable --now blindfold-daemon.service >/dev/null 2>&1 \
      || echo "VARNING: daemonen kunde inte stoppas." >&2 || true
  else
    {
      echo "VARNING: datorns DNS kan peka på daemonen. Daemonen får köra vidare, så att datorn har DNS."
      echo "Kör: sudo $LIB/avinstallera.sh"
    } >&2 || true
  fi
  if ((dns_ok && stoppa)); then
    # Everything is as before: the parts and the saved originals go, so a
    # new attempt starts from the computer as it is now. Only the way the
    # DNS is run stays in the record.
    rm -f -- "$ROT$RESOLV_FORE" "$ROT$RESOLV_LANK" "$ROT$RESOLV_SAKNADES" || true
    if [[ -n "$SATT" ]]; then
      printf '%s\nsatt=%s\n' "$DELAR_HUVUD" "$SATT" >"$ROT$DELAR_FIL" 2>/dev/null || true
    fi
  fi
  if ((DNS_VAXLAD)); then
    lista_behallare_mot_loopback >&2 || true
  fi
  echo "Programmen ligger kvar, avstängda. Ta bort dem med: sudo $LIB/avinstallera.sh" >&2 || true
}
vid_slut() {
  local kod=$?
  if ((!KLAR && STEG >= 3)); then
    aterstall
  fi
  stada_kopior
  exit "$kod"
}

# --- Installationen ---------------------------------------------------------
main() {
  forbered_lage
  ((TORR)) || [[ "$(id -u)" == 0 ]] || die "installationen kräver root: sudo ./installera.sh"
  ((TORR)) || [[ -d /run/systemd/system ]] || die "datorn använder inte systemd, och Blindfold kräver det på Linux"

  local hem
  hem="$(hemkatalog)"
  las_server_env "$ROT$hem/.config/blindfold/server.env"
  daemonens_installning
  local daemon cli lager3 enhet avinst gem
  daemon="$(kalla blindfold-daemon)"
  cli="$(kalla blindfold)"
  lager3="$(hitta lager3-standard.json "$KATALOG/lager3-standard.json" "$KATALOG/../config/lager3-standard.json")"
  enhet="$(hitta blindfold-daemon.service "$KATALOG/blindfold-daemon.service" "$KATALOG/../deploy/systemd/blindfold-daemon.service")"
  avinst="$(hitta avinstallera.sh "$KATALOG/avinstallera.sh")"
  gem="$KATALOG/gemensamt.sh"

  trap vid_slut EXIT
  trap 'exit 130' INT TERM HUP
  skapa_kopior
  ((D_VITTNE_FIL)) && kopia "$D_VITTNE" witness.json
  kopia "$daemon" blindfold-daemon
  kopia "$cli" blindfold
  kopia "$lager3" lager3-standard.json
  kopia "$enhet" blindfold-daemon.service
  kopia "$avinst" avinstallera.sh
  kopia "$gem" gemensamt.sh

  echo "Steg 0: datorn kontrolleras"
  las_delar
  local tidigare=0
  [[ -f "$ROT$DELAR_FIL" ]] && tidigare=1
  upptack_satt
  local f
  for f in "$NM_FIL" "$RESOLVED_FIL" "$DHCLIENT_KROK"; do
    egen_fil "$f" || die "$f finns redan och är inte Blindfolds. Ta bort den eller byt namn på den först"
  done
  # Programs of the same name in /usr/local/bin that an earlier
  # installation did not put there are not overwritten.
  if [[ ! -e "$ROT$ENHET" ]]; then
    for f in blindfold-daemon blindfold; do
      [[ ! -e "$ROT$BIN/$f" && ! -L "$ROT$BIN/$f" ]] \
        || die "$BIN/$f finns redan och är inte från en installation av Blindfold. Ta bort den eller byt namn på den först"
    done
    # The uninstallation removes Blindfold's files in $LIB and then the
    # directory; another program's files there are refused up front.
    if [[ -d "$ROT$LIB" ]]; then
      for f in "$ROT$LIB"/* "$ROT$LIB"/.[!.]*; do
        [[ -e "$f" || -L "$f" ]] || continue
        case "${f##*/}" in
          avinstallera.sh|gemensamt.sh|lager3-standard.json|blindfold-daemon|blindfold) ;;
          *) die "$LIB finns redan med andra filer än Blindfolds (${f##*/}). Blindfold behöver den katalogen" ;;
        esac
      done
    fi
  fi
  ((tidigare)) && DNS_VAXLAD=1
  dns_mot_daemonen && DNS_VAXLAD=1
  port53_ledig
  case "$SATT" in
    mullvad) echo "  Datorns DNS sköts av Mullvad VPN." ;;
    resolved) echo "  Datorns DNS sköts av systemd-resolved$(har_nm_text)." ;;
    networkmanager) echo "  Datorns DNS sköts av NetworkManager (/etc/resolv.conf)." ;;
    resolvconf) echo "  Datorns DNS står i /etc/resolv.conf." ;;
  esac
  echo "  Det här ändras: ${NYA_DELAR[*]}"
  [[ "$SATT" == mullvad ]] && vagra_om_behallare_kor

  echo "Steg 1: servern $D_SERVER, och det som ändras sparas i $ETC"
  if [[ "$D_VITTNE2" == av ]]; then
    echo "  obs: den andra kanalen är av (--vittne2 av), så skyddet mot delad vy vilar bara på serverns vittne och är villkorat"
  fi
  STEG=1
  sys install -d -m 0755 "$ROT$ETC"
  if ((D_SERVER_NAMN)); then
    echo "  Servern prövas genom daemonen i steg 3 (daemonen löser upp namnet själv)."
  else
    prov_http "$D_SERVER" header 5 || die "servern svarar inte på $D_SERVER/v1/header"
  fi
  if ((!D_VITTNE_FIL && !D_VITTNE_NAMN)); then
    prov_http "$D_VITTNE" vittne 5 \
      || die "vittnet svarar inte på $D_VITTNE. Ange vittnet som fil med --vittne FIL om servern saknar /v1/witness.json"
  fi
  if [[ "$SATT" == mullvad ]]; then
    local status fore lage
    status="$(sys mullvad status 2>/dev/null | head -n 1)" || status=""
    [[ "$status" == Connected* || "$status" == Ansluten* ]] \
      || die "Mullvad är inte anslutet ($status). Anslut Mullvad först: mullvad connect"
    fore="$(sys mullvad dns get)" || die "mullvad dns get misslyckades"
    lage="$(mullvad_lage "$fore")"
    [[ "$lage" != standard ]] && DNS_VAXLAD=1
    if [[ -f "$ROT$MULLVAD_FORE" ]] && { [[ "$lage" == var ]] || [[ "$(mullvad_lage "$(cat "$ROT$MULLVAD_FORE")")" != standard ]]; }; then
      echo "  Mullvads sparade inställning i $MULLVAD_FORE behålls."
    else
      printf '%s\n' "$fore" | skriv_fil "$MULLVAD_FORE" 0644
      echo "  Mullvads inställning är sparad i $MULLVAD_FORE."
    fi
    case "$lage" in
      standard|var) ;;
      *)
        if ((TROTS_MULLVAD)); then
          echo "  obs: Mullvad har egen DNS eller ett blockeringsfilter påslaget. Återställningen slår av det."
        else
          {
            echo "Mullvad har redan egen DNS eller ett blockeringsfilter påslaget, eller så gick inställningen inte att läsa:"
            printf '%s\n' "$fore"
            echo "Återställningen, mullvad dns set default, skulle slå av det. Inställningen är sparad i"
            echo "$MULLVAD_FORE. Kör med --trots-mullvad-installning för att gå vidare ändå."
          } >&2
          exit 1
        fi ;;
    esac
  fi
  if [[ ! -s "$ROT$DELAR_FIL" ]]; then
    printf '%s\n' "$DELAR_HUVUD" >"$ROT$DELAR_FIL" || die "kan inte skriva $DELAR_FIL"
    skriv_rad "satt=$SATT"
  fi
  spara_fore

  echo "Steg 2: daemonen installeras och startas"
  STEG=2
  local lib="$ROT$LIB"
  sys install -d -m 0755 "$lib"
  [[ -d "$ROT$BIN" ]] || sys install -d -m 0755 "$ROT$BIN"
  sys install -m 0755 "$KOPIOR/blindfold-daemon" "$KOPIOR/blindfold" "$ROT$BIN/"
  sys install -m 0755 "$KOPIOR/avinstallera.sh" "$lib/"
  sys install -m 0644 "$KOPIOR/lager3-standard.json" "$KOPIOR/gemensamt.sh" "$lib/"
  local vittne_daemon="$D_VITTNE"
  if ((D_VITTNE_FIL)); then
    sys install -m 0644 "$KOPIOR/witness.json" "$ROT$ETC/witness.json"
    vittne_daemon="$ETC/witness.json"
  fi
  printf '# Skriven av installera.sh. Läses av blindfold-daemon.service.\nBF_SERVER=%s\nBF_PUBKEY=%s\nBF_WITNESS=%s\nBF_VITTNE2=%s\n' \
    "$D_SERVER" "$D_PUBKEY" "$vittne_daemon" "$D_VITTNE2" | skriv_fil "$ETC/daemon.env" 0644
  sys install -D -m 0644 "$KOPIOR/blindfold-daemon.service" "$ROT$ENHET"
  sys systemctl daemon-reload
  STEG=3   # from here on a failure puts the DNS back and stops the daemon
  sys systemctl enable blindfold-daemon.service
  # restart, not start: a new run must load the new binary and unit.
  sys systemctl restart blindfold-daemon.service

  local v=30
  ((D_SERVER_NAMN || D_VITTNE_NAMN)) && v=60
  echo "Steg 3: väntar högst $(vanta "$v") s på att daemonen svarar på 127.0.0.1:53 och [::1]:53"
  prov_dns "$(dns_adress)" lokalt - "$(vanta "$v")" \
    || die "daemonen svarar inte på 127.0.0.1:53. Se: journalctl -u blindfold-daemon"
  prov_dns "$(dns_adress6)" lokalt - "$(vanta 5)" \
    || die "daemonen svarar inte på [::1]:53. Se: journalctl -u blindfold-daemon"
  sys systemctl is-active --quiet blindfold-daemon.service || die "blindfold-daemon.service är inte aktiv"
  daemonen_ager_port53 || die "det är inte Blindfold som svarar på port 53"
  prov_dns "$(dns_adress)" svar "$D_PROVNAMN" "$(vanta 30)" \
    || die "daemonen svarar inte på $D_PROVNAMN, så den når kanske inte servern $D_SERVER. Se: journalctl -u blindfold-daemon"
  if [[ -n "${D_PROV// /}" ]]; then
    echo "Steg 3: provnamnet i behållare, före växlingen"
    behallare_fore
  fi

  echo "Steg 4: datorns DNS växlas till daemonen"
  STEG=4
  DNS_VAXLAD=1
  local d
  for d in "${NYA_DELAR[@]}"; do
    "vaxla_$d"
  done

  echo "Steg 5: inga DNS-frågor ska kunna gå förbi daemonen"
  STEG=5
  kontrollera_vaxlingen

  echo "Steg 6: $D_PROVNAMN slås upp genom datorns vanliga väg"
  STEG=6
  local i ok=0
  for i in 1 2 3 4 5; do
    if sys getent ahosts "$D_PROVNAMN" >/dev/null 2>&1; then ok=1; break; fi
    ((i == 5)) || sleep 1
  done
  ((ok)) || die "datorn kan inte slå upp $D_PROVNAMN efter växlingen"
  if [[ -n "${D_PROV// /}" ]]; then
    echo "Steg 6: provnamnet i behållarna efter växlingen"
    behallare_efter
  fi

  KLAR=1
  cat <<EOF

Blindfold är nu datorns DNS.
  Status:        sudo blindfold status
  Avinstallera:  sudo $LIB/avinstallera.sh
Det som ändrades står i $DELAR_FIL, och originalen ligger i $ETC.
Webbläsarens egen säkra DNS (DoH) går förbi Blindfold: stäng av den.
EOF
  [[ "$SATT" == mullvad ]] || docker_obs
}

har_nm_text() {
  local d
  for d in "${NYA_DELAR[@]}"; do [[ "$d" == networkmanager ]] && { echo " och NetworkManager"; return; }; done
}

main
