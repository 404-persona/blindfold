#!/bin/bash
# Installerar Blindfold som datorns DNS på macOS.
#
#   sudo ./installera.sh
#
# Körs i den uppackade katalogen, som har blindfold-daemon, blindfold,
# lager3-standard.json, gemensamt.sh, avinstallera.sh och
# se.404haven.blindfold.plist. Utan flaggor används den publika tjänsten
# https://blindfold.404haven.se.
#
# Skriptet gör detta i ordning:
#   1. kontrollerar filerna och macOS-versionen (11 eller senare), att inget
#      annat program redan svarar på port 53, och läser DNS-servrarna för
#      varje påslagen nättjänst (Wi-Fi, Ethernet med flera) med networksetup.
#      De sparas i /Library/Application Support/Blindfold/dns-fore.txt, även
#      "inga satta" (Empty, då kommer de från nätet). En inställning som
#      redan är sparad och som pekar på Blindfold skrivs aldrig över;
#   2. skapar den dolda systemanvändaren _blindfold (om den inte finns),
#      kopierar programmen och avinstallationen till /usr/local/lib/blindfold
#      (och tar bort karantänflaggan från kopiorna), skapar statuskatalogen
#      och loggfilen, skriver tjänsten
#      /Library/LaunchDaemons/se.404haven.blindfold.plist och startar den
#      med launchctl;
#   3. väntar högst 60 s på att 127.0.0.1:53 och ::1:53 svarar NXDOMAIN på
#      ett namn under .invalid (med dig, direkt till adressen), kontrollerar
#      med lsof att bara tjänsten (och launchd, som binder uttagen åt den)
#      håller port 53, och att provnamnet får samma svar på båda adresserna;
#   4. pekar varje påslagen nättjänst på 127.0.0.1 och ::1 och tömmer
#      DNS-cachen;
#   5. kontrollerar att nättjänsterna pekar dit och att datorns egen
#      namnupplösning (dscacheutil) ger samma svar på provnamnet som tjänsten.
# Misslyckas steg 3, 4 eller 5 läggs DNS-inställningarna tillbaka direkt och
# tjänsten stoppas och stängs av. Går DNS inte att lägga tillbaka får
# tjänsten köra vidare, så att datorn har DNS.
#
# Flaggor (alla valfria):
#   --server URL       Blindfold-servern, standard https://blindfold.404haven.se.
#                      https:// med ett publikt värdnamn, eller http:// till
#                      127.0.0.1 eller [::1] med port. Tjänsten löser upp
#                      värdnamnet själv genom lager 1 och lager 3, aldrig
#                      genom datorns DNS.
#   --pubkey HEX       serverns publika nyckel, 64 hexadecimala tecken
#   --vittne URL       vittnet, standard SERVER/v1/witness.json
#   --vittne2 URL|av   den andra kanalen, standard
#                      https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
#                      av: bara serverns vittne (skyddet mot delad vy är då villkorat)
#   --provnamn NAMN    ett namn ur lager 1 eller lager 2, standard google.com
#   --binarer KATALOG  katalogen med blindfold-daemon och blindfold
#                      (standard: skriptets katalog)
#   --torrkörning --rot KATALOG
#                      för testet: allt skrivs under KATALOG och varje
#                      kommando som rör datorn måste vara en attrapp ur
#                      BLINDFOLD_ATTRAPPER
#
# Avinstallera: sudo /usr/local/lib/blindfold/avinstallera.sh
set -euo pipefail
umask 022
# Fasta sökvägar till systemets egna program, aldrig användarens PATH (sudo
# behåller den inte alltid). I torrkörningen lägger testet attrapperna först.
if [ "${BLINDFOLD_ATTRAPPER:-}" = "" ]; then
  PATH=/usr/bin:/bin:/usr/sbin:/sbin
  export PATH
fi

KALLA="$(cd "$(dirname "$0")" && pwd -P)"
TORR=0
ROT=""
BINARER=""
STANDARD_SERVER=https://blindfold.404haven.se
STANDARD_PUBKEY=f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923
STANDARD_VITTNE2=https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
STANDARD_PROVNAMN=google.com
F_SERVER="" F_PUBKEY="" F_VITTNE="" F_VITTNE2="" F_PROVNAMN=""

die() { echo "fel: $*" >&2; exit 1; }
anvandning() {
  echo "användning: sudo ./installera.sh [--server URL] [--pubkey HEX] [--vittne URL] [--vittne2 URL|av] [--provnamn NAMN] [--binarer KATALOG]" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --torrkörning|--torrkorning) TORR=1 ;;
    --rot) [ $# -ge 2 ] || anvandning; ROT="$2"; shift ;;
    --binarer) [ $# -ge 2 ] || anvandning; BINARER="$2"; shift ;;
    --server) [ $# -ge 2 ] || anvandning; F_SERVER="$2"; shift ;;
    --pubkey) [ $# -ge 2 ] || anvandning; F_PUBKEY="$2"; shift ;;
    --vittne) [ $# -ge 2 ] || anvandning; F_VITTNE="$2"; shift ;;
    --vittne2) [ $# -ge 2 ] || anvandning; F_VITTNE2="$2"; shift ;;
    --provnamn) [ $# -ge 2 ] || anvandning; F_PROVNAMN="$2"; shift ;;
    -h|--help) sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) anvandning ;;
  esac
  shift
done

# shellcheck source=deploy/macos/gemensamt.sh
. "$KALLA/gemensamt.sh"
forbered_lage

# --- Indata ----------------------------------------------------------------------

ar_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -lt 65536 ]; }

# Namn som tjänsten svarar på lokalt och aldrig slår upp (som is_local_name i
# blindfold-client).
lokalt_namn() {
  local n z
  n="$(gemener "$1")"
  n="${n%.}"
  case "$n" in *.*) ;; *) return 0 ;; esac
  for z in localhost local localdomain lan home.arpa internal invalid test onion alt in-addr.arpa ip6.arpa; do
    if [ "$n" = "$z" ]; then return 0; fi
    case "$n" in *".$z") return 0 ;; esac
  done
  return 1
}

# En sökväg i en URL: bara tecken som varken behöver skyddas i plistens XML
# eller i skalet.
RE_SOKVAG='^/[A-Za-z0-9._~/%-]*$'
RE_HTTPS='^https://([A-Za-z0-9.-]+)(:[0-9]{1,5})?(/.*)?$'
RE_LOOPBACK='^http://(127\.0\.0\.1|\[::1\]):([0-9]{1,5})(/.*)?$'
RE_VARD='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
RE_HEX='^[0-9a-fA-F]{64}$'
RE_NAMN='^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'

# kontrollera_url URL VAD MED_SÖKVÄG: https:// med ett publikt värdnamn
# (aldrig en IP-adress eller ett lokalt namn), eller http:// till 127.0.0.1
# eller [::1] med port. Med MED_SÖKVÄG=1 krävs en sökväg, annars högst ett
# avslutande /. Sätter URL_NAMN=1 för ett värdnamn.
kontrollera_url() {
  local u="$1" vad="$2" sokvag="$3" vard port rest
  URL_NAMN=0
  if [[ "$u" =~ $RE_HTTPS ]]; then
    vard="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"; rest="${BASH_REMATCH[3]}"
    [[ "$vard" =~ $RE_VARD ]] || die "$vad har ingen giltig värd: $u"
    [[ ! "$vard" =~ ^[0-9.]+$ ]] || die "$vad ska ha ett värdnamn med https://, eller http:// till 127.0.0.1 eller [::1]: $u"
    ! lokalt_namn "$vard" || die "$vad har ett lokalt namn ($vard), som tjänsten inte kan lösa upp själv: $u"
    URL_NAMN=1
  elif [[ "$u" =~ $RE_LOOPBACK ]]; then
    port=":${BASH_REMATCH[2]}"; rest="${BASH_REMATCH[3]}"
  else
    die "$vad ska börja med https:// och ett värdnamn, eller http://127.0.0.1:PORT eller http://[::1]:PORT: $u"
  fi
  if [ -n "$port" ]; then ar_port "${port#:}" || die "$vad har ingen giltig port: $u"; fi
  if [ -n "$rest" ]; then [[ "$rest" =~ $RE_SOKVAG ]] || die "$vad har tecken i sökvägen som inte går: $u"; fi
  if [ "$sokvag" = 1 ]; then
    [ -n "$rest" ] && [ "$rest" != / ] || die "$vad ska ha en sökväg: $u"
  else
    [ -z "$rest" ] || [ "$rest" = / ] || die "$vad ska vara utan sökväg: $u"
  fi
}

D_SERVER="${F_SERVER:-$STANDARD_SERVER}"
D_SERVER="${D_SERVER%/}"
kontrollera_url "$D_SERVER" "servern (--server)" 0
SERVER_NAMN=$URL_NAMN
D_VITTNE="${F_VITTNE:-$D_SERVER/v1/witness.json}"
kontrollera_url "$D_VITTNE" "vittnet (--vittne)" 1
VITTNE_NAMN=$URL_NAMN
D_VITTNE2="${F_VITTNE2:-$STANDARD_VITTNE2}"
if [ "$D_VITTNE2" != av ]; then
  kontrollera_url "$D_VITTNE2" "den andra kanalen (--vittne2)" 1
fi
D_PUBKEY="${F_PUBKEY:-$STANDARD_PUBKEY}"
[[ "$D_PUBKEY" =~ $RE_HEX ]] || die "den publika nyckeln (--pubkey) ska vara 64 hexadecimala tecken"
D_PUBKEY="$(gemener "$D_PUBKEY")"
D_PROVNAMN="${F_PROVNAMN:-$STANDARD_PROVNAMN}"
[[ "$D_PROVNAMN" =~ $RE_NAMN ]] || die "provnamnet (--provnamn) är inget namn"
! lokalt_namn "$D_PROVNAMN" || die "provnamnet (--provnamn) är ett lokalt namn, som tjänsten aldrig slår upp"

# Filerna som installeras. Programmen ur --binarer eller skriptets katalog,
# resten ur skriptets katalog.
[ -n "$BINARER" ] || BINARER="$KALLA"
kalla_fil() { # kalla_fil NAMN KATALOG: en vanlig fil, ingen länk
  local f="$2/$1"
  [ -f "$f" ] && [ ! -L "$f" ] || die "filen $1 saknas eller är en länk ($f)"
  printf '%s\n' "$f"
}
K_DAEMON="$(kalla_fil blindfold-daemon "$BINARER")"
K_CLI="$(kalla_fil blindfold "$BINARER")"
K_L3="$(kalla_fil lager3-standard.json "$KALLA")"
K_GEMENSAMT="$(kalla_fil gemensamt.sh "$KALLA")"
K_AVINSTALLERA="$(kalla_fil avinstallera.sh "$KALLA")"
K_PLIST="$(kalla_fil "$ETIKETT.plist" "$KALLA")"

# --- Återställningen ----------------------------------------------------------------

STEG=0
KLAR=0
# 1 så snart datorns DNS kan peka på tjänsten: före steg 4 vid en ny körning
# över en tidigare installation, annars från steg 4.
DNS_VAXLAD=0
# Nättjänsterna som steg 4 växlar, en per rad.
VAXLA=""

# aterstall_dns: lägger tillbaka det sparade värdet för varje nättjänst i
# VAXLA. Slutkod 0 när alla gick.
aterstall_dns() {
  local t v fel=0
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    if v="$(fore_varde "$FORE" "$t")"; then
      satt_dns "$t" "$v" || { echo "VARNING: DNS för $t kunde inte läggas tillbaka ($v)." >&2 || true; fel=1; }
    else
      echo "VARNING: ingen sparad inställning för $t." >&2 || true
      fel=1
    fi
  done <<EOF
$VAXLA
EOF
  return "$fel"
}

# Varje echo kan misslyckas (en terminal som stängts); återställningen ska
# gå vidare ändå.
aterstall() {
  local dns_ok=1
  echo "Något gick fel. Datorns DNS läggs tillbaka som före installationen." >&2 || true
  if [ "$DNS_VAXLAD" = 1 ]; then
    aterstall_dns || dns_ok=0
    tom_dns_cache || true
  fi
  if [ "$dns_ok" = 1 ]; then
    sys launchctl disable "system/$ETIKETT" || true
    stoppa_tjanst || echo "VARNING: tjänsten kunde inte stoppas." >&2 || true
  else
    {
      echo "VARNING: DNS kunde inte läggas tillbaka för alla nättjänster. Tjänsten får köra vidare, så att datorn har DNS."
      echo "Lägg tillbaka DNS och ta bort tjänsten med: sudo $PROGRAM_REL/avinstallera.sh"
    } >&2 || true
  fi
  echo "DNS-inställningarna före installationen finns i $FORE_REL." >&2 || true
  echo "Det som installerades ligger kvar. sudo $PROGRAM_REL/avinstallera.sh tar bort det." >&2 || true
}
vid_slut() {
  local kod=$?
  if [ "$KLAR" = 0 ] && [ "$STEG" -ge 3 ]; then
    aterstall
  fi
  exit "$kod"
}
trap vid_slut EXIT
trap 'exit 130' INT TERM HUP

# --- Steg 1: kontroller och DNS-inställningarna före ----------------------------------

echo "Steg 1: kontroller och datorns DNS-inställningar"
STEG=1
ver="$(sys sw_vers -productVersion)" || die "sw_vers misslyckades"
[[ "$ver" =~ ^([0-9]+) ]] || die "macOS-versionen går inte att läsa: $ver"
[ "${BASH_REMATCH[1]}" -ge 11 ] || die "Blindfold kräver macOS 11 eller senare (den här datorn har $ver)"

FANNS_TJANST=0
if tjanst_laddad; then FANNS_TJANST=1; fi
if [ "$FANNS_TJANST" = 0 ]; then
  # Utan Blindfold får inget svara på port 53, och ingen nättjänst får redan
  # peka på 127.0.0.1 eller ::1 (då kör datorn en annan lokal DNS-tjänst).
  annan="$(lyssnare_pa_53)"
  [ -z "$annan" ] || die "ett annat program svarar redan på port 53 ($(printf '%s' "$annan" | head -n 1)). Stäng av det först"
fi

if [ "$SERVER_NAMN" = 1 ]; then
  echo "Servern $D_SERVER slås inte upp här: tjänsten löser upp namnet själv genom lager 1 och lager 3,"
  echo "aldrig genom datorns DNS, och servern prövas genom tjänsten i steg 3."
else
  sys curl -fsS --max-time 5 -o /dev/null "$D_SERVER/v1/header" \
    || die "servern svarar inte på $D_SERVER/v1/header"
fi
if [ "$D_VITTNE2" = av ]; then
  echo "obs: den andra kanalen är av (--vittne2 av), så skyddet mot delad vy vilar bara på serverns vittne och är villkorat"
fi

tjanster="$(aktiva_tjanster)"
[ -n "$tjanster" ] || die "ingen nättjänst är påslagen (networksetup -listallnetworkservices)"
ny="# Skapad av installera.sh $(date -u +%Y-%m-%dT%H:%M:%SZ). En rad per nättjänst: namn, tabb, DNS-servrar (Empty: inga satta, de kommer från nätet)."
while IFS= read -r t; do
  [ -n "$t" ] || continue
  v="$(las_dns "$t")" || die "DNS-servrarna för $t går inte att läsa (networksetup -getdnsservers)"
  VAXLA="${VAXLA:+$VAXLA
}$t"
  if pekar_pa_blindfold "$v"; then
    DNS_VAXLAD=1
    if [ "$FANNS_TJANST" = 0 ] && [ ! -f "$PLIST" ]; then
      die "$t pekar redan på 127.0.0.1 eller ::1 utan att Blindfold är installerat. Datorn har en annan lokal DNS-tjänst: stäng av den och lägg tillbaka DNS för $t först"
    fi
    if sparad="$(fore_varde "$FORE" "$t")"; then
      v="$sparad"
    else
      echo "obs: $t pekar redan på Blindfold men saknar en sparad inställning. Den sparas som Empty (från nätet); en inställning som var gjord för hand sätts tillbaka för hand efter avinstallationen."
      v=Empty
    fi
  fi
  ny="$ny
$t	$v"
done <<EOF
$tjanster
EOF
# Tjänster som inte är påslagna nu men har en sparad inställning behålls.
if [ -f "$FORE" ]; then
  while IFS="$(printf '\t')" read -r t v || [ -n "$t" ]; do
    case "$t" in "#"*|"") continue ;; esac
    printf '%s\n' "$tjanster" | grep -qxF -- "$t" && continue
    ar_tjanstnamn "$t" || continue
    ny="$ny
$t	$v"
  done <"$FORE"
fi
sys install -d -o root -g wheel -m 0755 "$STOD"
[ ! -L "$STOD" ] || die "$STOD_REL är en länk"
printf '%s\n' "$ny" | skriv_rotfil "$FORE" 0644
echo "DNS-inställningarna före installationen är sparade i $FORE_REL:"
printf '%s\n' "$ny" | grep -v '^#' | sed 's/^/  /; s/	/: /'

# --- Steg 2: användaren, programmen och tjänsten ---------------------------------------

echo "Steg 2: tjänsten installeras och startas"
STEG=2
if [ "$FANNS_TJANST" = 1 ]; then
  # Tjänsten kör kanske redan som datorns DNS: från här läggs DNS tillbaka
  # om något går fel.
  STEG=3
  stoppa_tjanst || die "den tidigare tjänsten kunde inte stoppas"
fi

if anvandare_finns; then
  uid="$(sys dscl . -read "/Users/$ANVANDARE" UniqueID | sed -n 's/^UniqueID: *\([0-9][0-9]*\)$/\1/p')"
  [ -n "$uid" ] && [ "$uid" != 0 ] || die "användaren $ANVANDARE finns men har inget giltigt UniqueID"
else
  grupp_finns && die "gruppen $ANVANDARE finns redan men inte användaren. Kontrollera den med: dscl . -read /Groups/$ANVANDARE"
  # Ett nummer under 500 (systemkonton, syns inte i inloggningsfönstret)
  # som varken används av en användare eller en grupp.
  anvandna="$(sys dscl . -list /Users UniqueID | awk '{print $NF}'; sys dscl . -list /Groups PrimaryGroupID | awk '{print $NF}')"
  uid=""
  i=300
  while [ "$i" -lt 500 ]; do
    if ! printf '%s\n' "$anvandna" | grep -qx -- "$i"; then uid=$i; break; fi
    i=$((i + 1))
  done
  [ -n "$uid" ] || die "inget ledigt nummer under 500 för användaren $ANVANDARE"
  echo "Skapar den dolda systemanvändaren $ANVANDARE (nummer $uid)."
  sys dscl . -create "/Groups/$ANVANDARE" || die "gruppen $ANVANDARE kunde inte skapas"
  printf 'Skapad av installera.sh %s: användaren och gruppen %s (nummer %s).\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ANVANDARE" "$uid" \
    | skriv_rotfil "$SKAPADE" 0644
  sys dscl . -create "/Groups/$ANVANDARE" PrimaryGroupID "$uid"
  sys dscl . -create "/Groups/$ANVANDARE" RealName "Blindfold DNS"
  sys dscl . -create "/Groups/$ANVANDARE" Password '*'
  sys dscl . -create "/Users/$ANVANDARE"
  sys dscl . -create "/Users/$ANVANDARE" UniqueID "$uid"
  sys dscl . -create "/Users/$ANVANDARE" PrimaryGroupID "$uid"
  sys dscl . -create "/Users/$ANVANDARE" UserShell /usr/bin/false
  sys dscl . -create "/Users/$ANVANDARE" NFSHomeDirectory /var/empty
  sys dscl . -create "/Users/$ANVANDARE" RealName "Blindfold DNS"
  sys dscl . -create "/Users/$ANVANDARE" Password '*'
  sys dscl . -create "/Users/$ANVANDARE" IsHidden 1
fi

# Programmen. Filer som packats ur ett arkiv som hämtats i en webbläsare kan
# ha karantänflaggan com.apple.quarantine (Gatekeeper). Hämtat med curl får
# de den inte. launchd startar inte ett program med flaggan utan att fråga,
# och tjänsten har ingen skärm att fråga på, så flaggan tas bort från de
# installerade kopiorna (bara dem, aldrig något annat). Ett skript med
# flaggan kan dessutom vägras köras ("Operation not permitted"), vilket
# gäller avinstallera.sh.
sys install -d -o root -g wheel -m 0755 "$PROGRAM"
[ ! -L "$PROGRAM" ] || die "$PROGRAM_REL är en länk"
sys install -o root -g wheel -m 0755 "$K_DAEMON" "$PROGRAM/blindfold-daemon"
sys install -o root -g wheel -m 0755 "$K_CLI" "$PROGRAM/blindfold"
sys install -o root -g wheel -m 0755 "$K_AVINSTALLERA" "$PROGRAM/avinstallera.sh"
sys install -o root -g wheel -m 0644 "$K_GEMENSAMT" "$PROGRAM/gemensamt.sh"
sys install -o root -g wheel -m 0644 "$K_L3" "$PROGRAM/lager3-standard.json"
for f in blindfold-daemon blindfold avinstallera.sh gemensamt.sh lager3-standard.json; do
  if sys xattr -p com.apple.quarantine "$PROGRAM/$f" >/dev/null 2>&1; then
    sys xattr -d com.apple.quarantine "$PROGRAM/$f" || die "karantänflaggan kunde inte tas bort från $PROGRAM_REL/$f"
  fi
done
# Länken i PATH. En annan fil på platsen lämnas orörd.
if [ -L "$LANK" ] && [ "$(readlink "$LANK")" = "$PROGRAM_REL/blindfold" ]; then
  :
elif [ -e "$LANK" ] || [ -L "$LANK" ]; then
  echo "obs: $LANK_REL finns redan och är inte Blindfolds. Kommandot heter då $PROGRAM_REL/blindfold."
else
  sys install -d -o root -g wheel -m 0755 "$(dirname "$LANK")"
  ln -s "$PROGRAM_REL/blindfold" "$LANK" || die "länken $LANK_REL kunde inte skapas"
fi

# Statuskatalogen: bara _blindfold får läsa och skriva där.
if [ -L "$TILLSTAND" ] || { [ -e "$TILLSTAND" ] && [ ! -d "$TILLSTAND" ]; }; then
  die "$TILLSTAND_REL är en länk eller ingen katalog"
fi
sys install -d -m 0700 "$TILLSTAND"
chmod 0700 "$TILLSTAND"
sys chown "$ANVANDARE:$ANVANDARE" "$TILLSTAND"
# Loggfilen, skrivbar för _blindfold, i en katalog som root äger.
sys install -d -o root -g wheel -m 0755 "$LOGG_KAT"
if [ -L "$LOGG" ] || { [ -e "$LOGG" ] && [ ! -f "$LOGG" ]; }; then
  die "$LOGG_REL är en länk eller ingen vanlig fil"
fi
[ -e "$LOGG" ] || : >"$LOGG"
chmod 0640 "$LOGG"
sys chown "$ANVANDARE:$ANVANDARE" "$LOGG"

# Tjänsten: mallen med de kontrollerade värdena. Inget av dem kan innehålla
# &, <, > eller citattecken (se kontrollera_url och RE_HEX), så XML:en blir hel.
plist_text=""
while IFS= read -r rad || [ -n "$rad" ]; do
  rad="${rad//@SERVER@/$D_SERVER}"
  rad="${rad//@PUBKEY@/$D_PUBKEY}"
  rad="${rad//@VITTNE@/$D_VITTNE}"
  rad="${rad//@VITTNE2@/$D_VITTNE2}"
  plist_text="$plist_text$rad
"
done <"$K_PLIST"
case "$plist_text" in *@SERVER@*|*@PUBKEY@*|*@VITTNE@*|*@VITTNE2@*) die "mallen för tjänsten fylldes inte i" ;; esac
sys install -d -o root -g wheel -m 0755 "$(dirname "$PLIST")"
printf '%s' "$plist_text" | skriv_rotfil "$PLIST" 0644
sys chown root:wheel "$PLIST"
sys plutil -lint "$PLIST" >/dev/null || die "tjänstens plist är inte giltig: $PLIST_REL"

STEG=3   # från här läggs DNS tillbaka och tjänsten stoppas vid ett fel
# enable tar bort en tidigare avstängning (launchctl disable), som annars
# gäller även efter omstart.
sys launchctl enable "system/$ETIKETT"
sys launchctl bootstrap system "$PLIST" || die "launchctl bootstrap misslyckades. Se $LOGG_REL"

# --- Steg 3: tjänsten svarar -------------------------------------------------------------

# Med värdnamn löser tjänsten upp serverns namn genom lager 3 innan den
# svarar på annat än lokala namn, vilket kan ta upp till cirka 16 s till.
v=30
if [ "$SERVER_NAMN" = 1 ] || [ "$VITTNE_NAMN" = 1 ]; then v=60; fi
echo "Steg 3: väntar högst $(vanta "$v") s på att tjänsten svarar på 127.0.0.1 och ::1"
vanta_pa "$(vanta "$v")" svarar_lokalt 127.0.0.1 || die "tjänsten svarar inte på 127.0.0.1:53. Se $LOGG_REL"
vanta_pa "$(vanta 5)" svarar_lokalt ::1 || die "tjänsten svarar inte på [::1]:53. Se $LOGG_REL"
pid="$(tjanst_pid)"
[ -n "$pid" ] || die "tjänsten $ETIKETT kör inte (launchctl print system/$ETIKETT)"
# NXDOMAIN kan komma från vem som helst: tjänstens process ska hålla port 53.
tjansten_ager_port53 "$pid" || die "det är inte Blindfold som svarar på port 53"
SVAR=""
hamta_svar() { SVAR="$(a_svar 127.0.0.1 "$D_PROVNAMN")"; [ -n "$SVAR" ]; }
if ! vanta_pa "$(vanta "$v")" hamta_svar; then
  if [ "$SERVER_NAMN" = 1 ]; then
    die "tjänsten svarar inte på provnamnet $D_PROVNAMN, så den når troligen inte servern. Se $LOGG_REL och: sudo $PROGRAM_REL/blindfold status"
  fi
  die "tjänsten svarar inte på provnamnet $D_PROVNAMN (ett namn ur lager 1 eller lager 2). Se $LOGG_REL"
fi
[ "$(a_svar ::1 "$D_PROVNAMN")" = "$SVAR" ] || die "tjänsten svarar inte likadant på ::1 som på 127.0.0.1"

# --- Steg 4: datorns DNS -------------------------------------------------------------------

echo "Steg 4: datorns DNS växlas till tjänsten"
STEG=4
DNS_VAXLAD=1
while IFS= read -r t; do
  [ -n "$t" ] || continue
  # The fixed value: two arguments.
  # shellcheck disable=SC2086
  sys networksetup -setdnsservers "$t" $BLINDFOLD_DNS || die "DNS för $t kunde inte sättas"
done <<EOF
$VAXLA
EOF
tom_dns_cache || echo "obs: DNS-cachen kunde inte tömmas helt; gamla svar kan finnas kvar en stund."

# --- Steg 5: kontrollen efter växlingen --------------------------------------------------

echo "Steg 5: datorns namnupplösning går genom tjänsten"
STEG=5
while IFS= read -r t; do
  [ -n "$t" ] || continue
  [ "$(las_dns "$t" || true)" = "$BLINDFOLD_DNS" ] || die "$t pekar inte på 127.0.0.1 och ::1"
done <<EOF
$VAXLA
EOF
systemet_som_tjansten() { [ "$(systemets_a_svar "$D_PROVNAMN")" = "$SVAR" ]; }
vanta_pa "$(vanta 10)" systemet_som_tjansten \
  || die "datorns egen namnupplösning ger inte samma svar som tjänsten, så den går inte genom Blindfold. En VPN, iCloud Privat reläservice eller en profil med krypterad DNS kan skicka frågorna någon annanstans"

KLAR=1
cat <<EOF

Blindfold är nu datorns DNS.
  Status:        sudo $PROGRAM_REL/blindfold status
  Logg:          $LOGG_REL
  Avinstallera:  sudo $PROGRAM_REL/avinstallera.sh
DNS-inställningarna före installationen finns i $FORE_REL.
Lägger du senare till en nättjänst (till exempel en ny nätadapter), kör installationen igen.
Webbläsarens egen säkra DNS (DoH) och iCloud Privat reläservice går förbi Blindfold. Se guiden.
EOF
