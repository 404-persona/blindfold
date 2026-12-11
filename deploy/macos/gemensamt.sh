# shellcheck shell=bash
# Gemensamt för installera.sh och avinstallera.sh på macOS. Läses in med `.`,
# körs inte.
#
# Skrivet för bash 3.2, som följer med macOS: inga associativa vektorer,
# ingen mapfile, inga ${x,,} och inga negativa index. En tom vektor
# expanderas aldrig med "${v[@]}" (bash 3.2 räknar den som obunden under
# set -u).
#
# Förväntar sig TORR (0 eller 1) och ROT, och funktionen die.

# --- Platser -------------------------------------------------------------------
# Tjänstens namn hos launchd. Plisten heter som tjänsten, som launchd.plist(5)
# föreskriver.
ETIKETT=se.404haven.blindfold
# Programmen och en kopia av avinstallationen. /usr/local hör till
# administratören och skyddas inte av System Integrity Protection.
PROGRAM_REL=/usr/local/lib/blindfold
# En länk till kommandot blindfold i PATH, som på Linux, så att
# `sudo blindfold status` fungerar. Skapas bara om platsen är ledig.
LANK_REL=/usr/local/bin/blindfold
# Det som tjänsten och installationen sparar. /Library/Application Support
# är Apples plats för filer som program behöver för hela datorn.
STOD_REL="/Library/Application Support/Blindfold"
# Tjänstens statuskatalog, den enda där den får skriva.
TILLSTAND_REL="$STOD_REL/tillstand"
# DNS-inställningarna före installationen, en rad per nättjänst.
FORE_REL="$STOD_REL/dns-fore.txt"
# Finns filen skapade installationen användaren och gruppen _blindfold, och
# avinstallationen tar bort dem.
SKAPADE_REL="$STOD_REL/skapade-anvandaren.txt"
# Tjänsten (systemtjänst, startar vid uppstart).
PLIST_REL="/Library/LaunchDaemons/$ETIKETT.plist"
# Daemonens rader (inga namn, bara händelser). /Library/Logs är Apples plats
# för loggar för hela datorn, och Konsol visar dem.
LOGG_KAT_REL=/Library/Logs/Blindfold
LOGG_REL="$LOGG_KAT_REL/blindfold-daemon.log"
# Den dolda systemanvändaren som tjänsten kör som.
ANVANDARE=_blindfold

# Värdet som pekar en nättjänst på Blindfold.
BLINDFOLD_DNS="127.0.0.1 ::1"

# Kommandon som ändrar eller läser datorns tillstånd. I torrkörningen måste
# de alla vara attrapper.
SYSTEMKOMMANDON="networksetup launchctl dscl dig dscacheutil killall xattr lsof chown plutil install sw_vers curl"

# Sökvägarna under roten (i torrkörningen en katalog i testet).
satt_platser() {
  PROGRAM="$ROT$PROGRAM_REL"
  LANK="$ROT$LANK_REL"
  STOD="$ROT$STOD_REL"
  TILLSTAND="$ROT$TILLSTAND_REL"
  FORE="$ROT$FORE_REL"
  SKAPADE="$ROT$SKAPADE_REL"
  PLIST="$ROT$PLIST_REL"
  LOGG_KAT="$ROT$LOGG_KAT_REL"
  LOGG="$ROT$LOGG_REL"
}

# Kontrollerar flaggorna för torrkörningen innan något görs.
forbered_lage() {
  if [ "$TORR" = 0 ]; then
    [ -z "$ROT" ] || die "--rot gäller bara med --torrkörning"
    [ "$(id -u)" = 0 ] || die "skriptet ska köras som administratör: sudo $0"
    satt_platser
    return 0
  fi
  [ -n "$ROT" ] || die "--torrkörning kräver --rot KATALOG"
  case "$ROT" in /*) ;; *) die "--rot ska vara en absolut sökväg" ;; esac
  ROT="${ROT%/}"
  [ -n "$ROT" ] && [ -d "$ROT" ] || die "--rot ska vara en befintlig katalog som inte är /"
  [ "$(cd "$ROT" && pwd -P)" != / ] || die "--rot får inte vara /"
  [ -n "${BLINDFOLD_ATTRAPPER:-}" ] && [ -d "$BLINDFOLD_ATTRAPPER" ] \
    || die "--torrkörning är till för testet: BLINDFOLD_ATTRAPPER ska vara katalogen med attrapperna"
  local k
  for k in $SYSTEMKOMMANDON; do
    attrapp "$k" >/dev/null
  done
  satt_platser
}

# attrapp NAMN: sökvägen till NAMN i PATH, som måste ligga i BLINDFOLD_ATTRAPPER.
attrapp() {
  local p
  p="$(command -v "$1" || true)"
  [ "$p" = "${BLINDFOLD_ATTRAPPER%/}/$1" ] \
    || die "torrkörning: $1 i PATH är inte attrappen i BLINDFOLD_ATTRAPPER ($p)"
  printf '%s\n' "$p"
}

# sys KOMMANDO ARGUMENT...: kör ett kommando som läser eller ändrar datorn.
# I torrkörningen bara om kommandot är attrappen.
sys() {
  if [ "$TORR" = 1 ]; then
    local p
    p="$(attrapp "$1")"
    shift
    "$p" "$@"
  else
    "$@"
  fi
}

# vanta SEKUNDER: en väntetid, kortare i torrkörningen om testet ber om det.
vanta() {
  if [ "$TORR" = 1 ] && [ -n "${BLINDFOLD_TORR_VANTA:-}" ]; then
    printf '%s\n' "$BLINDFOLD_TORR_VANTA"
  else
    printf '%s\n' "$1"
  fi
}

# gemener TEXT: texten med små bokstäver (bash 3.2 har inte ${x,,}).
gemener() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

# --- Nättjänsternas DNS ---------------------------------------------------------
# En adress som networksetup kan visa: IPv4, eller IPv6 (med ett eventuellt
# %gränssnitt för en länklokal adress).
RE_IPV4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
RE_IPV6='^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(%[A-Za-z0-9]+)?$'
ar_ip() {
  [[ "$1" =~ $RE_IPV4 ]] || [[ "$1" =~ $RE_IPV6 ]]
}

# Ett namn på en nättjänst som skripten hanterar: inte tomt, inga
# styrtecken (alltså ingen tabb och ingen radbrytning) och inget som börjar
# med * (networksetups märke för en avstängd tjänst).
ar_tjanstnamn() {
  [ -n "$1" ] || return 1
  case "$1" in \**) return 1 ;; esac
  ! printf '%s' "$1" | LC_ALL=C grep -q '[[:cntrl:]]'
}

# aktiva_tjanster: nättjänsterna som är påslagna, en per rad, i
# networksetups ordning. Avstängda tjänster (med *) hoppas över: de används
# inte, och deras inställning rörs inte.
aktiva_tjanster() {
  local ut rad
  ut="$(sys networksetup -listallnetworkservices)" || die "networksetup -listallnetworkservices misslyckades"
  while IFS= read -r rad || [ -n "$rad" ]; do
    case "$rad" in
      "An asterisk (*) denotes"*|"") continue ;;
      \**) continue ;;
    esac
    ar_tjanstnamn "$rad" || die "nättjänsten har ett namn som skriptet inte hanterar: $rad"
    printf '%s\n' "$rad"
  done <<EOF
$ut
EOF
}

# las_dns TJÄNST: tjänstens DNS-servrar på en rad, åtskilda med mellanslag,
# eller Empty när inga är satta (tjänsten får dem då från nätet, DHCP).
# Slutkod 1 när utdata inte går att tolka.
las_dns() {
  local ut rad lista=""
  ut="$(sys networksetup -getdnsservers "$1")" || return 1
  case "$ut" in
    "There aren't any DNS Servers set on "*)
      printf 'Empty\n'
      return 0 ;;
  esac
  while IFS= read -r rad || [ -n "$rad" ]; do
    [ -n "$rad" ] || continue
    ar_ip "$rad" || return 1
    lista="${lista:+$lista }$rad"
  done <<EOF
$ut
EOF
  [ -n "$lista" ] || return 1
  printf '%s\n' "$lista"
}

# pekar_pa_blindfold VÄRDE: varje server i VÄRDE (från las_dns) är
# 127.0.0.1 eller ::1, och det finns minst en.
pekar_pa_blindfold() {
  local s n=0
  [ "$1" != Empty ] || return 1
  for s in $1; do
    case "$s" in 127.0.0.1|::1) n=$((n + 1)) ;; *) return 1 ;; esac
  done
  [ "$n" -gt 0 ]
}

# satt_dns TJÄNST VÄRDE: VÄRDE är Empty eller adresser åtskilda med
# mellanslag, som de sparas i dns-fore.txt.
satt_dns() {
  local tjanst="$1" varde="$2" s
  if [ "$varde" = Empty ]; then
    sys networksetup -setdnsservers "$tjanst" Empty
    # return $? och inte bara return: i en funktion som körs från en fälla
    # (återställningen vid EXIT) ger bash 5.2 annars slutkoden före fällan.
    return $?
  fi
  for s in $varde; do
    ar_ip "$s" || { echo "fel: $s är ingen adress" >&2; return 1; }
  done
  # The addresses are checked above; each becomes one argument.
  # shellcheck disable=SC2086
  sys networksetup -setdnsservers "$tjanst" $varde
}

# fore_varde FIL TJÄNST: det sparade värdet för TJÄNST i FIL, eller inget
# (slutkod 1) när tjänsten inte finns där. Raderna är TJÄNST<tabb>VÄRDE.
fore_varde() {
  local t v
  [ -f "$1" ] || return 1
  while IFS="$(printf '\t')" read -r t v || [ -n "$t" ]; do
    case "$t" in "#"*|"") continue ;; esac
    if [ "$t" = "$2" ]; then
      printf '%s\n' "$v"
      return 0
    fi
  done <"$1"
  return 1
}

# tom_dns_cache: tömmer datorns DNS-cache, som Apple beskriver det
# (dscacheutil -flushcache och killall -HUP mDNSResponder).
tom_dns_cache() {
  local ok=0
  sys dscacheutil -flushcache || ok=1
  sys killall -HUP mDNSResponder || ok=1
  return "$ok"
}

# --- launchd -----------------------------------------------------------------------
tjanst_laddad() {
  sys launchctl print "system/$ETIKETT" >/dev/null 2>&1
}

# tjanst_pid: tjänstens process enligt launchctl print, eller inget.
tjanst_pid() {
  sys launchctl print "system/$ETIKETT" 2>/dev/null \
    | sed -n 's/^[[:space:]]*pid = \([0-9][0-9]*\)[[:space:]]*$/\1/p' | head -n 1
}

# stoppa_tjanst: tar bort tjänsten ur launchd (den startas inte igen förrän
# den laddas på nytt) och väntar högst 20 s på att den är borta.
stoppa_tjanst() {
  tjanst_laddad || return 0
  sys launchctl bootout "system/$ETIKETT" || true
  local slut=$((SECONDS + $(vanta 20)))
  while tjanst_laddad; do
    [ "$SECONDS" -lt "$slut" ] || return 1
    sleep 0.5
  done
  return 0
}

# --- Användaren ---------------------------------------------------------------------
anvandare_finns() {
  sys dscl . -read "/Users/$ANVANDARE" UniqueID >/dev/null 2>&1
}
grupp_finns() {
  sys dscl . -read "/Groups/$ANVANDARE" PrimaryGroupID >/dev/null 2>&1
}

# --- Ett namn som tjänsten svarar på själv ---------------------------------------
# provnamn_invalid: ett slumpat namn under .invalid med blandade stora och
# små bokstäver. Tjänsten svarar NXDOMAIN på det utan trafik och skickar
# tillbaka frågan exakt som den ställdes.
provnamn_invalid() {
  local bokstaver=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ namn=bf
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    namn="$namn${bokstaver:$((RANDOM % 52)):1}"
  done
  printf '%s.Blindfold-Prov.invalid\n' "$namn"
}

# svarar_lokalt ADRESS: ADRESS:53 svarar NXDOMAIN på ett namn under .invalid,
# med frågan exakt som den ställdes.
svarar_lokalt() {
  local namn ut
  namn="$(provnamn_invalid)"
  ut="$(sys dig "@$1" -p 53 +time=2 +tries=1 +noall +comments +question "$namn" A 2>/dev/null)" || return 1
  printf '%s\n' "$ut" | grep -q 'status: NXDOMAIN' || return 1
  # The question section as dig prints it, with the exact case (grep is
  # case sensitive): ";NAME.<tab>IN<tab>A". The dots are escaped.
  printf '%s\n' "$ut" | grep -qE "^;${namn//./\\.}\\.[[:space:]]+IN[[:space:]]+A[[:space:]]*$"
}

# a_svar ADRESS NAMN: A-adresserna som ADRESS:53 ger för NAMN, sorterade, en
# per rad. Tomt när inget svar kom.
a_svar() {
  sys dig "@$1" -p 53 +time=3 +tries=1 +short "$2" A 2>/dev/null | grep -E "$RE_IPV4" | sort -u
}

# systemets_a_svar NAMN: A-adresserna som datorns egen namnupplösning ger
# (dscacheutil frågar samma väg som programmen), sorterade, en per rad.
systemets_a_svar() {
  sys dscacheutil -q host -a name "$1" 2>/dev/null \
    | sed -n 's/^ip_address:[[:space:]]*\([0-9.]*\)[[:space:]]*$/\1/p' | sort -u
}

# vanta_pa SEKUNDER KOMMANDO...: kör KOMMANDO tills det lyckas, högst SEKUNDER.
vanta_pa() {
  local slut=$((SECONDS + $1))
  shift
  while :; do
    "$@" && return 0
    [ "$SECONDS" -lt "$slut" ] || return 1
    sleep 0.5
  done
}

# lyssnare_pa_53: de som håller port 53 på 127.0.0.1, ::1 eller
# jokeradressen, som "PID KOMMANDO ADRESS" per rad. Uppkopplade uttag
# (med ->, till exempel en fråga till en DNS-server) räknas inte.
lyssnare_pa_53() {
  local rad pid="" kom=""
  # lsof ger slutkod 1 när inget uttag matchar; med pipefail vore det ett fel.
  { sys lsof -nP -iUDP:53 -iTCP:53 -sTCP:LISTEN -F pcn 2>/dev/null || true; } | while IFS= read -r rad; do
    case "$rad" in
      p*) pid="${rad#p}" ;;
      c*) kom="${rad#c}" ;;
      n*)
        case "$rad" in *"->"*) continue ;; esac
        case "${rad#n}" in
          127.0.0.1:53|"[::1]:53"|"*:53") printf '%s %s %s\n' "$pid" "$kom" "${rad#n}" ;;
        esac ;;
    esac
  done
}

# tjansten_ager_port53 PID: port 53 på 127.0.0.1 och ::1 hålls bara av
# launchd (PID 1, som binder uttagen åt tjänsten) och tjänstens process PID,
# och tjänstens process håller båda adresserna.
tjansten_ager_port53() {
  local pid="$1" rader rad p k a v4=0 v6=0
  rader="$(lyssnare_pa_53)"
  while IFS=' ' read -r p k a; do
    [ -n "$p" ] || continue
    if [ "$p" != 1 ] && [ "$p" != "$pid" ]; then
      echo "port 53 ($a) hålls av en annan process: $k (PID $p)" >&2
      return 1
    fi
    if [ "$p" = "$pid" ]; then
      case "$a" in 127.0.0.1:53) v4=1 ;; "[::1]:53") v6=1 ;; esac
    fi
  done <<EOF
$rader
EOF
  [ "$v4" = 1 ] && [ "$v6" = 1 ] || { echo "tjänsten håller inte både 127.0.0.1:53 och [::1]:53" >&2; return 1; }
}

# skriv_rotfil MÅL LÄGE: stdin till MÅL via en temporärfil i samma katalog
# och mv, så att ingen ser en halv fil.
skriv_rotfil() {
  local tmp
  tmp="$(mktemp "$(dirname "$1")/.blindfold.XXXXXX")" || die "kan inte skriva i $(dirname "$1")"
  if cat >"$tmp" && chmod "$2" "$tmp" && mv -f "$tmp" "$1"; then
    return 0
  fi
  rm -f "$tmp"
  die "kan inte skriva $1"
}
