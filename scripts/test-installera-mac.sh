#!/usr/bin/env bash
# Provar deploy/macos/installera.sh och avinstallera.sh i torrkörning på Linux.
#
#   scripts/test-installera-mac.sh [-v]
#
# Allt skrivs under en katalog i $TMPDIR. networksetup, launchctl, dscl, dig,
# dscacheutil, killall, xattr, lsof, chown, plutil, install, sw_vers och curl
# ersätts med loggande attrapper först i PATH, så att inget i datorn ändras
# eller läses av. Attrapperna håller en låtsad Mac under roten (.attrapp/):
# nättjänster och deras DNS, launchd-tjänsten, användare och grupper och
# karantänflaggor. Ingen riktig DNS-fråga ställs.
#
# Skripten körs med "bash" ur PATH, eller med BLINDFOLD_BASH. På en Mac
# provar `BLINDFOLD_BASH=/bin/bash scripts/test-installera-mac.sh` dem med
# macOS egen bash 3.2 (testet självt och attrapperna behöver bash 4 eller
# senare som "bash" i PATH, samt python3; inget annat än det som finns på
# både Linux och macOS). Med -v skrivs kommandologgen ut för varje fall.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
export TMPDIR="${TMPDIR:-/tmp}"
VERBOSE=0
[[ "${1:-}" == "-v" ]] && VERBOSE=1
SKAL="${BLINDFOLD_BASH:-bash}"
MAC="$REPO/deploy/macos"

# pwd -P: på macOS är /var en länk till /private/var.
W="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$W"' EXIT

FEL=0
ok() { echo "ok   $*"; }
fel() { echo "FEL  $*"; FEL=$((FEL + 1)); }
kontroll() { # kontroll BESKRIVNING KOMMANDO...
  local d="$1"; shift
  if "$@"; then ok "$d"; else fel "$d"; fi
}

echo "Skalet för skripten: $("$SKAL" -c 'echo "$BASH_VERSION"')"

# --- Attrapper -------------------------------------------------------------
ATTR="$W/bin"
mkdir -p "$ATTR"
LOGG="$W/logg"
cat >"$ATTR/_logga" <<'EOF'
#!/usr/bin/env bash
namn="$1"; shift
rad="$namn"
for a in "$@"; do rad+=" $a"; done
rad="${rad//"$ATTRAPP_W"/W}"
printf '%s\n' "$rad" >>"$ATTRAPP_LOGG"
EOF
# networksetup: tjänsterna i .attrapp/tjanster (* först: avstängd) och deras
# DNS i .attrapp/dns (NAMN<tabb>VÄRDE, Empty: inga satta).
cat >"$ATTR/networksetup" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" networksetup "$@"
A="$ATTRAPP_ROT/.attrapp"
case "$1" in
  -listallnetworkservices)
    echo "An asterisk (*) denotes that a network service is disabled."
    cat "$A/tjanster" ;;
  -getdnsservers)
    n="$2"
    [[ "${ATTRAPP_NS_GET_FEL:-}" == "$n" ]] && { echo "något oväntat"; exit 0; }
    if ! grep -qxF -- "$n" "$A/tjanster" && ! grep -qxF -- "*$n" "$A/tjanster"; then
      echo "$n is not a recognized network service."; exit 4
    fi
    v="$(awk -F'\t' -v n="$n" '$1 == n { print $2 }' "$A/dns")"
    if [[ -z "$v" || "$v" == Empty ]]; then
      echo "There aren't any DNS Servers set on $n."
    else
      tr ' ' '\n' <<<"$v"
    fi ;;
  -setdnsservers)
    n="$2"; shift 2; v="$*"
    if [[ "$v" == "127.0.0.1 ::1" ]]; then
      [[ "${ATTRAPP_NS_SET_FEL:-}" == "$n" ]] && { echo "attrapp: fel" >&2; exit 1; }
    else
      [[ -n "${ATTRAPP_NS_ATERSTALL_FEL:-}" ]] && { echo "attrapp: fel" >&2; exit 1; }
    fi
    [[ "$v" == empty ]] && v=Empty
    awk -F'\t' -v n="$n" -v v="$v" 'BEGIN { OFS = "\t" } $1 == n { $2 = v; s = 1 } { print } END { if (!s) print n, v }' "$A/dns" >"$A/dns.ny"
    mv "$A/dns.ny" "$A/dns" ;;
  *) echo "attrapp: oväntat networksetup" >&2; exit 64 ;;
esac
EOF
# launchctl: .attrapp/laddad när tjänsten är laddad, .attrapp/avstangd efter disable.
cat >"$ATTR/launchctl" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" launchctl "$@"
A="$ATTRAPP_ROT/.attrapp"
case "$1 ${2:-}" in
  "print system/se.404haven.blindfold")
    [[ -e "$A/laddad" ]] || { echo "Could not find service \"se.404haven.blindfold\" in domain for system" >&2; exit 113; }
    printf 'system/se.404haven.blindfold = {\n\tactive count = 4\n\tstate = running\n'
    [[ "${ATTRAPP_PID:-}" == saknas ]] || printf '\tpid = 4242\n'
    printf '}\n' ;;
  "bootstrap system")
    [[ "$3" == "$ATTRAPP_ROT/Library/LaunchDaemons/se.404haven.blindfold.plist" && -f "$3" ]] || { echo "attrapp: fel plist $3" >&2; exit 64; }
    [[ "${ATTRAPP_LAUNCHCTL_FEL:-}" == bootstrap ]] && { echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; }
    [[ -e "$A/avstangd" ]] && { echo "Bootstrap failed: 119: Service is disabled" >&2; exit 119; }
    [[ -e "$A/laddad" ]] && { echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; }
    touch "$A/laddad" ;;
  "bootout system/se.404haven.blindfold")
    [[ "${ATTRAPP_LAUNCHCTL_FEL:-}" == bootout ]] && exit 1
    rm -f "$A/laddad" ;;
  "enable system/se.404haven.blindfold") rm -f "$A/avstangd" ;;
  "disable system/se.404haven.blindfold") touch "$A/avstangd" ;;
  *) echo "attrapp: oväntat launchctl" >&2; exit 64 ;;
esac
EOF
# dig: svarar bara när tjänsten är laddad. Ett namn under .invalid får
# NXDOMAIN med frågan tillbaka, provnamnet 142.250.74.46.
cat >"$ATTR/dig" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" dig "$@"
A="$ATTRAPP_ROT/.attrapp"
srv="${1#@}"
args=("$@")
namn="${args[${#args[@]}-2]}"
[[ "${args[${#args[@]}-1]}" == A ]] || { echo "attrapp: oväntat dig" >&2; exit 64; }
if [[ ! -e "$A/laddad" || " ${ATTRAPP_DIG_TYST:-} " == *" $srv "* ]]; then
  echo ";; connection timed out; no servers could be reached"; exit 9
fi
if [[ "$namn" == *.invalid ]]; then
  [[ "${ATTRAPP_DIG_FRAGA:-}" == fel ]] && namn="${namn,,}"
  printf ';; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 4711\n'
  printf ';; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1\n\n'
  printf ';; QUESTION SECTION:\n;%s.\t\t\tIN\tA\n\n' "$namn"
  exit 0
fi
[[ "${ATTRAPP_DIG_PROV:-}" == tomt ]] && exit 0
if [[ "${ATTRAPP_DIG_PROV6:-}" == annan && "$srv" == ::1 ]]; then echo 1.2.3.4; exit 0; fi
echo 142.250.74.46
EOF
# dscacheutil: datorns namnupplösning. Går den genom Blindfold (alla
# påslagna tjänster pekar på 127.0.0.1 och ::1 och tjänsten är laddad) blir
# svaret tjänstens, utom med ATTRAPP_DSCACHE=forbi (en VPN eller iCloud
# Privat reläservice).
cat >"$ATTR/dscacheutil" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" dscacheutil "$@"
A="$ATTRAPP_ROT/.attrapp"
case "$*" in
  -flushcache) exit 0 ;;
  "-q host -a name "*)
    genom=1
    while IFS= read -r t; do
      [[ "$t" == \** || -z "$t" ]] && continue
      [[ "$(awk -F'\t' -v n="$t" '$1 == n { print $2 }' "$A/dns")" == "127.0.0.1 ::1" ]] || genom=0
    done <"$A/tjanster"
    [[ -e "$A/laddad" ]] || genom=0
    [[ "${ATTRAPP_DSCACHE:-}" == forbi ]] && genom=0
    printf 'name: %s\n' "$5"
    if ((genom)); then printf 'ip_address: 142.250.74.46\n\n'; else printf 'ip_address: 93.184.215.14\n\n'; fi ;;
  *) echo "attrapp: oväntat dscacheutil" >&2; exit 64 ;;
esac
EOF
cat >"$ATTR/killall" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" killall "$@"
[[ "$*" == "-HUP mDNSResponder" ]] || { echo "attrapp: oväntat killall" >&2; exit 64; }
EOF
# xattr: karantänflaggan som en lista med sökvägar (.attrapp/karantan).
cat >"$ATTR/xattr" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" xattr "$@"
K="$ATTRAPP_ROT/.attrapp/karantan"
[[ "$2" == com.apple.quarantine ]] || { echo "attrapp: oväntat xattr" >&2; exit 64; }
case "$1" in
  -p) grep -qxF -- "$3" "$K" || { echo "xattr: $3: No such xattr: com.apple.quarantine" >&2; exit 1; }
      echo "0081;6756c1a2;Safari;" ;;
  -d) grep -qxF -- "$3" "$K" || { echo "xattr: $3: No such xattr: com.apple.quarantine" >&2; exit 1; }
      grep -vxF -- "$3" "$K" >"$K.ny" || true; mv "$K.ny" "$K" ;;
  *) echo "attrapp: oväntat xattr" >&2; exit 64 ;;
esac
EOF
# lsof: lyssnarna på port 53 som lsof -F pcn visar dem. När tjänsten är
# laddad håller launchd (PID 1) och tjänsten (4242) uttagen.
cat >"$ATTR/lsof" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" lsof "$@"
A="$ATTRAPP_ROT/.attrapp"
[[ "$*" == "-nP -iUDP:53 -iTCP:53 -sTCP:LISTEN -F pcn" ]] || { echo "attrapp: oväntat lsof" >&2; exit 64; }
# Som det riktiga lsof: slutkod 1 när inget uttag matchar.
if [[ ! -e "$A/laddad" && "${ATTRAPP_LSOF:-}" != annan_fore ]]; then exit 1; fi
# A query on its way out: connected, never counted.
printf 'p310\ncmDNSResponder\nf7\nn192.168.1.5:61000->192.168.1.1:53\n'
if [[ "${ATTRAPP_LSOF:-}" == annan_fore || ( -e "$A/laddad" && "${ATTRAPP_LSOF:-}" == annan ) ]]; then
  printf 'p999\ncdnsmasq\nf4\nn127.0.0.1:53\n'
fi
[[ -e "$A/laddad" ]] || exit 0
printf 'p1\nclaunchd\nf40\nn127.0.0.1:53\nf41\nn127.0.0.1:53\nf42\nn[::1]:53\nf43\nn[::1]:53\n'
printf 'p4242\ncblindfold-daemon\nf5\nn127.0.0.1:53\nf6\nn127.0.0.1:53\n'
[[ "${ATTRAPP_LSOF:-}" == bara_v4 ]] || printf 'f7\nn[::1]:53\nf8\nn[::1]:53\n'
EOF
# dscl: användare och grupper (.attrapp/users och .attrapp/groups, NAMN NUMMER).
cat >"$ATTR/dscl" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" dscl "$@"
A="$ATTRAPP_ROT/.attrapp"
[[ "$1" == . ]] || { echo "attrapp: oväntat dscl" >&2; exit 64; }
fil() { case "$1" in /Users/*) echo "$A/users" ;; /Groups/*) echo "$A/groups" ;; *) exit 64 ;; esac; }
case "$2" in
  -list)
    case "$3 $4" in
      "/Users UniqueID") cat "$A/users" ;;
      "/Groups PrimaryGroupID") cat "$A/groups" ;;
      *) exit 64 ;;
    esac ;;
  -read)
    f="$(fil "$3")"; n="${3##*/}"
    rad="$(awk -v n="$n" '$1 == n' "$f")"
    [[ -n "$rad" ]] || { echo "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)" >&2; exit 56; }
    case "$4" in UniqueID|PrimaryGroupID) echo "$4: ${rad#* }" ;; *) exit 64 ;; esac ;;
  -create)
    [[ "${ATTRAPP_DSCL_FEL:-}" == create ]] && { echo "attrapp: fel" >&2; exit 1; }
    f="$(fil "$3")"; n="${3##*/}"
    if [[ $# -eq 3 ]]; then
      awk -v n="$n" '$1 == n' "$f" | grep -q . || echo "$n -" >>"$f"
    elif [[ "$4" == UniqueID || ( "$4" == PrimaryGroupID && "$f" == "$A/groups" ) ]]; then
      awk -v n="$n" -v v="$5" '$1 == n { $2 = v } { print }' "$f" >"$f.ny" && mv "$f.ny" "$f"
    fi ;;
  -delete)
    f="$(fil "$3")"; n="${3##*/}"
    awk -v n="$n" '$1 != n' "$f" >"$f.ny" && mv "$f.ny" "$f" ;;
  *) echo "attrapp: oväntat dscl" >&2; exit 64 ;;
esac
EOF
# install: kontrollerar att målet ligger under roten och kör den riktiga
# install utan -o och -g. En fil med karantänflaggan ger kopian flaggan, som
# när macOS kopierar.
cat >"$ATTR/install" <<'EOF'
#!/usr/bin/env bash
[[ -n "${ATTRAPP_ROT:-}" ]] || { echo "attrapp: ATTRAPP_ROT är tom" >&2; exit 66; }
"$(dirname "$0")/_logga" install "$@"
args=()
while (($#)); do
  case "$1" in
    -o|-g) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
mal="${args[${#args[@]}-1]}"
case "$mal" in
  "$ATTRAPP_ROT"/*) ;;
  *) echo "attrapp: install utanför roten: $mal" >&2; exit 65 ;;
esac
/usr/bin/install "${args[@]}" || exit
if [[ "${args[0]}" != -d ]]; then
  kalla="${args[${#args[@]}-2]}"
  if grep -qxF -- "$kalla" "$ATTRAPP_ROT/.attrapp/karantan"; then echo "$mal" >>"$ATTRAPP_ROT/.attrapp/karantan"; fi
fi
EOF
cat >"$ATTR/chown" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" chown "$@"
case "${!#}" in "$ATTRAPP_ROT"/*) ;; *) echo "attrapp: chown utanför roten" >&2; exit 65 ;; esac
EOF
# plutil -lint: läser filen med Pythons plistlib, som följer Apples format.
cat >"$ATTR/plutil" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" plutil "$@"
[[ "$1" == -lint ]] || exit 64
python3 -I -c 'import plistlib, sys; plistlib.load(open(sys.argv[1], "rb"))' "$2" && echo "$2: OK"
EOF
cat >"$ATTR/sw_vers" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" sw_vers "$@"
echo "${ATTRAPP_MACOS:-15.1}"
EOF
cat >"$ATTR/curl" <<'EOF'
#!/usr/bin/env bash
"$(dirname "$0")/_logga" curl "$@"
EOF
chmod +x "$ATTR"/*

# --- Paketet och den låtsade Macen ------------------------------------------
PKG="$W/blindfold"
mkdir -p "$PKG"
for f in installera.sh avinstallera.sh gemensamt.sh se.404haven.blindfold.plist; do
  cp "$MAC/$f" "$PKG/"
done
cp "$REPO/config/lager3-standard.json" "$PKG/"
for b in blindfold-daemon blindfold; do
  printf '#!/bin/sh\necho %s\n' "$b" >"$PKG/$b"; chmod 0755 "$PKG/$b"
done
chmod 0755 "$PKG/installera.sh" "$PKG/avinstallera.sh"

TJ_WIFI="Wi-Fi"
TJ_USB="USB 10/100/1000 LAN"
TJ_BT="Bluetooth PAN"
ROT=""
ny_rot() { # en ny Mac: Wi-Fi utan DNS, USB med två, Bluetooth avstängd
  ROT="$W/rot$1"
  mkdir -p "$ROT/.attrapp"
  printf '%s\n%s\n*%s\n' "$TJ_WIFI" "$TJ_USB" "$TJ_BT" >"$ROT/.attrapp/tjanster"
  printf '%s\tEmpty\n%s\t192.168.1.1 fd00::1\n%s\t9.9.9.9\n' "$TJ_WIFI" "$TJ_USB" "$TJ_BT" >"$ROT/.attrapp/dns"
  printf 'root 0\n_www 70\n_annan 300\n' >"$ROT/.attrapp/users"
  printf 'wheel 0\n_www 70\n_ngrupp 301\n' >"$ROT/.attrapp/groups"
  # Paketet hämtat i en webbläsare: varje fil har karantänflaggan.
  ls -d "$PKG"/* >"$ROT/.attrapp/karantan"
  : >"$LOGG"
}
dns() { awk -F'\t' -v n="$1" '$1 == n { print $2 }' "$ROT/.attrapp/dns"; }
dns_som_fore() {
  [[ "$(dns "$TJ_WIFI")" == Empty && "$(dns "$TJ_USB")" == "192.168.1.1 fd00::1" && "$(dns "$TJ_BT")" == 9.9.9.9 ]]
}
dns_pa_blindfold() {
  [[ "$(dns "$TJ_WIFI")" == "127.0.0.1 ::1" && "$(dns "$TJ_USB")" == "127.0.0.1 ::1" && "$(dns "$TJ_BT")" == 9.9.9.9 ]]
}
# lagen FIL...: filernas rättigheter oktalt (755), åtskilda med mellanslag.
# Med python3, eftersom stat skiljer sig mellan Linux och macOS.
lagen() { python3 -I -c 'import os, sys; print(" ".join(oct(os.stat(f).st_mode & 0o7777)[2:] for f in sys.argv[1:]))' "$@"; }
laddad() { [[ -e "$ROT/.attrapp/laddad" ]]; }
avstangd() { [[ -e "$ROT/.attrapp/avstangd" ]]; }
i_loggen() { grep -qF -- "$1" "$LOGG"; }
inte_i_loggen() { ! grep -qF -- "$1" "$LOGG"; }
# rad_i_loggen TEXT: radnumret för första raden med TEXT (0: ingen).
rad_i_loggen() { local n; n="$(grep -nF -- "$1" "$LOGG" | head -n 1 | cut -d: -f1)"; echo "${n:-0}"; }
sist_i_loggen() { local n; n="$(grep -nF -- "$1" "$LOGG" | tail -n 1 | cut -d: -f1)"; echo "${n:-0}"; }
fore_i_ordning() { # fore_i_ordning A B: A:s första rad före B:s första
  local a b; a="$(rad_i_loggen "$1")"; b="$(rad_i_loggen "$2")"
  ((a > 0 && b > 0 && a < b))
}

UT="$W/ut"
KOD=0
kor() { # kor SKRIPT ARGUMENT...: med attrapperna, i torrkörning under ROT
  local skript="$1"; shift
  KOD=0
  env PATH="$ATTR:$PATH" BLINDFOLD_ATTRAPPER="$ATTR" ATTRAPP_ROT="$ROT" ATTRAPP_LOGG="$LOGG" ATTRAPP_W="$W" \
    BLINDFOLD_TORR_VANTA=1 "$SKAL" "$skript" --torrkörning --rot "$ROT" "$@" >"$UT" 2>&1 || KOD=$?
  if ((VERBOSE)); then
    sed 's/^/     ut: /' "$UT"; sed 's/^/     logg: /' "$LOGG"
  fi
}
installera() { kor "$PKG/installera.sh" "$@"; }
avinstallera() { kor "$ROT/usr/local/lib/blindfold/avinstallera.sh"; }
lyckades() { ((KOD == 0)); }
misslyckades() { ((KOD != 0)); }
utdata_har() { grep -qF -- "$1" "$UT"; }

PLIST_REL="Library/LaunchDaemons/se.404haven.blindfold.plist"
plist_args() { # tjänstens ProgramArguments, ett per rad
  python3 -I -c 'import plistlib, sys; print("\n".join(plistlib.load(open(sys.argv[1], "rb"))["ProgramArguments"]))' "$ROT/$PLIST_REL"
}
STD_ARGS="/usr/local/lib/blindfold/blindfold-daemon
--launchd
--state
/Library/Application Support/Blindfold/tillstand
--server
https://blindfold.404haven.se
--pubkey
f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923
--witness
https://blindfold.404haven.se/v1/witness.json
--vittne2
https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
--lager3
/usr/local/lib/blindfold/lager3-standard.json"
inget_installerat() {
  [[ ! -e "$ROT/usr/local/lib/blindfold" && ! -e "$ROT/$PLIST_REL" && ! -L "$ROT/usr/local/bin/blindfold" ]] && ! laddad
}
backad() { # tjänsten stoppad och avstängd, DNS som före
  dns_som_fore && ! laddad && avstangd
}

# --- 1. Standardinstallationen utan flaggor ------------------------------------
echo "== installation utan flaggor"
ny_rot 1
installera
kontroll "installationen lyckas" lyckades
kontroll "påslagna nättjänster pekar på 127.0.0.1 och ::1, den avstängda är orörd" dns_pa_blindfold
FORE="$ROT/Library/Application Support/Blindfold/dns-fore.txt"
kontroll "dns-fore.txt: Wi-Fi sparad som Empty" grep -qxF "$TJ_WIFI	Empty" "$FORE"
kontroll "dns-fore.txt: USB sparad med båda adresserna" grep -qxF "$TJ_USB	192.168.1.1 fd00::1" "$FORE"
kontroll "dns-fore.txt: den avstängda tjänsten finns inte med" bash -c '! grep -qF "Bluetooth" "$1"' _ "$FORE"
kontroll "plisten: standardvärdena och --launchd" test "$(plist_args)" == "$STD_ARGS"
kontroll "plisten: _blindfold, startar vid uppstart och startas om, fyra uttag på loopback" python3 -I - "$ROT/$PLIST_REL" <<'EOF'
import plistlib, sys
p = plistlib.load(open(sys.argv[1], "rb"))
assert p["Label"] == "se.404haven.blindfold", p["Label"]
assert p["UserName"] == "_blindfold" and p["GroupName"] == "_blindfold"
assert p["RunAtLoad"] is True and p["KeepAlive"] is True
assert p["Umask"] == 0o077
s = p["Sockets"]["Blindfold"]
got = sorted((d["SockType"], d["SockFamily"], d["SockNodeName"], d["SockServiceName"]) for d in s)
assert got == sorted([("dgram", "IPv4", "127.0.0.1", "53"), ("stream", "IPv4", "127.0.0.1", "53"),
                      ("dgram", "IPv6", "::1", "53"), ("stream", "IPv6", "::1", "53")]), got
assert p["StandardErrorPath"] == "/Library/Logs/Blindfold/blindfold-daemon.log"
EOF
LIB="$ROT/usr/local/lib/blindfold"
kontroll "programmen och avinstallationen i /usr/local/lib/blindfold" bash -c '
  for f in blindfold-daemon blindfold avinstallera.sh; do [[ -x "$1/$f" ]] || exit 1; done
  [[ -f "$1/gemensamt.sh" && -f "$1/lager3-standard.json" ]]' _ "$LIB"
kontroll "länken /usr/local/bin/blindfold pekar på programmet" test "$(readlink "$ROT/usr/local/bin/blindfold")" == /usr/local/lib/blindfold/blindfold
kontroll "lägena: program 0755, data 0644" test "$(lagen "$LIB/blindfold-daemon" "$LIB/blindfold" "$LIB/avinstallera.sh" "$LIB/gemensamt.sh" "$LIB/lager3-standard.json")" == "755 755 755 644 644"
kontroll "karantänflaggan är borttagen från de installerade filerna (och bara dem)" bash -c '
  ! grep -qF "/usr/local/lib/blindfold/" "$1" && grep -qF "/blindfold/installera.sh" "$1"' _ "$ROT/.attrapp/karantan"
kontroll "karantänflaggan togs bort med xattr -d" i_loggen "xattr -d com.apple.quarantine W/rot1/usr/local/lib/blindfold/blindfold-daemon"
kontroll "statuskatalogen 0700" test "$(lagen "$ROT/Library/Application Support/Blindfold/tillstand")" == 700
kontroll "chown _blindfold på statuskatalogen och loggen" bash -c '
  grep -qxF "chown _blindfold:_blindfold W/rot1/Library/Application Support/Blindfold/tillstand" "$1" &&
  grep -qxF "chown _blindfold:_blindfold W/rot1/Library/Logs/Blindfold/blindfold-daemon.log" "$1"' _ "$LOGG"
kontroll "användaren _blindfold skapad med första lediga nummer under 500 (302)" bash -c '
  grep -qx "_blindfold 302" "$1/users" && grep -qx "_blindfold 302" "$1/groups"' _ "$ROT/.attrapp"
kontroll "användaren är dold och kan inte logga in" bash -c '
  grep -qxF "dscl . -create /Users/_blindfold IsHidden 1" "$1" &&
  grep -qxF "dscl . -create /Users/_blindfold UserShell /usr/bin/false" "$1" &&
  grep -qxF "dscl . -create /Users/_blindfold Password *" "$1"' _ "$LOGG"
kontroll "tjänsten laddad med enable och bootstrap" bash -c 'laddad() { [[ -e "$1/.attrapp/laddad" ]]; }; laddad "$1" && [[ ! -e "$1/.attrapp/avstangd" ]]' _ "$ROT"
kontroll "ordningen: bootstrap, svar på 127.0.0.1 och ::1, lsof, provnamnet, sedan växlingen" bash -c '
  a=$(grep -nF "launchctl bootstrap system" "$1" | head -1 | cut -d: -f1)
  b=$(grep -nE "^dig @127.0.0.1 .*\.invalid A$" "$1" | head -1 | cut -d: -f1)
  c=$(grep -nE "^dig @::1 .*\.invalid A$" "$1" | head -1 | cut -d: -f1)
  d=$(grep -nF "lsof -nP" "$1" | tail -1 | cut -d: -f1)
  e=$(grep -nF "+short google.com A" "$1" | tail -1 | cut -d: -f1)
  f=$(grep -nF "networksetup -setdnsservers" "$1" | head -1 | cut -d: -f1)
  [[ -n "$a$b$c$d$e$f" ]] && ((a < b && b < c && c < d && d < e && e < f))' _ "$LOGG"
kontroll "DNS-cachen töms efter växlingen" bash -c '
  f=$(grep -nF "networksetup -setdnsservers" "$1" | tail -1 | cut -d: -f1)
  c=$(grep -nxF "dscacheutil -flushcache" "$1" | tail -1 | cut -d: -f1)
  k=$(grep -nxF "killall -HUP mDNSResponder" "$1" | tail -1 | cut -d: -f1)
  ((f < c && c < k))' _ "$LOGG"
kontroll "datorns namnupplösning prövas efter växlingen" fore_i_ordning "networksetup -setdnsservers" "dscacheutil -q host -a name google.com"
kontroll "servern med värdnamn prövas inte med curl" inte_i_loggen "curl"
kontroll "utdata säger hur man avinstallerar" utdata_har "sudo /usr/local/lib/blindfold/avinstallera.sh"

# --- 2. Avinstallationen ---------------------------------------------------------
echo "== avinstallation"
avinstallera
kontroll "avinstallationen lyckas" lyckades
kontroll "DNS exakt som före installationen, även Empty" dns_som_fore
kontroll "tjänsten borttagen ur launchd" bash -c '[[ ! -e "$1/.attrapp/laddad" ]]' _ "$ROT"
kontroll "länken /usr/local/bin/blindfold borttagen" bash -c '[[ ! -L "$1/usr/local/bin/blindfold" ]]' _ "$ROT"
kontroll "DNS läggs tillbaka innan tjänsten stoppas" fore_i_ordning "networksetup -setdnsservers $TJ_WIFI Empty" "launchctl bootout"
kontroll "cachen töms efter återställningen" bash -c '
  a=$(grep -nF "networksetup -setdnsservers" "$1" | tail -1 | cut -d: -f1)
  c=$(grep -nxF "dscacheutil -flushcache" "$1" | tail -1 | cut -d: -f1)
  ((a < c))' _ "$LOGG"
kontroll "inga filer kvar (program, plist, status, logg)" bash -c '
  for p in usr/local/lib/blindfold Library/LaunchDaemons/se.404haven.blindfold.plist "Library/Application Support/Blindfold" Library/Logs/Blindfold; do
    [[ ! -e "$1/$p" ]] || { echo "kvar: $p"; exit 1; }
  done' _ "$ROT"
kontroll "användaren och gruppen _blindfold borttagna" bash -c '! grep -q _blindfold "$1/users" && ! grep -q _blindfold "$1/groups"' _ "$ROT/.attrapp"
kontroll "andra användare orörda" grep -qx "_annan 300" "$ROT/.attrapp/users"
kor "$PKG/avinstallera.sh"
kontroll "  en andra avinstallation (ur paketet) lyckas och ändrar inget" bash -c '(( $1 == 0 ))' _ "$KOD"
kontroll "  DNS fortfarande som före" dns_som_fore

# --- 3. Fel före tjänsten: inget installeras -----------------------------------------
echo "== fel före tjänsten"
ny_rot 2; ATTRAPP_NS_GET_FEL="$TJ_USB" installera
kontroll "oläsbar DNS för en tjänst: stannar" misslyckades
kontroll "  inget installerat" inget_installerat
kontroll "  DNS orörd" dns_som_fore
kontroll "  ingen networksetup -setdnsservers" inte_i_loggen "-setdnsservers"
unset ATTRAPP_NS_GET_FEL

ny_rot 3; ATTRAPP_LSOF=annan_fore installera; unset ATTRAPP_LSOF
kontroll "ett annat program på port 53: stannar" misslyckades
kontroll "  med förklaring" utdata_har "ett annat program svarar redan på port 53"
kontroll "  inget installerat" inget_installerat
kontroll "  DNS orörd" dns_som_fore

ny_rot 4
printf '%s\t127.0.0.1\n%s\t192.168.1.1 fd00::1\n%s\t9.9.9.9\n' "$TJ_WIFI" "$TJ_USB" "$TJ_BT" >"$ROT/.attrapp/dns"
installera
kontroll "en tjänst pekar redan på 127.0.0.1 utan Blindfold: stannar" misslyckades
kontroll "  med förklaring" utdata_har "annan lokal DNS-tjänst"
kontroll "  inget installerat" inget_installerat

ny_rot 5; ATTRAPP_MACOS=10.15 installera
kontroll "macOS 10.15: stannar" misslyckades
kontroll "  inget installerat" inget_installerat

ny_rot 6; ATTRAPP_DSCL_FEL=create installera
kontroll "användaren kan inte skapas: stannar" misslyckades
kontroll "  ingen bootstrap" inte_i_loggen "launchctl bootstrap"
kontroll "  DNS orörd" dns_som_fore

# --- 4. Fel efter att tjänsten startat: allt backas ------------------------------------
echo "== fel i steg 3 till 5 backas"
FALL=0
fall() { # fall BESKRIVNING MILJÖ...: en ny Mac, installationen med MILJÖ, och backningen
  local d="$1"; shift
  FALL=$((FALL + 1))
  ny_rot "fall$FALL"
  local e
  for e in "$@"; do export "${e?}"; done
  installera
  for e in "$@"; do unset "${e%%=*}"; done
  kontroll "$d: misslyckas" misslyckades
  kontroll "$d: DNS som före, tjänsten stoppad och avstängd" backad
  kontroll "$d: säger var inställningarna finns" utdata_har "dns-fore.txt"
}
fall "bootstrap misslyckas" ATTRAPP_LAUNCHCTL_FEL=bootstrap
kontroll "  ingen växling" inte_i_loggen "-setdnsservers"
fall "127.0.0.1 svarar inte" ATTRAPP_DIG_TYST=127.0.0.1
kontroll "  ingen växling" inte_i_loggen "-setdnsservers"
fall "::1 svarar inte" ATTRAPP_DIG_TYST=::1
fall "frågan kommer inte tillbaka exakt" ATTRAPP_DIG_FRAGA=fel
fall "en annan process håller också port 53" ATTRAPP_LSOF=annan
fall "tjänsten håller bara 127.0.0.1" ATTRAPP_LSOF=bara_v4
fall "tjänsten har ingen process" ATTRAPP_PID=saknas
fall "provnamnet får inget svar" ATTRAPP_DIG_PROV=tomt
kontroll "  med förklaring om servern" utdata_har "når troligen inte servern"
fall "::1 svarar annorlunda" ATTRAPP_DIG_PROV6=annan
fall "växlingen misslyckas för den andra tjänsten" "ATTRAPP_NS_SET_FEL=$TJ_USB"
kontroll "  Wi-Fi växlades och lades tillbaka" bash -c '
  grep -qxF "networksetup -setdnsservers Wi-Fi 127.0.0.1 ::1" "$1" && grep -qxF "networksetup -setdnsservers Wi-Fi Empty" "$1"' _ "$LOGG"
kontroll "  USB läggs tillbaka med båda adresserna" i_loggen "networksetup -setdnsservers $TJ_USB 192.168.1.1 fd00::1"
fall "datorns namnupplösning går förbi (VPN, Privat reläservice)" ATTRAPP_DSCACHE=forbi
kontroll "  med förklaring" utdata_har "iCloud Privat reläservice"

ny_rot 20
ATTRAPP_DSCACHE=forbi ATTRAPP_NS_ATERSTALL_FEL=1 installera
kontroll "DNS går inte att lägga tillbaka: misslyckas" misslyckades
kontroll "  tjänsten får köra vidare (datorn har DNS)" laddad
kontroll "  ingen bootout" inte_i_loggen "launchctl bootout"
kontroll "  säger hur man avinstallerar" utdata_har "Tjänsten får köra vidare"

# --- 5. En ny installation över en tidigare -----------------------------------------
echo "== ny installation över en tidigare"
ny_rot 21
installera
installera
kontroll "andra installationen lyckas" lyckades
FORE="$ROT/Library/Application Support/Blindfold/dns-fore.txt"
kontroll "  dns-fore.txt har Wi-Fi Empty och USB med båda adresserna" bash -c '
  grep -qxF "Wi-Fi	Empty" "$1" && grep -qxF "USB 10/100/1000 LAN	192.168.1.1 fd00::1" "$1" && ! grep -qF 127.0.0.1 "$1"' _ "$FORE"
kontroll "  den gamla tjänsten stoppas före den nya" bash -c '
  b=$(grep -nF "launchctl bootout" "$1" | head -1 | cut -d: -f1)
  s=$(grep -nF "launchctl bootstrap" "$1" | tail -1 | cut -d: -f1)
  [[ -n "$b" && -n "$s" ]] && ((b < s))' _ "$LOGG"
kontroll "  användaren skapas inte igen" bash -c '[[ $(grep -c "_blindfold" "$1") == 1 ]]' _ "$ROT/.attrapp/users"
ATTRAPP_DIG_PROV=tomt installera
kontroll "en tredje installation som misslyckas lägger tillbaka DNS från före den första" backad
avinstallera
kontroll "  avinstallationen efter det lyckas och DNS är som före" dns_som_fore

# --- 6. Avinstallation när någon ändrat DNS --------------------------------------------
echo "== avinstallation med ändrad DNS"
ny_rot 22
installera
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "Wi-Fi" { $2 = "1.1.1.1" } { print }' "$ROT/.attrapp/dns" >"$ROT/.attrapp/dns.ny"
mv "$ROT/.attrapp/dns.ny" "$ROT/.attrapp/dns"
avinstallera
kontroll "avinstallationen lyckas" lyckades
kontroll "  Wi-Fi, ändrad för hand, är orörd" test "$(dns "$TJ_WIFI")" == 1.1.1.1
kontroll "  USB tillbaka" test "$(dns "$TJ_USB")" == "192.168.1.1 fd00::1"
kontroll "  säger att Wi-Fi inte rörs" utdata_har "Wi-Fi pekar inte längre på Blindfold"

ny_rot 23
installera
ATTRAPP_NS_ATERSTALL_FEL=1 avinstallera
kontroll "avinstallation när DNS inte går att lägga tillbaka: misslyckas" misslyckades
kontroll "  tjänsten och filerna ligger kvar" bash -c '[[ -e "$1/.attrapp/laddad" && -x "$1/usr/local/lib/blindfold/blindfold-daemon" ]]' _ "$ROT"
avinstallera
kontroll "  nästa avinstallation lyckas" lyckades
kontroll "  DNS som före" dns_som_fore

# --- 7. Flaggor -------------------------------------------------------------------
echo "== flaggor"
ny_rot 30
installera --server https://dns.exempel.org --pubkey 00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff --vittne2 av --provnamn wikipedia.org
kontroll "egna värden: lyckas" lyckades
har_par() { # har_par FLAGGA VÄRDE: VÄRDE står direkt efter FLAGGA i plisten
  [[ "$(plist_args | awk -v f="$1" 'prev == f { print; exit } { prev = $0 }')" == "$2" ]]
}
kontroll "  plisten: --server" har_par --server https://dns.exempel.org
kontroll "  plisten: --pubkey med små bokstäver" har_par --pubkey 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
kontroll "  plisten: --witness under servern" har_par --witness https://dns.exempel.org/v1/witness.json
kontroll "  plisten: --vittne2 av" har_par --vittne2 av
kontroll "  provnamnet används" i_loggen "+short wikipedia.org A"
kontroll "  varnar för att den andra kanalen är av" utdata_har "den andra kanalen är av"

ny_rot 31
installera --server http://127.0.0.1:18490
kontroll "server på loopback med port: lyckas och prövas med curl" bash -c '(( $1 == 0 ))' _ "$KOD"
kontroll "  curl mot /v1/header" i_loggen "curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:18490/v1/header"

for felaktig in "--server http://blindfold.404haven.se" "--server https://nas.lan" "--server https://1.2.3.4" \
  "--server https://blindfold.404haven.se/sökväg" "--vittne https://x.exempel.org/a&b" "--vittne https://x.exempel.org/<a>" \
  "--pubkey 1234" "--provnamn nas.local" "--provnamn -x" "--okänd"; do
  ny_rot 32
  # shellcheck disable=SC2086
  installera $felaktig
  kontroll "vägrar $felaktig" bash -c '(( $1 != 0 ))' _ "$KOD"
  kontroll "  inget installerat" inget_installerat
done

ny_rot 33
KOD=0
env PATH="$ATTR:$PATH" "$SKAL" "$PKG/installera.sh" --hjälp >/dev/null 2>&1 || KOD=$?
kontroll "okänd flagga ger användningsraden" bash -c '(( $1 == 2 ))' _ "$KOD"
kontroll "-h visar beskrivningen" bash -c '"$1" "$2" -h | grep -q "sudo ./installera.sh"' _ "$SKAL" "$PKG/installera.sh"

ny_rot 34
KOD=0
env PATH="$ATTR:$PATH" BLINDFOLD_ATTRAPPER="$W" ATTRAPP_ROT="$ROT" ATTRAPP_LOGG="$LOGG" ATTRAPP_W="$W" \
  "$SKAL" "$PKG/installera.sh" --torrkörning --rot "$ROT" >"$UT" 2>&1 || KOD=$?
kontroll "torrkörning med attrapper utanför BLINDFOLD_ATTRAPPER vägras" bash -c '(( $1 != 0 ))' _ "$KOD"
kontroll "  inget körs" bash -c '[[ ! -s "$1" ]]' _ "$LOGG"
KOD=0
"$SKAL" "$PKG/installera.sh" >"$UT" 2>&1 || KOD=$?
kontroll "utan root och utan torrkörning vägras" bash -c '(( $1 != 0 ))' _ "$KOD"
kontroll "  med förklaringen sudo" utdata_har "sudo"

# --- 8. Texterna och bash 3.2 -------------------------------------------------------
echo "== texterna"
for f in installera.sh avinstallera.sh gemensamt.sh se.404haven.blindfold.plist; do
  kontroll "$f: inga tankstreck, ellips eller hen" python3 -I -c '
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
sys.exit(1 if re.search("—|–|…|\\bhen\\b", t) else 0)' "$MAC/$f"
  kontroll "$f: inga interna anteckningar" bash -c '! grep -nE "\b(TODO|FIXME|XXX)\b" "$1"' _ "$MAC/$f"
done
for f in installera.sh avinstallera.sh gemensamt.sh; do
  # Bash 4 or later only: associative arrays, mapfile, case conversion,
  # negative indexes, |& and &>>, ${x@...}, namerefs, coproc, printf %(...)T.
  kontroll "$f: inget som kräver bash 4" bash -c '
    ! grep -nE "declare -A|local -A|mapfile|readarray|,,\}|\^\^\}|\[-1\]|\|&|&>>|\\$\{[A-Za-z_]+@[a-zA-Z]\}|local -n|declare -n|coproc|%\(" "$1" | grep -v "^[0-9]*:[[:space:]]*#"' _ "$MAC/$f"
  kontroll "$f: inget eval" bash -c '! grep -nE "(^|[^a-z_])eval[[:space:]]" "$1"' _ "$MAC/$f"
done
kontroll "plisten är giltig (plistlib)" python3 -I -c 'import plistlib, sys; plistlib.load(open(sys.argv[1], "rb"))' "$MAC/se.404haven.blindfold.plist"
if command -v shellcheck >/dev/null; then
  kontroll "shellcheck" shellcheck -x -S warning "$MAC/installera.sh" "$MAC/avinstallera.sh" "$REPO/scripts/test-installera-mac.sh"
else
  echo "(shellcheck finns inte, hoppar över)"
fi

echo
if ((FEL)); then
  echo "$FEL kontroller FELADE"
  exit 1
fi
echo "Alla kontroller gick igenom"
