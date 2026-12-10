#!/bin/bash
# Provar Mac-paketet på en riktig Mac (GitHubs macos-maskiner i CI, eller en
# Mac som får byta DNS). Körs som root med paketets uppackade katalog:
#
#   sudo bash scripts/prov-mac.sh PAKET
#
# 1. Sparar DNS för varje nättjänst.
# 2. Nollprov: tcpdump fångar DNS (port 53 och 853) till andra adresser än
#    loopback medan några namn slås upp. Paket ska synas, annars ser
#    fångsten inget och provet säger inget.
# 3. Installerar med PAKET/installera.sh, utan flaggor.
# 4. Samma uppslag med dscacheutil (systemets väg) och dig. Nu ska inga
#    DNS-paket gå till någon annan adress än loopback, och blindfold status
#    ska visa att daemonen svarade.
# 5. Avinstallerar med /usr/local/lib/blindfold/avinstallera.sh, jämför DNS
#    med den sparade och kontrollerar att allt är borta.
# Sista raden är RESULTAT: GODKÄNT eller RESULTAT: UNDERKÄNT.
#
# Skrivet för macOS egen bash 3.2.
set -u
P="${1:?användning: prov-mac.sh PAKET}"
FEL=0
ok() { echo "ok   $*"; }
fel() { echo "FEL  $*"; FEL=$((FEL + 1)); }
rubrik() { echo; echo "=== $* ==="; }
T="$(mktemp -d)"

NAMN="google.com wikipedia.org github.com example.com debian.org www.svt.se"

dns_per_tjanst() {
  networksetup -listallnetworkservices | sed 1d | grep -v '^\*' | while IFS= read -r s; do
    printf '%s\t%s\n' "$s" "$(networksetup -getdnsservers "$s" | tr '\n' ' ')"
  done
}

# Fångar DNS till andra adresser än loopback på alla gränssnitt medan $1 körs.
fanga() {
  local fil="$T/$2.pcap"
  tcpdump -i pktap,all -n -w "$fil" '(port 53 or port 853) and not host 127.0.0.1 and not host ::1' >/dev/null 2>&1 &
  local pid=$!
  sleep 3
  "$1"
  sleep 3
  kill -INT "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  tcpdump -n -r "$fil" 2>/dev/null | wc -l | tr -d ' '
}

# shellcheck disable=SC2329 # anropas genom fanga
uppslag() {
  dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
  for n in $NAMN; do
    dscacheutil -q host -a name "$n" >/dev/null 2>&1
    dig +time=5 +tries=1 "$n" A >/dev/null 2>&1
  done
}

rubrik "1. DNS före"
dns_per_tjanst | tee "$T/fore.txt"
scutil --dns | sed -n '1,20p'

rubrik "2. Nollprov utan Blindfold"
n=$(fanga uppslag noll)
if [ "$n" -gt 0 ]; then ok "fångsten ser DNS utan Blindfold ($n paket)"; else fel "fångsten såg inga DNS-paket utan Blindfold, så läckprovet säger inget"; fi

rubrik "3. Installation"
if bash "$P/installera.sh"; then
  ok "installationen lyckades"
else
  fel "installationen misslyckades"
  echo "--- /Library/Logs/Blindfold (sista raderna)"
  tail -n 40 /Library/Logs/Blindfold/*.log 2>&1 || true
  echo "--- systemloggen för tjänsten"
  log show --last 3m --style compact --predicate 'process == "blindfold-daemon" OR (process == "launchd" AND eventMessage CONTAINS "blindfold")' 2>&1 | tail -n 40 || true
fi
launchctl print system/se.404haven.blindfold 2>/dev/null | grep -E 'state =|pid =' || fel "tjänsten finns inte hos launchd"
lsof -nP -iUDP:53 -iTCP:53 -sTCP:LISTEN || true
dns_per_tjanst

rubrik "4. Uppslag genom Blindfold"
n=$(fanga uppslag med)
if [ "$n" -eq 0 ]; then ok "inga DNS-paket utanför loopback"; else fel "$n DNS-paket gick förbi Blindfold"; tcpdump -n -r "$T/med.pcap" 2>/dev/null | head -20; fi
for n in $NAMN; do
  if dscacheutil -q host -a name "$n" | grep -q '^ip'; then ok "dscacheutil $n"; else fel "dscacheutil $n gav inget svar"; fi
done
if [ -n "$(dig +short @127.0.0.1 wikipedia.org A)" ]; then ok "dig @127.0.0.1"; else fel "dig @127.0.0.1 gav inget svar"; fi
if [ -n "$(dig +short @::1 github.com AAAA)$(dig +short @::1 github.com A)" ]; then ok "dig @::1"; else fel "dig @::1 gav inget svar"; fi
if curl -fsS -o /dev/null --max-time 20 https://example.com; then ok "https://example.com"; else fel "https://example.com gick inte att nå"; fi
# Statistiken skrivs med jämna mellanrum.
sleep 65
if blindfold status | tee "$T/status.txt" | grep -q '^frågor'; then ok "blindfold status"; else fel "blindfold status"; fi
cat "$T/status.txt"

rubrik "5. Avinstallation"
if /usr/local/lib/blindfold/avinstallera.sh; then ok "avinstallationen lyckades"; else fel "avinstallationen misslyckades"; fi
dns_per_tjanst > "$T/efter.txt"
if diff "$T/fore.txt" "$T/efter.txt"; then ok "DNS som före"; else fel "DNS skiljer sig från före"; fi
if [ ! -e /Library/LaunchDaemons/se.404haven.blindfold.plist ]; then ok "plisten borta"; else fel "plisten ligger kvar"; fi
if [ ! -e /usr/local/lib/blindfold ]; then ok "programmen borta"; else fel "/usr/local/lib/blindfold ligger kvar"; fi
if [ ! -L /usr/local/bin/blindfold ]; then ok "länken borta"; else fel "/usr/local/bin/blindfold ligger kvar"; fi
if dscl . -read /Users/_blindfold >/dev/null 2>&1; then fel "användaren _blindfold ligger kvar"; else ok "användaren borta"; fi
if dscacheutil -q host -a name example.com | grep -q '^ip'; then ok "uppslag efter avinstallationen"; else fel "inget uppslag efter avinstallationen"; fi

rm -rf "$T"
echo
if [ "$FEL" -eq 0 ]; then echo "RESULTAT: GODKÄNT"; exit 0; fi
echo "RESULTAT: UNDERKÄNT ($FEL fel)"; exit 1
