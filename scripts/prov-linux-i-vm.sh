#!/usr/bin/env bash
# Körs som root i en provmaskin av scripts/prov-linux-vm.sh (eller för hand
# i en ny virtuell maskin, eller i CI). Installerar Blindfold ur paketet
# PAKET, provar uppslagen och avinstallerar.
#
#   sudo bash prov-linux-i-vm.sh PAKET [FLAGGA ...]
#
# FLAGGA går vidare till installera.sh. GitHubs maskiner behöver
# --tillat-delad-dns: deras nätkort har en egen sökdomän i Azure.
#
# 1. Sparar datorns DNS-inställning (resolv.conf, resolvectl dns och domain,
#    NetworkManagers och resolveds conf.d, dhclient-krokarna, enheterna).
# 2. Nollprov: tcpdump fångar DNS (port 53 och 853) till andra adresser än
#    loopback medan några namn slås upp. Paket ska synas, annars ser
#    fångsten inget och provet säger inget.
# 3. Installerar med PAKET/installera.sh, utan flaggor om inga FLAGGA anges.
# 4. Samma uppslag med getent, resolvectl query och dig. Nu ska inga
#    DNS-paket gå till någon annan adress än loopback, och blindfold status
#    ska visa att daemonen svarade.
# 5. Avinstallerar med /usr/local/lib/blindfold/avinstallera.sh, jämför
#    inställningen med den sparade och slår upp ett namn igen.
# Sista raden är RESULTAT: GODKÄNT eller RESULTAT: UNDERKÄNT.
set -uo pipefail
P="${1:?användning: prov-linux-i-vm.sh PAKET [FLAGGA ...]}"
shift
FLAGGOR=("$@")
FEL=0
ok() { echo "ok   $*"; }
fel() { echo "FEL  $*"; FEL=$((FEL + 1)); }
rubrik() { echo; echo "=== $* ==="; }

NAMN=(google.com wikipedia.org github.com example.com cloudflare.com debian.org www.svt.se)

tillstand() {
  echo "--- /etc/resolv.conf"
  stat -c '%F %a %U %G %N' /etc/resolv.conf
  cat /etc/resolv.conf
  if command -v resolvectl >/dev/null && systemctl is-active --quiet systemd-resolved; then
    echo "--- resolvectl dns"; resolvectl dns
    echo "--- resolvectl domain"; resolvectl domain
  fi
  for d in /etc/NetworkManager/conf.d /etc/systemd/resolved.conf.d /etc/dhcp/dhclient-enter-hooks.d /etc/blindfold /usr/local/lib/blindfold; do
    echo "--- $d"; find "$d" -mindepth 1 -maxdepth 1 -printf '%M %u %g %s %f\n' 2>&1 | sort
  done
  echo "--- /usr/local/bin"
  find /usr/local/bin -maxdepth 1 -name 'blindfold*' -printf '%f\n' | sort
  echo "--- blindfold-daemon.service"
  systemctl cat blindfold-daemon.service 2>&1 | head -n 1
}

# fanga FIL: tcpdump i bakgrunden; FANGST_PID.
fanga() {
  tcpdump -i any -nn -l 'port 53 or port 853' >"$1" 2>"$1.err" &
  FANGST_PID=$!
  sleep 2
}
sluta_fanga() {
  sleep 2
  kill "$FANGST_PID" 2>/dev/null
  wait "$FANGST_PID" 2>/dev/null
}
# Med --tillat-delad-dns godtas namn under nätkortens egna domäner, som
# installera.sh då säger. De läses före installationen.
DELADE=()
if [[ " ${FLAGGOR[*]} " == *" --tillat-delad-dns "* ]]; then
  while read -r d; do [[ -n "$d" && "$d" != "~." ]] && DELADE+=("${d#\~}"); done \
    < <(resolvectl domain 2>/dev/null | grep -v '^Global' | cut -d: -f2- | tr ' ' '\n')
fi
# forbi FIL: utgående frågor till andra än loopback, utom namn under DELADE.
forbi() {
  local m=1 d
  utanfor "$1" | grep -E '> [^ ]+\.(53|853): ' | while IFS= read -r rad; do
    m=1
    for d in "${DELADE[@]}"; do [[ "$rad" == *".$d. "* ]] && m=0; done
    ((m)) && printf '%s\n' "$rad"
  done
}

# utanfor FIL: paketen till andra adresser än loopback.
utanfor() { grep -Ev ' (127\.[0-9.]+|::1)\.(53|853)[: ]' "$1" | grep -E '\.(53|853)[: ]' || true; }

uppslag() {
  local n s
  s="$(date +%s)$RANDOM"
  for n in "${NAMN[@]}" "bf$s.example.com" "bf$s.wikipedia.org"; do
    if getent ahosts "$n" >/dev/null; then echo "getent $n: svar"; else echo "getent $n: inget svar"; fi
    if command -v resolvectl >/dev/null && systemctl is-active --quiet systemd-resolved; then
      resolvectl query --cache=no "$n" 2>&1 | head -n 2 | sed "s/^/  resolvectl: /"
    fi
    if command -v dig >/dev/null; then
      echo "  dig: $(dig +time=3 +tries=1 +short "$n" A 2>&1 | head -n 2 | tr '\n' ' ')"
    fi
  done
}

rubrik "System"
grep PRETTY_NAME /etc/os-release
uname -r
systemctl --version | head -n 1
for t in systemd-resolved NetworkManager systemd-networkd docker; do
  printf '%s: %s\n' "$t" "$(systemctl is-active "$t" 2>/dev/null)"
done
command -v tcpdump >/dev/null || { echo "tcpdump saknas"; echo "RESULTAT: UNDERKÄNT"; exit 1; }

rubrik "Före installationen"
tillstand | tee /root/fore.txt

rubrik "Nollprov: uppslag utan Blindfold"
fanga /root/fangst-fore.txt
uppslag
sluta_fanga
antal="$(utanfor /root/fangst-fore.txt | wc -l)"
echo "DNS-paket till andra än loopback utan Blindfold: $antal"
utanfor /root/fangst-fore.txt | head -n 5
((antal > 0)) && ok "nollprovet ser DNS-paketen" || fel "nollprovet såg inga DNS-paket, fångsten fungerar inte"

rubrik "Installation: ./installera.sh ${FLAGGOR[*]:-utan flaggor}"
cd "$P" || exit 1
start=$SECONDS
./installera.sh "${FLAGGOR[@]}"
kod=$?
echo "slutkod $kod efter $((SECONDS - start)) s"
((kod == 0)) && ok "installationen lyckades" || fel "installationen misslyckades"

rubrik "Efter installationen"
tillstand
echo "--- /etc/blindfold/installerat"; cat /etc/blindfold/installerat 2>&1
echo "--- blindfold-daemon.service"; systemctl status --no-pager blindfold-daemon.service 2>&1 | head -n 12
echo "--- journalen"; journalctl -u blindfold-daemon --no-pager -n 15 2>&1

rubrik "Uppslag med Blindfold"
fanga /root/fangst-efter.txt
uppslag
sluta_fanga
antal="$(forbi /root/fangst-efter.txt | wc -l)"
((${#DELADE[@]} == 0)) || echo "Godtas (--tillat-delad-dns): namn under ${DELADE[*]}"
lokal="$(grep -Ec ' (127\.0\.0\.1|::1)\.53[: ]' /root/fangst-efter.txt || true)"
echo "DNS-frågor till andra än loopback med Blindfold: $antal"
forbi /root/fangst-efter.txt | head -n 20
echo "DNS-paket till 127.0.0.1:53 eller [::1]:53 (daemonen): $lokal"
((kod == 0)) && { ((antal == 0)) && ok "inga DNS-paket till andra än daemonen" || fel "DNS-paket gick förbi daemonen"; }
((kod == 0)) && { ((lokal > 0)) && ok "uppslagen gick till daemonen" || fel "inga uppslag nådde daemonen"; }

rubrik "blindfold status"
/usr/local/bin/blindfold status 2>&1 | tee /root/status.txt
fragor="$(sed -n 's/^frågor: \([0-9]*\).*/\1/p' /root/status.txt)"
echo "(statistiken skrivs varje minut; väntar 65 s och läser igen)"
sleep 65
/usr/local/bin/blindfold status 2>&1 | tee /root/status2.txt | head -n 20
fragor="$(sed -n 's/^frågor: \([0-9]*\).*/\1/p' /root/status2.txt)"
((kod == 0)) && { [[ "${fragor:-0}" -gt 0 ]] && ok "blindfold status visar $fragor frågor" || fel "blindfold status visar inga frågor"; }
grep -E '^(varning|obs):' /root/status2.txt || true

rubrik "Avinstallation"
/usr/local/lib/blindfold/avinstallera.sh
akod=$?
echo "slutkod $akod"
((akod == 0)) && ok "avinstallationen lyckades" || fel "avinstallationen misslyckades"
sleep 3

rubrik "Efter avinstallationen"
tillstand | tee /root/efter.txt
# Ett nätkort utan DNS-servrar och domäner som kommit till under provet
# (Azure tar upp ett andra nätkort efter en stund) räknas inte.
utan_tomma() { grep -Ev '^Link [0-9]+ \([^)]*\):$' "$1"; }
if diff -u <(utan_tomma /root/fore.txt) <(utan_tomma /root/efter.txt); then
  ok "DNS-inställningen är som före installationen"
else
  fel "DNS-inställningen skiljer sig från före installationen"
fi
if getent ahosts debian.org >/dev/null; then ok "uppslag fungerar efter avinstallationen"; else fel "uppslag fungerar inte efter avinstallationen"; fi
getent passwd | grep -i blindfold && fel "en blindfold-användare finns kvar" || ok "ingen användare finns kvar"

echo
if ((FEL == 0)); then echo "RESULTAT: GODKÄNT"; else echo "RESULTAT: UNDERKÄNT ($FEL fel)"; fi
((FEL == 0))
