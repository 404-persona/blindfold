#!/usr/bin/env bash
# Tar bort Blindfold och lägger tillbaka datorns DNS som den var före
# installationen.
#
#   sudo /usr/local/lib/blindfold/avinstallera.sh [--rensa]
#
# Installationen lägger en kopia av skriptet (och gemensamt.sh) i
# /usr/local/lib/blindfold/, så det finns kvar även om paketet är borta.
# Det går lika bra att köra avinstallera.sh i det uppackade paketet.
#
#   1. Backar DNS-växlingen, del för del enligt /etc/blindfold/installerat:
#        mullvad:        mullvad dns set default
#        dhclient:       tar bort /etc/dhcp/dhclient-enter-hooks.d/blindfold
#        resolvfil:      lägger tillbaka /etc/resolv.conf (filen eller
#                        länken som sparades i /etc/blindfold/)
#        resolved:       tar bort /etc/systemd/resolved.conf.d/99-blindfold.conf
#                        (och katalogen om installationen skapade den) och
#                        läser om systemd-resolved
#        networkmanager: tar bort /etc/NetworkManager/conf.d/99-blindfold.conf
#                        och läser om NetworkManager, som då ger DNS-servrarna
#                        till systemd-resolved eller resolv.conf igen
#   2. Väntar högst 10 s på att datorns DNS inte längre pekar på 127.0.0.1
#      eller ::1. Gör den fortfarande det får daemonen köra vidare, så att
#      datorn har DNS, och skriptet stannar.
#   3. Stoppar och tar bort blindfold-daemon.service, programmen i
#      /usr/local/bin och /usr/local/lib/blindfold, och tar bort det som installationen
#      sparade och skrev i /etc/blindfold (daemon.env, installerat, kopian
#      av resolv.conf, ett vittne som fil).
#   4. Listar de körande Docker-behållare vars DNS pekar på daemonen. De
#      startades medan Blindfold var installerat och har ingen DNS förrän de
#      startas om. Bara docker ps och docker exec cat /etc/resolv.conf.
#
# Kvar blir den lokala kopian och statistiken i /var/lib/blindfold, och med
# Mullvad dess sparade inställning i /etc/blindfold/mullvad-dns-fore.txt.
#   --rensa    tar bort även dem.
#   --torrkörning --rot KATALOG
#              för testet, som i installera.sh.
set -euo pipefail
umask 022

KATALOG="$(cd "$(dirname "$0")" && pwd -P)"
TORR=0
ROT=""
RENSA=0

die() { echo "fel: $*" >&2; exit 1; }
anvandning() {
  echo "användning: sudo avinstallera.sh [--rensa]" >&2
  exit 2
}

while (($#)); do
  case "$1" in
    --torrkörning|--torrkorning) TORR=1 ;;
    --rot) [[ $# -ge 2 ]] || anvandning; ROT="$2"; shift ;;
    --rensa) RENSA=1 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) anvandning ;;
  esac
  shift
done

[[ -f "$KATALOG/gemensamt.sh" ]] || die "gemensamt.sh saknas i $KATALOG"
# shellcheck source=scripts/gemensamt.sh
. "$KATALOG/gemensamt.sh"

# The whole script is read before anything runs: it removes its own
# directory (/usr/local/lib/blindfold) on the way.
main() {
  forbered_lage
  ((TORR)) || [[ "$(id -u)" == 0 ]] || die "avinstallationen kräver root: sudo $LIB/avinstallera.sh"

  las_delar
  if [[ ! -f "$ROT$DELAR_FIL" && -f "$ROT$MULLVAD_FORE" ]] && finns_kommando mullvad; then
    # An installation from before /etc/blindfold/installerat (Mullvad only).
    DELAR=(mullvad)
    printf 'del=mullvad\n' >>"$ROT$DELAR_FIL" 2>/dev/null || true
  fi

  local fel=0
  echo "Datorns DNS läggs tillbaka som den var före installationen:"
  if ! dns_aterstall; then
    fel=1
    echo "VARNING: något kunde inte backas, se raderna ovan." >&2
  fi

  # Mullvad and NetworkManager write their files after the command returns.
  # Until the DNS no longer points here, stopping the daemon would leave the
  # computer without DNS.
  if ! vanta_bort_fran_daemonen "$(vanta 10)"; then
    {
      echo "fel: datorns DNS pekar fortfarande på 127.0.0.1 eller ::1."
      echo "Daemonen får köra vidare, så att datorn har DNS. Rätta det som står ovan och kör sedan"
      echo "det här skriptet igen."
    } >&2
    exit 1
  fi

  echo "Daemonen stoppas och tas bort"
  sys systemctl disable --now blindfold-daemon.service >/dev/null 2>&1 \
    || echo "obs: blindfold-daemon.service kunde inte stoppas, den var kanske redan borta" >&2
  rm -f -- "$ROT$ENHET"
  sys systemctl daemon-reload || true
  rm -f -- "$ROT$BIN/blindfold-daemon" "$ROT$BIN/blindfold"
  # Only the files an installation puts there (also the older layout with
  # the programs in $LIB), never the whole directory: something else may
  # have files of its own in it.
  local f
  for f in avinstallera.sh gemensamt.sh lager3-standard.json blindfold-daemon blindfold; do
    rm -f -- "$ROT$LIB/$f"
  done
  if [[ -d "$ROT$LIB" ]] && ! rmdir -- "$ROT$LIB" 2>/dev/null; then
    echo "obs: $LIB har andra filer än Blindfolds och ligger kvar" >&2
  fi
  if ((fel)); then
    # What could not be put back stays recorded, with its original.
    rm -f -- "$ROT$ETC/daemon.env" "$ROT$ETC/witness.json"
  else
    rm -f -- "$ROT$ETC/daemon.env" "$ROT$ETC/witness.json" "$ROT$DELAR_FIL" \
      "$ROT$RESOLV_FORE" "$ROT$RESOLV_LANK" "$ROT$RESOLV_SAKNADES"
  fi
  lista_behallare_mot_loopback
  if ((RENSA)); then
    # DynamicUser keeps the state in /var/lib/private/blindfold, with
    # /var/lib/blindfold as a link to it.
    rm -rf -- "$ROT/var/lib/blindfold" "$ROT/var/lib/private/blindfold"
    ((fel)) || rm -rf -- "${ROT:?}$ETC"
    echo "Klart. /var/lib/blindfold är borttagen."
  else
    rmdir -- "$ROT$ETC" 2>/dev/null || true
    echo "Klart. Den lokala kopian och statistiken i /var/lib/blindfold ligger kvar (ta bort dem med --rensa)."
    [[ -f "$ROT$MULLVAD_FORE" ]] && echo "Mullvads inställning från före installationen står i $MULLVAD_FORE."
  fi
  return "$fel"
}

main
