#!/bin/bash
# Avinstallerar Blindfold på macOS och lägger tillbaka datorns DNS.
#
#   sudo /usr/local/lib/blindfold/avinstallera.sh
#
# (eller sudo ./avinstallera.sh i den uppackade katalogen). Skriptet gör
# detta i ordning:
#   1. lägger tillbaka DNS-servrarna för varje nättjänst som pekar på
#      Blindfold (127.0.0.1 och ::1), exakt som de var före installationen
#      enligt /Library/Application Support/Blindfold/dns-fore.txt, även
#      "inga satta" (Empty). En nättjänst som någon ändrat efter
#      installationen rörs inte. En som pekar på Blindfold men saknas i
#      filen får Empty (DNS från nätet). Tömmer sedan DNS-cachen;
#   2. kontrollerar att ingen nättjänst pekar på 127.0.0.1 eller ::1. Gör
#      någon det stannar skriptet här och tjänsten får köra vidare, så att
#      datorn har DNS;
#   3. stoppar tjänsten (launchctl bootout) och tar bort
#      /Library/LaunchDaemons/se.404haven.blindfold.plist;
#   4. tar bort /usr/local/lib/blindfold, statuskatalogen och resten av
#      /Library/Application Support/Blindfold och /Library/Logs/Blindfold;
#   5. tar bort användaren och gruppen _blindfold, om installationen skapade
#      dem.
#
#   --torrkörning --rot KATALOG
#       för testet: allt under KATALOG, och varje kommando som rör datorn
#       måste vara en attrapp ur BLINDFOLD_ATTRAPPER.
set -euo pipefail
umask 022
if [ "${BLINDFOLD_ATTRAPPER:-}" = "" ]; then
  PATH=/usr/bin:/bin:/usr/sbin:/sbin
  export PATH
fi

KALLA="$(cd "$(dirname "$0")" && pwd -P)"
TORR=0
ROT=""

die() { echo "fel: $*" >&2; exit 1; }
anvandning() { echo "användning: sudo $0" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --torrkörning|--torrkorning) TORR=1 ;;
    --rot) [ $# -ge 2 ] || anvandning; ROT="$2"; shift ;;
    -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) anvandning ;;
  esac
  shift
done

# shellcheck source=deploy/macos/gemensamt.sh
. "$KALLA/gemensamt.sh"
forbered_lage

# --- Steg 1: DNS tillbaka ---------------------------------------------------------
echo "Steg 1: datorns DNS läggs tillbaka"
FEL=0
tjanster="$(aktiva_tjanster)"
# Tjänster som är avstängda nu men pekar på Blindfold kan inte läsas
# tillförlitligt; de som har en sparad inställning läggs ändå tillbaka.
sparade=""
if [ -f "$FORE" ]; then
  while IFS="$(printf '\t')" read -r t v || [ -n "$t" ]; do
    case "$t" in "#"*|"") continue ;; esac
    ar_tjanstnamn "$t" || continue
    sparade="${sparade:+$sparade
}$t"
  done <"$FORE"
else
  echo "obs: $FORE_REL saknas. Nättjänster som pekar på Blindfold får Empty (DNS från nätet)."
fi
alla="$(printf '%s\n%s\n' "$tjanster" "$sparade" | awk 'NF && !sett[$0]++')"
while IFS= read -r t; do
  [ -n "$t" ] || continue
  if ! nu="$(las_dns "$t")"; then
    if printf '%s\n' "$tjanster" | grep -qxF -- "$t"; then
      echo "VARNING: DNS-servrarna för $t går inte att läsa och rörs inte." >&2
      FEL=1
    fi
    continue
  fi
  pekar_pa_blindfold "$nu" || {
    if fore="$(fore_varde "$FORE" "$t")" && [ "$fore" != "$nu" ]; then
      echo "obs: $t pekar inte längre på Blindfold ($nu) och rörs inte. Före installationen: $fore"
    fi
    continue
  }
  fore="$(fore_varde "$FORE" "$t" || printf 'Empty\n')"
  if pekar_pa_blindfold "$fore"; then
    # Should never be saved, but never write Blindfold's own value back.
    fore=Empty
  fi
  if satt_dns "$t" "$fore"; then
    echo "  $t: $fore"
  else
    echo "VARNING: DNS för $t kunde inte läggas tillbaka ($fore)." >&2
    FEL=1
  fi
done <<EOF
$alla
EOF
tom_dns_cache || echo "obs: DNS-cachen kunde inte tömmas helt."

# --- Steg 2: ingen nättjänst pekar på Blindfold ----------------------------------------
echo "Steg 2: kontroll"
kvar=""
while IFS= read -r t; do
  [ -n "$t" ] || continue
  nu="$(las_dns "$t" || true)"
  if [ -z "$nu" ] || pekar_pa_blindfold "$nu"; then
    kvar="${kvar:+$kvar, }$t"
  fi
done <<EOF
$tjanster
EOF
if [ -n "$kvar" ] || [ "$FEL" = 1 ]; then
  {
    echo "Datorns DNS kan fortfarande peka på Blindfold ($kvar). Tjänsten får köra vidare, så att datorn har DNS."
    echo "Ställ in DNS för hand i Systeminställningar > Nätverk > (nättjänsten) > Detaljer > DNS och kör sedan skriptet igen."
  } >&2
  exit 1
fi

# --- Steg 3: tjänsten -----------------------------------------------------------------
echo "Steg 3: tjänsten stoppas och tas bort"
stoppa_tjanst || die "tjänsten $ETIKETT kunde inte stoppas (launchctl bootout system/$ETIKETT)"
# Ingen kvarvarande avstängning efter en backad installation.
sys launchctl enable "system/$ETIKETT" >/dev/null 2>&1 || true
rm -f "$PLIST"

# --- Steg 4: filerna --------------------------------------------------------------------
echo "Steg 4: filerna tas bort"
if [ -L "$LANK" ] && [ "$(readlink "$LANK")" = "$PROGRAM_REL/blindfold" ]; then rm -f "$LANK"; fi
for f in blindfold-daemon blindfold avinstallera.sh gemensamt.sh lager3-standard.json; do
  rm -f "$PROGRAM/$f"
done
rmdir "$PROGRAM" 2>/dev/null || [ ! -e "$PROGRAM" ] || echo "obs: $PROGRAM_REL innehåller andra filer och ligger kvar."
# Statuskatalogen tillhör _blindfold. Tjänsten är stoppad, och rm -rf följer
# inga länkar.
if [ -L "$TILLSTAND" ]; then rm -f "$TILLSTAND"; elif [ -d "$TILLSTAND" ]; then rm -rf "$TILLSTAND"; fi
SKAPADE_ANVANDAREN=0
[ -f "$SKAPADE" ] && SKAPADE_ANVANDAREN=1
rm -f "$FORE" "$SKAPADE"
rmdir "$STOD" 2>/dev/null || [ ! -e "$STOD" ] || echo "obs: $STOD_REL innehåller andra filer och ligger kvar."
rm -f "$LOGG"
rmdir "$LOGG_KAT" 2>/dev/null || [ ! -e "$LOGG_KAT" ] || echo "obs: $LOGG_KAT_REL innehåller andra filer och ligger kvar."

# --- Steg 5: användaren -------------------------------------------------------------------
if [ "$SKAPADE_ANVANDAREN" = 1 ]; then
  echo "Steg 5: användaren och gruppen $ANVANDARE tas bort"
  if anvandare_finns; then sys dscl . -delete "/Users/$ANVANDARE" || echo "obs: användaren $ANVANDARE kunde inte tas bort." >&2; fi
  if grupp_finns; then sys dscl . -delete "/Groups/$ANVANDARE" || echo "obs: gruppen $ANVANDARE kunde inte tas bort." >&2; fi
else
  echo "Steg 5: användaren $ANVANDARE skapades inte av installationen och ligger kvar."
fi

echo
echo "Blindfold är avinstallerat och datorns DNS är som före installationen."
