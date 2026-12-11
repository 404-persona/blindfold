# shellcheck shell=bash
# Gemensamt för installera.sh, avinstallera.sh och installera-server.sh.
# Läses in med `.`, körs inte. Installationen lägger en kopia i
# /usr/local/lib/blindfold/ bredvid avinstallera.sh.
#
# Förväntar sig TORR (0 eller 1) och ROT (tom utom i torrkörningen), och
# funktionen die.
#
# The names below are used by the scripts that read this file.
# shellcheck disable=SC2034

# Kommandon som ändrar eller läser datorns tillstånd. I torrkörningen måste
# de alla vara attrapper.
SYSTEMKOMMANDON=(mullvad systemctl install runuser ss docker resolvectl NetworkManager getent)

# Var installationen lägger sina filer (utan roten).
LIB=/usr/local/lib/blindfold
# Programmen ligger i /usr/local/bin: där hittar sudo dem (sudo blindfold
# status), och SELinux (Fedora) ger dem typen bin_t, så att systemd kör
# daemonen som en vanlig tjänst. I /usr/local/lib får de typen lib_t, och
# daemonen körs då som init_t, som inte får ansluta till port 443.
BIN=/usr/local/bin
ETC=/etc/blindfold
ENHET=/etc/systemd/system/blindfold-daemon.service
# Det som installationen har ändrat i datorns DNS, en rad per del (se
# las_delar). Avinstallationen och återställningen backar just de delarna.
DELAR_FIL=$ETC/installerat
DELAR_HUVUD="# Skriven av installera.sh: det som ändrades i datorns DNS. avinstallera.sh backar det."
# Filerna som DNS-växlingen lägger till. Varje fil har Blindfolds märkrad.
RESOLVED_KATALOG=/etc/systemd/resolved.conf.d
RESOLVED_FIL=$RESOLVED_KATALOG/99-blindfold.conf
NM_FIL=/etc/NetworkManager/conf.d/99-blindfold.conf
DHCLIENT_KROK=/etc/dhcp/dhclient-enter-hooks.d/blindfold
MARKRAD="# Skriven av Blindfold (installera.sh). Tas bort av avinstallera.sh."
# Det som fanns före, sparat av installationen.
RESOLV_FORE=$ETC/resolv.conf.fore
RESOLV_LANK=$ETC/resolv.conf.lank
RESOLV_SAKNADES=$ETC/resolv.conf.saknades
MULLVAD_FORE=$ETC/mullvad-dns-fore.txt

# Kontrollerar flaggorna för torrkörningen innan något görs.
forbered_lage() {
  if ((!TORR)); then
    [[ -z "$ROT" ]] || die "--rot gäller bara med --torrkörning"
    return 0
  fi
  [[ -n "$ROT" ]] || die "--torrkörning kräver --rot KATALOG"
  [[ "$ROT" == /* ]] || die "--rot ska vara en absolut sökväg"
  ROT="${ROT%/}"
  [[ -n "$ROT" && -d "$ROT" ]] || die "--rot ska vara en befintlig katalog som inte är /"
  [[ "$(cd "$ROT" && pwd -P)" != / ]] || die "--rot får inte vara /"
  [[ -n "${BLINDFOLD_ATTRAPPER:-}" && -d "$BLINDFOLD_ATTRAPPER" ]] \
    || die "--torrkörning är till för testet: BLINDFOLD_ATTRAPPER ska vara katalogen med attrapperna"
  local k
  for k in "${SYSTEMKOMMANDON[@]}"; do
    attrapp "$k" >/dev/null
  done
}

# attrapp NAMN: sökvägen till NAMN i PATH, som måste ligga i BLINDFOLD_ATTRAPPER.
attrapp() {
  local p
  p="$(command -v "$1" || true)"
  [[ "$p" == "${BLINDFOLD_ATTRAPPER%/}/$1" ]] \
    || die "torrkörning: $1 i PATH är inte attrappen i BLINDFOLD_ATTRAPPER ($p)"
  printf '%s\n' "$p"
}

# sys KOMMANDO ARGUMENT...: kör ett kommando som ändrar eller läser datorns
# tillstånd. I torrkörningen bara om kommandot är attrappen.
sys() {
  if ((TORR)); then
    local p
    p="$(attrapp "$1")"
    shift
    "$p" "$@"
  else
    "$@"
  fi
}

# finns_kommando NAMN: NAMN finns på datorn. I torrkörningen finns alla
# attrapper utom de som står i BLINDFOLD_TORR_SAKNAS.
finns_kommando() {
  if ((TORR)); then
    [[ " ${BLINDFOLD_TORR_SAKNAS:-} " != *" $1 "* ]]
    return $?
  fi
  command -v "$1" >/dev/null 2>&1
}

# tjanst_aktiv ENHET: systemtjänsten kör.
tjanst_aktiv() {
  finns_kommando systemctl || return 1
  sys systemctl is-active --quiet "$1" 2>/dev/null
}

# vanta SEKUNDER: en väntetid, kortare i torrkörningen om testet ber om det.
vanta() {
  if ((TORR)) && [[ -n "${BLINDFOLD_TORR_VANTA:-}" ]]; then
    printf '%s\n' "$BLINDFOLD_TORR_VANTA"
  else
    printf '%s\n' "$1"
  fi
}

# Adresserna där daemonen ska svara. I torrkörningen står testets svarare där.
dns_adress() {
  if ((TORR)) && [[ -n "${BLINDFOLD_TORR_DNS:-}" ]]; then
    printf '%s\n' "$BLINDFOLD_TORR_DNS"
  else
    printf '127.0.0.1:53\n'
  fi
}
dns_adress6() {
  if ((TORR)) && [[ -n "${BLINDFOLD_TORR_DNS6:-}" ]]; then
    printf '%s\n' "$BLINDFOLD_TORR_DNS6"
  else
    printf '[::1]:53\n'
  fi
}

# --- resolv.conf ---------------------------------------------------------------
# resolv_text: innehållet i /etc/resolv.conf. I torrkörningen följs en länk
# med absolut mål inom roten, aldrig till datorns egna filer.
resolv_text() {
  local f="$ROT/etc/resolv.conf" t
  if ((TORR)) && [[ -L "$f" ]]; then
    t="$(readlink -- "$f")"
    if [[ "$t" == /* ]]; then f="$ROT$t"; else f="$ROT/etc/$t"; fi
  fi
  cat -- "$f" 2>/dev/null
}

# resolv_servrar: nameserver-raderna i /etc/resolv.conf, en per rad.
resolv_servrar() {
  resolv_text | awk '$1 == "nameserver" && NF >= 2 { print $2 }'
}

# resolv_pekar_pa_daemonen: minst en nameserver och alla är 127.0.0.1 eller ::1.
resolv_pekar_pa_daemonen() {
  local s antal=0
  while IFS= read -r s; do
    antal=$((antal + 1))
    [[ "$s" == 127.0.0.1 || "$s" == ::1 ]] || return 1
  done < <(resolv_servrar)
  ((antal > 0))
}

# resolv_pekar_pa_loopback: någon nameserver är 127.0.0.1 eller ::1.
resolv_pekar_pa_loopback() {
  resolv_servrar | grep -Eqx '127\.0\.0\.1|::1'
}

# resolv_mal: målet om /etc/resolv.conf är en symbolisk länk, annars tomt.
resolv_mal() {
  local f="$ROT/etc/resolv.conf"
  [[ -L "$f" ]] && readlink -- "$f"
  return 0
}

# resolv_skots_av_resolved: /etc/resolv.conf är en länk till en av
# systemd-resolveds filer (stubben eller dess lista över servrar).
resolv_skots_av_resolved() {
  case "$(resolv_mal)" in
    /run/systemd/resolve/stub-resolv.conf|/run/systemd/resolve/resolv.conf|/usr/lib/systemd/resolv.conf|/lib/systemd/resolv.conf) return 0 ;;
    ../run/systemd/resolve/stub-resolv.conf|../run/systemd/resolve/resolv.conf|../usr/lib/systemd/resolv.conf|../lib/systemd/resolv.conf) return 0 ;;
  esac
  return 1
}

# --- systemd-resolved ----------------------------------------------------------
# ar_daemonens_adress ADRESS: 127.0.0.1 eller ::1 som resolvectl skriver
# dem, eventuellt med port 53, gränssnitt eller servernamn.
ar_daemonens_adress() {
  local a="${1%%#*}"
  a="${a%%%*}"
  case "$a" in
    127.0.0.1|127.0.0.1:53|::1|'[::1]'|'[::1]:53') return 0 ;;
  esac
  return 1
}

# resolved_lista dns|domain: utdata från resolvectl dns eller resolvectl
# domain som rader "NYCKEL|VÄRDEN", där NYCKEL är Global eller
# nätkortets namn. Rader som inte går att läsa ger slutkod 1.
resolved_lista() {
  local ut rad nyckel varden fel=0 ord
  ut="$(sys resolvectl "$1" 2>/dev/null)" || return 1
  while IFS= read -r rad; do
    [[ -n "${rad//[[:space:]]/}" ]] || continue
    if [[ "$rad" =~ ^Global:(.*)$ ]]; then
      nyckel=Global varden="${BASH_REMATCH[1]}"
    elif [[ "$rad" =~ ^Link\ [0-9]+\ \(([^\)]+)\):(.*)$ ]]; then
      nyckel="${BASH_REMATCH[1]}" varden="${BASH_REMATCH[2]}"
    else
      fel=1; continue
    fi
    # Collapse whitespace.
    read -ra ord <<<"$varden"
    printf '%s|%s\n' "$nyckel" "${ord[*]}"
  done <<<"$ut"
  return "$fel"
}

# rad_for NYCKEL TEXT: värdena för NYCKEL i TEXT från resolved_lista.
rad_for() {
  awk -F'|' -v n="$1" '$1 == n { sub(/^[^|]*\|/, ""); print; exit }' <<<"$2"
}

# resolved_mot_daemonen: systemd-resolved kör och skickar till 127.0.0.1
# eller ::1 (globalt eller för något nätkort).
resolved_mot_daemonen() {
  tjanst_aktiv systemd-resolved.service || return 1
  finns_kommando resolvectl || return 1
  local rader rad s
  rader="$(resolved_lista dns)" || true
  while IFS= read -r rad; do
    for s in ${rad#*|}; do
      ar_daemonens_adress "$s" && return 0
    done
  done <<<"$rader"
  return 1
}

# dns_mot_daemonen: datorns DNS kan peka på daemonen, genom resolv.conf
# eller genom systemd-resolved.
dns_mot_daemonen() {
  resolv_pekar_pa_loopback && return 0
  resolved_mot_daemonen && return 0
  return 1
}

# vanta_bort_fran_daemonen SEKUNDER: väntar tills datorns DNS inte längre
# pekar på daemonen. Mullvad skriver resolv.conf en stund efter att
# kommandot svarat, och stoppas daemonen innan dess står datorn utan DNS.
# Slutkod 0 när DNS pekat bort, 1 när tiden gått ut.
vanta_bort_fran_daemonen() {
  local slut=$((SECONDS + $1))
  while dns_mot_daemonen; do
    ((SECONDS < slut)) || return 1
    sleep 0.5
  done
  return 0
}

# --- Delarna som installationen har ändrat ------------------------------------
# /etc/blindfold/installerat har en rad per del, i den ordning de lades till:
#   del=mullvad         mullvad dns set custom 127.0.0.1 ::1
#   del=networkmanager  /etc/NetworkManager/conf.d/99-blindfold.conf
#   del=resolved        /etc/systemd/resolved.conf.d/99-blindfold.conf
#   del=resolvfil       en egen /etc/resolv.conf (originalet sparat)
#   del=dhclient        /etc/dhcp/dhclient-enter-hooks.d/blindfold
#   skapad=KATALOG      en katalog som installationen skapade
# och raden satt=NAMN med uppsättningen som upptäcktes.
DELAR=()
SKAPADE=()
SATT=""
las_delar() {
  DELAR=() SKAPADE=() SATT=""
  local f="$ROT$DELAR_FIL" rad
  [[ -f "$f" ]] || return 0
  while IFS= read -r rad || [[ -n "$rad" ]]; do
    [[ "$rad" =~ ^[[:space:]]*(#|$) ]] && continue
    case "$rad" in
      del=mullvad|del=networkmanager|del=resolved|del=resolvfil|del=dhclient)
        har_del "${rad#del=}" || DELAR+=("${rad#del=}") ;;
      skapad=/etc/systemd/resolved.conf.d) SKAPADE+=("${rad#skapad=}") ;;
      satt=mullvad|satt=resolved|satt=networkmanager|satt=resolvconf) SATT="${rad#satt=}" ;;
      *) die "$DELAR_FIL: raden går inte att läsa: $rad" ;;
    esac
  done <"$f"
}
har_del() {
  local d
  for d in "${DELAR[@]}"; do [[ "$d" == "$1" ]] && return 0; done
  return 1
}
# skriv_rad RAD: lägger till en rad i /etc/blindfold/installerat.
skriv_rad() {
  printf '%s\n' "$1" >>"$ROT$DELAR_FIL" || die "kan inte skriva $DELAR_FIL"
}

# ersatt_resolv KÄLLA: KÄLLA (en fil eller länk i /etc) ersätter
# /etc/resolv.conf med ett namnbyte, så att filen aldrig är halvskriven.
# En länk ersätts, den följs inte.
ersatt_resolv() {
  mv -f -T -- "$1" "$ROT/etc/resolv.conf"
}

# aterstall_resolvfil: lägger tillbaka /etc/resolv.conf som den var före.
aterstall_resolvfil() {
  local ny="$ROT/etc/.resolv.conf.blindfold" mal
  rm -f -- "$ny"
  if [[ -f "$ROT$RESOLV_LANK" ]]; then
    mal="$(cat -- "$ROT$RESOLV_LANK")"
    [[ -n "$mal" && "$mal" != *$'\n'* ]] || { echo "fel: $RESOLV_LANK är tom" >&2; return 1; }
    ln -s -- "$mal" "$ny" && ersatt_resolv "$ny"
  elif [[ -f "$ROT$RESOLV_FORE" ]]; then
    cp -p -- "$ROT$RESOLV_FORE" "$ny" && ersatt_resolv "$ny"
  elif [[ -f "$ROT$RESOLV_SAKNADES" ]]; then
    rm -f -- "$ROT/etc/resolv.conf"
  else
    echo "fel: originalet av /etc/resolv.conf finns inte i $ETC" >&2
    return 1
  fi
}

# dns_aterstall: backar delarna i /etc/blindfold/installerat, i omvänd
# ordning. Varje del backas även om en annan misslyckas. Slutkod 0 när
# allt gick. Ändrar inget utanför de filer och tjänster som delarna nämner.
# Every echo may fail (a terminal that hung up); the rollback must go on.
dns_aterstall() {
  local kod=0 k
  las_delar
  if har_del mullvad; then
    echo "  mullvad dns set default" || true
    sys mullvad dns set default || { echo "VARNING: mullvad dns set default misslyckades." >&2 || true; kod=1; }
  fi
  if har_del dhclient; then
    echo "  tar bort $DHCLIENT_KROK" || true
    rm -f -- "$ROT$DHCLIENT_KROK" || kod=1
  fi
  if har_del resolvfil; then
    echo "  lägger tillbaka /etc/resolv.conf som den var före installationen" || true
    aterstall_resolvfil || { echo "VARNING: /etc/resolv.conf kunde inte läggas tillbaka." >&2 || true; kod=1; }
  fi
  if har_del resolved; then
    echo "  tar bort $RESOLVED_FIL och startar om systemd-resolved" || true
    rm -f -- "$ROT$RESOLVED_FIL" || kod=1
    for k in "${SKAPADE[@]}"; do
      rmdir -- "$ROT$k" 2>/dev/null || true
    done
    # Restart, not reload: a reload keeps the global Domains=~. once the
    # file is gone (seen with systemd 262 on Fedora 45). NetworkManager and
    # systemd-networkd give the restarted resolved their links' servers again.
    sys systemctl try-restart systemd-resolved.service \
      || { echo "VARNING: systemd-resolved kunde inte startas om." >&2 || true; kod=1; }
    if finns_kommando resolvectl && tjanst_aktiv systemd-resolved.service; then
      sys resolvectl flush-caches >/dev/null 2>&1 || true
    fi
  fi
  if har_del networkmanager; then
    echo "  tar bort $NM_FIL och läser om NetworkManager" || true
    rm -f -- "$ROT$NM_FIL" || kod=1
    sys systemctl try-reload-or-restart NetworkManager.service \
      || { echo "VARNING: NetworkManager kunde inte läsas om." >&2 || true; kod=1; }
  fi
  return "$kod"
}

# --- Docker, bara läsande ----------------------------------------------------
# dk ARGUMENT...: docker med en tidsgräns. I torrkörningen attrappen.
dk() {
  local t
  t="$(vanta 20)"
  if ((TORR)); then
    timeout "$t" "$(attrapp docker)" "$@"
  else
    timeout "$t" docker "$@"
  fi
}
# har_docker: docker finns på datorn.
har_docker() { finns_kommando docker; }

# resolv_i BEHÅLLARE: behållarens /etc/resolv.conf (docker exec cat).
resolv_i() {
  dk exec "$1" cat /etc/resolv.conf 2>/dev/null
}

# uppstrom TEXT: vart en behållare med resolv.conf TEXT skickar sina
# uppslag, som en rad. Docker skriver uppströms för sin inbyggda resolver
# som "# ExtServers: [host(A) B]" när behållaren startar: host(A) frågas
# från värdens nätnamnrymd, B från behållarens. Utan den raden är det
# nameserver-raderna.
uppstrom() {
  local ext ns
  ext="$(sed -n 's/^# ExtServers: \[\(.*\)\]$/\1/p' <<<"$1" | head -n 1)"
  if [[ -n "$ext" ]]; then
    ext="$(sed -E 's/host\(([^)]*)\)/\1 från värden/g' <<<"$ext")"
    printf 'Dockers resolver, uppströms %s\n' "$ext"
    return 0
  fi
  ns="$(awk '$1 == "nameserver" { printf "%s%s", sep, $2; sep = " " }' <<<"$1")"
  if [[ -n "$ns" ]]; then
    printf 'direkt till %s\n' "$ns"
  else
    printf 'ingen nameserver\n'
  fi
}

# mot_loopback TEXT: behållarens uppströms (ExtServers eller nameserver)
# pekar på 127.0.0.1 eller ::1, alltså på daemonen. Dockers egen 127.0.0.11
# räknas inte.
mot_loopback() {
  local ext
  ext="$(sed -n 's/^# ExtServers: \[\(.*\)\]$/\1/p' <<<"$1" | head -n 1)"
  if [[ -n "$ext" ]]; then
    grep -Eq '(^|[ (])(127\.0\.0\.1|::1)([ )]|$)' <<<"$ext"
  else
    grep -Eq '^[[:space:]]*nameserver[[:space:]]+(127\.0\.0\.1|::1)([[:space:]]|$)' <<<"$1"
  fi
}

# lista_behallare_mot_loopback: skriver ut de körande behållare vars
# uppströms pekar på 127.0.0.1 eller ::1. De startades medan datorns DNS
# pekade på daemonen och har ingen DNS när den är stoppad, förrän de
# startas om. Läser bara (docker ps och docker exec cat), ändrar inget och
# misslyckas aldrig.
lista_behallare_mot_loopback() {
  har_docker || return 0
  local namn n text mot=() okanda=()
  namn="$(dk ps --format '{{.Names}}' 2>/dev/null)" || {
    echo "obs: docker ps misslyckades, behållarnas DNS kunde inte kontrolleras." || true
    return 0
  }
  while IFS= read -r n; do
    [[ "$n" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || continue
    if text="$(resolv_i "$n")"; then
      mot_loopback "$text" && mot+=("$n")
    else
      okanda+=("$n")
    fi
  done <<<"$namn"
  {
    if ((${#mot[@]})); then
      echo "Behållare vars DNS pekar på daemonen (127.0.0.1 eller ::1). De har ingen DNS när daemonen är stoppad, förrän de startas om:"
      echo "  docker restart ${mot[*]}"
    else
      echo "Ingen körande behållare pekar på daemonen."
    fi
    if ((${#okanda[@]})); then
      echo "Behållare vars /etc/resolv.conf inte gick att läsa (kontrollera dem själv): ${okanda[*]}"
    fi
  } || true
}
