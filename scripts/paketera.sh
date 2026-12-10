#!/usr/bin/env bash
# Packar klientens arkiv för en plattform, med toppkatalogen blindfold/.
#
#   scripts/paketera.sh PLATTFORM PROGRAMKATALOG TREDJEPART.txt UTKATALOG
#
# PLATTFORM är linux-x86_64, linux-aarch64, macos eller windows-x86_64.
# PROGRAMKATALOG har de byggda programmen (blindfold-daemon och blindfold,
# på Windows med .exe). TREDJEPART.txt kommer från scripts/tredjepart.py.
# Arkivet heter blindfold-PLATTFORM.tar.gz (Windows: .zip) och skrivs i
# UTKATALOG. Namnet har ingen version, så att
# releases/latest/download/NAMN alltid pekar på den senaste.
#
# Arkivet blir detsamma för samma filer: filerna i bokstavsordning, ägare 0,
# och tiden från senaste commit (SOURCE_DATE_EPOCH om den är satt).
set -euo pipefail
cd "$(dirname "$0")/.."

[[ $# -eq 4 ]] || { sed -n '2,12p' "$0" >&2; exit 2; }
PLATTFORM="$1" BIN="$2" TP="$3" UT="$4"

fel() { echo "paketera: $*" >&2; exit 1; }
[[ -f "$TP" ]] || fel "$TP finns inte"
{ grep -q '^Rust: ' "$TP" && grep -q '^C++: hintless_pir' "$TP"; } || fel "$TP ser inte ut att komma från tredjepart.py"

# Filerna: "källa:namn i arkivet:läge".
case "$PLATTFORM" in
  linux-x86_64|linux-aarch64)
    ARKIV="blindfold-$PLATTFORM.tar.gz"
    FILER=(
      "$BIN/blindfold-daemon:blindfold-daemon:755"
      "$BIN/blindfold:blindfold:755"
      "scripts/installera.sh:installera.sh:755"
      "scripts/avinstallera.sh:avinstallera.sh:755"
      "scripts/gemensamt.sh:gemensamt.sh:644"
      "deploy/systemd/blindfold-daemon.service:blindfold-daemon.service:644"
      "deploy/linux/LASMIG.txt:LASMIG.txt:644"
    ) ;;
  macos)
    ARKIV="blindfold-macos.tar.gz"
    FILER=(
      "$BIN/blindfold-daemon:blindfold-daemon:755"
      "$BIN/blindfold:blindfold:755"
      "deploy/macos/installera.sh:installera.sh:755"
      "deploy/macos/avinstallera.sh:avinstallera.sh:755"
      "deploy/macos/gemensamt.sh:gemensamt.sh:644"
      "deploy/macos/se.404haven.blindfold.plist:se.404haven.blindfold.plist:644"
      "deploy/macos/LASMIG.txt:LASMIG.txt:644"
    ) ;;
  windows-x86_64)
    ARKIV="blindfold-windows-x86_64.zip"
    FILER=(
      "$BIN/blindfold-daemon.exe:blindfold-daemon.exe:755"
      "$BIN/blindfold.exe:blindfold.exe:755"
      "deploy/windows/Installera Blindfold.cmd:Installera Blindfold.cmd:644"
      "deploy/windows/Avinstallera Blindfold.cmd:Avinstallera Blindfold.cmd:644"
      "deploy/windows/installera.ps1:installera.ps1:644"
      "deploy/windows/avinstallera.ps1:avinstallera.ps1:644"
      "deploy/windows/gemensamt.ps1:gemensamt.ps1:644"
      "deploy/windows/LASMIG.txt:LASMIG.txt:644"
    ) ;;
  *) fel "okänd plattform $PLATTFORM" ;;
esac
FILER+=(
  "config/lager3-standard.json:lager3-standard.json:644"
  "LICENSE:LICENSE:644"
  "$TP:TREDJEPART.txt:644"
)

# Kontroller av innehållet innan något packas.
for f in "${FILER[@]}"; do
  k="${f%%:*}"
  [[ -f "$k" ]] || fel "$k saknas"
done
if [[ "$PLATTFORM" == windows-x86_64 ]]; then
  # PowerShell 5.1 läser skript utan BOM som ANSI, och då blir åäö fel.
  for p in installera avinstallera gemensamt; do
    [[ "$(head -c3 "deploy/windows/$p.ps1" | od -An -tx1 | tr -d ' \n')" == efbbbf ]] || fel "deploy/windows/$p.ps1 saknar BOM"
  done
  # cmd.exe kräver CRLF.
  for c in "Installera Blindfold.cmd" "Avinstallera Blindfold.cmd"; do
    ! grep -q $'[^\r]$' "deploy/windows/$c" || fel "deploy/windows/$c har rader utan CRLF"
  done
fi
grep -q 'GNU AFFERO GENERAL PUBLIC LICENSE' LICENSE || fel "LICENSE är inte AGPL-3.0"

EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 315532800)}"
mkdir -p "$UT"
printf '%s\n' "${FILER[@]}" | python3 -I -c '
import io, os, sys, tarfile, zipfile, gzip, time
ut, epoch = sys.argv[1], int(sys.argv[2])
rader = [r.rstrip("\n") for r in sys.stdin if r.strip()]
filer = []
for r in rader:
    kalla, rest = r.split(":", 1)
    namn, lage = rest.rsplit(":", 1)
    filer.append((kalla, "blindfold/" + namn, int(lage, 8)))
filer.sort(key=lambda f: f[1])
if ut.endswith(".zip"):
    # Zip-tider har ingen tidszon och börjar 1980.
    t = time.gmtime(max(epoch, 315532800))[:6]
    with zipfile.ZipFile(ut, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        d = zipfile.ZipInfo("blindfold/", t)
        d.external_attr = (0o40755 << 16) | 0x10
        z.writestr(d, b"")
        for kalla, namn, lage in filer:
            i = zipfile.ZipInfo(namn, t)
            i.external_attr = (0o100000 | lage) << 16
            i.compress_type = zipfile.ZIP_DEFLATED
            with open(kalla, "rb") as f:
                z.writestr(i, f.read())
else:
    with open(ut, "wb") as rå, gzip.GzipFile(filename="", mode="wb", fileobj=rå, mtime=epoch, compresslevel=9) as gz, \
         tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        def norm(i):
            i.uid = i.gid = 0; i.uname = i.gname = ""; i.mtime = epoch; return i
        d = tarfile.TarInfo("blindfold"); d.type = tarfile.DIRTYPE; d.mode = 0o755
        tar.addfile(norm(d))
        for kalla, namn, lage in filer:
            i = tar.gettarinfo(kalla, arcname=namn)
            i.mode = lage
            with open(kalla, "rb") as f:
                tar.addfile(norm(i), f)
' "$UT/$ARKIV" "$EPOCH"
echo "paketera: $UT/$ARKIV"
python3 -I -c '
import sys, tarfile, zipfile
p = sys.argv[1]
namn = zipfile.ZipFile(p).namelist() if p.endswith(".zip") else tarfile.open(p).getnames()
print("\n".join("  " + n for n in namn))
' "$UT/$ARKIV"
