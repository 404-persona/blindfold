<#
Tar bort Blindfold som datorns DNS på Windows.

  Inställningar, Appar, Installerade appar, Blindfold, Avinstallera, eller
  dubbelklicka på Avinstallera Blindfold.cmd i mappen från zip-filen, eller i
  en PowerShell som administratör:
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1" [-Rensa]

  1. Lägger tillbaka datorns DNS först, så att den kommer tillbaka direkt:
     med Mullvad mullvad dns set default, annars varje nätgränssnitt precis
     som det var sparat i C:\ProgramData\Blindfold\dns-fore.json (IPv4 och
     IPv6, inställt för hand eller automatiskt). Ett sparat nätkort som är
     avstängt eller borttaget men som Windows har kvar i registret får
     tillbaka sin inställning där; ett som inte finns alls hoppas över med
     ett meddelande. Ett gränssnitt som har tillkommit och
     pekar på 127.0.0.1 eller ::1 får automatisk DNS. Går något av det inte
     att lägga tillbaka får tjänsten köra vidare och skriptet stannar.
  2. Stoppar och tar bort tjänsten blindfold och händelseloggens källa
     blindfold, tar bort C:\Program Files\Blindfold och sist posten i
     Inställningar, Appar (nyckeln Blindfold under
     HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall).
  C:\ProgramData\Blindfold (tillstand med den lokala kopian och statistiken, och de sparade
  DNS-inställningarna, nu i dns-fore-aterstalld.json) ligger kvar. Med
  -Rensa tas även den bort.

  -Fonster
      som dubbelklicket och posten i Inställningar, Appar: ber Windows om
      administratörsrättigheter när de saknas, säger hur det gick och väntar
      på en tangent.
  -Torrkorning -Rot KATALOG
      för testet, som i installera.ps1.
#>
param(
  [switch]$Rensa,
  [switch]$Fonster,
  [switch]$Upphojd,
  [switch]$Torrkorning,
  [string]$Rot,
  [switch]$Hjalp
)

. (Join-Path $PSScriptRoot 'gemensamt.ps1')
# Begränsat språkläge: gemensamt.ps1 har sagt varför och läst in inget mer.
if ($SPRAKSTOPP -ne 0) { exit $SPRAKSTOPP }

if ($Hjalp) {
  $t = Get-Content -LiteralPath $PSCommandPath -Encoding UTF8
  $s = [array]::IndexOf($t, '<#'); $e = [array]::IndexOf($t, '#>')
  $t[($s + 1)..($e - 1)] | ForEach-Object { Skriv $_ }
  exit 0
}

if ($Fonster) { Kor-I-Fonster $PSCommandPath $PSBoundParameters $false }

Forbered-Lage

$FORE = Fore-Fil
$ATERSTALLD = Join-Path $script:DATA 'dns-fore-aterstalld.json'

try {
  $sparad = Las-Fore
  Skriv 'Datorns DNS läggs tillbaka'
  $ok = $false
  if ($sparad -and $sparad.metod -eq 'mullvad') {
    $ok = Aterstall-Mullvad
    if ($ok -and (Mullvad-Lage ([string]$sparad.mullvad_fore)) -ne 'standard') {
      Skriv 'Mullvad hade en egen inställning före installationen. Den sätts tillbaka för hand (utdata från mullvad dns get):'
      Skriv ([string]$sparad.mullvad_fore)
    }
  } elseif ($sparad) {
    $ok = Aterstall-Granssnitt $sparad
  } elseif (Har-Mullvad) {
    Skriv "obs: $FORE finns inte. Mullvad får sin egen DNS: mullvad dns set default"
    $ok = Aterstall-Mullvad
  } else {
    Skriv "obs: $FORE finns inte. Nätgränssnitt som pekar på 127.0.0.1 eller ::1 får automatisk DNS."
    $ok = Aterstall-Granssnitt ([pscustomobject]@{ granssnitt = @() })
  }
  if (-not $ok) {
    Skriv-Fel 'fel: datorns DNS kunde inte läggas tillbaka helt. Tjänsten får köra vidare, så att datorn har DNS.'
    Skriv-Fel "Rätta det som står ovan (DNS-inställningarna före installationen finns i $FORE) och kör sedan det här skriptet igen."
    exit 1
  }

  Skriv 'Tjänsten stoppas (högst cirka 15 s) och tas bort'
  $processer = @()
  if (Sys 'Get-Service' @{ Name = $TJANST; ErrorAction = 'SilentlyContinue' }) {
    # Disabled först, så att tjänsthanteraren inte startar tjänsten igen när
    # dess processer avslutas.
    try { Sys 'Set-Service' @{ Name = $TJANST; StartupType = 'Disabled' } | Out-Null }
    catch { Skriv-Fel "obs: tjänstens starttyp kunde inte ändras: $($_.Exception.Message)" }
    try { Sys 'Stop-Service' @{ Name = $TJANST; Force = $true; WarningAction = 'SilentlyContinue' } | Out-Null }
    catch { Skriv-Fel "obs: tjänsten kunde inte stoppas: $($_.Exception.Message)" }
    # Medan tjänsten finns kan kontots namn översättas till dess SID.
    $processer = Stoppa-Tjanstprocesser
    if ($processer.Count -gt 0) {
      Skriv-Fel ("obs: processer som kör som NT SERVICE\$TJANST, eller vars konto inte går att läsa, finns kvar: " + (Process-Text $processer))
    }
    Sys-Prog 'sc.exe' @('delete', $TJANST) 'sc.exe delete' | Out-Null
    $slut = (Get-Date).AddSeconds((Vanta 15))
    while ((Sys 'Get-Service' @{ Name = $TJANST; ErrorAction = 'SilentlyContinue' }) -and (Get-Date) -lt $slut) { Start-Sleep -Milliseconds 500 }
    if (Sys 'Get-Service' @{ Name = $TJANST; ErrorAction = 'SilentlyContinue' }) {
      Skriv 'obs: tjänsten är markerad för borttagning och försvinner helt när Tjänster-fönstret stängs eller datorn startas om.'
    }
  } else {
    Skriv 'obs: tjänsten blindfold fanns inte'
  }
  if (Sys 'Test-EventLogSource' @{ Source = $TJANST }) {
    Sys 'Remove-EventLog' @{ Source = $TJANST } | Out-Null
  }
  # En katalog som är aktuell katalog går inte att ta bort.
  if ((Get-Location).ProviderPath.StartsWith($script:PROGRAM, [StringComparison]::OrdinalIgnoreCase)) {
    Set-Location -LiteralPath ([IO.Path]::GetTempPath())
  }
  Ta-Bort-Sakert $script:PROGRAM
  # Posten i Inställningar, Appar tas bort sist, när programmen är borta. Går
  # något ovan fel finns den kvar, så att avinstallationen kan köras igen
  # därifrån.
  Sys 'Avregistrera-App' | Out-Null

  # Filerna i tillstand ägs av tjänstens SID och kan ha vilken lista som
  # helst, till exempel en som låter Användare göra om en katalog till en
  # junction. Ingen process med tjänstens SID får finnas kvar, och
  # statuskatalogen själv ska vara betrodd. Sedan tas tillstand bort genom
  # handtag, utan att någon sökväg under den används och utan att en länk
  # följs. Går något inte att ta bort byter resten av tillstand namn i ett
  # anrop och inget mer tas bort.
  if ($Rensa) {
    $processer = Stoppa-Tjanstprocesser
    if ($processer.Count -gt 0) {
      Skriv-Fel ("fel: processer som kör som NT SERVICE\$TJANST, eller vars konto inte går att läsa, finns kvar: " + (Process-Text $processer) +
        ", så $($script:DATA) tas inte bort. Avsluta dem (eller starta om datorn) och kör skriptet med -Rensa igen.")
      exit 1
    }
  }
  $kvar = Sys 'Get-Service' @{ Name = $TJANST; ErrorAction = 'SilentlyContinue' }
  if ($Rensa -and $kvar -and [string]$kvar.Status -ne 'Stopped') {
    Skriv-Fel "fel: tjänsten kör fortfarande, så $($script:DATA) tas inte bort. Kör skriptet med -Rensa igen när tjänsten har stoppats."
    exit 1
  }
  if ($Rensa -and $null -ne (Attribut $script:DATA) -and -not (Data-Betrodd)) {
    Skriv-Fel "fel: $($script:DATA) är en länk, ägs inte av SYSTEM eller Administratörer eller låter andra skriva i den, så den tas inte bort. Kontrollera den och ta bort den för hand."
    exit 1
  }
  if ($Rensa) {
    try { Sys 'Ta-Bort-Genom-Handtag' @{ Sokvag = $script:TILLSTAND } }
    catch {
      $orsak = $_.Exception.Message
      $undan = $null
      try { if ($null -ne (Attribut $script:TILLSTAND)) { $undan = Byt-Namn-Undan $script:TILLSTAND } } catch { }
      if ($undan) { $var = "Det som är kvar av den har bytt namn till $undan." } else { $var = "Det som är kvar ligger kvar i $($script:TILLSTAND)." }
      Skriv-Fel "fel: allt i $($script:TILLSTAND) gick inte att ta bort ($orsak). $var Inget mer tas bort. En administratör bör kontrollera det och ta bort det för hand."
      exit 1
    }
    try { Sys 'Ta-Bort-Genom-Handtag' @{ Sokvag = $script:DATA } }
    catch {
      Skriv-Fel "fel: $($script:DATA) gick inte att ta bort helt ($($_.Exception.Message)). Det som är kvar ligger kvar."
      exit 1
    }
    Skriv "Klart. $($script:DATA) är också borttagen."
  } else {
    if (Test-Path -LiteralPath $FORE -PathType Leaf) { Flytta-Over $FORE $ATERSTALLD }
    Skriv "Klart. $($script:DATA) ligger kvar med den lokala kopian, statistiken och de sparade DNS-inställningarna ($ATERSTALLD). Ta bort den med -Rensa."
  }
} catch {
  Skriv-Fel "fel: $($_.Exception.Message)"
  exit 1
}
exit 0
