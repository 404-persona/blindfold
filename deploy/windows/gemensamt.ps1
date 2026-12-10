# Gemensamt för installera.ps1 och avinstallera.ps1. Läses in med punkt, körs inte.
#
# Förväntar sig $Torrkorning och $Rot (parametrarna) i skriptet som läser in filen.
#
# Allt som läser eller ändrar datorns tillstånd går genom Sys NAMN ARGUMENT.
# I torrkörningen måste varje sådant kommando vara en attrapp: en funktion som
# är definierad i en fil i katalogen $env:BLINDFOLD_ATTRAPPER. Annars vägrar
# skripten att göra något alls.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Skripten behöver hela PowerShell-språket (Add-Type för Windows egna anrop,
# .NET-klasser för åtkomstlistorna). Kör Windows dem i begränsat språkläge
# (ConstrainedLanguage, till exempel med Smart App Control eller en regel på
# en företagsdator) stannar de här, innan något är ändrat. Med -Fonster
# (dubbelklicket) väntar fönstret på Enter och slutkoden är 2, som i
# Kor-I-Fonster. exit här skulle bara avsluta den här filen och låta
# skriptet som läste in den fortsätta, så filen sätter $SPRAKSTOPP och
# slutar med return, och installera.ps1 och avinstallera.ps1 avslutar.
$SPRAKSTOPP = 0
if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Write-Host 'fel: Windows kör Blindfolds skript i begränsat läge (ConstrainedLanguage), till exempel för att Smart App Control eller en regel på en jobbdator begränsar vilka program som får köras. Då går Blindfold inte att installera eller avinstallera med de här skripten. Inget är ändrat.'
  if ((Test-Path -LiteralPath 'variable:Fonster') -and $Fonster) {
    if ($env:BLINDFOLD_INGEN_PAUS -ne '1') { $null = Read-Host 'Tryck på Enter för att stänga fönstret' }
    $SPRAKSTOPP = 2
  } else {
    $SPRAKSTOPP = 1
  }
  return
}

$TJANST = 'blindfold'
$PROVZON = 'blindfold-prov.invalid'

# Kommandon som ändrar eller läser datorns tillstånd. mullvad är valfritt och
# hittas bara i Mullvads installationskatalog (Hitta-Mullvad).
$SYSKOMMANDON = @(
  'sc.exe',
  'Get-NetAdapter', 'Get-NetIPInterface', 'Get-ItemProperty', 'Set-ItemProperty',
  'Get-DnsClientServerAddress', 'Set-DnsClientServerAddress', 'Clear-DnsClientCache',
  'Fraga-Dns', 'Resolve-DnsName', 'Get-NetUDPEndpoint', 'Get-NetTCPConnection', 'Invoke-WebRequest',
  'Get-Service', 'New-Service', 'Start-Service', 'Stop-Service', 'Set-Service',
  'Get-CimInstance', 'Invoke-CimMethod', 'Lista-Processer', 'Stop-Process', 'Ta-Bort-Genom-Handtag',
  'Test-EventLogSource', 'New-EventLog', 'Remove-EventLog',
  'Get-AuthenticodeSignature', 'Mullvad-Installationsplats',
  'Ar-Administrator', 'Starta-Upphojd', 'Las-Version', 'Registrera-App', 'Avregistrera-App'
)

# Posten i Inställningar, Appar (avinstallationsnyckeln i HKLM, som bara
# administratörer kan ändra).
$APPNYCKEL = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold'
$UTGIVARE = '404-persona'

# Paketets filer. Bara de här får markeringen "hämtad från internet"
# borttagen (Avblockera-Paketet), aldrig något annat i mappen.
$PAKETFILER = @('Installera Blindfold.cmd', 'Avinstallera Blindfold.cmd', 'installera.ps1', 'avinstallera.ps1', 'gemensamt.ps1',
  'blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json', 'LICENSE', 'LASMIG.txt', 'TREDJEPART.txt')

# Utdata till en fil eller ett rör skrivs som UTF-8, så att åäö klarar sig.
# I ett konsolfönster ändras inget.
try {
  if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false }
} catch { }

function Skriv([string]$Text) { Write-Host $Text }
function Skriv-Fel([string]$Text) {
  try { [Console]::Error.WriteLine($Text) } catch { }
}
function Die([string]$Text) {
  Skriv-Fel "fel: $Text"
  exit 1
}

function Ar-Admin {
  $p = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
  return $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
}

# Kontrollerar flaggorna för torrkörningen innan något görs, och sätter
# katalogerna: $PROGRAM (binärerna) och $DATA (statuskatalogen).
#
# En 32-bitars PowerShell på 64-bitars Windows vägras först, också i
# torrkörningen. Där är ProgramFiles C:\Program Files (x86) och registret
# visas i 32-bitarsvyn: programmen skulle hamna i en annan katalog än den som
# alla kommandon i guiden pekar på, och Mullvad skulle inte hittas.
function Forbered-Lage {
  if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Die 'skriptet körs i Windows PowerShell (x86), som är 32-bitars, och Blindfold ska installeras och tas bort med 64-bitars PowerShell. Inget är ändrat. Stäng fönstret, skriv powershell i Start, högerklicka på Windows PowerShell (utan (x86) i namnet) och välj Kör som administratör. Kör sedan samma kommando igen.'
  }
  if (-not $Torrkorning) {
    if ($Rot) { Die '-Rot gäller bara med -Torrkorning' }
    if (-not (Ar-Admin)) { Die 'skriptet ska köras som administratör: högerklicka på PowerShell och välj Kör som administratör' }
    $pf = $env:ProgramFiles; if (-not $pf) { $pf = 'C:\Program Files' }
    $pd = $env:ProgramData; if (-not $pd) { $pd = 'C:\ProgramData' }
    $script:PROGRAM = Join-Path $pf 'Blindfold'
    $script:DATA = Join-Path $pd 'Blindfold'
    $script:TILLSTAND = Join-Path $script:DATA 'tillstand'
    return
  }
  if (-not $Rot) { Die '-Torrkorning kräver -Rot KATALOG' }
  # C:\KATALOG eller \\SERVER\DELNING\KATALOG. "C:" ensamt är den aktuella
  # katalogen på C:, inte roten, och vägras därför också.
  if ($Rot -notmatch '^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') { Die '-Rot ska vara en absolut sökväg' }
  $full = [IO.Path]::GetFullPath($Rot).TrimEnd('\')
  if ($full -eq ([IO.Path]::GetPathRoot($full)).TrimEnd('\')) { Die '-Rot får inte vara roten av en enhet' }
  if (-not (Test-Path -LiteralPath $full -PathType Container)) { Die '-Rot ska vara en befintlig katalog' }
  $script:Rot = $full
  $a = $env:BLINDFOLD_ATTRAPPER
  if (-not $a -or -not (Test-Path -LiteralPath $a -PathType Container)) {
    Die '-Torrkorning är till för testet: BLINDFOLD_ATTRAPPER ska vara katalogen med attrapperna'
  }
  $script:ATTRAPPER = (Get-Item -LiteralPath $a).FullName.TrimEnd('\')
  foreach ($k in $SYSKOMMANDON) { [void](Kommando $k) }
  $script:PROGRAM = Join-Path $full 'Program Files\Blindfold'
  $script:DATA = Join-Path $full 'ProgramData\Blindfold'
  $script:TILLSTAND = Join-Path $script:DATA 'tillstand'
}

# Attrappen NAMN, eller ingen om den inte finns. Den måste vara en funktion
# ur en fil i BLINDFOLD_ATTRAPPER.
function Attrapp([string]$Namn, [switch]$Valfri) {
  $f = Get-Command -Name $Namn -CommandType Function -ErrorAction SilentlyContinue | Select-Object -First 1
  $fil = $null
  if ($f -and $f.ScriptBlock.File) { $fil = [IO.Path]::GetFullPath($f.ScriptBlock.File) }
  if ($fil -and $fil.StartsWith($script:ATTRAPPER + '\', [StringComparison]::OrdinalIgnoreCase)) { return $f }
  if ($Valfri -and -not $f) { return $null }
  Die "torrkörning: $Namn är inte attrappen i BLINDFOLD_ATTRAPPER"
}

# Det riktiga kommandot NAMN.
function Riktigt([string]$Namn) {
  switch ($Namn) {
    'sc.exe' { return (Join-Path $env:SystemRoot 'System32\sc.exe') }
    'Test-EventLogSource' { return { param([string]$Source) [Diagnostics.EventLog]::SourceExists($Source) } }
    'Fraga-Dns' { return { param([string]$Adress, [string]$Namn, [int]$Typ) Dns-Fraga $Adress $Namn $Typ } }
    'Ta-Bort-Genom-Handtag' { return { param([string]$Sokvag) Ta-Bort-Via-Handtag $Sokvag } }
    'Ar-Administrator' { return { Ar-Admin } }
    'Starta-Upphojd' {
      # Startar PROGRAM med ARGUMENT som administratör. Windows visar frågan
      # från Kontroll av användarkonto; ett Nej ger ett fel.
      return { param([string]$Fil, [string]$Argument) Start-Process -FilePath $Fil -ArgumentList $Argument -Verb RunAs | Out-Null }
    }
    'Las-Version' {
      # Första raden från blindfold.exe --version, eller $null.
      return {
        param([string]$Fil)
        $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { $u = @(& $Fil --version 2>$null) } catch { $u = @() } finally { $ErrorActionPreference = $eap }
        if ($LASTEXITCODE -ne 0 -or $u.Count -eq 0) { return $null }
        return [string]$u[0]
      }
    }
    'Registrera-App' {
      # Skapar posten i Inställningar, Appar, eller skriver över dess värden.
      # Tal skrivs som DWORD, allt annat som text.
      return {
        param($Varden)
        if (-not (Test-Path -LiteralPath $APPNYCKEL)) { New-Item -Path $APPNYCKEL -Force | Out-Null }
        foreach ($n in @($Varden.Keys)) {
          $v = $Varden[$n]
          if ($v -is [int]) { New-ItemProperty -LiteralPath $APPNYCKEL -Name $n -Value $v -PropertyType DWord -Force | Out-Null }
          else { New-ItemProperty -LiteralPath $APPNYCKEL -Name $n -Value ([string]$v) -PropertyType String -Force | Out-Null }
        }
      }
    }
    'Avregistrera-App' {
      return { if (Test-Path -LiteralPath $APPNYCKEL) { Remove-Item -LiteralPath $APPNYCKEL -Recurse -Force } }
    }
    'Lista-Processer' {
      # Alla processer med användar-SID från WTSEnumerateProcessesEx (inget
      # namn översätts). Ett fel i uppräkningen stoppar skriptet.
      return {
        Lagg-Till-Win32
        foreach ($p in [BlindfoldWin32]::Processes()) {
          [pscustomobject]@{ Id = [int64]$p.Id; Namn = [string]$p.Name; Sid = $p.Sid; Foralder = [int64]$p.Parent }
        }
      }
    }
    'mullvad' { return (Mullvad-Sokvag) }
    'Mullvad-Installationsplats' {
      # InstallLocation i Mullvads avinstallationsnyckel (HKLM, som bara
      # administratörer kan ändra), i 64- och 32-bitarsvyn.
      return {
        $nycklar = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') |
          ForEach-Object { Get-ChildItem -LiteralPath $_ -ErrorAction SilentlyContinue }
        foreach ($k in @($nycklar | Where-Object { $_ })) {
          $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
          if (-not $v -or -not $v.PSObject.Properties['DisplayName'] -or -not $v.PSObject.Properties['InstallLocation']) { continue }
          if ([string]$v.DisplayName -like 'Mullvad VPN*' -and [string]$v.InstallLocation) { [string]$v.InstallLocation }
        }
      }
    }
    default {
      # En cmdlet eller en funktion ur en modul (DnsClient, NetTCPIP och
      # NetAdapter är funktioner), aldrig en funktion som någon har
      # definierat utanför en modul.
      $c = Get-Command -Name $Namn -CommandType Cmdlet, Function -ErrorAction SilentlyContinue |
        Where-Object { $_.ModuleName } | Select-Object -First 1
      if (-not $c) { Die "kommandot $Namn finns inte" }
      return $c
    }
  }
}

function Kommando([string]$Namn) {
  if ($Torrkorning) {
    # Samma kontroll av filen som annars; sedan körs attrappen i stället.
    if ($Namn -eq 'mullvad') { [void](Mullvad-Sokvag) }
    return (Attrapp $Namn)
  }
  return (Riktigt $Namn)
}

# Sys NAMN [ARGUMENT]: kör ett kommando som läser eller ändrar datorn.
# ARGUMENT är en hashtabell (namngivna parametrar) eller en lista (för
# program som sc.exe).
function Sys {
  param([Parameter(Mandatory = $true)][string]$Namn, [object]$A = $null)
  $c = Kommando $Namn
  if ($null -eq $A) { & $c }
  elseif ($A -is [hashtable]) { & $c @A }
  else { $l = @($A); & $c @l }
}

# Ett program (sc.exe, mullvad) som ska lyckas. Utdatan visas
# bara när det misslyckas.
function Sys-Prog([string]$Namn, [string[]]$A, [string]$Vad) {
  # sc.exe skriver i konsolens OEM-teckentabell.
  $enc = $null
  if (-not $Torrkorning -and $Namn -eq 'sc.exe') {
    try {
      $enc = [Console]::OutputEncoding
      [Console]::OutputEncoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    } catch { $enc = $null }
  }
  $eap = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $ut = Sys $Namn $A 2>&1 | ForEach-Object { "$_" } | Out-String
  } finally {
    $ErrorActionPreference = $eap
    if ($enc) { try { [Console]::OutputEncoding = $enc } catch { } }
  }
  if ($LASTEXITCODE -ne 0) {
    Skriv-Fel $ut.TrimEnd()
    throw "$Vad misslyckades (slutkod $LASTEXITCODE)"
  }
  return $ut
}

# True när Mullvad VPN är installerat. Kastar ett fel när det finns en
# mullvad.exe som inte går att lita på (se Hitta-Mullvad).
function Har-Mullvad { return [bool](Hitta-Mullvad) }

# Vanta SEKUNDER: en väntetid, kortare i torrkörningen om testet ber om det.
function Vanta([int]$Sek) {
  if ($Torrkorning -and $env:BLINDFOLD_TORR_VANTA) { return [int]$env:BLINDFOLD_TORR_VANTA }
  return $Sek
}

# --- Dubbelklicket: fönstret, administratören och markeringen från internet ---------
#
# Installera Blindfold.cmd och Avinstallera Blindfold.cmd kör skripten med
# -Fonster, liksom posten i Inställningar, Appar. Då gör Kor-I-Fonster så här:
#   1. Tar bort markeringen "hämtad från internet" (Mark of the Web, strömmen
#      Zone.Identifier) från paketets egna filer i skriptets mapp
#      (Avblockera-Paketet).
#   2. Utan administratörsrättigheter: startar Windows PowerShell som
#      administratör med samma skript och flaggor och -Upphojd. Windows frågar
#      då om Windows PowerShell får göra ändringar på enheten. Ett Nej ändrar
#      ingenting. Fönstret utan rättigheter stängs.
#   3. Med administratörsrättigheter: kör skriptet utan -Fonster i samma
#      fönster, säger hur det gick och väntar på en tangent innan fönstret
#      stängs.
# Slutkoden är 0 när allt gick bra (eller när fönstret som administratör har
# startats) och 2 när något gick fel. I båda fallen har fönstret redan visat
# resultatet; .cmd-filen väntar själv bara vid andra slutkoder, till exempel
# när PowerShell inte kunde läsa skriptet alls.

# Tar bort markeringen "hämtad från internet" från filen SÖKVÄG, bara om den
# är en vanlig fil (ingen länk, ingen katalog) och har markeringen. Ger $true
# när markeringen togs bort.
function Avblockera-Fil([string]$Sokvag) {
  $a = Attribut $Sokvag
  if ($null -eq $a -or (Ar-Lank $a) -or (Ar-Katalog $a)) { return $false }
  $s = Get-Item -LiteralPath $Sokvag -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
  if (-not $s) { return $false }
  Unblock-File -LiteralPath $Sokvag
  return $true
}

# Avblockera-Fil på paketets filer (PAKETFILER) i KATALOG, aldrig på något
# annat och aldrig rekursivt. Ger antalet filer som hade markeringen.
function Avblockera-Paketet([string]$Katalog) {
  $n = 0
  foreach ($f in $PAKETFILER) {
    try { if (Avblockera-Fil (Join-Path $Katalog $f)) { $n++ } } catch { Skriv-Fel "obs: markeringen kunde inte tas bort från $f ($($_.Exception.Message))" }
  }
  return $n
}

# Väntar på en tangent, bara när fönstret har ett tangentbord (inte när
# indata kommer från en fil eller ett rör, som i testerna) och inte med
# BLINDFOLD_INGEN_PAUS=1.
function Vanta-Pa-Tangent {
  if ($env:BLINDFOLD_INGEN_PAUS -eq '1') { return }
  try { if ([Console]::IsInputRedirected) { return } } catch { return }
  Skriv ''
  Skriv 'Tryck på valfri tangent för att stänga fönstret.'
  try { [void]$Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { }
}

# Ett argument på kommandoraden till powershell.exe -File: inom citattecken,
# med snedstreck sist fördubblade så att det avslutande citattecknet inte
# tappas. Citattecken i värdet vägras.
function Citera([string]$V) {
  if ($V.Contains('"')) { Die "ett värde får inte innehålla citattecken: $V" }
  $m = [regex]::Match($V, '\\+$')
  if ($m.Success) { $V = $V + $m.Value }
  return '"' + $V + '"'
}

# Kor-I-Fonster SKRIPT PARAMETRAR INSTALLERA: se överst i avsnittet.
# PARAMETRAR är skriptets bundna flaggor. INSTALLERA är $true för
# installera.ps1 och $false för avinstallera.ps1.
function Kor-I-Fonster([string]$Skript, $Parametrar, [bool]$Installera) {
  try { $Host.UI.RawUI.WindowTitle = 'Blindfold' } catch { }
  if ($Torrkorning) { Forbered-Lage }
  $p = @{}
  foreach ($k in @($Parametrar.Keys)) { if ($k -ne 'Fonster' -and $k -ne 'Upphojd') { $p[$k] = $Parametrar[$k] } }
  $upphojd = $Parametrar.ContainsKey('Upphojd') -and [bool]$Parametrar['Upphojd']

  $n = Avblockera-Paketet (Split-Path -Parent $Skript)
  if ($n -gt 0) { Skriv "Markeringen ""hämtad från internet"" är borttagen från $n av Blindfolds filer i mappen." }

  if (-not (Sys 'Ar-Administrator')) {
    if ($upphojd) {
      Skriv-Fel 'fel: Windows PowerShell startades som administratör men har inte administratörsrättigheter. Inget är ändrat.'
      Vanta-Pa-Tangent
      exit 2
    }
    # Sökvägar på kommandoraden görs fullständiga: fönstret som administratör
    # börjar i en annan mapp.
    foreach ($k in 'Witness', 'Binarer', 'Rot') {
      if ($p.ContainsKey($k) -and [string]$p[$k] -and [string]$p[$k] -notmatch '^[A-Za-z][A-Za-z0-9+.-]*://') {
        $p[$k] = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath([string]$p[$k])
      }
    }
    $a = '-NoProfile -ExecutionPolicy Bypass -File ' + (Citera $Skript) + ' -Fonster -Upphojd'
    foreach ($k in @($p.Keys | Sort-Object)) {
      $v = $p[$k]
      if ($v -is [Management.Automation.SwitchParameter] -or $v -is [bool]) { if ([bool]$v) { $a += " -$k" } }
      else { $a += " -$k " + (Citera ([string]$v)) }
    }
    if ($Installera) { $vad = 'installera Blindfold' } else { $vad = 'ta bort Blindfold' }
    Skriv "Windows frågar nu om Windows PowerShell får göra ändringar på enheten. Svara Ja för att $vad. Det fortsätter då i ett nytt fönster."
    $ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    try { Sys 'Starta-Upphojd' @{ Fil = $ps; Argument = $a } }
    catch {
      Skriv-Fel "Blindfold fick inte administratörsrättigheter ($($_.Exception.Message)). Inget är ändrat."
      Skriv-Fel 'Dubbelklicka på filen igen och svara Ja på frågan från Windows.'
      Vanta-Pa-Tangent
      exit 2
    }
    exit 0
  }

  $global:LASTEXITCODE = 1
  $kod = 1
  try { & $Skript @p; $kod = $global:LASTEXITCODE } catch { Skriv-Fel "fel: $($_.Exception.Message)"; $kod = 1 }
  Skriv ''
  if ($Installera -and $kod -eq 0) {
    Skriv 'Klart. Blindfold är installerat och är nu datorns DNS.'
    Skriv 'Blindfold finns i Inställningar, Appar, Installerade appar. Där avinstallerar du det också.'
  } elseif ($Installera) {
    Skriv 'Installationen blev inte klar. Meddelandena ovan säger varför.'
    Skriv 'Datorns DNS är som före installationen, utom när det står VARNING ovan.'
  } elseif ($kod -eq 0) {
    Skriv 'Klart. Blindfold är borttaget och datorns DNS är som före installationen.'
  } else {
    Skriv 'Avinstallationen blev inte klar. Meddelandena ovan säger varför.'
  }
  Vanta-Pa-Tangent
  if ($kod -eq 0) { exit 0 }
  exit 2
}

# --- Statuskatalogen och dess filer --------------------------------------------
#
# C:\ProgramData\Blindfold (DATA) skriver bara SYSTEM och Administratörer i.
# Tjänstens konto får skriva bara i underkatalogen tillstand (--state). En
# vanlig användare kan ha skapat DATA före installationen: en sådan katalog gås
# aldrig igenom och tas aldrig bort, den byter bara namn i ett enda anrop. Inga
# åtkomstlistor sätts rekursivt; nya filer ärver av katalogen.

$SID_SYSTEM = 'S-1-5-18'
$SID_ADMIN = 'S-1-5-32-544'
$SID_ANVANDARE = 'S-1-5-32-545'
$SID_TRUSTEDINSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

# SID för tjänstens virtuella konto NT SERVICE\NAMN: S-1-5-80 och SHA-1 av
# namnet med versaler i UTF-16LE som fem tal (samma som sc.exe showsid). Går
# att räkna ut innan tjänsten finns.
function Tjanst-Sid([string]$Namn) {
  $h = (New-Object Security.Cryptography.SHA1Managed).ComputeHash([Text.Encoding]::Unicode.GetBytes($Namn.ToUpperInvariant()))
  $d = @(0..4 | ForEach-Object { [BitConverter]::ToUInt32($h, $_ * 4) })
  return 'S-1-5-80-' + ($d -join '-')
}

$SID_TJANST = Tjanst-Sid $TJANST

# Attributen för SÖKVÄG utan att följa en länk, eller $null om inget finns där.
function Attribut([string]$Sokvag) {
  try { return [IO.File]::GetAttributes($Sokvag) } catch { return $null }
}
function Ar-Lank($A) { return ($null -ne $A -and [bool]($A -band [IO.FileAttributes]::ReparsePoint)) }
function Ar-Katalog($A) { return ($null -ne $A -and [bool]($A -band [IO.FileAttributes]::Directory)) }

# Anrop som PowerShell saknar: ett namnbyte som aldrig följer en länk
# (MoveFileEx flyttar själva posten), och för tillstand ett handtag som öppnar
# själva posten även när den är en länk (FILE_FLAG_OPEN_REPARSE_POINT och
# FILE_FLAG_BACKUP_SEMANTICS), dess attribut (GetFileInformationByHandle) och
# dess ägare och åtkomstlista läst (GetKernelObjectSecurity) och satt
# (SetKernelObjectSecurity) på handtaget, aldrig via sökvägen.
function Lagg-Till-Win32 {
  if ('BlindfoldWin32' -as [type]) { return }
  Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

public class BlindfoldProcess {
  public uint Id;
  public string Name;
  public string Sid;
  public long Parent;
}

public static class BlindfoldWin32 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool MoveFileExW(string from, string to, uint flags);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
  [StructLayout(LayoutKind.Sequential)]
  struct FileInfo { public uint Attributes, C1, C2, A1, A2, W1, W2, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfo info);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd, uint length, out uint needed);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool SetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int infoClass, byte[] buffer, uint size);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, ref uint info, uint size);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, ref byte info, uint size);

  [StructLayout(LayoutKind.Sequential)]
  struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)]
  struct ObjectAttributes { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
  [StructLayout(LayoutKind.Sequential)]
  struct IoStatusBlock { public IntPtr Status; public IntPtr Information; }
  [DllImport("ntdll.dll")]
  static extern int NtCreateFile(out IntPtr handle, uint access, ref ObjectAttributes oa, out IoStatusBlock iosb, IntPtr allocationSize,
    uint fileAttributes, uint shareAccess, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);
  [DllImport("ntdll.dll")]
  static extern uint RtlNtStatusToDosError(int status);

  [DllImport("kernel32.dll")]
  static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
  [StructLayout(LayoutKind.Sequential, Pack = 4)]
  struct TokenPrivileges { public uint Count; public long Luid; public uint Attributes; }
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state, uint length, IntPtr previous, IntPtr returnLength);

  [StructLayout(LayoutKind.Sequential)]
  struct WtsProcessInfoEx {
    public uint SessionId, ProcessId; public IntPtr ProcessName, UserSid;
    public uint NumberOfThreads, HandleCount, PagefileUsage, PeakPagefileUsage, WorkingSetSize, PeakWorkingSetSize;
    public long UserTime, KernelTime;
  }
  [DllImport("wtsapi32.dll", SetLastError = true)]
  static extern bool WTSEnumerateProcessesExW(IntPtr server, ref uint level, uint sessionId, out IntPtr info, out uint count);
  [DllImport("wtsapi32.dll", SetLastError = true)]
  static extern bool WTSFreeMemoryExW(int type, IntPtr memory, uint count);
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct ProcessEntry32 {
    public uint Size, Usage, ProcessId; public IntPtr DefaultHeapId; public uint ModuleId, Threads, ParentProcessId; public int PriClassBase; public uint Flags;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string ExeFile;
  }
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry32 entry);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry32 entry);

  static Win32Exception Fel() { return new Win32Exception(Marshal.GetLastWin32Error()); }

  public static void Move(string from, string to) {
    if (!MoveFileExW(from, to, 0)) throw Fel();
  }

  // --- tillstand: granskning och lista på ett handtag -----------------------
  // READ_CONTROL, WRITE_DAC, WRITE_OWNER och FILE_READ_ATTRIBUTES; delad
  // läsning, skrivning och borttagning; OPEN_EXISTING; OPEN_REPARSE_POINT
  // och BACKUP_SEMANTICS.
  public static SafeFileHandle OpenEntry(string path) {
    SafeFileHandle h = CreateFileW(path, 0x000E0080u, 7u, IntPtr.Zero, 3u, 0x00200000u | 0x02000000u, IntPtr.Zero);
    if (h.IsInvalid) throw Fel();
    return h;
  }
  public static uint Attributes(SafeFileHandle h) {
    FileInfo i;
    if (!GetFileInformationByHandle(h, out i)) throw Fel();
    return i.Attributes;
  }
  // OWNER (1) och DACL (4).
  public static byte[] Security(SafeFileHandle h) {
    uint needed;
    GetKernelObjectSecurity(h, 5u, null, 0, out needed);
    byte[] sd = new byte[needed];
    if (!GetKernelObjectSecurity(h, 5u, sd, needed, out needed)) throw Fel();
    return sd;
  }
  // OWNER och DACL ur en självrelativ beskrivning med SE_DACL_PROTECTED.
  // SetKernelObjectSecurity ändrar bara objektet självt; SetSecurityInfo och
  // SetNamedSecurityInfo sprider ärvda poster till filerna under (provat).
  public static void SetOwnerAndDacl(SafeFileHandle h, byte[] sd) {
    if (!SetKernelObjectSecurity(h, 5u, sd)) throw Fel();
  }

  // --- Borttagning genom handtag ----------------------------------------------
  // DELETE, SYNCHRONIZE, FILE_LIST_DIRECTORY och FILE_READ_ATTRIBUTES.
  const uint TaBortRatt = 0x00010000u | 0x00100000u | 0x1u | 0x80u;
  // FILE_OPEN_REPARSE_POINT, FILE_OPEN_FOR_BACKUP_INTENT och
  // FILE_SYNCHRONOUS_IO_NONALERT.
  const uint TaBortVal = 0x00200000u | 0x00004000u | 0x00000020u;

  public static bool EnablePrivilege(string name) {
    IntPtr token;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28u, out token)) return false;
    try {
      TokenPrivileges tp = new TokenPrivileges();
      tp.Count = 1; tp.Attributes = 2;
      if (!LookupPrivilegeValueW(null, name, out tp.Luid)) return false;
      if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
      return Marshal.GetLastWin32Error() == 0;
    } finally { CloseHandle(token); }
  }

  // Öppnar själva posten SÖKVÄG (följer aldrig en länk) för borttagning.
  public static SafeFileHandle OpenForDelete(string path) {
    SafeFileHandle h = CreateFileW(path, TaBortRatt, 7u, IntPtr.Zero, 3u, 0x00200000u | 0x02000000u, IntPtr.Zero);
    if (h.IsInvalid) throw Fel();
    return h;
  }

  // Öppnar posten NAMN i katalogen som handtaget ROOT pekar på, relativt till
  // handtaget och inte via en sökväg, utan att följa en länk.
  static SafeFileHandle OpenRelative(SafeFileHandle root, string name) {
    IntPtr buffer = Marshal.StringToHGlobalUni(name);
    UnicodeString us = new UnicodeString();
    us.Length = (ushort)(name.Length * 2); us.MaximumLength = (ushort)(us.Length + 2); us.Buffer = buffer;
    IntPtr pus = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
    bool added = false;
    try {
      Marshal.StructureToPtr(us, pus, false);
      root.DangerousAddRef(ref added);
      ObjectAttributes oa = new ObjectAttributes();
      oa.Length = Marshal.SizeOf(typeof(ObjectAttributes)); oa.RootDirectory = root.DangerousGetHandle(); oa.ObjectName = pus; oa.Attributes = 0x40u;
      IntPtr h; IoStatusBlock io;
      int status = NtCreateFile(out h, TaBortRatt, ref oa, out io, IntPtr.Zero, 0, 7u, 1u, TaBortVal, IntPtr.Zero, 0);
      if (status < 0) throw new Win32Exception((int)RtlNtStatusToDosError(status), name + ": " + new Win32Exception((int)RtlNtStatusToDosError(status)).Message);
      return new SafeFileHandle(h, true);
    } finally {
      if (added) root.DangerousRelease();
      Marshal.FreeHGlobal(pus); Marshal.FreeHGlobal(buffer);
    }
  }

  // Namnen i katalogen, uppräknade på dess handtag (FileIdBothDirectoryInfo).
  static List<string> Names(SafeFileHandle dir) {
    List<string> names = new List<string>();
    byte[] buffer = new byte[65536];
    int infoClass = 11;
    while (true) {
      if (!GetFileInformationByHandleEx(dir, infoClass, buffer, (uint)buffer.Length)) {
        int e = Marshal.GetLastWin32Error();
        if (e == 18) break;
        throw new Win32Exception(e);
      }
      infoClass = 10;
      int offset = 0;
      while (true) {
        int next = BitConverter.ToInt32(buffer, offset);
        int length = BitConverter.ToInt32(buffer, offset + 60);
        string n = Encoding.Unicode.GetString(buffer, offset + 104, length);
        if (n != "." && n != "..") names.Add(n);
        if (next == 0) break;
        offset += next;
      }
    }
    return names;
  }

  static void MarkDelete(SafeFileHandle h) {
    // FileDispositionInfoEx: DELETE, POSIX_SEMANTICS, IGNORE_READONLY_ATTRIBUTE.
    uint flags = 0x1u | 0x2u | 0x10u;
    if (SetFileInformationByHandle(h, 21, ref flags, 4)) return;
    byte delete = 1;
    if (!SetFileInformationByHandle(h, 4, ref delete, 1)) throw Fel();
  }

  // Tar bort posten som handtaget pekar på. En länk (omtolkningspunkt) eller
  // fil får borttagning på sitt eget handtag; en katalog gås igenom genom sitt
  // handtag, och varje post i den öppnas relativt till det, och tas sist bort
  // på sitt eget handtag. En länk följs aldrig. En hård länk tas bort som namn;
  // filen den delar innehåll med rörs inte.
  public static void DeleteTree(SafeFileHandle h) {
    uint a = Attributes(h);
    if ((a & 0x400u) == 0 && (a & 0x10u) != 0) {
      foreach (string n in Names(h)) {
        using (SafeFileHandle c = OpenRelative(h, n)) { DeleteTree(c); }
      }
    }
    MarkDelete(h);
  }
  public static void DeleteTreeAt(string path) {
    using (SafeFileHandle h = OpenForDelete(path)) { DeleteTree(h); }
  }

  // --- Processer ------------------------------------------------------------
  // Varje process med sitt användar-SID från WTSEnumerateProcessesEx (nivå 1),
  // som inte öppnar processens token, och föräldern från en ögonblicksbild av
  // processlistan. Sid är null när WTS inte gav något. Fel om någon av
  // uppräkningarna misslyckas.
  public static BlindfoldProcess[] Processes() {
    Dictionary<uint, uint> parents = new Dictionary<uint, uint>();
    IntPtr snap = CreateToolhelp32Snapshot(2u, 0);
    if (snap == new IntPtr(-1)) throw Fel();
    try {
      ProcessEntry32 e = new ProcessEntry32();
      e.Size = (uint)Marshal.SizeOf(typeof(ProcessEntry32));
      if (!Process32FirstW(snap, ref e)) throw Fel();
      do { parents[e.ProcessId] = e.ParentProcessId; } while (Process32NextW(snap, ref e));
    } finally { CloseHandle(snap); }

    uint level = 1;
    IntPtr info; uint count;
    if (!WTSEnumerateProcessesExW(IntPtr.Zero, ref level, 0xFFFFFFFEu, out info, out count)) throw Fel();
    List<BlindfoldProcess> list = new List<BlindfoldProcess>();
    try {
      int size = Marshal.SizeOf(typeof(WtsProcessInfoEx));
      for (int i = 0; i < count; i++) {
        WtsProcessInfoEx p = (WtsProcessInfoEx)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + (long)i * size), typeof(WtsProcessInfoEx));
        BlindfoldProcess b = new BlindfoldProcess();
        b.Id = p.ProcessId;
        b.Name = p.ProcessName == IntPtr.Zero ? "" : Marshal.PtrToStringUni(p.ProcessName);
        b.Sid = null;
        if (p.UserSid != IntPtr.Zero) {
          try { b.Sid = new SecurityIdentifier(p.UserSid).Value; } catch { b.Sid = null; }
        }
        uint parent;
        b.Parent = parents.TryGetValue(p.ProcessId, out parent) ? (long)parent : -1;
        list.Add(b);
      }
    } finally { WTSFreeMemoryExW(1, info, count); }
    return list.ToArray();
  }
}
'@
}

# Byter namn på SÖKVÄG (en katalog, en fil eller en länk) till
# SÖKVÄG.ogiltig-SLUMP i ett enda anrop, utan att gå in i den eller följa
# den. Ger det nya namnet.
function Byt-Namn-Undan([string]$Sokvag) {
  Lagg-Till-Win32
  $ny = $Sokvag + '.ogiltig-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
  [BlindfoldWin32]::Move($Sokvag, $ny)
  return $ny
}

# Tar bort SÖKVÄG. En länk tas bort själv utan att något i det den pekar på
# rörs; vanliga filer och kataloger tas bort nerifrån och upp. Används bara på
# C:\Program Files\Blindfold, där bara administratörer kan skriva. Aldrig på
# statuskatalogen: filerna i tillstand ägs av tjänstens SID och kan ha vilken
# lista som helst, så de tas bort genom handtag (Ta-Bort-Via-Handtag).
function Ta-Bort-Sakert([string]$Sokvag) {
  $a = Attribut $Sokvag
  if ($null -eq $a) { return }
  if (Ar-Lank $a) {
    if (Ar-Katalog $a) { [IO.Directory]::Delete($Sokvag, $false) } else { [IO.File]::Delete($Sokvag) }
    return
  }
  if (-not (Ar-Katalog $a)) {
    [IO.File]::SetAttributes($Sokvag, [IO.FileAttributes]::Normal)
    [IO.File]::Delete($Sokvag)
    return
  }
  foreach ($n in [IO.Directory]::GetFileSystemEntries($Sokvag)) { Ta-Bort-Sakert $n }
  [IO.File]::SetAttributes($Sokvag, [IO.FileAttributes]::Directory)
  [IO.Directory]::Delete($Sokvag, $false)
}

# Rättigheter som låter någon ändra en katalog eller fil: skriva och lägga
# till, attribut, ta bort (även filer under), ändra åtkomstlistan, ta över
# ägarskapet och de generiska skriv- och fullrättigheterna.
$SKRIVRATT = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

# True när SÖKVÄG ägs av SYSTEM eller Administratörer.
function Betrodd-Agare([string]$Sokvag) {
  try {
    $o = (Get-Acl -LiteralPath $Sokvag).GetOwner([Security.Principal.SecurityIdentifier]).Value
  } catch { return $false }
  return ($o -eq $SID_SYSTEM -or $o -eq $SID_ADMIN)
}

# True när åtkomstlistan ACL (ett säkerhetsobjekt) är skyddad (ärver inget
# uppifrån) och bara SYSTEM, Administratörer, TrustedInstaller och SKRIVARE
# har någon rätt att ändra.
function Betrodd-Sakerhet($Acl, [string[]]$Skrivare = @()) {
  if (-not $Acl.AreAccessRulesProtected) { return $false }
  $tillatna = @($SID_SYSTEM, $SID_ADMIN, $SID_TRUSTEDINSTALLER) + @($Skrivare)
  foreach ($r in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    if (([int64]$r.FileSystemRights -band $SKRIVRATT) -eq 0) { continue }
    if ($tillatna -notcontains $r.IdentityReference.Value) { return $false }
  }
  return $true
}
function Betrodd-Lista([string]$Sokvag, [string[]]$Skrivare = @()) {
  try { $acl = Get-Acl -LiteralPath $Sokvag } catch { return $false }
  return (Betrodd-Sakerhet $acl $Skrivare)
}

# True när SÖKVÄG finns, är en katalog (eller med -Fil en fil), inte en länk,
# ägs av SYSTEM eller Administratörer och har en betrodd åtkomstlista.
function Betrodd-Objekt([string]$Sokvag, [switch]$Fil, [string[]]$Skrivare = @()) {
  $a = Attribut $Sokvag
  if ($null -eq $a -or (Ar-Lank $a)) { return $false }
  if ($Fil -eq (Ar-Katalog $a)) { return $false }
  return ((Betrodd-Agare $Sokvag) -and (Betrodd-Lista $Sokvag $Skrivare))
}

function Data-Betrodd { return (Betrodd-Objekt $script:DATA) }

function Regel([string]$Sid, [string]$Ratt, [bool]$Arv) {
  $flaggor = 'None'; if ($Arv) { $flaggor = 'ContainerInherit, ObjectInherit' }
  return (New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $Sid),
    [Security.AccessControl.FileSystemRights]$Ratt, [Security.AccessControl.InheritanceFlags]$flaggor,
    [Security.AccessControl.PropagationFlags]'None', [Security.AccessControl.AccessControlType]'Allow'))
}

# Katalogens skydd: ägaren Administratörer, SYSTEM och Administratörer fullt,
# Användare läsa och köra, SKRIVARE ändra, allt ärvs av det som skapas under,
# inget ärvs uppifrån.
function Katalogskydd([string[]]$Skrivare = @()) {
  $ds = New-Object Security.AccessControl.DirectorySecurity
  $ds.SetAccessRuleProtection($true, $false)
  $ds.SetOwner((New-Object Security.Principal.SecurityIdentifier $SID_ADMIN))
  $ds.AddAccessRule((Regel $SID_SYSTEM 'FullControl' $true))
  $ds.AddAccessRule((Regel $SID_ADMIN 'FullControl' $true))
  foreach ($s in $Skrivare) { $ds.AddAccessRule((Regel $s 'Modify' $true)) }
  $ds.AddAccessRule((Regel $SID_ANVANDARE 'ReadAndExecute' $true))
  return $ds
}

# Skapar KATALOG med skyddet ovan i samma anrop.
function Skapa-Skyddad-Katalog([string]$Katalog, [string[]]$Skrivare = @()) {
  [void][IO.Directory]::CreateDirectory($Katalog, (Katalogskydd $Skrivare))
}

# True när SID i säkerhetsobjektet ACL har rätten att ändra katalogen och
# det som skapas under den.
function Har-Andrarratt($Acl, [string]$Sid) {
  $modify = [int64][Security.AccessControl.FileSystemRights]::Modify
  foreach ($r in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -eq $Sid -and
        (([int64]$r.FileSystemRights -band $modify) -eq $modify) -and
        [string]$r.InheritanceFlags -eq 'ContainerInherit, ObjectInherit' -and [string]$r.PropagationFlags -eq 'None') { return $true }
  }
  return $false
}

# Granskar tillstand genom ett handtag till själva posten, aldrig via
# sökvägen, så att en junction som någon har gjort av katalogen inte följs.
# Ger 'lank' (en omtolkningspunkt eller ingen katalog), 'agare' (en annan
# ägare än SYSTEM eller Administratörer), 'ok', eller 'fel-lista'. Med
# -Ratta sätts en fel lista om på handtaget (bara katalogen själv, inget
# under den), och då blir svaret 'rattad'.
function Granska-Tillstand([switch]$Ratta) {
  Lagg-Till-Win32
  $h = [BlindfoldWin32]::OpenEntry($script:TILLSTAND)
  try {
    $a = [IO.FileAttributes][BlindfoldWin32]::Attributes($h)
    if ((Ar-Lank $a) -or -not (Ar-Katalog $a)) { return 'lank' }
    $ds = New-Object Security.AccessControl.DirectorySecurity
    $ds.SetSecurityDescriptorBinaryForm([BlindfoldWin32]::Security($h))
    $o = $ds.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($o -ne $SID_SYSTEM -and $o -ne $SID_ADMIN) { return 'agare' }
    if ((Betrodd-Sakerhet $ds @($SID_TJANST)) -and (Har-Andrarratt $ds $SID_TJANST)) { return 'ok' }
    if (-not $Ratta) { return 'fel-lista' }
    [BlindfoldWin32]::SetOwnerAndDacl($h, (Katalogskydd @($SID_TJANST)).GetSecurityDescriptorBinaryForm())
    return 'rattad'
  } finally { $h.Dispose() }
}

# Tar bort SÖKVÄG och allt under den genom handtag: posten öppnas utan att en
# länk följs, varje post i en katalog öppnas relativt till katalogens handtag,
# och en länk tas bort själv. Med Säkerhetskopierings- och
# återställningsprivilegierna går det också när listan på en post stänger ute
# administratörer.
function Ta-Bort-Via-Handtag([string]$Sokvag) {
  if ($null -eq (Attribut $Sokvag)) { return }
  Lagg-Till-Win32
  [void][BlindfoldWin32]::EnablePrivilege('SeBackupPrivilege')
  [void][BlindfoldWin32]::EnablePrivilege('SeRestorePrivilege')
  [BlindfoldWin32]::DeleteTreeAt($Sokvag)
}

# --- Processer som kör som tjänstens konto -------------------------------------
#
# Att tjänsten är stoppad räcker inte: en barnprocess, eller en process som
# rapporterar stoppad men fortsätter, kan köra vidare som NT SERVICE\blindfold
# och ändra i tillstand. Innan installationen gör något i tillstand avslutas
# därför varje process med tjänstens SID, och under tiden har tjänsten
# starttypen Disabled (satt före stoppet), så att tjänsthanteraren inte startar
# den igen. Processerna räknas upp med WTSEnumerateProcessesEx, som ger varje
# process användar-SID utan att öppna dess token, och SID jämförs som SID.
# Tjänstens SID räknas ut ur namnet, så det fungerar också när tjänsten är
# borttagen. En process utan SID räknas som tjänstens (en sådan process kan ha
# gjort sitt token oläsbart), utom PID 0 och 4, kärnans egna. I provmaskinen
# var PID 0 den enda processen utan SID. Ett fel i uppräkningen stoppar
# skriptet.
#
# Det räcker inte för att göra filerna under tillstand säkra att gå igenom:
# de ägs av tjänstens SID och kan ha vilken lista som helst, till exempel en
# som låter Användare göra om en katalog till en junction. Därför arbetar
# inget administratörsskript med dem via sökvägar: -Rensa tar bort dem genom
# handtag (BlindfoldWin32.DeleteTreeAt).

$KARNPROCESSER = @(0, 4)

# Processerna som hindrar: tjänstens SID, eller inget SID (utom kärnans).
function Hindrande-Processer {
  try { $alla = @(Sys 'Lista-Processer') }
  catch { throw "processerna kunde inte räknas upp ($($_.Exception.Message)), så det går inte att se att ingen process kör som NT SERVICE\$TJANST" }
  if ($alla.Count -eq 0) { throw "processlistan var tom, så det går inte att se att ingen process kör som NT SERVICE\$TJANST" }
  return ,@($alla | Where-Object { $KARNPROCESSER -notcontains [int64]$_.Id -and ([string]::IsNullOrEmpty([string]$_.Sid) -or [string]$_.Sid -eq $SID_TJANST) })
}

function Process-Text($P) {
  $l = @()
  foreach ($x in $P) { if ([string]::IsNullOrEmpty([string]$x.Sid)) { $l += "$($x.Namn) ($($x.Id), konto okänt)" } else { $l += "$($x.Namn) ($($x.Id))" } }
  return ($l -join ', ')
}

# Avslutar varje process med tjänstens SID och väntar högst 10 s. Ger
# processerna som hindrar efteråt (tom lista: inga). En process utan SID
# avslutas inte (det går inte att veta vems den är), den hindrar bara.
function Stoppa-Tjanstprocesser {
  $kvar = Hindrande-Processer
  if ($kvar.Count -eq 0) { return ,@() }
  foreach ($p in @($kvar | Where-Object { [string]$_.Sid -eq $SID_TJANST })) {
    Skriv "obs: processen $($p.Namn) ($($p.Id)) kör som NT SERVICE\$TJANST och avslutas"
    try { Sys 'Stop-Process' @{ Id = [int]$p.Id; Force = $true; ErrorAction = 'Stop' } | Out-Null } catch { }
  }
  $slut = (Get-Date).AddSeconds((Vanta 10))
  while ($true) {
    $kvar = Hindrande-Processer
    if ($kvar.Count -eq 0 -or (Get-Date) -ge $slut) { break }
    Start-Sleep -Milliseconds 500
  }
  return ,$kvar
}

# Som ovan, men stannar skriptet om någon process hindrar. Inget i tillstand
# har då ändrats.
function Krav-Inga-Tjanstprocesser {
  $kvar = Stoppa-Tjanstprocesser
  if ($kvar.Count -gt 0) {
    Die ("processer som kör som NT SERVICE\$TJANST, eller vars konto inte går att läsa, finns kvar efter stoppet: " + (Process-Text $kvar) +
      ". $($script:TILLSTAND) ändras inte. Avsluta dem (eller starta om datorn) och kör skriptet igen.")
  }
}

# Skriver TEXT till SÖKVÄG via en ny fil med slumpat namn i samma katalog och
# en flytt. Med -Skyddad skapas filen direkt med ägaren Administratörer och
# bara SYSTEM och Administratörer (fullt) och Användare (läsa), utan arv.
function Skriv-Fil([string]$Sokvag, [string]$Text, [switch]$Skyddad) {
  $dir = Split-Path -Parent $Sokvag
  $tmp = Join-Path $dir ('.blindfold-' + [guid]::NewGuid().ToString('N') + '.tmp')
  if ($Skyddad) {
    $fsec = New-Object Security.AccessControl.FileSecurity
    $fsec.SetAccessRuleProtection($true, $false)
    $fsec.SetOwner((New-Object Security.Principal.SecurityIdentifier $SID_ADMIN))
    $fsec.AddAccessRule((Regel $SID_SYSTEM 'FullControl' $false))
    $fsec.AddAccessRule((Regel $SID_ADMIN 'FullControl' $false))
    $fsec.AddAccessRule((Regel $SID_ANVANDARE 'Read' $false))
    $fs = New-Object IO.FileStream($tmp, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write,
      [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $fsec)
  } else {
    $fs = New-Object IO.FileStream($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
  }
  try {
    $b = (New-Object Text.UTF8Encoding $false).GetBytes($Text)
    $fs.Write($b, 0, $b.Length)
  } finally { $fs.Close() }
  Flytta-Over $tmp $Sokvag
}

# Flyttar FRÅN till TILL i statuskatalogen (som bara administratörer skriver
# i). En fil eller länk på TILL tas bort först, en länk själv utan att följas.
function Flytta-Over([string]$Fran, [string]$Till) {
  $a = Attribut $Till
  if (Ar-Lank $a) { if (Ar-Katalog $a) { [IO.Directory]::Delete($Till, $false) } else { [IO.File]::Delete($Till) } }
  elseif (Ar-Katalog $a) { throw "$Till är en katalog" }
  elseif ($null -ne $a) { [IO.File]::Delete($Till) }
  [IO.File]::Move($Fran, $Till)
}

# --- En DNS-fråga direkt till en adress ---------------------------------------

# Dns-Fraga ADRESS NAMN TYP: en fråga över UDP till ADRESS port 53, utan
# Windows egen namnupplösning (som följer regler som NRPT även med -Server).
# Ger ett objekt med Rcode, Exakt (svaret upprepar frågan byte för byte,
# alltså även namnets stora och små bokstäver) och Adresser (A eller AAAA ur
# svaret), eller $null när inget svar kommer inom 2 s.
function Dns-Fraga([string]$Adress, [string]$Namn, [int]$Typ) {
  $ip = [Net.IPAddress]::Parse($Adress)
  $id = Get-Random -Minimum 0 -Maximum 65536
  $q = New-Object Collections.Generic.List[byte]
  foreach ($etikett in $Namn.TrimEnd('.').Split('.')) {
    $b = [Text.Encoding]::ASCII.GetBytes($etikett)
    $q.Add([byte]$b.Length); $q.AddRange($b)
  }
  $q.Add(0); $q.Add([byte]($Typ -shr 8)); $q.Add([byte]($Typ -band 255)); $q.Add(0); $q.Add(1)
  $fraga = $q.ToArray()
  $paket = New-Object Collections.Generic.List[byte]
  $paket.AddRange([byte[]]@([byte]($id -shr 8), [byte]($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
  $paket.AddRange($fraga)
  $u = New-Object Net.Sockets.UdpClient($ip.AddressFamily)
  try {
    $u.Client.ReceiveTimeout = 2000
    [void]$u.Send($paket.ToArray(), $paket.Count, (New-Object Net.IPEndPoint($ip, 53)))
    $fran = New-Object Net.IPEndPoint($ip, 0)
    $slut = (Get-Date).AddSeconds(2)
    while ($true) {
      try { $r = $u.Receive([ref]$fran) } catch { return $null }
      if ($r.Length -ge 12 -and (([int]$r[0] -shl 8) -bor $r[1]) -eq $id -and ($r[2] -band 0x80)) { break }
      if ((Get-Date) -ge $slut) { return $null }
    }
  } finally { $u.Close() }
  $rcode = $r[3] -band 15
  $qd = ([int]$r[4] -shl 8) -bor $r[5]
  $an = ([int]$r[6] -shl 8) -bor $r[7]
  $exakt = $qd -eq 1 -and $r.Length -ge 12 + $fraga.Length
  for ($i = 0; $exakt -and $i -lt $fraga.Length; $i++) { if ($r[12 + $i] -ne $fraga[$i]) { $exakt = $false } }
  $adresser = @()
  if ($exakt) {
    $pos = 12 + $fraga.Length
    for ($n = 0; $n -lt $an -and $pos -lt $r.Length; $n++) {
      # Namnet: etiketter eller en pekare (två byte).
      while ($pos -lt $r.Length) {
        $l = $r[$pos]
        if ($l -eq 0) { $pos++; break }
        if (($l -band 0xC0) -eq 0xC0) { $pos += 2; break }
        $pos += 1 + $l
      }
      if ($pos + 10 -gt $r.Length) { break }
      $t = ([int]$r[$pos] -shl 8) -bor $r[$pos + 1]
      $len = ([int]$r[$pos + 8] -shl 8) -bor $r[$pos + 9]
      $pos += 10
      if ($pos + $len -gt $r.Length) { break }
      if (($t -eq 1 -and $len -eq 4) -or ($t -eq 28 -and $len -eq 16)) {
        $b = New-Object byte[] $len
        [Array]::Copy($r, $pos, $b, 0, $len)
        $adresser += ([Net.IPAddress]$b).ToString()
      }
      $pos += $len
    }
  }
  return [pscustomobject]@{ Rcode = $rcode; Exakt = $exakt; Adresser = [string[]]@($adresser | Sort-Object -Unique) }
}

# --- DNS-inställningarna per nätgränssnitt ----------------------------------

function Delad([object]$Text) {
  if ($null -eq $Text) { return ,([string[]]@()) }
  $l = @(([string]$Text).Trim() -split '[,\s]+' | Where-Object { $_ -ne '' })
  return ,([string[]]$l)
}

function Registernyckel([string]$Guid, [int]$Familj) {
  $t = 'Tcpip'; if ($Familj -eq 6) { $t = 'Tcpip6' }
  return "HKLM:\SYSTEM\CurrentControlSet\Services\$t\Parameters\Interfaces\$Guid"
}

# Den inställda (statiska) listan för en familj ur registret. Tom lista:
# automatisk (DHCP eller routerns annonsering).
function Las-Statisk([string]$Guid, [int]$Familj) {
  $p = Sys 'Get-ItemProperty' @{ Path = (Registernyckel $Guid $Familj); ErrorAction = 'SilentlyContinue' }
  if (-not $p) { return ,([string[]]@()) }
  $v = $null
  if ($p.PSObject.Properties['NameServer']) { $v = $p.NameServer }
  return ,(Delad $v)
}

function Las-Effektiva([int]$Index, [string]$Familj) {
  $r = @(Sys 'Get-DnsClientServerAddress' @{ InterfaceIndex = $Index; AddressFamily = $Familj; ErrorAction = 'SilentlyContinue' })
  $l = @()
  foreach ($x in $r) { if ($x) { $l += @($x.ServerAddresses | Where-Object { $_ }) } }
  return ,([string[]]$l)
}

# Alla nätgränssnitt med sina DNS-inställningar. Uppe: Status är Up.
# Familjer: IPv4 och IPv6 som gränssnittet har just nu (inga för ett
# avstängt gränssnitt).
function Las-Granssnitt {
  $ut = @()
  $ip = @(Sys 'Get-NetIPInterface' @{ ErrorAction = 'SilentlyContinue' })
  foreach ($a in @(Sys 'Get-NetAdapter' @{ IncludeHidden = $true; ErrorAction = 'SilentlyContinue' })) {
    if (-not $a -or -not $a.InterfaceGuid) { continue }
    $g = [string]$a.InterfaceGuid
    $fam = @($ip | Where-Object { $_ -and [int]$_.ifIndex -eq [int]$a.ifIndex } | ForEach-Object { [string]$_.AddressFamily } | Sort-Object -Unique)
    $e4 = [string[]]@(); $e6 = [string[]]@()
    if ($fam -contains 'IPv4') { $e4 = Las-Effektiva $a.ifIndex 'IPv4' }
    if ($fam -contains 'IPv6') { $e6 = Las-Effektiva $a.ifIndex 'IPv6' }
    $s4 = Las-Statisk $g 4
    $s6 = Las-Statisk $g 6
    $ut += [pscustomobject]@{
      Guid = $g; Namn = [string]$a.Name; Beskrivning = [string]$a.InterfaceDescription
      Index = [int]$a.ifIndex; Status = [string]$a.Status; Uppe = ([string]$a.Status -eq 'Up')
      Familjer = [string[]]$fam
      Ipv4 = [pscustomobject]@{ statisk = ($s4.Count -gt 0); servrar = $s4 }
      Ipv6 = [pscustomobject]@{ statisk = ($s6.Count -gt 0); servrar = $s6 }
      Eff4 = $e4; Eff6 = $e6
    }
  }
  return ,$ut
}

function Ar-Loopback([string]$S) { return ($S -eq '127.0.0.1' -or $S -eq '::1') }

# True när någon inställd server är 127.0.0.1 eller ::1 (Blindfolds adresser).
function Har-Blindfold($G) {
  foreach ($s in @($G.Ipv4.servrar) + @($G.Ipv6.servrar)) { if (Ar-Loopback $s) { return $true } }
  return $false
}

# Gränssnittet som det sparas i dns-fore.json.
function Som-Post($G) {
  return [ordered]@{
    guid = $G.Guid; namn = $G.Namn; beskrivning = $G.Beskrivning
    ipv4 = [ordered]@{ statisk = [bool]$G.Ipv4.statisk; servrar = [string[]]@($G.Ipv4.servrar) }
    ipv6 = [ordered]@{ statisk = [bool]$G.Ipv6.statisk; servrar = [string[]]@($G.Ipv6.servrar) }
    effektiva_ipv4 = [string[]]@($G.Eff4); effektiva_ipv6 = [string[]]@($G.Eff6)
  }
}

# En inställning som jämförbar text: statisk eller automatisk och servrarna.
function Installning-Text($Fam) {
  if ($Fam.statisk) { return 'statisk ' + (@($Fam.servrar) -join ',') }
  return 'automatisk'
}

function Lika-Installning($Post, $G) {
  return ((Installning-Text $Post.ipv4) -eq (Installning-Text $G.Ipv4)) -and
         ((Installning-Text $Post.ipv6) -eq (Installning-Text $G.Ipv6))
}

# Skriver en familjs lista direkt i registret, för ett gränssnitt som inte har
# den familjen just nu (till exempel ett avstängt nätkort). Windows läser den
# när gränssnittet kommer upp, som efter Set-DnsClientServerAddress.
function Skriv-Register([string]$Guid, [int]$Familj, $Fam) {
  $v = ''
  if ($Fam.statisk) { $v = @($Fam.servrar) -join ',' }
  $nyckel = Registernyckel $Guid $Familj
  if (-not $Fam.statisk -and -not (Sys 'Get-ItemProperty' @{ Path = $nyckel; ErrorAction = 'SilentlyContinue' })) { return }
  Sys 'Set-ItemProperty' @{ Path = $nyckel; Name = 'NameServer'; Value = $v } | Out-Null
}

# Lägger tillbaka POST (ur dns-fore.json) på gränssnittet G.
function Aterstall-Ett($Post, $G) {
  $fam = @($G.Familjer)
  if ($fam.Count -gt 0) {
    Sys 'Set-DnsClientServerAddress' @{ InterfaceIndex = $G.Index; ResetServerAddresses = $true } | Out-Null
  }
  $lista = @()
  if ($fam -contains 'IPv4') { if ($Post.ipv4.statisk) { $lista += @($Post.ipv4.servrar) } }
  else { Skriv-Register $G.Guid 4 $Post.ipv4 }
  if ($fam -contains 'IPv6') { if ($Post.ipv6.statisk) { $lista += @($Post.ipv6.servrar) } }
  else { Skriv-Register $G.Guid 6 $Post.ipv6 }
  if ($lista.Count -gt 0) {
    Sys 'Set-DnsClientServerAddress' @{ InterfaceIndex = $G.Index; ServerAddresses = [string[]]$lista } | Out-Null
  }
}

function Automatisk-Post($G) {
  $p = Som-Post $G
  $p.ipv4 = [ordered]@{ statisk = $false; servrar = [string[]]@() }
  $p.ipv6 = [ordered]@{ statisk = $false; servrar = [string[]]@() }
  return $p
}

# Lägger tillbaka gränssnittens DNS enligt FÖRE (innehållet i dns-fore.json).
# Ett sparat gränssnitt som inte finns längre hoppas över. Ett som finns men
# inte är sparat, och som pekar på Blindfold, får automatisk DNS. Kontrollerar
# efteråt att allt blev som det sparade. True när allt lyckades.
function Aterstall-Granssnitt($Fore) {
  $ok = $true
  $nu = Las-Granssnitt
  $sparade = @{}
  foreach ($p in @($Fore.granssnitt)) {
    if (-not $p) { continue }
    $sparade[[string]$p.guid] = $true
    $g = $nu | Where-Object { $_.Guid -eq [string]$p.guid } | Select-Object -First 1
    if (-not $g) {
      $kvar = Sys 'Get-ItemProperty' @{ Path = (Registernyckel ([string]$p.guid) 4); ErrorAction = 'SilentlyContinue' }
      if (-not $kvar) {
        Skriv "obs: nätgränssnittet $($p.namn) $($p.guid) finns inte längre och hoppas över"
        continue
      }
      # Windows har kvar inställningarna för ett nätkort som har tagits
      # bort. De läggs tillbaka där, så att kortet har sin DNS om det kommer
      # tillbaka.
      Skriv "obs: nätgränssnittet $($p.namn) $($p.guid) finns inte just nu. Dess inställning läggs tillbaka i registret."
      try {
        Skriv-Register ([string]$p.guid) 4 $p.ipv4
        Skriv-Register ([string]$p.guid) 6 $p.ipv6
        $s4 = Las-Statisk ([string]$p.guid) 4; $s6 = Las-Statisk ([string]$p.guid) 6
        $x = [pscustomobject]@{ Ipv4 = [pscustomobject]@{ statisk = ($s4.Count -gt 0); servrar = $s4 }; Ipv6 = [pscustomobject]@{ statisk = ($s6.Count -gt 0); servrar = $s6 } }
        if (-not (Lika-Installning $p $x)) { Skriv-Fel "VARNING: inställningen för $($p.namn) blev inte som före installationen"; $ok = $false }
      } catch { Skriv-Fel "VARNING: inställningen för $($p.namn) kunde inte läggas tillbaka: $($_.Exception.Message)"; $ok = $false }
      continue
    }
    try { Aterstall-Ett $p $g }
    catch { Skriv-Fel "VARNING: DNS för $($g.Namn) kunde inte läggas tillbaka: $($_.Exception.Message)"; $ok = $false }
  }
  foreach ($g in $nu) {
    if ($sparade.ContainsKey($g.Guid) -or -not (Har-Blindfold $g)) { continue }
    Skriv "obs: nätgränssnittet $($g.Namn) var inte med vid installationen men pekar på 127.0.0.1 eller ::1. Det får automatisk DNS."
    try { Aterstall-Ett (Automatisk-Post $g) $g }
    catch { Skriv-Fel "VARNING: DNS för $($g.Namn) kunde inte återställas: $($_.Exception.Message)"; $ok = $false }
  }
  # Kontrollen: varje sparat gränssnitt som finns är som förut, och inget
  # gränssnitt pekar längre på Blindfold utom om det gjorde det före.
  $efter = Las-Granssnitt
  foreach ($g in $efter) {
    $p = @($Fore.granssnitt) | Where-Object { $_ -and [string]$_.guid -eq $g.Guid } | Select-Object -First 1
    if ($p) {
      if (-not (Lika-Installning $p $g)) {
        Skriv-Fel "VARNING: DNS för $($g.Namn) blev inte som före installationen (nu: IPv4 $(Installning-Text $g.Ipv4), IPv6 $(Installning-Text $g.Ipv6))"
        $ok = $false
      }
    } elseif (Har-Blindfold $g) {
      Skriv-Fel "VARNING: $($g.Namn) pekar fortfarande på 127.0.0.1 eller ::1"
      $ok = $false
    }
  }
  try { Sys 'Clear-DnsClientCache' | Out-Null } catch { }
  return $ok
}

# --- Mullvad ------------------------------------------------------------------

# Utdata från mullvad dns get som ett ord, som i scripts/installera.sh:
#   standard  Mullvads egen DNS utan blockeringsfilter
#   var       egen DNS som är exakt 127.0.0.1 och ::1 (en tidigare installation)
#   annat     egen DNS, ett blockeringsfilter eller något som inte går att läsa
function Mullvad-Lage([string]$Text) {
  $egen = ''; $servrar = @(); $iServrar = $false; $block = $false; $okand = $false
  foreach ($rad in ($Text -split "`r?`n")) {
    $r = $rad.Trim(); $l = $r.ToLowerInvariant()
    if ($l -eq 'custom dns: no') { $egen = 'nej'; $iServrar = $false }
    elseif ($l -eq 'custom dns: yes') { $egen = 'ja'; $iServrar = $false }
    elseif ($l -eq 'servers:') { $iServrar = $true }
    elseif ($l -match '^block.*:.*(true|yes|on)$') { $block = $true; $iServrar = $false }
    elseif ($l -match '^block.*:.*(false|no|off)$') { $iServrar = $false }
    elseif ($l -eq '') { }
    elseif ($iServrar) { $servrar += $r }
    else { $okand = $true }
  }
  $s = $servrar -join ' '
  if ($okand) { return 'annat' }
  if ($egen -eq 'nej' -and -not $block) { return 'standard' }
  if ($egen -eq 'ja' -and -not $block -and ($s -eq '127.0.0.1 ::1' -or $s -eq '::1 127.0.0.1')) { return 'var' }
  return 'annat'
}

# --- Programmet mullvad ----------------------------------------------------------
#
# mullvad körs som administratör och hämtas därför aldrig via PATH, där en
# vanlig användares egna kataloger ingår och där den kan ha lagt ett eget
# mullvad.exe. Filen är PROGRAMFILES\Mullvad VPN\resources\mullvad.exe, och
# finns den inte, resources\mullvad.exe under InstallLocation i Mullvads
# avinstallationsnyckel i HKLM. Den används bara om den slutar på .exe, är en
# vanlig fil och ingen länk, om den och varje katalog ovanför den ägs av
# SYSTEM, Administratörer eller TrustedInstaller, inte är länkar och bara
# låter dem skriva, och om dess Authenticode-signatur är giltig och
# undertecknad av Mullvad VPN AB. Enhetens rot räknas inte: där får vanliga
# användare skapa kataloger, men de kan inte byta namn på eller ta bort en
# katalog som Program Files. I torrkörningen ligger PROGRAMFILES under -Rot,
# och kedjan slutar vid -Rot.
#
# Finns ingen fil är Mullvad inte installerat. Finns en fil som inte klarar
# kontrollen kastas ett fel, och den körs aldrig.

$MULLVAD_FIL = $null

function Mullvad-Programfiler {
  if ($Torrkorning) { return (Join-Path (Join-Path $script:Rot 'Program Files') 'Mullvad VPN\resources\mullvad.exe') }
  $pf = $env:ProgramFiles; if (-not $pf) { $pf = 'C:\Program Files' }
  return (Join-Path $pf 'Mullvad VPN\resources\mullvad.exe')
}

# True när SÖKVÄG ägs av SYSTEM, Administratörer eller TrustedInstaller och
# bara de har någon rätt att ändra den. Poster som bara ärvs vidare (som
# CREATOR OWNER i Program Files) gäller inte posten själv och räknas inte.
function Betrodd-For-Korning([string]$Sokvag) {
  $betrodda = @($SID_SYSTEM, $SID_ADMIN, $SID_TRUSTEDINSTALLER)
  try {
    $acl = Get-Acl -LiteralPath $Sokvag
    $o = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  } catch { return $false }
  if ($betrodda -notcontains $o) { return $false }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    if ([bool]($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
    if (([int64]$r.FileSystemRights -band $SKRIVRATT) -eq 0) { continue }
    if ($betrodda -notcontains $r.IdentityReference.Value) { return $false }
  }
  return $true
}

# Varför FIL inte får köras, eller '' när den får det.
function Mullvad-Granska([string]$Fil) {
  if (-not $Fil.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase)) { return 'den slutar inte på .exe' }
  $a = Attribut $Fil
  if ($null -eq $a -or (Ar-Lank $a) -or (Ar-Katalog $a)) { return 'den är ingen vanlig fil (en länk eller en katalog)' }
  $stopp = ''
  if ($Torrkorning) { $stopp = $script:Rot.TrimEnd('\') }
  $p = $Fil
  while ($true) {
    if (Ar-Lank (Attribut $p)) { return "$p är en länk" }
    if (-not (Betrodd-For-Korning $p)) { return "$p ägs av någon annan än SYSTEM, Administratörer eller TrustedInstaller eller låter andra ändra den" }
    $upp = [IO.Path]::GetDirectoryName($p)
    if (-not $upp) { break }
    $upp = $upp.TrimEnd('\')
    if ($stopp -and $upp -ieq $stopp) { break }
    if ($upp -ieq ([IO.Path]::GetPathRoot($upp)).TrimEnd('\')) { break }
    $p = $upp
  }
  $s = Sys 'Get-AuthenticodeSignature' @{ LiteralPath = $Fil }
  if ($null -eq $s -or [string]$s.Status -ne 'Valid') {
    $st = 'ingen'; if ($null -ne $s) { $st = [string]$s.Status }
    return "dess Authenticode-signatur är inte giltig (status $st)"
  }
  $amne = ''
  if ($null -ne $s.SignerCertificate) { $amne = [string]$s.SignerCertificate.Subject }
  if ($amne -notmatch '(^|,\s*)(CN|O)=Mullvad VPN AB(,|$)') { return "den är inte undertecknad av Mullvad VPN AB (undertecknare: $amne)" }
  return ''
}

# Sökvägen till ett mullvad.exe som går att lita på, $null när Mullvad inte
# är installerat, eller ett fel när filen finns men inte klarar kontrollen.
function Hitta-Mullvad {
  if ($script:MULLVAD_FIL) { return $script:MULLVAD_FIL }
  $fil = Mullvad-Programfiler
  if ($null -eq (Attribut $fil)) {
    $fil = $null
    foreach ($plats in @(Sys 'Mullvad-Installationsplats')) {
      $plats = ([string]$plats).Trim().Trim('"')
      if ($plats -notmatch '^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') { continue }
      $f = [IO.Path]::GetFullPath((Join-Path $plats 'resources\mullvad.exe'))
      if ($null -ne (Attribut $f)) { $fil = $f; break }
    }
  }
  if (-not $fil) { return $null }
  $orsak = Mullvad-Granska $fil
  if ($orsak) {
    throw "$fil körs inte: $orsak. Det kan vara en fil som någon annan har lagt dit. Kontrollera Mullvad VPN (installera om det vid behov) och kör skriptet igen."
  }
  $script:MULLVAD_FIL = $fil
  return $fil
}

# Som Hitta-Mullvad, men ett fel också när Mullvad inte är installerat.
function Mullvad-Sokvag {
  $f = Hitta-Mullvad
  if (-not $f) { throw "Mullvad VPN är inte installerat: $(Mullvad-Programfiler) finns inte, och Mullvads avinstallationsnyckel anger ingen annan plats" }
  return $f
}

function Aterstall-Mullvad {
  try {
    Sys-Prog 'mullvad' @('dns', 'set', 'default') 'mullvad dns set default' | Out-Null
  } catch {
    Skriv-Fel "VARNING: $($_.Exception.Message)"
    return $false
  }
  try { Sys 'Clear-DnsClientCache' | Out-Null } catch { }
  return $true
}

# --- dns-fore.json ------------------------------------------------------------

function Fore-Fil { return (Join-Path $script:DATA 'dns-fore.json') }

# dns-fore.json, eller $null om den inte finns. Den måste vara en vanlig fil
# (ingen länk) som ägs av SYSTEM eller Administratörer, annars kan någon annan
# ha lagt dit den.
function Las-Fore {
  $f = Fore-Fil
  $a = Attribut $f
  if ($null -eq $a) { return $null }
  if (-not (Data-Betrodd)) { Die "$($script:DATA) är en länk, ägs inte av SYSTEM eller Administratörer eller låter andra skriva i den, så $f kan vara ändrad av någon annan. Kontrollera datorns DNS för hand." }
  if ((Ar-Lank $a) -or (Ar-Katalog $a)) { Die "$f är ingen vanlig fil (en länk eller en katalog). Ta bort den och kontrollera datorns DNS för hand." }
  if (-not (Betrodd-Objekt $f -Fil)) { Die "$f ägs inte av SYSTEM eller Administratörer eller låter andra ändra den, så den kan vara ändrad av någon annan. Ta bort den och kontrollera datorns DNS för hand." }
  try {
    $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
  } catch { Die "$f går inte att läsa: $($_.Exception.Message)" }
  if ($j.format -ne 1 -or ($j.metod -ne 'granssnitt' -and $j.metod -ne 'mullvad')) { Die "$f har ett okänt innehåll" }
  return $j
}
