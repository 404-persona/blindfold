<#
Provar installera.ps1 och avinstallera.ps1 i torrkörning.

  powershell -ExecutionPolicy Bypass -File deploy\windows\test\test-installera.ps1 [-V]

Allt skrivs under en katalog i %TEMP% (med mellanslag och åäö i namnet).
Varje kommando som rör datorn ersätts med en attrapp ur attrapper.ps1, som
läses in i en egen PowerShell-process per fall innan skriptet körs. Testet
kontrollerar kommandona i rätt ordning, filerna, de sparade
DNS-inställningarna, att DNS läggs tillbaka exakt när ett steg misslyckas
och vid avinstallationen, och att torrkörningen vägrar utan attrapperna.
Med -V skrivs utdata och kommandologgen ut för varje fall.
Slutkod 0 när alla kontroller går igenom.
#>
param([switch]$V)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } } catch { }

$HAR = Split-Path -Parent $PSScriptRoot
$INST = Join-Path $HAR 'installera.ps1'
$AVIN = Join-Path $HAR 'avinstallera.ps1'
$UTF8 = New-Object Text.UTF8Encoding $false

$W = Join-Path ([IO.Path]::GetTempPath()) ('bf-test å ' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $W | Out-Null
$W = (Get-Item -LiteralPath $W).FullName
$ATTR = Join-Path $W 'attr'
$ATTR2 = Join-Path $W 'attr2'
foreach ($d in $ATTR, $ATTR2) {
  New-Item -ItemType Directory -Path $d | Out-Null
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'attrapper.ps1') -Destination $d
}
$KALLA = Join-Path $W 'källa med mellanslag'
New-Item -ItemType Directory -Path $KALLA | Out-Null
# Filerna har markeringen "hämtad från internet", som ur en zip-fil som en
# webbläsare har hämtat. Installationen tar bort den från kopiorna.
$ZON = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://blindfold.404haven.se/blindfold-windows-x86_64.zip`r`n"
function Markera([string]$F) { Set-Content -LiteralPath $F -Stream 'Zone.Identifier' -Value $ZON -Encoding Ascii }
function Markerad([string]$F) { return [bool](Get-Item -LiteralPath $F -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue) }
foreach ($n in 'blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json') {
  [IO.File]::WriteAllText((Join-Path $KALLA $n), "attrapp $n`n", $UTF8)
  Markera (Join-Path $KALLA $n)
}
$VITTNE = Join-Path $W 'vittne å.json'
[IO.File]::WriteAllText($VITTNE, "[]`n", $UTF8)
$PK = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
# Den publika tjänstens värden, som gäller utan flaggor.
$STD_SERVER = 'https://blindfold.404haven.se'
$STD_PK = 'f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923'
$STD_VITTNE = 'https://blindfold.404haven.se/v1/witness.json'
$SERVER = 'http://192.0.2.1:18480'
$LOGG = Join-Path $W 'logg.txt'
$TILLSTAND = Join-Path $W 'tillstand.json'

$KOR = Join-Path $W 'kor.ps1'
[IO.File]::WriteAllText($KOR, @'
param([string]$Attr, [string]$Skript, [string]$ArgFil)
if ($Attr -ne 'ingen') { . (Join-Path $Attr 'attrapper.ps1') }
$h = @{}
foreach ($p in (Get-Content -LiteralPath $ArgFil -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties) { $h[$p.Name] = $p.Value }
# ATTRAPP_CLM=1: skriptet körs i begränsat språkläge, som under App Control.
if ($env:ATTRAPP_CLM -eq '1') { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage' }
& $Skript @h
exit $LASTEXITCODE
'@, (New-Object Text.UTF8Encoding $true))

$FEL = 0
function Ok([string]$T) { Write-Host "ok   $T" }
function Fel([string]$T) { Write-Host "FEL  $T"; $script:FEL++ }
function Kontroll([string]$T, [scriptblock]$Prov) {
  $r = $false
  try { $r = [bool](& $Prov) } catch { Write-Host "     ($($_.Exception.Message))" }
  if ($r) { Ok $T } else { Fel $T }
}

# --- Tillståndet --------------------------------------------------------------

function Adapter($Namn, $Index, $Guid, $Status, $Reg4, $Dhcp4, $Reg6, $Dhcp6, [bool]$V4 = $true, [bool]$V6 = $true) {
  return [ordered]@{ Name = $Namn; ifIndex = $Index; InterfaceGuid = $Guid; Status = $Status; InterfaceDescription = "attrapp $Namn"
    v4 = $V4; v6 = $V6; reg4 = $Reg4; dhcp4 = $Dhcp4; reg6 = $Reg6; dhcp6 = $Dhcp6 }
}
$G1 = '{11111111-1111-1111-1111-111111111111}'
$G2 = '{22222222-2222-2222-2222-222222222222}'
$G3 = '{33333333-3333-3333-3333-333333333333}'
$G4 = '{44444444-4444-4444-4444-444444444444}'
$G5 = '{55555555-5555-5555-5555-555555555555}'
function Standardnat {
  return @(
    (Adapter 'Ethernet' 8 $G1 'Up' '' '192.168.122.1' $null ''),
    (Adapter 'Wi-Fi' 12 $G2 'Up' '9.9.9.9,149.112.112.112' '192.168.1.1' '2620:fe::fe' ''),
    (Adapter 'Bluetooth' 15 $G3 'Disconnected' '1.1.1.1' '' $null ''),
    (Adapter 'Teredo Tunneling Pseudo-Interface' 10 $G4 'Not Present' $null $null $null $null $false $false)
  )
}

$ROT = ''
function Ny-Rot([string]$Namn, $Nat = $null, [string]$Mullvad = 'default') {
  if ($null -eq $Nat) { $Nat = Standardnat }
  $script:ROT = Join-Path $W "rot å $Namn"
  New-Item -ItemType Directory -Path $script:ROT | Out-Null
  $t = [ordered]@{ adaptrar = @($Nat); tjanst = $null; kalla = $false; mullvad = $Mullvad }
  [IO.File]::WriteAllText($TILLSTAND, (ConvertTo-Json -InputObject $t -Depth 8), $UTF8)
  [IO.File]::WriteAllText($LOGG, '', $UTF8)
}
function Tillstand { return (Get-Content -LiteralPath $TILLSTAND -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Andra-Tillstand([scriptblock]$Andring) {
  $t = Tillstand; & $Andring $t
  [IO.File]::WriteAllText($TILLSTAND, (ConvertTo-Json -InputObject $t -Depth 8), $UTF8)
}
function Normal($R) {
  if ($null -eq $R) { return 'automatisk' }
  $l = @(([string]$R).Trim() -split '[,\s]+' | Where-Object { $_ -ne '' })
  if ($l.Count -eq 0) { return 'automatisk' }
  return 'statisk ' + ($l -join ',')
}
# Gränssnittens DNS-inställningar som text, en rad per gränssnitt.
function Installningar {
  return ((@((Tillstand).adaptrar) | ForEach-Object { "$($_.Name): IPv4 $(Normal $_.reg4), IPv6 $(Normal $_.reg6)" }) -join "`n")
}
function Logg { return ,([string[]]@(Get-Content -LiteralPath $LOGG -Encoding UTF8 | Where-Object { $_ -ne '' })) }
function Logg-Ar([string[]]$Rader) {
  $l = Logg
  if (($l -join "`n") -eq ($Rader -join "`n")) { return $true }
  Write-Host '     väntat:'; $Rader | ForEach-Object { Write-Host "       $_" }
  Write-Host '     fick:'; $l | ForEach-Object { Write-Host "       $_" }
  return $false
}
function Inte-I-Loggen([string]$Text) { return -not ((Logg) -join "`n").Contains($Text) }
function Fore { return (Get-Content -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\dns-fore.json') -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Fore-Poster {
  return ((@((Fore).granssnitt) | ForEach-Object { "$($_.namn) $($_.guid): IPv4 $(Normal ($_.ipv4.servrar -join ',')) $($_.ipv4.statisk), IPv6 $(Normal ($_.ipv6.servrar -join ',')) $($_.ipv6.statisk)" }) -join "`n")
}

# --- Körningen -------------------------------------------------------------------

$NR = 0
$REKURSIVT = @()
$SLUT = 0; $UT = ''
# LASIN: katalogen vars attrapper.ps1 läses in före skriptet ('ingen': inga).
# ATTRAPPKAT: BLINDFOLD_ATTRAPPER.
# PS_EXE: PowerShell som skriptet körs i (32-bitars i ett eget fall).
$PS_EXE = 'powershell.exe'
function Kor([string]$Skript, [hashtable]$Arg, [hashtable]$Miljo = @{}, [string]$Lasin = $script:ATTR, [string]$Attrappkat = $script:ATTR) {
  $script:NR++
  $argfil = Join-Path $W "arg$($script:NR).json"
  [IO.File]::WriteAllText($argfil, (ConvertTo-Json -InputObject $Arg -Depth 4), $UTF8)
  $psi = New-Object Diagnostics.ProcessStartInfo $script:PS_EXE
  $q = { param($s) '"' + $s + '"' }
  $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + (& $q $KOR) + ' -Attr ' + (& $q $Lasin) + ' -Skript ' + (& $q $Skript) + ' -ArgFil ' + (& $q $argfil)
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = $UTF8; $psi.StandardErrorEncoding = $UTF8
  foreach ($k in @($psi.EnvironmentVariables.Keys)) { if ($k -like 'ATTRAPP_*' -or $k -like 'BLINDFOLD_*') { $psi.EnvironmentVariables.Remove($k) } }
  $m = @{ ATTRAPP_TILLSTAND = $TILLSTAND; ATTRAPP_LOGG = $LOGG; ATTRAPP_W = $W; BLINDFOLD_ATTRAPPER = $Attrappkat; BLINDFOLD_TORR_VANTA = '2'; BLINDFOLD_INGEN_PAUS = '1' }
  foreach ($k in $Miljo.Keys) { $m[$k] = $Miljo[$k] }
  foreach ($k in $m.Keys) { if ($null -ne $m[$k]) { $psi.EnvironmentVariables[$k] = [string]$m[$k] } }
  $p = [Diagnostics.Process]::Start($psi)
  $fe = $p.StandardError.ReadToEndAsync()
  $ut = $p.StandardOutput.ReadToEnd()
  $p.WaitForExit()
  $script:SLUT = $p.ExitCode
  foreach ($r in (Logg)) { if ($r -match '^icacls' -or $r -match '\s/T(\s|$)') { $script:REKURSIVT += $r } }
  $script:UT = $ut + $fe.Result
  if ($V) {
    Write-Host "--- $(Split-Path -Leaf $Skript), slutkod $($script:SLUT)"; Write-Host $script:UT
    Write-Host '--- logg'; foreach ($r in (Logg)) { Write-Host $r }
  }
}
function Installera([hashtable]$Extra = @{}, [hashtable]$Miljo = @{}) {
  $a = @{ Torrkorning = $true; Rot = $ROT; Server = $SERVER; PublicKey = $PK; Witness = $VITTNE; Provnamn = 'www.example.se'; Binarer = $KALLA }
  foreach ($k in $Extra.Keys) { if ($null -eq $Extra[$k]) { $a.Remove($k) } else { $a[$k] = $Extra[$k] } }
  Kor $INST $a $Miljo
}
function Avinstallera([hashtable]$Extra = @{}, [hashtable]$Miljo = @{}) {
  $a = @{ Torrkorning = $true; Rot = $ROT }
  foreach ($k in $Extra.Keys) { $a[$k] = $Extra[$k] }
  Kor $AVIN $a $Miljo
}
function Ut-Har([string]$Text) { return $script:UT.Contains($Text) }

$P = 'W\rot å ok\Program Files\Blindfold'
$D = 'W\rot å ok\ProgramData\Blindfold'
$VITTNE2_STD = 'https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json'
function Bin([string]$R = 'ok', [string]$Vittne = '', [string]$Vittne2 = $VITTNE2_STD) {
  $p = "W\rot å $R\Program Files\Blindfold"; $d = "W\rot å $R\ProgramData\Blindfold"
  if (-not $Vittne) { $Vittne = '"' + $d + '\witness.json"' }
  return '"' + $p + '\blindfold-daemon.exe" --service --listen 127.0.0.1:53 --listen [::1]:53 --state "' + $d + '\tillstand" --server ' + $SERVER +
         ' --pubkey ' + $PK + ' --witness ' + $Vittne + ' --vittne2 ' + $Vittne2 + ' --lager3 "' + $p + '\lager3-standard.json"'
}
# Posten i Inställningar, Appar: värdenas namn i ordning.
$REG = 'Registrera-App DisplayName,DisplayVersion,Publisher,Comments,URLInfoAbout,InstallLocation,InstallDate,UninstallString,EstimatedSize,NoModify,NoRepair'
$PS64 = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
function Tjanst-Rader([string]$R, [string]$Vittne = '') {
  return @(
    "New-Service -BinaryPathName $(Bin $R $Vittne) -Description Blindfold: lokal DNS-tjänst på 127.0.0.1 och ::1 -DisplayName Blindfold DNS -Name blindfold -StartupType Disabled",
    'sc.exe config blindfold obj= NT SERVICE\blindfold',
    'sc.exe failure blindfold reset= 86400 actions= restart/5000/restart/10000/restart/30000',
    'sc.exe failureflag blindfold 1', $REG) + @('New-EventLog -LogName Application -Source blindfold', 'Set-Service -Name blindfold -StartupType Automatic', 'Start-Service -Name blindfold')
}
# En ny körning när tjänsten finns: Disabled, stopp, ny kommandorad, Automatic och start.
function Omkorning-Rader([string]$R = 'ok') {
  return @('Set-Service -Name blindfold -StartupType Disabled', 'Stop-Service -Force -Name blindfold', "Invoke-CimMethod Change PathName=$(Bin $R)",
    'sc.exe config blindfold obj= NT SERVICE\blindfold', 'sc.exe failure blindfold reset= 86400 actions= restart/5000/restart/10000/restart/30000',
    'sc.exe failureflag blindfold 1', $REG, 'Set-Service -Name blindfold -StartupType Automatic', 'Start-Service -Name blindfold')
}
$VAXLA = @('Set-DnsClientServerAddress -InterfaceIndex 8 -ServerAddresses 127.0.0.1,::1',
           'Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses 127.0.0.1,::1', 'Clear-DnsClientCache')
$STOPP = @('Set-Service -Name blindfold -StartupType Disabled', 'Stop-Service -Force -Name blindfold')

# --- Skydd i torrkörningen -----------------------------------------------------------

Write-Host '== Skydd i torrkörningen'
Ny-Rot 'skydd'
$fore = Installningar
$a = @{ Torrkorning = $true; Server = 'http://192.0.2.1:9'; PublicKey = $PK; Witness = $VITTNE; Binarer = $KALLA }
Kor $INST $a; $s1 = $SLUT
$a.Rot = $ROT
Kor $INST $a -Miljo @{ BLINDFOLD_ATTRAPPER = $null }; $s2 = $SLUT
Kor $INST $a -Lasin $ATTR2; $s3 = $SLUT
Kor $INST $a -Lasin 'ingen'; $s4 = $SLUT
Kor $AVIN @{ Torrkorning = $true; Rot = ([IO.Path]::GetPathRoot($W)) }; $s5 = $SLUT
Kor $AVIN @{ Torrkorning = $true; Rot = ([IO.Path]::GetPathRoot($W)).TrimEnd('\') }; $s5b = $SLUT
Kor $AVIN @{ Torrkorning = $true; Rot = $ROT } -Lasin $ATTR2; $s6 = $SLUT
Kor $INST @{ Rot = $ROT; Server = 'http://192.0.2.1:9'; PublicKey = $PK; Witness = $VITTNE } -Lasin 'ingen'; $s7 = $SLUT
Kontroll 'torrkörning utan -Rot vägras' { $s1 -ne 0 }
Kontroll 'torrkörning utan BLINDFOLD_ATTRAPPER vägras' { $s2 -ne 0 }
Kontroll 'attrapper ur en annan katalog än BLINDFOLD_ATTRAPPER vägras' { $s3 -ne 0 }
Kontroll 'torrkörning med de riktiga kommandona vägras' { $s4 -ne 0 }
Kontroll 'avinstallera med -Rot på enhetens rot vägras' { $s5 -ne 0 }
Kontroll 'avinstallera med -Rot C: (aktuell katalog på C:) vägras' { $s5b -ne 0 }
Kontroll 'avinstallera med attrapper ur en annan katalog vägras' { $s6 -ne 0 }
Kontroll '-Rot utan -Torrkorning vägras' { $s7 -ne 0 }
Kontroll 'inget kommando kördes' { (Logg).Count -eq 0 }
Kontroll 'inget skrevs under roten' { @(Get-ChildItem -LiteralPath $ROT -Force).Count -eq 0 }
Kontroll 'DNS orörd' { (Installningar) -eq $fore }

Write-Host '== 32-bitars PowerShell på 64-bitars Windows'
$PS32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
Kontroll 'Windows är 64-bitars och testet kör i 64-bitars PowerShell' { [Environment]::Is64BitOperatingSystem -and [Environment]::Is64BitProcess }
Kontroll "32-bitars PowerShell finns: $PS32" { Test-Path -LiteralPath $PS32 -PathType Leaf }
if (Test-Path -LiteralPath $PS32 -PathType Leaf) {
  $X86 = 'skriptet körs i Windows PowerShell (x86)'
  $HUR = 'högerklicka på Windows PowerShell (utan (x86) i namnet) och välj Kör som administratör'
  Ny-Rot 'x86'
  $fore = Installningar
  $PS_EXE = $PS32
  Installera; $sI = $SLUT; $uI = $UT
  Avinstallera; $sA = $SLUT; $uA = $UT
  Avinstallera @{ Rensa = $true }; $sR = $SLUT
  $PS_EXE = 'powershell.exe'
  Kontroll 'installera.ps1 i 32-bitars PowerShell vägras' { $sI -ne 0 }
  Kontroll 'installera.ps1: meddelandet säger att det är (x86) och hur 64-bitars PowerShell startas' { $uI.Contains($X86) -and $uI.Contains($HUR) }
  Kontroll 'avinstallera.ps1 i 32-bitars PowerShell vägras' { $sA -ne 0 }
  Kontroll 'avinstallera.ps1: samma meddelande' { $uA.Contains($X86) -and $uA.Contains($HUR) }
  Kontroll 'avinstallera.ps1 -Rensa i 32-bitars PowerShell vägras' { $sR -ne 0 }
  Kontroll 'inget kommando kördes' { (Logg).Count -eq 0 }
  Kontroll 'inget skrevs under roten' { @(Get-ChildItem -LiteralPath $ROT -Force).Count -eq 0 }
  Kontroll 'DNS orörd' { (Installningar) -eq $fore }
  # Samma installation i 64-bitars PowerShell får inte meddelandet.
  Ny-Rot 'x64'
  Installera
  Kontroll 'installera.ps1 i 64-bitars PowerShell lyckas utan meddelandet om (x86)' { $SLUT -eq 0 -and -not (Ut-Har $X86) }
}

Write-Host '== Indata'
$fall = @(
  @{ PublicKey = 'abc' }, @{ Server = 'http://localhost:18480' }, @{ Server = 'ftp://192.0.2.1' },
  @{ Server = 'https://nas.lan' }, @{ Server = 'https://router' }, @{ Server = 'https://skrivare.local:8443' },
  @{ Server = 'https://blindfold.test' }, @{ Server = 'https://under_streck.example.se' },
  @{ Server = 'http://blindfold.example.se' }, @{ Server = 'HTTP://blindfold.example.se:18480' },
  @{ Witness = 'http://example.se/w.json' }, @{ Witness = 'https://vittne.lan/w.json' },
  @{ Witness = (Join-Path $W 'saknas.json') }, @{ Binarer = (Join-Path $W 'tom') },
  @{ Provnamn = 'a b' }, @{ Server = '' }, @{ PublicKey = '' }, @{ Witness = '' },
  @{ Vittne2 = 'http://example.org/w2.json' }, @{ Vittne2 = 'https://vittne.lan/w2.json' },
  @{ Vittne2 = 'https://example.org' }, @{ Vittne2 = 'ftp://example.org/w2.json' }, @{ Vittne2 = '' }
)
foreach ($f in $fall) {
  Ny-Rot ('indata' + $NR)
  Installera $f
  $k = ($f.Keys | ForEach-Object { "$_=$($f[$_])" }) -join ' '
  Kontroll "vägras: $k" { $SLUT -ne 0 }
  Kontroll "inget kördes: $k" { (Logg).Count -eq 0 }
}
Ny-Rot 'httpnamn'
Installera @{ Server = 'http://blindfold.example.se' }
Kontroll '-Server http:// med värdnamn: meddelandet kräver https://' { Ut-Har '-Server med värdnamn ska börja med https://' }

Write-Host '== Servern svarar inte'
Ny-Rot 'ingenserver'
$fore = Installningar
Installera -Miljo @{ ATTRAPP_HEADER = 'fel' }
Kontroll 'slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'inget kördes' { (Logg).Count -eq 0 }
Kontroll 'inget installerades' { -not (Test-Path -LiteralPath (Join-Path $ROT 'Program Files')) }
Kontroll 'utdata nämner servern' { Ut-Har '/v1/header' }

# --- Lyckad installation ----------------------------------------------------------------

Write-Host '== Lyckad installation (utan Mullvad)'
Ny-Rot 'ok'
$foreOk = Installningar
Installera
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'exakta kommandon i rätt ordning' { Logg-Ar ((Tjanst-Rader 'ok') + $VAXLA) }
Kontroll 'binärerna på plats' { @('blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json', 'gemensamt.ps1', 'avinstallera.ps1' | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ROT "Program Files\Blindfold\$_")) }).Count -eq 0 }
Kontroll 'avinstallera.ps1 som i repot' { (Get-FileHash -LiteralPath (Join-Path $ROT 'Program Files\Blindfold\avinstallera.ps1')).Hash -eq (Get-FileHash -LiteralPath $AVIN).Hash }
Kontroll 'vittnet kopierat' { (Get-Content -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\witness.json') -Raw) -eq (Get-Content -LiteralPath $VITTNE -Raw) }
Kontroll 'tjänsten: kommandoraden, start och konto' {
  $t = (Tillstand).tjanst; $t.BinPath.Replace($W, 'W') -eq (Bin 'ok') -and $t.StartType -eq 'Automatic' -and $t.Status -eq 'Running' -and $t.StartName -eq 'NT SERVICE\blindfold'
}
Kontroll 'händelsekällan finns' { (Tillstand).kalla }
Kontroll '--state pekar på ProgramData\Blindfold\tillstand' { (Tillstand).tjanst.BinPath.Contains('--state "' + (Join-Path $ROT 'ProgramData\Blindfold\tillstand') + '" ') }
Kontroll 'dns-fore.json: gränssnitten som var uppe, med inställt eller automatiskt' {
  (Fore-Poster) -eq ("Ethernet ${G1}: IPv4 automatisk False, IPv6 automatisk False`nWi-Fi ${G2}: IPv4 statisk 9.9.9.9,149.112.112.112 True, IPv6 statisk 2620:fe::fe True")
}
Kontroll 'dns-fore.json: metod och effektiva servrar' { $f = Fore; $f.metod -eq 'granssnitt' -and (@($f.granssnitt)[0].effektiva_ipv4 -join ',') -eq '192.168.122.1' }
Kontroll 'gränssnitten pekar på 127.0.0.1 och ::1, Bluetooth orört' {
  (Installningar) -eq "Ethernet: IPv4 statisk 127.0.0.1, IPv6 statisk ::1`nWi-Fi: IPv4 statisk 127.0.0.1, IPv6 statisk ::1`nBluetooth: IPv4 statisk 1.1.1.1, IPv6 automatisk`nTeredo Tunneling Pseudo-Interface: IPv4 automatisk, IPv6 automatisk"
}
Kontroll 'utdata visar avinstallationen' { (Ut-Har 'avinstallera.ps1') -and (Ut-Har 'Inställningar, Appar, Installerade appar, Blindfold') }
$PROGOK = Join-Path $ROT 'Program Files\Blindfold'
Kontroll 'posten i Inställningar, Appar: namn, version, utgivare och platsen' {
  $a = (Tillstand).app
  $a.DisplayName -eq 'Blindfold' -and $a.DisplayVersion -eq '0.1.0' -and $a.Publisher -eq '404-persona' -and $a.InstallLocation -eq $PROGOK -and
    $a.URLInfoAbout -eq 'https://blindfold.404haven.se' -and $a.NoModify -eq 1 -and $a.NoRepair -eq 1 -and $a.InstallDate -match '^20[0-9]{6}$' -and $a.EstimatedSize -ge 1
}
Kontroll 'posten i Inställningar, Appar: avinstallationen kör den installerade avinstallera.ps1 med -Fonster' {
  (Tillstand).app.UninstallString -eq ('"' + $PS64 + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $PROGOK 'avinstallera.ps1') + '" -Fonster')
}
Kontroll 'kopiorna i Program Files saknar markeringen "hämtad från internet"' {
  @('blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json' | Where-Object { Markerad (Join-Path $PROGOK $_) }).Count -eq 0
}
Kontroll 'filerna i paketet har kvar markeringen (bara -Fonster tar bort den där)' { Markerad (Join-Path $KALLA 'blindfold.exe') }
Kontroll 'ingen återställning vid lyckad installation' { Inte-I-Loggen 'ResetServerAddresses' }
$forePoster1 = Fore-Poster

Write-Host '== Andra körningen (DNS pekar redan på tjänsten)'
Installera
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'exakta kommandon: stopp, ny kommandorad, start' {
  Logg-Ar ((Tjanst-Rader 'ok') + $VAXLA + (Omkorning-Rader) + $VAXLA)
}
Kontroll 'de sparade inställningarna skrivs inte över' { (Fore-Poster) -eq $forePoster1 }

Write-Host '== Byte av nät: ett nytt gränssnitt, sedan en ny körning'
Andra-Tillstand { param($t) $t.adaptrar += [pscustomobject](Adapter 'Ethernet 2' 20 $G5 'Up' $null '192.168.122.1' $null '') }
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Installera
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'det nya gränssnittet sparas, de gamla behålls' {
  (Fore-Poster) -eq ($forePoster1 + "`nEthernet 2 ${G5}: IPv4 automatisk False, IPv6 automatisk False")
}
Kontroll 'det nya gränssnittet växlas också' { Logg-Ar ((Omkorning-Rader) + $VAXLA[0..1] +
    @('Set-DnsClientServerAddress -InterfaceIndex 20 -ServerAddresses 127.0.0.1,::1', 'Clear-DnsClientCache')) }

Write-Host '== Avinstallation efter byte av nät (ett nätkort borttaget, ett avstängt)'
Andra-Tillstand { param($t) ($t.adaptrar | Where-Object { $_.Name -eq 'Ethernet 2' }).Status = 'Borttagen'; ($t.adaptrar | Where-Object { $_.Name -eq 'Wi-Fi' }).Status = 'Disabled' }
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'DNS först, sedan tjänsten, händelsekällan och filerna' { Logg-Ar @(
  'Set-DnsClientServerAddress -InterfaceIndex 8 -ResetServerAddresses',
  "Set-ItemProperty -Name NameServer -Path HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$G2 -Value 9.9.9.9,149.112.112.112",
  "Set-ItemProperty -Name NameServer -Path HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$G2 -Value 2620:fe::fe",
  "Set-ItemProperty -Name NameServer -Path HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$G5 -Value",
  "Set-ItemProperty -Name NameServer -Path HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$G5 -Value",
  'Clear-DnsClientCache', 'Set-Service -Name blindfold -StartupType Disabled', 'Stop-Service -Force -Name blindfold', 'sc.exe delete blindfold', 'Remove-EventLog -Source blindfold', 'Avregistrera-App') }
Kontroll 'det borttagna nätkortet får tillbaka sin inställning i registret' { Ut-Har "Ethernet 2 $G5 finns inte just nu" }
Andra-Tillstand { param($t) ($t.adaptrar | Where-Object { $_.Name -eq 'Wi-Fi' }).Status = 'Up' }
Kontroll 'DNS-inställningarna exakt som före installationen' { (Installningar) -eq ($foreOk + "`nEthernet 2: IPv4 automatisk, IPv6 automatisk") }
Kontroll 'tjänsten, händelsekällan och posten i Inställningar, Appar borta' { $t = Tillstand; $null -eq $t.tjanst -and -not $t.kalla -and $null -eq $t.app }
Kontroll 'Program Files\Blindfold borta' { -not (Test-Path -LiteralPath (Join-Path $ROT 'Program Files\Blindfold')) }
Kontroll 'statuskatalogen ligger kvar, dns-fore.json heter dns-fore-aterstalld.json' {
  (Test-Path -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\dns-fore-aterstalld.json')) -and -not (Test-Path -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\dns-fore.json'))
}
Avinstallera @{ Rensa = $true }
Kontroll '-Rensa efter avinstallationen: slutkod 0' { $SLUT -eq 0 }
Kontroll '-Rensa tar bort statuskatalogen' { -not (Test-Path -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold')) }

Write-Host '== Avinstallation: ett nytt gränssnitt som pekar på 127.0.0.1 får automatisk DNS'
Ny-Rot 'okant'
Installera
Andra-Tillstand { param($t) $t.adaptrar += [pscustomobject](Adapter 'Ethernet 3' 21 $G5 'Up' '127.0.0.1' '192.168.122.1' '::1' '') }
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'Ethernet 3 får automatisk DNS' { (Installningar).Contains('Ethernet 3: IPv4 automatisk, IPv6 automatisk') }
Kontroll 'utdata säger det' { Ut-Har 'Ethernet 3 var inte med vid installationen' }

Write-Host '== Avinstallation: ett sparat nätkort som inte finns alls hoppas över'
Ny-Rot 'helt borta'
$fore = Installningar
Installera
Andra-Tillstand { param($t) $t.adaptrar = @($t.adaptrar | Where-Object { $_.Name -ne 'Wi-Fi' }) }
Avinstallera
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'utdata säger att det hoppas över' { Ut-Har "Wi-Fi $G2 finns inte längre och hoppas över" }
Kontroll 'de andra som förut' { (Installningar) -eq (($fore -split "`n" | Where-Object { $_ -notlike 'Wi-Fi:*' }) -join "`n") }

Write-Host '== Avinstallation: DNS går inte att lägga tillbaka'
Ny-Rot 'avfel'
Installera
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera -Miljo @{ ATTRAPP_ATERSTALL_FEL = '8' }
Kontroll 'slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'tjänsten får köra vidare' { (Inte-I-Loggen 'Stop-Service') -and (Inte-I-Loggen 'sc.exe delete') -and (Tillstand).tjanst.Status -eq 'Running' }
Kontroll 'utdata säger att tjänsten kör vidare' { Ut-Har 'Tjänsten får köra vidare' }
Kontroll 'posten i Inställningar, Appar finns kvar' { (Inte-I-Loggen 'Avregistrera-App') -and $null -ne (Tillstand).app }
Kontroll 'dns-fore.json ligger kvar' { Test-Path -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\dns-fore.json') }

Write-Host '== Servern med värdnamn'
Ny-Rot 'namn'
# ATTRAPP_HEADER=fel: en kontroll av servern i steg 1 skulle misslyckas, och
# Invoke-WebRequest med ett värdnamn loggas och misslyckas alltid.
Installera @{ Server = 'https://Blindfold.Example.se/' } -Miljo @{ ATTRAPP_HEADER = 'fel' }
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'namnet slogs aldrig upp genom datorns DNS' { Inte-I-Loggen 'Invoke-WebRequest' }
Kontroll 'kommandoraden har värdnamnet' { (Tillstand).tjanst.BinPath.Contains(' --server https://Blindfold.Example.se --pubkey ') }
Kontroll 'utdata säger att tjänsten löser upp namnet själv' { Ut-Har 'Tjänsten löser upp namnet själv genom lager 1 och lager 3' }
Kontroll 'DNS växlades' { (Installningar).Contains('Ethernet: IPv4 statisk 127.0.0.1, IPv6 statisk ::1') }
Avinstallera
Kontroll 'avinstallationen: slutkod 0' { $SLUT -eq 0 }

Write-Host '== Standardvärdena: utan -Server, -PublicKey och -Witness'
Ny-Rot 'standard'
# ATTRAPP_HEADER=fel: en kontroll av servern i steg 1 skulle misslyckas.
Installera @{ Server = $null; PublicKey = $null; Witness = $null } -Miljo @{ ATTRAPP_HEADER = 'fel' }
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'kommandoraden har den publika tjänstens server, nyckel, vittne och andra kanal' {
  (Tillstand).tjanst.BinPath.Contains(' --server ' + $STD_SERVER + ' --pubkey ' + $STD_PK + ' --witness ' + $STD_VITTNE + ' --vittne2 ' + $VITTNE2_STD + ' --lager3 ')
}
Kontroll 'inget slogs upp genom datorns DNS' { Inte-I-Loggen 'Invoke-WebRequest' }
Kontroll 'DNS växlades' { (Installningar).Contains('Ethernet: IPv4 statisk 127.0.0.1, IPv6 statisk ::1') }
Kontroll 'posten i Inställningar, Appar finns' { (Tillstand).app.DisplayName -eq 'Blindfold' }
Avinstallera
Kontroll 'avinstallationen: slutkod 0 och posten borta' { $SLUT -eq 0 -and $null -eq (Tillstand).app }

Write-Host '== Versionen i Inställningar, Appar när blindfold.exe saknar --version'
Ny-Rot 'utanversion'
Installera -Miljo @{ ATTRAPP_VERSION = 'ingen' }
Kontroll 'lyckas, versionen är okänd' { $SLUT -eq 0 -and (Tillstand).app.DisplayVersion -eq 'okänd' }

Write-Host '== Guiden (docs\testare\windows.md)'
# I repot, eller som test\windows-guide.md i provmaskinen (scripts/prov-windows.sh lägger den där).
$guide = @((Join-Path $PSScriptRoot 'windows-guide.md'), (Join-Path $HAR '..\..\docs\testare\windows.md')) |
  Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
Kontroll 'guiden finns' { $null -ne $guide }
if ($guide) {
  $gt = [IO.File]::ReadAllText($guide)
  Kontroll 'guiden: dubbelklick på Installera Blindfold.cmd, Mer info och Kör ändå, avinstallation i Appar' {
    $gt.Contains('Installera Blindfold.cmd') -and $gt.Contains('Mer info') -and $gt.Contains('Kör ändå') -and $gt.Contains('Installerade appar')
  }
  # Flaggorna står bara i det sista avsnittet, för den som vill använda en annan server.
  $avancerat = $gt.IndexOf('## För den som vill använda en annan server')
  Kontroll 'guiden: ingen lång kommandorad med flaggor att skriva in före avsnittet om en annan server' {
    $avancerat -gt 0 -and -not $gt.Substring(0, $avancerat).Contains('-PublicKey') -and $gt.IndexOf('## ', $avancerat + 3) -lt 0
  }
}

# --- Dubbelklicket (-Fonster) ------------------------------------------------------------

Write-Host '== Dubbelklicket (-Fonster) som administratör'
Ny-Rot 'fonster'
Installera @{ Fonster = $true }
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'samma kommandon som utan -Fonster, ingen ny fråga om rättigheter' { Logg-Ar ((Tjanst-Rader 'fonster') + $VAXLA) }
Kontroll 'fönstret säger att det är klart och var Blindfold finns' { (Ut-Har 'Klart. Blindfold är installerat och är nu datorns DNS.') -and (Ut-Har 'Inställningar, Appar, Installerade appar') }
Avinstallera @{ Fonster = $true }
Kontroll 'avinstallationen med -Fonster: slutkod 0 och klart' { $SLUT -eq 0 -and (Ut-Har 'Klart. Blindfold är borttaget och datorns DNS är som före installationen.') }
Kontroll 'avinstallationen med -Fonster: posten borta och DNS som före' { $null -eq (Tillstand).app -and (Installningar) -eq $foreOk }

Write-Host '== Dubbelklicket: installationen misslyckas'
Ny-Rot 'fonsterfel'
Installera @{ Fonster = $true } -Miljo @{ ATTRAPP_HEADER = 'fel' }
Kontroll 'slutkod 2 (fönstret har redan visat resultatet)' { $SLUT -eq 2 }
Kontroll 'fönstret säger att installationen inte blev klar' { (Ut-Har 'servern svarar inte') -and (Ut-Har 'Installationen blev inte klar. Meddelandena ovan säger varför.') }
Kontroll 'inget kördes' { (Logg).Count -eq 0 }

# Ett paket som ur zip-filen, i en mapp med mellanslag och åäö, med
# markeringen "hämtad från internet" på varje fil.
$PAKET = Join-Path $W 'Hämtade filer\blindfold å'
New-Item -ItemType Directory -Path $PAKET -Force | Out-Null
foreach ($n in 'installera.ps1', 'avinstallera.ps1', 'gemensamt.ps1', 'Installera Blindfold.cmd', 'Avinstallera Blindfold.cmd') { Copy-Item -LiteralPath (Join-Path $HAR $n) -Destination $PAKET }
foreach ($n in 'blindfold-daemon.exe', 'lager3-standard.json', 'LICENSE', 'LASMIG.txt', 'annan fil.txt') { [IO.File]::WriteAllText((Join-Path $PAKET $n), "attrapp $n`n", $UTF8) }
# blindfold.exe är en symbolisk länk till en markerad fil utanför paketet,
# som aldrig får avblockeras.
$UTANFOR = Join-Path $W 'utanför.exe'
[IO.File]::WriteAllText($UTANFOR, "utanför`n", $UTF8)
Markera $UTANFOR
New-Item -ItemType SymbolicLink -Path (Join-Path $PAKET 'blindfold.exe') -Target $UTANFOR | Out-Null
foreach ($f in Get-ChildItem -LiteralPath $PAKET -File) { if (-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Markera $f.FullName } }
$PINST = Join-Path $PAKET 'installera.ps1'
$PAVIN = Join-Path $PAKET 'avinstallera.ps1'
$PW = 'W\Hämtade filer\blindfold å'

Write-Host '== Dubbelklicket utan administratörsrättigheter'
Ny-Rot 'upphoj'
Kor $PINST @{ Fonster = $true; Torrkorning = $true; Rot = $ROT; Server = $SERVER; PublicKey = $PK; Witness = $VITTNE; Provnamn = 'www.example.se'; Binarer = $KALLA } @{ ATTRAPP_ADMIN = '0' }
Kontroll 'slutkod 0 (fönstret som administratör tar över)' { $SLUT -eq 0 }
Kontroll 'Windows PowerShell startas som administratör med samma flaggor, -Fonster och -Upphojd, sökvägarna inom citattecken' {
  Logg-Ar @("Starta-Upphojd $PS64 -NoProfile -ExecutionPolicy Bypass -File `"$PW\installera.ps1`" -Fonster -Upphojd -Binarer `"W\källa med mellanslag`" -Provnamn `"www.example.se`" -PublicKey `"$PK`" -Rot `"W\rot å upphoj`" -Server `"$SERVER`" -Torrkorning -Witness `"W\vittne å.json`"")
}
Kontroll 'fönstret säger vad Windows frågar' { Ut-Har 'Windows frågar nu om Windows PowerShell får göra ändringar på enheten. Svara Ja för att installera Blindfold.' }
Kontroll 'inget installerades' { -not (Test-Path -LiteralPath (Join-Path $ROT 'Program Files')) }
Kontroll 'markeringen är borttagen från paketets filer' {
  @('installera.ps1', 'avinstallera.ps1', 'gemensamt.ps1', 'Installera Blindfold.cmd', 'Avinstallera Blindfold.cmd', 'blindfold-daemon.exe', 'lager3-standard.json', 'LICENSE', 'LASMIG.txt' |
    Where-Object { Markerad (Join-Path $PAKET $_) }).Count -eq 0
}
Kontroll 'markeringen är kvar på en annan fil i mappen' { Markerad (Join-Path $PAKET 'annan fil.txt') }
Kontroll 'markeringen är kvar på filen som länken blindfold.exe pekar på' { Markerad $UTANFOR }
Kontroll 'utdata säger hur många filer som hade markeringen' { Ut-Har 'är borttagen från 9 av Blindfolds filer i mappen' }

Write-Host '== Dubbelklicket: Nej på frågan från Windows'
Ny-Rot 'nej'
Kor $PINST @{ Fonster = $true; Torrkorning = $true; Rot = $ROT; Server = $SERVER; PublicKey = $PK; Witness = $VITTNE; Binarer = $KALLA } @{ ATTRAPP_ADMIN = '0'; ATTRAPP_UPPHOJ = 'nej' }
Kontroll 'slutkod 2' { $SLUT -eq 2 }
Kontroll 'fönstret säger att inget är ändrat' { (Ut-Har 'fick inte administratörsrättigheter') -and (Ut-Har 'Inget är ändrat.') }
Kontroll 'inget installerades' { -not (Test-Path -LiteralPath (Join-Path $ROT 'Program Files')) }

Write-Host '== Dubbelklicket: -Upphojd utan rättigheter frågar inte igen'
Ny-Rot 'upphojd'
Kor $PINST @{ Fonster = $true; Upphojd = $true; Torrkorning = $true; Rot = $ROT; Server = $SERVER; PublicKey = $PK; Witness = $VITTNE; Binarer = $KALLA } @{ ATTRAPP_ADMIN = '0' }
Kontroll 'slutkod 2 och ingen ny fråga' { $SLUT -eq 2 -and (Logg).Count -eq 0 }

Write-Host '== Avinstallera Blindfold.cmd utan administratörsrättigheter'
Ny-Rot 'avupphoj'
Kor $PAVIN @{ Fonster = $true; Torrkorning = $true; Rot = $ROT } @{ ATTRAPP_ADMIN = '0' }
Kontroll 'slutkod 0 och avinstallera.ps1 startas som administratör' {
  $SLUT -eq 0 -and (Logg-Ar @("Starta-Upphojd $PS64 -NoProfile -ExecutionPolicy Bypass -File `"$PW\avinstallera.ps1`" -Fonster -Upphojd -Rot `"W\rot å avupphoj`" -Torrkorning"))
}
Kontroll 'fönstret säger vad Windows frågar' { Ut-Har 'Svara Ja för att ta bort Blindfold.' }

Write-Host '== Begränsat språkläge (som med Smart App Control)'
Ny-Rot 'clm'
Installera -Miljo @{ ATTRAPP_CLM = '1' }; $s1 = $SLUT; $u1 = $UT
Installera @{ Fonster = $true } -Miljo @{ ATTRAPP_CLM = '1' }; $s2 = $SLUT; $u2 = $UT
Kontroll 'installera.ps1 stannar med slutkod 1 och säger varför' { $s1 -eq 1 -and $u1.Contains('begränsat läge (ConstrainedLanguage)') -and $u1.Contains('Inget är ändrat.') }
Kontroll 'med -Fonster: slutkod 2' { $s2 -eq 2 -and $u2.Contains('begränsat läge (ConstrainedLanguage)') }
if ($s2 -ne 2) { Write-Host "     slutkod $s2"; Write-Host $u2 }
Kontroll 'inget kördes och inget skrevs' { (Logg).Count -eq 0 -and @(Get-ChildItem -LiteralPath $ROT -Force).Count -eq 0 }

Write-Host '== .cmd-filerna i cmd.exe'
# Kör den riktiga cmd.exe med indata från ett tomt rör (pause väntar då inte).
function Kor-Cmd([string]$Fil, [string]$Arg) {
  $psi = New-Object Diagnostics.ProcessStartInfo (Join-Path ([Environment]::SystemDirectory) 'cmd.exe')
  $psi.Arguments = '/d /s /c ""' + $Fil + '" ' + $Arg + '"'
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
  $psi.StandardOutputEncoding = $UTF8; $psi.StandardErrorEncoding = $UTF8
  foreach ($k in @($psi.EnvironmentVariables.Keys)) { if ($k -like 'ATTRAPP_*' -or $k -like 'BLINDFOLD_*') { $psi.EnvironmentVariables.Remove($k) } }
  $psi.EnvironmentVariables['BLINDFOLD_INGEN_PAUS'] = '1'
  $p = [Diagnostics.Process]::Start($psi)
  $p.StandardInput.Close()
  $fe = $p.StandardError.ReadToEndAsync()
  $ut = $p.StandardOutput.ReadToEnd()
  $p.WaitForExit()
  $script:SLUT = $p.ExitCode
  $script:UT = $ut + $fe.Result
  if ($V) { Write-Host "--- $(Split-Path -Leaf $Fil) $Arg, slutkod $($script:SLUT)"; Write-Host $script:UT }
}
# -Hjalp kommer före -Fonster i skripten: det provar att .cmd-filen hittar
# skriptet i en mapp med mellanslag och åäö och skickar flaggorna vidare, utan
# att något görs.
Kor-Cmd (Join-Path $PAKET 'Installera Blindfold.cmd') '-Hjalp'
Kontroll 'Installera Blindfold.cmd -Hjalp: slutkod 0 och hjälpen ur installera.ps1' { $SLUT -eq 0 -and $UT.StartsWith('Installerar Blindfold') }
Kor-Cmd (Join-Path $PAKET 'Avinstallera Blindfold.cmd') '-Hjalp'
Kontroll 'Avinstallera Blindfold.cmd -Hjalp: slutkod 0 och hjälpen ur avinstallera.ps1' { $SLUT -eq 0 -and $UT.StartsWith('Tar bort Blindfold') }
$ENSAM = Join-Path $W 'bara cmd å'
New-Item -ItemType Directory -Path $ENSAM | Out-Null
Copy-Item -LiteralPath (Join-Path $HAR 'Installera Blindfold.cmd') -Destination $ENSAM
Kor-Cmd (Join-Path $ENSAM 'Installera Blindfold.cmd') ''
Kontroll 'Installera Blindfold.cmd utan installera.ps1 bredvid: slutkod 1 och uppmaningen att packa upp hela zip-filen' {
  $SLUT -eq 1 -and $UT.Contains('installera.ps1 saknas i mappen') -and $UT.Contains('Extrahera alla')
}

Write-Host '== Servern med värdnamn: tjänsten når den inte'
Ny-Rot 'namnfel'
$fore = Installningar
Installera @{ Server = 'https://blindfold.example.se' } -Miljo @{ ATTRAPP_PROVNAMN = 'saknas' }
Kontroll 'slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'utdata nämner servern och status' { (Ut-Har 'når troligen inte servern blindfold.example.se') -and (Ut-Har 'status') }
Kontroll 'DNS orörd' { (Installningar) -eq $fore }

Write-Host '== Vittnet som URL med värdnamn'
Ny-Rot 'vittnesnamn'
Installera @{ Witness = 'https://vittne.example.se/witness.json' }
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'kommandoraden har URL:en' { (Tillstand).tjanst.BinPath.Replace($W, 'W') -eq (Bin 'vittnesnamn' 'https://vittne.example.se/witness.json') }
Kontroll 'inget slogs upp' { Inte-I-Loggen 'Invoke-WebRequest' }

Write-Host '== Den andra kanalen'
Ny-Rot 'vittne2'
Installera @{}
Kontroll 'standard: vittnesrepot i kommandoraden' { (Tillstand).tjanst.BinPath.Contains(' --vittne2 ' + $VITTNE2_STD + ' ') }
Ny-Rot 'vittne2av'
Installera @{ Vittne2 = 'av' }
Kontroll 'av: lyckas' { $SLUT -eq 0 }
Kontroll 'av: --vittne2 av i kommandoraden' { (Tillstand).tjanst.BinPath.Replace($W, 'W') -eq (Bin 'vittne2av' '' 'av') }
Ny-Rot 'vittne2egen'
Installera @{ Vittne2 = 'http://127.0.0.1:9/w2.json' }
Kontroll 'http till den egna datorn: lyckas' { $SLUT -eq 0 }
Kontroll 'egen adress i kommandoraden' { (Tillstand).tjanst.BinPath.Replace($W, 'W') -eq (Bin 'vittne2egen' '' 'http://127.0.0.1:9/w2.json') }

Write-Host '== Vittnet som URL'
Ny-Rot 'url'
Installera @{ Witness = 'http://192.0.2.5:8080/witness.json' }
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'kommandoraden har URL:en' { (Tillstand).tjanst.BinPath.Replace($W, 'W') -eq (Bin 'url' 'http://192.0.2.5:8080/witness.json') }
Kontroll 'ingen witness.json' { -not (Test-Path -LiteralPath (Join-Path $ROT 'ProgramData\Blindfold\witness.json')) }

# --- Fel i steg 3, 4 och 5 ------------------------------------------------------------

function Som-Fore { return ((Installningar) -eq $script:foreFel) }
function Stoppad { $t = (Tillstand).tjanst; return ($t.Status -eq 'Stopped' -and $t.StartType -eq 'Disabled') }

Write-Host '== Tjänsten svarar inte (steg 3)'
$steg3 = [ordered]@{
  'svarar inte' = @{ ATTRAPP_SVARAR = 'nej' }; 'svarar inte på ::1' = @{ ATTRAPP_SVARAR = 'inte-v6' }
  'provnamnet får inget svar' = @{ ATTRAPP_PROVNAMN = 'saknas' }; '::1 svarar annorlunda' = @{ ATTRAPP_SVAR6 = 'annat' }
  'svaret upprepar inte frågan exakt' = @{ ATTRAPP_EXAKT = 'nej' }
  'tjänsten kör inte' = @{ ATTRAPP_TJANST_KOR_INTE = '1' }
  'port 53 hos en annan process' = @{ ATTRAPP_PORT = 'annan' }; 'port 53 tom' = @{ ATTRAPP_PORT = 'tom' }
  'jokeradress hos en annan process' = @{ ATTRAPP_PORT = 'jokare' }
}
foreach ($n in $steg3.Keys) {
  Ny-Rot ('s3 ' + $NR)
  $script:foreFel = Installningar
  Installera -Miljo $steg3[$n]
  Kontroll "${n}: slutkod skild från 0" { $SLUT -ne 0 }
  Kontroll "${n}: DNS växlas aldrig" { Inte-I-Loggen 'Set-DnsClientServerAddress' }
  Kontroll "${n}: tjänsten stoppas och startar inte med Windows" { ((Logg)[-3..-1] -join '|') -eq ((@('Start-Service -Name blindfold') + $STOPP) -join '|') -and (Stoppad) }
  Kontroll "${n}: DNS som förut" { Som-Fore }
}

Write-Host '== Växlingen misslyckas (steg 4)'
Ny-Rot 's4'
$script:foreFel = Installningar
Installera -Miljo @{ ATTRAPP_SET_FEL = '12' }
Kontroll 'slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'DNS läggs tillbaka direkt och tjänsten stoppas' {
  $exp = @('Start-Service -Name blindfold', 'Set-DnsClientServerAddress -InterfaceIndex 8 -ServerAddresses 127.0.0.1,::1',
    'Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses 127.0.0.1,::1',
    'Set-DnsClientServerAddress -InterfaceIndex 8 -ResetServerAddresses', 'Set-DnsClientServerAddress -InterfaceIndex 12 -ResetServerAddresses',
    'Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses 9.9.9.9,149.112.112.112,2620:fe::fe', 'Clear-DnsClientCache') + $STOPP
  ((Logg)[-9..-1] -join "`n") -eq ($exp -join "`n")
}
Kontroll 'DNS exakt som förut' { Som-Fore }
Kontroll 'tjänsten stoppad' { Stoppad }

Write-Host '== Kontrollen efter växlingen misslyckas (steg 5)'
foreach ($n in @('gränssnittet ändras inte', 'namnupplösningen går någon annanstans')) {
  Ny-Rot ('s5 ' + $NR)
  $script:foreFel = Installningar
  if ($n -eq 'gränssnittet ändras inte') { $m = @{ ATTRAPP_SET_IGNORERA = '12' } } else { $m = @{ ATTRAPP_SYSTEM = 'annan' } }
  Installera -Miljo $m
  Kontroll "${n}: slutkod skild från 0" { $SLUT -ne 0 }
  Kontroll "${n}: DNS växlades först" { -not (Inte-I-Loggen 'Set-DnsClientServerAddress -InterfaceIndex 8 -ServerAddresses 127.0.0.1,::1') }
  Kontroll "${n}: DNS läggs tillbaka och tjänsten stoppas" { (-not (Inte-I-Loggen 'Set-DnsClientServerAddress -InterfaceIndex 8 -ResetServerAddresses')) -and ((Logg)[-2..-1] -join '|') -eq ($STOPP -join '|') }
  Kontroll "${n}: DNS exakt som förut" { Som-Fore }
  Kontroll "${n}: utdata säger att DNS läggs tillbaka" { Ut-Har 'läggs tillbaka som före installationen' }
}

Write-Host '== Steg 5 misslyckas och DNS går inte att lägga tillbaka'
Ny-Rot 's5fel'
Installera -Miljo @{ ATTRAPP_SYSTEM = 'annan'; ATTRAPP_ATERSTALL_FEL = '8' }
Kontroll 'slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'tjänsten stoppas inte' { (Inte-I-Loggen 'Stop-Service') -and (Tillstand).tjanst.Status -eq 'Running' }
Kontroll 'varningen säger att tjänsten kör vidare' { Ut-Har 'Tjänsten får köra vidare' }
Kontroll 'varningen ger avinstallationen' { Ut-Har 'avinstallera.ps1' }

Write-Host '== Med en tidigare egen 127.0.0.1 (en annan lokal DNS) sparas den som den är'
Ny-Rot 'egenlokal' @(Adapter 'Ethernet' 8 $G1 'Up' '127.0.0.1' '192.168.122.1' $null '')
$script:foreFel = Installningar
Installera -Miljo @{ ATTRAPP_PORT = 'annan' }
Kontroll 'vägras (port 53 hos en annan process)' { $SLUT -ne 0 }
Kontroll 'dns-fore.json har den egna inställningen' { (Fore-Poster) -eq "Ethernet ${G1}: IPv4 statisk 127.0.0.1 True, IPv6 automatisk False" }
Kontroll 'DNS som förut' { Som-Fore }

# --- Statuskatalogen: främmande kataloger, länkar och åtkomstlistor --------------

# En katalog utanför roten som en länk pekar på. Den ska alltid finnas kvar.
$KANARIE = Join-Path $W 'kanarie å'
function Ny-Kanarie {
  if (-not (Test-Path -LiteralPath $KANARIE)) { New-Item -ItemType Directory -Path $KANARIE | Out-Null }
  [IO.File]::WriteAllText((Join-Path $KANARIE 'kanarie.txt'), "kvar`n", $UTF8)
}
function Kanarie-Kvar { return (Test-Path -LiteralPath (Join-Path $KANARIE 'kanarie.txt')) -and ([IO.File]::ReadAllText((Join-Path $KANARIE 'kanarie.txt')) -eq "kvar`n") -and @(Get-ChildItem -LiteralPath $KANARIE -Force).Count -eq 1 }
function Data { return (Join-Path $ROT 'ProgramData\Blindfold') }
function Tillst { return (Join-Path (Data) 'tillstand') }
function Agare([string]$P) { return (Get-Acl -LiteralPath $P).GetOwner([Security.Principal.SecurityIdentifier]).Value }
function Ge-Agare([string]$P, [string]$Sid) { & icacls.exe $P /setowner "*$Sid" | Out-Null; if ($LASTEXITCODE -ne 0) { throw "icacls /setowner $P" } }
function Ge-Ratt([string]$P, [string]$Regel) { & icacls.exe $P /grant $Regel | Out-Null; if ($LASTEXITCODE -ne 0) { throw "icacls /grant $P" } }
function Junction([string]$Lank, [string]$Mal) { New-Item -ItemType Junction -Path $Lank -Target $Mal | Out-Null }
function Ar-Lank([string]$P) { try { return [bool]([IO.File]::GetAttributes($P) -band [IO.FileAttributes]::ReparsePoint) } catch { return $false } }
function Undan { return ,@(Get-ChildItem -LiteralPath (Split-Path -Parent (Data)) -Force | Where-Object { $_.Name -like 'Blindfold.ogiltig-*' }) }
$SID_TJ = $null
function Tjanst-Sid-Har {
  $h = (New-Object Security.Cryptography.SHA1Managed).ComputeHash([Text.Encoding]::Unicode.GetBytes('BLINDFOLD'))
  return 'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($h, $_ * 4) }) -join '-')
}
$SID_TJ = Tjanst-Sid-Har
$SKRIV = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
# SID:erna som får ändra P, sorterade, och om listan är skyddad.
function Skrivare([string]$P) {
  $acl = Get-Acl -LiteralPath $P
  $s = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int64]$_.FileSystemRights -band $SKRIV) } |
    ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
  return ("skyddad=$($acl.AreAccessRulesProtected) " + ($s -join ','))
}
function Ratt-Kvar([string]$P) { return (Get-Acl -LiteralPath $P).Sddl }

Write-Host '== Statuskatalogen fanns redan: annan ägare, en junction, Administratörer med Användare:W'
foreach ($fall in 'agare', 'junction', 'skrivbar') {
  Ny-Rot "främmande $fall"
  Ny-Kanarie
  New-Item -ItemType Directory -Path (Split-Path -Parent (Data)) -Force | Out-Null
  if ($fall -eq 'junction') {
    Junction (Data) $KANARIE
  } else {
    New-Item -ItemType Directory -Path (Data) | Out-Null
    [IO.File]::WriteAllText((Join-Path (Data) 'planterad.txt'), "x`n", $UTF8)
    $falsk = [ordered]@{ format = 1; metod = 'granssnitt'; granssnitt = @([ordered]@{ guid = $G3; namn = 'Bluetooth'; ipv4 = [ordered]@{ statisk = $true; servrar = @('6.6.6.6') }; ipv6 = [ordered]@{ statisk = $false; servrar = @() } }) }
    [IO.File]::WriteAllText((Join-Path (Data) 'dns-fore.json'), (ConvertTo-Json -InputObject $falsk -Depth 6), $UTF8)
    New-Item -ItemType Directory -Path (Join-Path (Data) 'under') | Out-Null
    Junction (Join-Path (Data) 'under\lank') $KANARIE
    if ($fall -eq 'agare') { Ge-Agare (Data) 'S-1-5-32-545' } else { Ge-Ratt (Data) '*S-1-5-32-545:(OI)(CI)W' }
  }
  $foreSddl = Ratt-Kvar (Data)
  Installera
  $u = Undan
  Kontroll "${fall}: lyckas" { $SLUT -eq 0 }
  Kontroll "${fall}: den gamla har bytt namn, och utdatan säger var den är" { $u.Count -eq 1 -and (Ut-Har $u[0].FullName) -and (Ut-Har 'ta bort den för hand') }
  if ($fall -eq 'junction') {
    Kontroll "${fall}: posten som bytte namn är fortfarande länken (den följdes inte)" { Ar-Lank $u[0].FullName }
  } else {
    Kontroll "${fall}: den gamla är orörd: filerna, länken och åtkomstlistan" {
      (Test-Path -LiteralPath (Join-Path $u[0].FullName 'planterad.txt')) -and (Ar-Lank (Join-Path $u[0].FullName 'under\lank')) -and (Ratt-Kvar $u[0].FullName) -eq $foreSddl
    }
  }
  Kontroll "${fall}: kanariefågeln utanför är orörd" { Kanarie-Kvar }
  Kontroll "${fall}: den planterade dns-fore.json används inte" { (Fore-Poster) -notmatch '6\.6\.6\.6' -and (Fore-Poster) -notmatch 'Bluetooth' }
  Kontroll "${fall}: den nya katalogen ägs av Administratörer, är skyddad och bara SYSTEM och Administratörer får skriva" {
    -not (Ar-Lank (Data)) -and (Agare (Data)) -eq 'S-1-5-32-544' -and (Skrivare (Data)) -eq 'skyddad=True S-1-5-18,S-1-5-32-544'
  }
  Kontroll "${fall}: dns-fore.json likadant, tjänsten har ingen rätt" { (Skrivare (Join-Path (Data) 'dns-fore.json')) -eq 'skyddad=True S-1-5-18,S-1-5-32-544' }
  Kontroll "${fall}: tillstand ägs av Administratörer, och bara tjänsten därutöver får skriva" {
    (Agare (Tillst)) -eq 'S-1-5-32-544' -and (Skrivare (Tillst)) -eq ('skyddad=True ' + ((@('S-1-5-18', 'S-1-5-32-544', $SID_TJ) | Sort-Object) -join ','))
  }
}

Write-Host '== En länk i tillstand före en ny körning gås inte igenom'
Ny-Rot 'lank i tillstand'
Ny-Kanarie
Installera
Junction (Join-Path (Tillst) 'g1-lank') $KANARIE
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Installera
Kontroll 'lyckas' { $SLUT -eq 0 }
Kontroll 'kanariefågeln orörd, länken orörd' { (Kanarie-Kvar) -and (Ar-Lank (Join-Path (Tillst) 'g1-lank')) }

Write-Host '== tillstand med fel åtkomstlista: bara katalogen själv rättas'
Ny-Rot 'fel lista'
Installera
[IO.File]::WriteAllText((Join-Path (Tillst) 'stats.json'), "{}`n", $UTF8)
$barnFore = Ratt-Kvar (Join-Path (Tillst) 'stats.json')
& icacls.exe (Tillst) /grant '*S-1-5-32-545:(OI)(CI)W' | Out-Null
$barnMellan = Ratt-Kvar (Join-Path (Tillst) 'stats.json')
Installera
Kontroll 'lyckas och säger att listan är satt igen' { $SLUT -eq 0 -and (Ut-Har 'åtkomstlistan för') }
Kontroll 'tillstand har rätt lista igen' { (Skrivare (Tillst)) -eq ('skyddad=True ' + ((@('S-1-5-18', 'S-1-5-32-544', $SID_TJ) | Sort-Object) -join ',')) }
Kontroll 'filen i tillstand är orörd (icacls spred listan dit, installationen gör det inte)' { $barnMellan -ne $barnFore -and (Ratt-Kvar (Join-Path (Tillst) 'stats.json')) -eq $barnMellan }

Write-Host '== tillstand är en junction före en ny körning'
Ny-Rot 'tillstand junction'
Ny-Kanarie
Installera
[IO.Directory]::Delete((Tillst), $false)
Junction (Tillst) $KANARIE
Installera
Kontroll 'lyckas och säger att den bytt namn' { $SLUT -eq 0 -and (Ut-Har 'var en länk') }
Kontroll 'den gamla länken finns kvar under nytt namn, en ny tillstand finns' {
  @(Get-ChildItem -LiteralPath (Data) -Force | Where-Object { $_.Name -like 'tillstand.ogiltig-*' -and (Ar-Lank $_.FullName) }).Count -eq 1 -and -not (Ar-Lank (Tillst))
}
Kontroll 'kanariefågeln orörd' { Kanarie-Kvar }

Write-Host '== dns-fore.json är en länk eller ägs av någon annan'
Ny-Rot 'forelank'
Ny-Kanarie
Installera
[IO.File]::Delete((Join-Path (Data) 'dns-fore.json'))
New-Item -ItemType SymbolicLink -Path (Join-Path (Data) 'dns-fore.json') -Target (Join-Path $KANARIE 'kanarie.txt') | Out-Null
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Installera
Kontroll 'länk: vägras' { $SLUT -ne 0 -and (Ut-Har 'ingen vanlig fil') }
Kontroll 'länk: inget ändras' { (Logg).Count -eq 0 -and (Kanarie-Kvar) }
Avinstallera
Kontroll 'länk: avinstallationen vägras också, tjänsten kör vidare' { $SLUT -ne 0 -and (Inte-I-Loggen 'sc.exe delete') }
Ny-Rot 'foreagare'
Installera
Ge-Agare (Join-Path (Data) 'dns-fore.json') 'S-1-5-32-545'
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Installera
Kontroll 'främmande ägare: vägras' { $SLUT -ne 0 -and (Ut-Har 'ägs inte av SYSTEM eller Administratörer') }
Kontroll 'främmande ägare: inget ändras' { (Logg).Count -eq 0 }

Write-Host '== Statuskatalogen låter Användare skriva när tjänsten finns'
Ny-Rot 'dataskrivbar'
Installera
Ge-Ratt (Data) '*S-1-5-32-545:(OI)(CI)W'
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Installera
Kontroll 'vägras' { $SLUT -ne 0 -and (Ut-Har 'låter andra skriva') }
Kontroll 'inget ändras, katalogen ligger kvar och byter inte namn' { (Logg).Count -eq 0 -and (Test-Path -LiteralPath (Join-Path (Data) 'dns-fore.json')) -and (Undan).Count -eq 0 }

Write-Host '== dns-fore.json saknas men tjänsten finns och korten pekar på den'
Ny-Rot 'utan fore'
Installera
[IO.File]::Delete((Join-Path (Data) 'dns-fore.json'))
Installera
Kontroll 'lyckas och säger att korten sparas som automatiska' { $SLUT -eq 0 -and (Ut-Har 'sparas som automatisk (DHCP)') }
Kontroll 'dns-fore.json har automatisk, inte 127.0.0.1' {
  (Fore-Poster) -eq ("Ethernet ${G1}: IPv4 automatisk False, IPv6 automatisk False`nWi-Fi ${G2}: IPv4 automatisk False, IPv6 automatisk False")
}
Avinstallera
Kontroll 'avinstallationen lämnar ingen 127.0.0.1 eller ::1' { $SLUT -eq 0 -and -not ((Installningar) -match '127\.0\.0\.1|::1') }

Write-Host '== En process som kör som tjänstens konto blir kvar efter stoppet'
$PROC_FALL = [ordered]@{ envis = 'går inte att avsluta'; dor = 'avslutas' }
foreach ($b in $PROC_FALL.Keys) {
  Ny-Rot "barn $b"
  Ny-Kanarie
  Installera
  # tillstand som en junction: en ny körning ska byta namn på den bara om
  # ingen process med tjänstens SID finns kvar.
  [IO.Directory]::Delete((Tillst), $false)
  Junction (Tillst) $KANARIE
  [IO.File]::WriteAllText($LOGG, '', $UTF8)
  Installera -Miljo @{ ATTRAPP_BARN = $b }
  $l = Logg
  if ($b -eq 'envis') {
    Kontroll "ny körning, processen $($PROC_FALL[$b]): vägras med ett meddelande" { $SLUT -ne 0 -and (Ut-Har 'finns kvar efter stoppet: barn (5151)') }
    Kontroll "ny körning, processen $($PROC_FALL[$b]): tillstand är orörd (fortfarande samma junction, inget nytt namn)" {
      (Ar-Lank (Tillst)) -and @(Get-ChildItem -LiteralPath (Data) -Force | Where-Object { $_.Name -like 'tillstand.ogiltig-*' }).Count -eq 0 -and (Kanarie-Kvar)
    }
    Kontroll "ny körning, processen $($PROC_FALL[$b]): tjänsten startas inte och har starttypen Disabled" { (Inte-I-Loggen 'Start-Service') -and (Tillstand).tjanst.StartType -eq 'Disabled' }
  } else {
    Kontroll "ny körning, processen $($PROC_FALL[$b]): lyckas" { $SLUT -eq 0 }
    Kontroll "ny körning, processen $($PROC_FALL[$b]): Disabled före stoppet, processen avslutas, Automatic just före starten" {
      $i = [array]::IndexOf($l, 'Set-Service -Name blindfold -StartupType Disabled'); $j = [array]::IndexOf($l, 'Stop-Service -Force -Name blindfold')
      $k = [array]::IndexOf($l, 'Stop-Process -Force -Id 5151'); $m = [array]::IndexOf($l, 'Set-Service -Name blindfold -StartupType Automatic'); $n = [array]::IndexOf($l, 'Start-Service -Name blindfold')
      $i -ge 0 -and $i -lt $j -and $j -lt $k -and $k -lt $m -and $m -eq $n - 1
    }
    Kontroll "ny körning, processen $($PROC_FALL[$b]): junctionen byter namn, kanariefågeln orörd" {
      -not (Ar-Lank (Tillst)) -and @(Get-ChildItem -LiteralPath (Data) -Force | Where-Object { $_.Name -like 'tillstand.ogiltig-*' -and (Ar-Lank $_.FullName) }).Count -eq 1 -and (Kanarie-Kvar)
    }
    Kontroll "ny körning, processen $($PROC_FALL[$b]): starttypen är Automatic igen" { (Tillstand).tjanst.StartType -eq 'Automatic' }
  }
  Ny-Rot "rensa barn $b"
  Ny-Kanarie
  Installera
  Junction (Join-Path (Tillst) 'lank') $KANARIE
  [IO.File]::WriteAllText((Join-Path (Tillst) 'stats.json'), "{}`n", $UTF8)
  Avinstallera @{ Rensa = $true } @{ ATTRAPP_BARN = $b }
  if ($b -eq 'envis') {
    Kontroll "-Rensa, processen $($PROC_FALL[$b]): vägras och tillstand är orörd" {
      $SLUT -ne 0 -and (Ut-Har 'finns kvar: barn (5151)') -and (Ar-Lank (Join-Path (Tillst) 'lank')) -and (Test-Path -LiteralPath (Join-Path (Tillst) 'stats.json')) -and (Kanarie-Kvar)
    }
  } else {
    Kontroll "-Rensa, processen $($PROC_FALL[$b]): lyckas, statuskatalogen borta, kanariefågeln orörd" { $SLUT -eq 0 -and -not (Test-Path -LiteralPath (Data)) -and (Kanarie-Kvar) -and -not (Inte-I-Loggen 'Stop-Process -Force -Id 5151') }
  }
}

Write-Host '== Processkontrollen: uppräkningen misslyckas, en process utan SID'
$PK_FALL = [ordered]@{ 'uppräkningen misslyckas' = @{ ATTRAPP_PROC_FEL = '1' }; 'en process utan SID' = @{ ATTRAPP_NULLSID = '1' } }
foreach ($f in $PK_FALL.GetEnumerator()) {
  Ny-Rot "pk $($f.Key)"
  Ny-Kanarie
  Installera
  [IO.Directory]::Delete((Tillst), $false)
  Junction (Tillst) $KANARIE
  [IO.File]::WriteAllText($LOGG, '', $UTF8)
  Installera -Miljo $f.Value
  Kontroll "$($f.Key): ny körning vägras, tillstand orörd (samma junction), kanariefågeln orörd" {
    $SLUT -ne 0 -and (Ar-Lank (Tillst)) -and @(Get-ChildItem -LiteralPath (Data) -Force | Where-Object { $_.Name -like 'tillstand.ogiltig-*' }).Count -eq 0 -and (Kanarie-Kvar) -and (Inte-I-Loggen 'Start-Service')
  }
  if ($f.Key -eq 'en process utan SID') {
    Kontroll "$($f.Key): utdata namnger processen, och den avslutas inte" { (Ut-Har 'okand.exe (6161, konto okänt)') -and (Inte-I-Loggen 'Stop-Process -Force -Id 6161') }
  } else {
    Kontroll "$($f.Key): utdata säger att processerna inte kunde räknas upp" { Ut-Har 'processerna kunde inte räknas upp' }
  }
  Ny-Rot "pk rensa $($f.Key)"
  Installera
  Junction (Join-Path (Tillst) 'lank') $KANARIE
  Avinstallera @{ Rensa = $true } $f.Value
  Kontroll "$($f.Key): -Rensa vägras och tillstand är orörd" { $SLUT -ne 0 -and (Ar-Lank (Join-Path (Tillst) 'lank')) -and (Kanarie-Kvar) }
}

Write-Host '== Tjänstens SID räknas ut ur namnet'
$gem = Join-Path $HAR 'gemensamt.ps1'
$sidUt = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "`$Torrkorning = `$false; `$Rot = ''; . '$($gem.Replace("'", "''"))'; Tjanst-Sid 'blindfold'; Tjanst-Sid 'BlindFold'" 2>&1
Kontroll 'Tjanst-Sid ger det kända värdet för blindfold, oberoende av stora och små bokstäver' {
  (@($sidUt) -join '|') -eq 'S-1-5-80-787837397-3990973018-1886893179-3454958117-1746240944|S-1-5-80-787837397-3990973018-1886893179-3454958117-1746240944'
}

Write-Host '== -Rensa: en katalog där Användare har full rätt, junctions och hårda länkar'
Ny-Rot 'rensa fientlig'
Ny-Kanarie
$KFIL = Join-Path $W 'kanariefil å.txt'
[IO.File]::WriteAllText($KFIL, "kvar fil`n", $UTF8)
Installera
New-Item -ItemType Directory -Path (Join-Path (Tillst) 'x') | Out-Null
& icacls.exe (Join-Path (Tillst) 'x') /grant '*S-1-5-32-545:(OI)(CI)F' | Out-Null
Junction (Join-Path (Tillst) 'x\lank') $KANARIE
New-Item -ItemType HardLink -Path (Join-Path (Tillst) 'h1') -Target $KFIL | Out-Null
New-Item -ItemType HardLink -Path (Join-Path (Tillst) 'x\h2') -Target $KFIL | Out-Null
New-Item -ItemType HardLink -Path (Join-Path (Tillst) 'x\h3') -Target $KFIL | Out-Null
$lankarFore = @(& fsutil.exe hardlink list $KFIL).Count
Avinstallera @{ Rensa = $true }
Kontroll 'slutkod 0 och statuskatalogen borta' { $SLUT -eq 0 -and -not (Test-Path -LiteralPath (Data)) }
Kontroll 'kanariekatalogen och kanariefilen orörda, de hårda länkarna i tillstand borta' {
  (Kanarie-Kvar) -and [IO.File]::ReadAllText($KFIL) -eq "kvar fil`n" -and $lankarFore -eq 4 -and @(& fsutil.exe hardlink list $KFIL).Count -eq 1
}

Write-Host '== -Rensa: något i tillstand går inte att ta bort'
Ny-Rot 'rensa last'
Installera
New-Item -ItemType Directory -Path (Join-Path (Tillst) 'g1-1') | Out-Null
$lastFil = Join-Path (Tillst) 'g1-1\base.bfs'
[IO.File]::WriteAllText($lastFil, "x`n", $UTF8)
$las = [IO.File]::Open($lastFil, 'Open', 'Read', 'None')
try { Avinstallera @{ Rensa = $true } } finally { $las.Close() }
Kontroll 'en fil som är öppen: slutkod skild från 0, inget mer tas bort, tillstand och resten ligger kvar' {
  $SLUT -ne 0 -and (Ut-Har 'gick inte att ta bort') -and (Ut-Har 'Inget mer tas bort') -and (Test-Path -LiteralPath $lastFil) -and (Test-Path -LiteralPath (Join-Path (Data) 'witness.json')) -and (Test-Path -LiteralPath (Join-Path (Data) 'dns-fore.json'))
}
Ny-Rot 'rensa fel'
Installera
New-Item -ItemType Directory -Path (Join-Path (Tillst) 'g1-1') | Out-Null
[IO.File]::WriteAllText((Join-Path (Tillst) 'g1-1\base.bfs'), "x`n", $UTF8)
Avinstallera @{ Rensa = $true } @{ ATTRAPP_TA_BORT_FEL = '1' }
Kontroll 'borttagningen misslyckas: slutkod skild från 0 och meddelandet säger var resten är' { $SLUT -ne 0 -and (Ut-Har 'har bytt namn till') -and (Ut-Har 'tillstand.ogiltig-') }
Kontroll 'borttagningen misslyckas: resten av tillstand har bytt namn i ett anrop, inget mer är borttaget' {
  $u = @(Get-ChildItem -LiteralPath (Data) -Force | Where-Object { $_.Name -like 'tillstand.ogiltig-*' })
  $u.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $u[0].FullName 'g1-1\base.bfs')) -and -not (Test-Path -LiteralPath (Tillst)) -and
    (Test-Path -LiteralPath (Join-Path (Data) 'witness.json')) -and (Test-Path -LiteralPath (Join-Path (Data) 'dns-fore.json')) -and (Inte-I-Loggen 'Ta-Bort-Genom-Handtag Blindfold')
}

Write-Host '== -Rensa med junctions i tillstand'
Ny-Rot 'rensa'
Ny-Kanarie
Installera
New-Item -ItemType Directory -Path (Join-Path (Tillst) 'g1-1') | Out-Null
[IO.File]::WriteAllText((Join-Path (Tillst) 'g1-1\base.bfs'), "x`n", $UTF8)
Junction (Join-Path (Tillst) 'g1-1\inne') $KANARIE
Junction (Join-Path (Tillst) 'lank') $KANARIE
Avinstallera @{ Rensa = $true }
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'statuskatalogen borta' { -not (Test-Path -LiteralPath (Data)) }
Kontroll 'kanariefågeln utanför finns kvar' { Kanarie-Kvar }

Write-Host '== -Rensa vägras när tjänsten inte går att stoppa eller katalogen inte är betrodd'
Ny-Rot 'rensastopp'
Ny-Kanarie
Installera
Junction (Join-Path (Tillst) 'lank') $KANARIE
Avinstallera @{ Rensa = $true } @{ ATTRAPP_STOPP_FEL = '1' }
Kontroll 'tjänsten stannar inte: vägras' { $SLUT -ne 0 -and (Ut-Har 'tjänsten kör fortfarande') }
Kontroll 'tjänsten stannar inte: katalogen och kanariefågeln finns kvar' { (Test-Path -LiteralPath (Data)) -and (Kanarie-Kvar) }
Ny-Rot 'rensa obetrodd'
Installera
Ge-Ratt (Data) '*S-1-5-32-545:(OI)(CI)W'
Avinstallera @{ Rensa = $true }
Kontroll 'katalogen låter Användare skriva: avinstallationen vägras innan något görs, katalogen ligger kvar' { $SLUT -ne 0 -and (Ut-Har 'låter andra skriva') -and (Test-Path -LiteralPath (Data)) -and (Inte-I-Loggen 'sc.exe delete') -and (Inte-I-Loggen 'ResetServerAddresses') }

# --- Mullvad ------------------------------------------------------------------------

# En katalogs skydd som i Program Files: ägaren Administratörer, SYSTEM och
# Administratörer fullt, Användare läsa och köra, inget ärvt uppifrån.
function Skydd-Ds {
  $ds = New-Object Security.AccessControl.DirectorySecurity
  $ds.SetAccessRuleProtection($true, $false)
  $ds.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
  foreach ($r in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
    $ds.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]),
      [Security.AccessControl.FileSystemRights]$r[1], [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
      [Security.AccessControl.PropagationFlags]'None', [Security.AccessControl.AccessControlType]'Allow')))
  }
  return $ds
}
# Ett installerat Mullvad VPN: UNDER\Mullvad VPN\resources\mullvad.exe, där
# UNDER (som standard Program Files under roten) och katalogerna under har
# skyddet ovan. Ger sökvägen till filen.
function Ny-Mullvad([string]$Under = (Join-Path $ROT 'Program Files')) {
  $res = Join-Path $Under 'Mullvad VPN\resources'
  foreach ($d in $Under, (Join-Path $Under 'Mullvad VPN'), $res) {
    if (Test-Path -LiteralPath $d) { (Get-Item -LiteralPath $d).SetAccessControl((Skydd-Ds)) }
    else { [void][IO.Directory]::CreateDirectory($d, (Skydd-Ds)) }
  }
  $f = Join-Path $res 'mullvad.exe'
  [IO.File]::WriteAllText($f, "attrapp mullvad.exe`n", $UTF8)
  return $f
}

$MV = @{ ATTRAPP_MULLVAD = '1' }
Write-Host '== Med Mullvad'
Ny-Rot 'mv'
[void](Ny-Mullvad)
$fore = Installningar
Installera -Miljo $MV
Kontroll 'slutkod 0' { $SLUT -eq 0 }
Kontroll 'exakta kommandon: mullvad dns set custom, inga gränssnitt' {
  Logg-Ar (@('mullvad dns get') + (Tjanst-Rader 'mv') + @('mullvad dns set custom 127.0.0.1 ::1', 'Clear-DnsClientCache'))
}
Kontroll 'gränssnitten orörda' { (Installningar) -eq $fore }
Kontroll 'dns-fore.json: metod mullvad och utdatan' { $f = Fore; $f.metod -eq 'mullvad' -and $f.mullvad_fore.StartsWith('Custom DNS: no') }
Installera -Miljo $MV
Kontroll 'andra körningen lyckas' { $SLUT -eq 0 }
Kontroll 'andra körningen behåller den sparade inställningen' { $f = Fore; $f.mullvad_fore.StartsWith('Custom DNS: no') -and $f.mullvad_senaste.StartsWith('Custom DNS: yes') }
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera -Miljo $MV
Kontroll 'avinstallation: slutkod 0' { $SLUT -eq 0 }
Kontroll 'avinstallation: mullvad dns set default först, sedan tjänsten' {
  Logg-Ar @('mullvad dns set default', 'Clear-DnsClientCache', 'Set-Service -Name blindfold -StartupType Disabled', 'Stop-Service -Force -Name blindfold', 'sc.exe delete blindfold', 'Remove-EventLog -Source blindfold', 'Avregistrera-App')
}
Kontroll 'avinstallation: Mullvad har sin egen DNS' { (Tillstand).mullvad -eq 'default' }

foreach ($n in 'blockad', 'egen', 'okand', 'okand_forst') {
  Ny-Rot "mv $n"
  [void](Ny-Mullvad)
  Installera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_GET = $n }
  Kontroll "${n}: vägras" { $SLUT -ne 0 }
  Kontroll "${n}: inget installeras och DNS växlas inte" { Logg-Ar @('mullvad dns get') }
  Kontroll "${n}: inställningen sparad" { (Fore).mullvad_fore.Length -gt 0 }
  Kontroll "${n}: utdata nämner flaggan" { Ut-Har '-TrotsMullvadInstallning' }
}
Ny-Rot 'mv trots'
[void](Ny-Mullvad)
Installera @{ TrotsMullvadInstallning = $true } @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_GET = 'blockad' }
Kontroll '-TrotsMullvadInstallning: lyckas' { $SLUT -eq 0 }
Kontroll '-TrotsMullvadInstallning: blockeringen sparad' { (Fore).mullvad_fore.Contains('Block ads: true') }

Ny-Rot 'mv steg5'
[void](Ny-Mullvad)
Installera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_SYSTEM = 'annan' }
Kontroll 'Mullvad, steg 5 misslyckas: slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'Mullvad, steg 5 misslyckas: mullvad dns set default och tjänsten stoppas' {
  ((Logg)[-6..-1] -join '|') -eq ((@('mullvad dns set custom 127.0.0.1 ::1', 'Clear-DnsClientCache', 'mullvad dns set default', 'Clear-DnsClientCache') + $STOPP) -join '|')
}
Kontroll 'Mullvad, steg 5 misslyckas: Mullvad har sin egen DNS' { (Tillstand).mullvad -eq 'default' }

Ny-Rot 'mv steg4'
[void](Ny-Mullvad)
Installera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_FEL = 'custom' }
Kontroll 'mullvad dns set custom misslyckas: återställning och stopp' { $SLUT -ne 0 -and ((Logg)[-5..-1] -join '|') -eq ((@('mullvad dns set custom 127.0.0.1 ::1', 'mullvad dns set default', 'Clear-DnsClientCache') + $STOPP) -join '|') }

Ny-Rot 'mv avfel'
[void](Ny-Mullvad)
Installera -Miljo $MV
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_FEL = 'default' }
Kontroll 'avinstallation, mullvad misslyckas: slutkod skild från 0' { $SLUT -ne 0 }
Kontroll 'avinstallation, mullvad misslyckas: tjänsten får köra vidare' { Logg-Ar @('mullvad dns set default') }

Ny-Rot 'mv byte'
Installera
[void](Ny-Mullvad)
Installera -Miljo $MV
Kontroll 'installerad utan Mullvad, sedan med: vägras' { $SLUT -ne 0 -and (Ut-Har 'avinstallera.ps1 först') }

# Ett riktigt program mullvad.exe i en katalog som ligger först i PATH, som
# en vanlig användare kan lägga dit. Kör det skriver det i $MARK.
$PLANT = Join-Path $W 'planterad'
New-Item -ItemType Directory -Path $PLANT | Out-Null
$PLANTEXE = Join-Path $PLANT 'mullvad.exe'
$MARK = Join-Path $W 'planterad körd.txt'
Add-Type -OutputType ConsoleApplication -OutputAssembly $PLANTEXE -TypeDefinition @'
public static class Planterad {
  public static int Main(string[] a) {
    string m = System.Environment.GetEnvironmentVariable("BF_PLANTERAD");
    if (!string.IsNullOrEmpty(m)) System.IO.File.AppendAllText(m, "kord " + string.Join(" ", a) + "\n");
    System.Console.WriteLine("Custom DNS: no");
    return 0;
  }
}
'@
function Planterad-Kord { return (Test-Path -LiteralPath $MARK) }
$MVPATH = @{ ATTRAPP_MULLVAD = '1'; PATH = "$PLANT;$env:PATH"; BF_PLANTERAD = $MARK }

Write-Host '== Mullvad: ett mullvad.exe först i PATH används aldrig'
Kontroll 'det planterade programmet går att köra' { $o = & $PLANTEXE 'prov'; $ok = ((Planterad-Kord) -eq $false) -and ([string]$o -eq 'Custom DNS: no'); $ok }
Ny-Rot 'mv planterad'
$fore = Installningar
Installera -Miljo $MVPATH
Kontroll 'utan installerat Mullvad: lyckas utan Mullvad (nätkorten växlas)' { $SLUT -eq 0 -and (Fore).metod -eq 'granssnitt' -and (Inte-I-Loggen 'mullvad') }
Kontroll 'utan installerat Mullvad: det planterade programmet kördes inte' { -not (Planterad-Kord) }
Ny-Rot 'mv planterad installerad'
[void](Ny-Mullvad)
Installera -Miljo $MVPATH
Kontroll 'med installerat Mullvad: metod mullvad' { $SLUT -eq 0 -and (Fore).metod -eq 'mullvad' -and ((Logg)[0] -eq 'mullvad dns get') }
Kontroll 'med installerat Mullvad: det planterade programmet kördes inte' { -not (Planterad-Kord) }

Write-Host '== Mullvad: en fil som inte går att lita på körs aldrig'
# Varje fall: (namn, förberedelse efter Ny-Rot, miljö, text i utdata).
$OTRYGG = @(
  @('osignerad', { [void](Ny-Mullvad) }, @{ ATTRAPP_MULLVAD_SIGN = 'osignerad' }, 'signatur är inte giltig (status NotSigned)'),
  @('ogiltig signatur', { [void](Ny-Mullvad) }, @{ ATTRAPP_MULLVAD_SIGN = 'ogiltig' }, 'signatur är inte giltig (status HashMismatch)'),
  @('annan undertecknare', { [void](Ny-Mullvad) }, @{ ATTRAPP_MULLVAD_SIGN = 'annan' }, 'inte undertecknad av Mullvad VPN AB'),
  @('Användare får skriva i resources', { [void](Ny-Mullvad); Ge-Ratt (Join-Path $ROT 'Program Files\Mullvad VPN\resources') '*S-1-5-32-545:(OI)(CI)W' }, @{}, 'låter andra ändra'),
  @('Användare får skriva i Mullvad VPN', { [void](Ny-Mullvad); Ge-Ratt (Join-Path $ROT 'Program Files\Mullvad VPN') '*S-1-5-32-545:(CI)(AD)' }, @{}, 'låter andra ändra'),
  @('filen ägs av Användare', { $f = Ny-Mullvad; & icacls.exe $f /setowner '*S-1-5-32-545' | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'icacls /setowner' } }, @{}, 'ägs av någon annan'),
  @('filen är en symbolisk länk', { $f = Ny-Mullvad; $m = Ny-Mullvad (Join-Path $ROT 'annat'); Remove-Item -LiteralPath $f; New-Item -ItemType SymbolicLink -Path $f -Target $m | Out-Null }, @{}, 'ingen vanlig fil'),
  @('resources är en junction', { [void](Ny-Mullvad); $m = Ny-Mullvad (Join-Path $ROT 'annat'); $r = Join-Path $ROT 'Program Files\Mullvad VPN\resources'; Remove-Item -LiteralPath $r -Recurse -Force; Junction $r (Split-Path -Parent $m) }, @{}, 'är en länk'),
  @('avinstallationsnyckeln pekar på en katalog där Användare får skriva', { $k = Join-Path $ROT 'egen plats\Mullvad VPN\resources'; New-Item -ItemType Directory -Path $k | Out-Null
      [IO.File]::WriteAllText((Join-Path $k 'mullvad.exe'), "x`n", $UTF8); Ge-Ratt (Join-Path $ROT 'egen plats') '*S-1-5-32-545:(OI)(CI)F' },
    @{ ATTRAPP_MULLVAD_PLATS = '' }, 'ägs av någon annan')
)
foreach ($o in $OTRYGG) {
  Ny-Rot "mv otrygg $($o[0])"
  $fore = Installningar
  & ($o[1])
  $m = @{ ATTRAPP_MULLVAD = '1'; PATH = "$PLANT;$env:PATH"; BF_PLANTERAD = $MARK }
  foreach ($k in $o[2].Keys) { $m[$k] = $o[2][$k] }
  if ($m.ContainsKey('ATTRAPP_MULLVAD_PLATS')) { $m.ATTRAPP_MULLVAD_PLATS = Join-Path $ROT 'egen plats\Mullvad VPN' }
  Installera -Miljo $m
  Kontroll "$($o[0]): vägras med ett meddelande som namnger filen" { $SLUT -ne 0 -and (Ut-Har 'mullvad.exe körs inte') -and (Ut-Har $o[3]) }
  Kontroll "$($o[0]): inget kördes, ingen tjänst, DNS orörd, det planterade programmet kördes inte" {
    (Logg).Count -eq 0 -and (Installningar) -eq $fore -and -not (Test-Path -LiteralPath (Join-Path $ROT 'Program Files\Blindfold')) -and -not (Planterad-Kord)
  }
}

Write-Host '== Mullvad: avinstallationsnyckeln när filen inte finns i Program Files'
Ny-Rot 'mv nyckel'
$f = Ny-Mullvad (Join-Path $ROT 'Annan plats')
Installera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_PLATS = (Join-Path $ROT 'Annan plats\Mullvad VPN') }
Kontroll 'filen under InstallLocation används, efter samma kontroll' { $SLUT -eq 0 -and (Fore).metod -eq 'mullvad' }

Write-Host '== Mullvad: filen blir otrygg efter installationen'
Ny-Rot 'mv av otrygg'
[void](Ny-Mullvad)
Installera -Miljo $MV
[IO.File]::WriteAllText($LOGG, '', $UTF8)
Avinstallera -Miljo @{ ATTRAPP_MULLVAD = '1'; ATTRAPP_MULLVAD_SIGN = 'osignerad' }
Kontroll 'avinstallationen kör inte filen, tjänsten får köra vidare' { $SLUT -ne 0 -and (Ut-Har 'mullvad.exe körs inte') -and (Logg).Count -eq 0 }

# Utan torrkörning: de riktiga Riktigt, Har-Mullvad och Sys-Prog,
# Get-AuthenticodeSignature och Get-Acl. Program Files pekar på en katalog
# under den riktiga Program Files (bara administratörer får skriva där), och
# PATH börjar med det planterade programmet. En funktion med namnet mullvad
# utanför en modul väljs inte heller.
$PFT = Join-Path $env:ProgramFiles ('bf-test å ' + [guid]::NewGuid().ToString('N').Substring(0, 8))
[void][IO.Directory]::CreateDirectory($PFT)
function Kor-Riktigt([string]$Rubrik) {
  $q = { param([string]$s) "'" + $s.Replace("'", "''") + "'" }
  $k = "`$Torrkorning = `$false; `$Rot = ''; . $(& $q $gem); `$env:ProgramFiles = $(& $q $PFT); " +
    "`$env:PATH = $(& $q $PLANT) + ';' + `$env:PATH; `$env:BF_PLANTERAD = $(& $q $MARK); function mullvad { 'funktionen' }; " +
    "foreach (`$b in @({ 'har=' + (Har-Mullvad) }, { 'sokvag=' + (Riktigt 'mullvad') }, { 'ut=' + (Sys-Prog 'mullvad' @('dns', 'get') 'mullvad dns get').Trim() })) { try { & `$b } catch { 'fel=' + `$_.Exception.Message } }"
  # Felutdata från powershell.exe blir annars ett avbrott med ErrorActionPreference Stop.
  $ErrorActionPreference = 'Continue'
  $ut = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $k 2>&1 | ForEach-Object { "$_" })
  $script:RSLUT = $LASTEXITCODE
  Write-Host "     ($Rubrik, slutkod $($script:RSLUT))"; $ut | ForEach-Object { Write-Host "     | $_" }
  return ,$ut
}
function Rader-Med($Ut, [string]$Borjan, [string]$Text) { return @($Ut | Where-Object { $_.StartsWith($Borjan) -and $_.Contains($Text) }).Count }

Write-Host '== Det riktiga kommandot mullvad, utan torrkörning'
$rut = Kor-Riktigt 'inget Mullvad installerat'
# Ett riktigt installerat Mullvad (på en dator med Mullvad, inte i provmaskinen).
$finnsRiktigt = (Rader-Med $rut 'sokvag=' '\Mullvad VPN\resources\mullvad.exe') -eq 1 -and (Rader-Med $rut 'sokvag=' $PLANT) -eq 0
Kontroll 'Riktigt mullvad går till sin gren, inte till default ("kommandot mullvad finns inte")' {
  $RSLUT -eq 0 -and -not (($rut -join "`n").Contains('kommandot mullvad finns inte')) -and
    ((Rader-Med $rut 'fel=' 'Mullvad VPN är inte installerat') -ge 2 -or $finnsRiktigt)
}
Kontroll 'Har-Mullvad är falsk, eller pekar på ett riktigt installerat Mullvad, aldrig på PATH' {
  ((Rader-Med $rut 'har=' 'False') -eq 1 -or $finnsRiktigt) -and (Rader-Med $rut 'sokvag=' $PLANT) -eq 0
}
Kontroll 'det planterade programmet i PATH kördes inte' { -not (Planterad-Kord) }

$RES = Join-Path $PFT 'Mullvad VPN\resources'
[void][IO.Directory]::CreateDirectory($RES)
Copy-Item -LiteralPath $PLANTEXE -Destination (Join-Path $RES 'mullvad.exe')
$rut = Kor-Riktigt 'en osignerad mullvad.exe i Program Files'
Kontroll 'en osignerad mullvad.exe: vägras av Har-Mullvad, Riktigt och Sys-Prog, med signaturen som skäl' { $RSLUT -eq 0 -and (Rader-Med $rut 'fel=' 'Authenticode-signatur är inte giltig') -eq 3 }
Kontroll 'en osignerad mullvad.exe: kördes inte' { -not (Planterad-Kord) }
Ge-Ratt $RES '*S-1-5-32-545:(CI)W'
$rut = Kor-Riktigt 'resources låter Användare skriva'
Kontroll 'resources låter Användare skriva: vägras med katalogen som skäl' { $RSLUT -eq 0 -and (Rader-Med $rut 'fel=' "$RES ägs av någon annan") -eq 3 }
Kontroll 'resources låter Användare skriva: kördes inte' { -not (Planterad-Kord) }
Remove-Item -LiteralPath $PFT -Recurse -Force

# --- Texterna ----------------------------------------------------------------------------

Write-Host '== Inga rekursiva åtkomstlistor'
Kontroll 'inget icacls och inget /T bland kommandona i något fall' { if ($REKURSIVT.Count) { $REKURSIVT | ForEach-Object { Write-Host "     $_" } }; $REKURSIVT.Count -eq 0 }

Write-Host '== Text och syntax'
$filer = @(Get-ChildItem -LiteralPath $HAR -Recurse -File | Where-Object { $_.Extension -eq '.ps1' -or $_.Extension -eq '.md' })
Kontroll 'filerna finns' { $filer.Count -ge 6 }
foreach ($f in $filer) {
  $t = [IO.File]::ReadAllText($f.FullName)
  Kontroll "$($f.Name): inga tankstreck, ellipser eller förbjudna ord" { -not ($t -match '[\u2013\u2014\u2026]' -or $t -cmatch '\bh[e]n\b') }
  if ($f.Extension -eq '.ps1') {
    $b = [IO.File]::ReadAllBytes($f.FullName)
    Kontroll "$($f.Name): UTF-8 med BOM" { $b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF }
    $tolkfel = $null
    [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$tolkfel)
    Kontroll "$($f.Name): går att läsa i PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)" { @($tolkfel).Count -eq 0 }
  }
}

Write-Host '== .cmd-filerna: innehållet'
$cmdfiler = @(Get-ChildItem -LiteralPath $HAR -File -Filter '*.cmd')
Kontroll 'två .cmd-filer: Installera Blindfold.cmd och Avinstallera Blindfold.cmd' { (@($cmdfiler | ForEach-Object { $_.Name } | Sort-Object) -join ',') -eq 'Avinstallera Blindfold.cmd,Installera Blindfold.cmd' }
foreach ($f in $cmdfiler) {
  $b = [IO.File]::ReadAllBytes($f.FullName)
  $t = [Text.Encoding]::ASCII.GetString($b)
  if ($f.Name -like 'Installera*') { $sk = 'installera.ps1' } else { $sk = 'avinstallera.ps1' }
  Kontroll "$($f.Name): bara ASCII (cmd.exe läser filen i konsolens teckentabell)" { @($b | Where-Object { $_ -gt 0x7E -or ($_ -lt 0x20 -and $_ -ne 0x0D -and $_ -ne 0x0A) }).Count -eq 0 }
  Kontroll "$($f.Name): ingen BOM och varje rad slutar med CRLF" {
    # Byte för byte: varje CR följs av LF och varje LF har CR före sig.
    $radslut = $b.Length -ge 2 -and $b[0] -ne 0xEF -and $b[$b.Length - 2] -eq 13 -and $b[$b.Length - 1] -eq 10
    for ($i = 0; $radslut -and $i -lt $b.Length; $i++) {
      if ($b[$i] -eq 13 -and ($i + 1 -ge $b.Length -or $b[$i + 1] -ne 10)) { $radslut = $false }
      if ($b[$i] -eq 10 -and ($i -eq 0 -or $b[$i - 1] -ne 13)) { $radslut = $false }
    }
    $radslut
  }
  $rader = @($t -split "`r`n")
  Kontroll "$($f.Name): börjar med @echo off" { $rader[0] -eq '@echo off' }
  Kontroll "$($f.Name): kör $sk ur sin egen mapp med -ExecutionPolicy Bypass och -Fonster" { $rader -contains ('"%BF_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0' + $sk + '" -Fonster %*') }
  Kontroll "$($f.Name): 64-bitars PowerShell, även från en 32-bitars cmd.exe" {
    ($rader -contains 'set "BF_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"') -and
    ($rader -contains 'if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "BF_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"')
  }
  Kontroll "$($f.Name): väntar själv bara när PowerShell inte har visat resultatet (slutkod skild från 0 och 2)" {
    ($rader -contains 'if "%BF_KOD%"=="0" exit /b 0') -and ($rader -contains 'if "%BF_KOD%"=="2" exit /b 2') -and ($rader -contains 'pause')
  }
}

Write-Host '== Citera: argumenten till fönstret som administratör'
$cit = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ". '$(Join-Path $HAR 'gemensamt.ps1')'; Citera 'C:\a b\'; Citera 'C:\x\\'; Citera 'C:\y'")
Kontroll 'snedstreck sist fördubblas, resten är oförändrat inom citattecken' { ($cit -join '|') -eq '"C:\a b\\"|"C:\x\\\\"|"C:\y"' }

Remove-Item -LiteralPath $W -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
if ($FEL -gt 0) { Write-Host "$FEL kontroller FELADE"; exit 1 }
Write-Host 'Alla kontroller gick igenom'
exit 0
