<#
Ett steg i provet i provmaskinen. Körs av scripts/prov-windows.sh genom
gästagenten, som SYSTEM:

  powershell -ExecutionPolicy Bypass -File C:\Windows\Temp\bf-prov\prov-steg.ps1 STEG [ARGUMENT]

Inställningarna (server, nyckel, provnamn) läses ur prov.json bredvid
skriptet, så att inget namn står på kommandoraden (gästagenten loggar den).
Installationen körs från C:\Users\Public\Åsa Ö\blindfold, med mellanslag och
åäö i sökvägen.
#>
param([Parameter(Mandatory = $true)][string]$Steg, [string]$Arg = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false

$HAR = $PSScriptRoot
$KAT = 'C:\Users\Public\Åsa Ö\blindfold'
$KONF = Get-Content -LiteralPath (Join-Path $HAR 'prov.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$PROG = 'C:\Program Files\Blindfold'
$DATA = 'C:\ProgramData\Blindfold'

function Rubrik([string]$T) { Write-Host "--- $T" }
$OEM = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
# Ett program som skriver i OEM-teckentabellen (icacls, sc.exe).
function Oem([scriptblock]$B) {
  $e = [Console]::OutputEncoding; [Console]::OutputEncoding = $OEM
  try { return @(& $B) } finally { [Console]::OutputEncoding = $e }
}

function Normal([string[]]$L) { if (@($L).Count -eq 0) { return 'automatisk' } return 'statisk ' + (@($L) -join ',') }
function Statisk([string]$Guid, [string]$T) {
  $p = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$T\Parameters\Interfaces\$Guid" -ErrorAction SilentlyContinue
  if (-not $p -or -not $p.PSObject.Properties['NameServer']) { return ,([string[]]@()) }
  return ,([string[]]@(([string]$p.NameServer).Trim() -split '[,\s]+' | Where-Object { $_ }))
}
# Alla nätkort med DNS-inställningarna, som de jämförs före och efter.
function Dump {
  $ut = @()
  foreach ($a in @(Get-NetAdapter -IncludeHidden | Sort-Object InterfaceGuid)) {
    $e4 = @(); $e6 = @()
    if ($a.Status -eq 'Up') {
      $e4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
      $e6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
    }
    $ut += [ordered]@{
      guid = [string]$a.InterfaceGuid; namn = $a.Name; status = [string]$a.Status; mac = $a.MacAddress
      ipv4 = (Normal (Statisk $a.InterfaceGuid 'Tcpip')); ipv6 = (Normal (Statisk $a.InterfaceGuid 'Tcpip6'))
      effektiva_ipv4 = ($e4 -join ','); effektiva_ipv6 = ($e6 -join ',')
    }
  }
  return ,$ut
}
function Dump-Fil([string]$N) { return (Join-Path $HAR "dump-$N.json") }
function Visa-Dump($D) {
  foreach ($x in $D) { Write-Host ("  {0,-38} {1,-28} {2,-12} IPv4 {3}; IPv6 {4}; effektiva {5} / {6}" -f $x.guid, $x.namn, $x.status, $x.ipv4, $x.ipv6, $x.effektiva_ipv4, $x.effektiva_ipv6) }
}
function Las-Dump([string]$N) { return @(Get-Content -LiteralPath (Dump-Fil $N) -Raw -Encoding UTF8 | ConvertFrom-Json) }
# Inställningarna utan status och effektiva servrar (de beror på om kortet är uppe).
function Jamforbar($D) { return ((@($D) | ForEach-Object { "$($_.guid) $($_.namn): IPv4 $($_.ipv4), IPv6 $($_.ipv6)" }) -join "`n") }

function Kor-Skript([string]$Skript, [hashtable]$P) {
  $args2 = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Skript)
  foreach ($k in $P.Keys) { if ($P[$k] -is [bool]) { if ($P[$k]) { $args2 += "-$k" } } else { $args2 += "-$k"; $args2 += [string]$P[$k] } }
  $t0 = Get-Date
  $ErrorActionPreference = 'Continue'
  & powershell.exe @args2 2>&1 | ForEach-Object { Write-Host "  | $_" }
  $kod = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  Write-Host ("  slutkod {0}, {1:N1} s" -f $kod, ((Get-Date) - $t0).TotalSeconds)
  return $kod
}

function Svar([string]$Namn, [string]$Typ, [string]$Server) {
  $p = @{ Name = $Namn; Type = $Typ; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
  if ($Server) { $p.Server = $Server }
  try {
    $r = @(Resolve-DnsName @p | Where-Object { $_.PSObject.Properties['IPAddress'] } | ForEach-Object { $_.IPAddress } | Sort-Object)
    return ($r -join ',')
  } catch { return "fel $($_.Exception.NativeErrorCode)" }
}

function Vanta-Pa([int]$Sek, [scriptblock]$Prov) {
  $slut = (Get-Date).AddSeconds($Sek)
  while ((Get-Date) -lt $slut) { if (& $Prov) { return $true }; Start-Sleep 1 }
  return [bool](& $Prov)
}

function Kort-Mac([string]$Mac) { return (Get-NetAdapter | Where-Object { $_.MacAddress -eq $Mac } | Select-Object -First 1) }

$kod = 0
switch ($Steg) {
  'forbered' {
    New-Item -ItemType Directory -Force -Path $KAT | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $KAT 'test') | Out-Null
    Copy-Item -Path (Join-Path $HAR 'filer\*') -Destination $KAT -Force
    Copy-Item -Path (Join-Path $HAR 'filer\test\*') -Destination (Join-Path $KAT 'test') -Force
    Get-ChildItem -LiteralPath $KAT -Recurse -File | ForEach-Object { Write-Host ("  {0,10}  {1}" -f $_.Length, $_.FullName) }
    Write-Host "  PowerShell $($PSVersionTable.PSVersion), $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
    # Den andra kanalen: provmaskinen når inte vittnesrepot, och tjänsten tar
    # http bara till den egna datorn. En vidarekoppling från 127.0.0.1 till
    # provserverns vittne (maskinen återställs efter provet).
    $v2 = [Uri]$KONF.vittne2; $sv = [Uri]$KONF.server
    Rubrik "vidarekoppling 127.0.0.1:$($v2.Port) till $($sv.Host):$($sv.Port)"
    & netsh.exe interface portproxy add v4tov4 "listenaddress=127.0.0.1" "listenport=$($v2.Port)" "connectaddress=$($sv.Host)" "connectport=$($sv.Port)" | ForEach-Object { Write-Host "  | $_" }
    if ($LASTEXITCODE -ne 0) { $kod = 1 }
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Uri $KONF.vittne2 -TimeoutSec 10
      Write-Host "  $($KONF.vittne2): HTTP $($r.StatusCode), $($r.RawContentLength) byte"
    } catch { Write-Host "  $($KONF.vittne2) svarar inte: $_"; $kod = 1 }
  }
  'hjalp' {
    $ut = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $KAT 'installera.ps1') -Hjalp 2>&1)
    $k = $LASTEXITCODE
    $ut | Select-Object -First 3 | ForEach-Object { Write-Host "  | $_" }
    Write-Host "  slutkod $k, $($ut.Count) rader"
    if ($k -ne 0 -or -not ("$($ut[0])" -like 'Installerar Blindfold*')) { $kod = 1 }
  }
  'nodlage' {
    # Kommandot överst i README.md för när avinstallationen inte går att köra.
    Rubrik 'Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses'
    Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses
    Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -notlike 'Loopback*' } |
      ForEach-Object { Write-Host ("  {0,-20} {1,-5} {2}" -f $_.InterfaceAlias, $(if ($_.AddressFamily -eq 2) { 'IPv4' } else { 'IPv6' }), ($_.ServerAddresses -join ',')) }
    if (@(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' -or $_.ServerAddresses -contains '::1' }).Count -gt 0) { $kod = 1 }
  }
  'plantera' {
    # Det en komprometterad daemon kan lämna i tillstand: en katalog där
    # Användare har full rätt, en junction till en katalog utanför och hårda
    # länkar till en fil utanför.
    $t = Join-Path $DATA 'tillstand'; $k = 'C:\Users\Public\kanarie å'; $kf = 'C:\Users\Public\kanariefil å.txt'
    New-Item -ItemType Directory -Force -Path $k | Out-Null
    [IO.File]::WriteAllText((Join-Path $k 'kanarie.txt'), "kvar`n"); [IO.File]::WriteAllText($kf, "kvar fil`n")
    New-Item -ItemType Directory -Path (Join-Path $t 'x') | Out-Null
    (Oem { icacls (Join-Path $t 'x') /grant '*S-1-5-32-545:(OI)(CI)F' }) | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $t 'x\lank') -Target $k | Out-Null
    New-Item -ItemType HardLink -Path (Join-Path $t 'h1') -Target $kf | Out-Null
    New-Item -ItemType HardLink -Path (Join-Path $t 'x\h2') -Target $kf | Out-Null
    Rubrik "planterat i $t"
    foreach ($d in $t, (Join-Path $t 'x')) {
      foreach ($n in [IO.Directory]::GetFileSystemEntries($d)) { Write-Host "  $($n.Substring($t.Length)) $([IO.File]::GetAttributes($n))" }
    }
    (Oem { icacls (Join-Path $t 'x') }) | Where-Object { $_.Trim() } | ForEach-Object { Write-Host "  $_" }
    Write-Host "  hårda länkar till $($kf): $(@(fsutil hardlink list $kf).Count)"
  }
  'kanarie' {
    $k = 'C:\Users\Public\kanarie å'; $kf = 'C:\Users\Public\kanariefil å.txt'
    $ok1 = (Test-Path -LiteralPath (Join-Path $k 'kanarie.txt')) -and [IO.File]::ReadAllText((Join-Path $k 'kanarie.txt')) -eq "kvar`n" -and @(Get-ChildItem -LiteralPath $k -Force).Count -eq 1
    $ok2 = (Test-Path -LiteralPath $kf) -and [IO.File]::ReadAllText($kf) -eq "kvar fil`n"
    Write-Host "  kanariekatalogen orörd: $ok1; kanariefilen orörd: $ok2; hårda länkar kvar: $(@(fsutil hardlink list $kf).Count)"
    if (-not ($ok1 -and $ok2)) { $kod = 1 }
  }
  'torr' {
    $p = @{}; if ($Arg -eq 'v') { $p.V = $true }
    $kod = Kor-Skript (Join-Path $KAT 'test\test-installera.ps1') $p
  }
  'dump' {
    $d = Dump
    [IO.File]::WriteAllText((Dump-Fil $Arg), (ConvertTo-Json -InputObject $d -Depth 4), (New-Object Text.UTF8Encoding $false))
    Rubrik "DNS-inställningarna ($Arg)"
    Visa-Dump $d
  }
  'jamfor' {
    $a, $b = $Arg -split ','
    $ta = Jamforbar (Las-Dump $a); $tb = Jamforbar (Las-Dump $b)
    if ($ta -eq $tb) { Write-Host "  LIKA: $a och $b" } else {
      Write-Host "  OLIKA: $a och $b"; Write-Host $ta; Write-Host '  mot'; Write-Host $tb; $kod = 1
    }
  }
  'jamfor-fore' {
    # dns-fore.json mot en dump: varje sparat gränssnitt har samma inställning.
    $f = Join-Path $DATA 'dns-fore.json'
    $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
    Rubrik "dns-fore.json"
    Get-Content -LiteralPath $f -Encoding UTF8 | ForEach-Object { Write-Host "  $_" }
    $d = Las-Dump $Arg
    foreach ($p in @($j.granssnitt)) {
      $x = $d | Where-Object { $_.guid -eq $p.guid } | Select-Object -First 1
      $s4 = 'automatisk'; if ($p.ipv4.statisk) { $s4 = 'statisk ' + (@($p.ipv4.servrar) -join ',') }
      $s6 = 'automatisk'; if ($p.ipv6.statisk) { $s6 = 'statisk ' + (@($p.ipv6.servrar) -join ',') }
      if ($x -and $x.ipv4 -eq $s4 -and $x.ipv6 -eq $s6) { Write-Host "  lika: $($p.namn) IPv4 $s4, IPv6 $s6" }
      else { Write-Host "  OLIKA: $($p.namn)"; $kod = 1 }
    }
    Rubrik 'åtkomst för dns-fore.json'
    (Oem { icacls $f }) | ForEach-Object { Write-Host "  $_" }
  }
  'installera' {
    $p = @{ Server = $KONF.server; PublicKey = $KONF.pubkey; Witness = (Join-Path $KAT 'witness.json'); Provnamn = $KONF.provnamn; Vittne2 = $KONF.vittne2 }
    foreach ($kv in ($Arg -split ';' | Where-Object { $_ })) {
      $k, $v = $kv -split '=', 2
      if ($k -eq 'TrotsMullvadInstallning') { $p[$k] = $true } else { $p[$k] = $v }
    }
    Rubrik "installera.ps1 från $KAT"
    $kod = Kor-Skript (Join-Path $KAT 'installera.ps1') $p
  }
  'rensa-paket' {
    # Som i guiden: -Rensa med avinstallera.ps1 ur mappen från zip-filen,
    # när Blindfold redan är avinstallerat från Inställningar, Appar.
    Rubrik "avinstallera.ps1 -Rensa från $KAT"
    $kod = Kor-Skript (Join-Path $KAT 'avinstallera.ps1') @{ Rensa = $true }
  }
  'avinstallera' {
    $p = @{}
    if ($Arg -eq 'rensa') { $p.Rensa = $true }
    Rubrik "avinstallera.ps1 från $PROG"
    $kod = Kor-Skript (Join-Path $PROG 'avinstallera.ps1') $p
  }
  'markera' {
    # Som en zip-fil som en webbläsare har hämtat och Utforskaren har packat
    # upp: varje fil i paketet får markeringen "hämtad från internet".
    $zon = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://blindfold.404haven.se/blindfold-windows-x86_64.zip`r`n"
    $n = 0
    foreach ($f in Get-ChildItem -LiteralPath $KAT -File) { Set-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -Value $zon -Encoding Ascii; $n++ }
    Write-Host "  $n filer i $KAT har markeringen"
  }
  'cmd-installera' {
    # Installera Blindfold.cmd i cmd.exe, som ett dubbelklick (gästagenten kör
    # som SYSTEM, så frågan om administratörsrättigheter kommer inte).
    # Provserverns flaggor efter filnamnet, eftersom provmaskinen inte når
    # den publika tjänsten.
    $cmd = Join-Path $KAT 'Installera Blindfold.cmd'
    $a = '-Server ' + $KONF.server + ' -PublicKey ' + $KONF.pubkey + ' -Witness "' + (Join-Path $KAT 'witness.json') + '" -Provnamn ' + $KONF.provnamn + ' -Vittne2 ' + $KONF.vittne2
    Rubrik "cmd.exe /d /s /c `"`"$cmd`" $a`""
    $psi = New-Object Diagnostics.ProcessStartInfo (Join-Path $env:SystemRoot 'System32\cmd.exe')
    $psi.Arguments = '/d /s /c ""' + $cmd + '" ' + $a + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false; $psi.StandardErrorEncoding = $psi.StandardOutputEncoding
    $psi.EnvironmentVariables['BLINDFOLD_INGEN_PAUS'] = '1'
    $t0 = Get-Date
    $p = [Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $fe = $p.StandardError.ReadToEndAsync()
    $ut = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    ($ut + $fe.Result) -split "`r?`n" | Where-Object { $_ -ne '' } | ForEach-Object { Write-Host "  | $_" }
    Write-Host ("  slutkod {0}, {1:N1} s" -f $p.ExitCode, ((Get-Date) - $t0).TotalSeconds)
    if ($p.ExitCode -ne 0 -or -not $ut.Contains('Klart. Blindfold är installerat och är nu datorns DNS.')) { $kod = 1 }
    Rubrik 'markeringen "hämtad från internet"'
    foreach ($f in Get-ChildItem -LiteralPath $KAT -File) {
      $m = [bool](Get-Item -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
      Write-Host ("  {0,-5} {1}" -f $m, $f.FullName)
      if ($m -and $f.Name -in 'Installera Blindfold.cmd', 'Avinstallera Blindfold.cmd', 'installera.ps1', 'avinstallera.ps1', 'gemensamt.ps1', 'blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json') { $kod = 1 }
    }
    foreach ($f in Get-ChildItem -LiteralPath $PROG -File) {
      $m = [bool](Get-Item -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
      Write-Host ("  {0,-5} {1}" -f $m, $f.FullName)
      if ($m) { $kod = 1 }
    }
  }
  'app' {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold'
    Rubrik $k
    if (-not (Test-Path -LiteralPath $k)) { Write-Host '  nyckeln finns inte'; $kod = 1; break }
    $v = Get-ItemProperty -LiteralPath $k
    foreach ($n in 'DisplayName', 'DisplayVersion', 'Publisher', 'Comments', 'URLInfoAbout', 'InstallLocation', 'InstallDate', 'UninstallString', 'EstimatedSize', 'NoModify', 'NoRepair') {
      $x = $null; if ($v.PSObject.Properties[$n]) { $x = $v.$n }
      Write-Host ("  {0,-16} {1}" -f $n, $x)
    }
    $ver = @(& (Join-Path $PROG 'blindfold.exe') --version)[0]
    Write-Host "  blindfold.exe --version: $ver"
    $ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $vantad = '"' + $ps + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $PROG 'avinstallera.ps1') + '" -Fonster'
    if ($v.DisplayName -ne 'Blindfold' -or "blindfold $($v.DisplayVersion)" -ne $ver -or $v.InstallLocation -ne $PROG -or $v.UninstallString -ne $vantad -or $v.NoModify -ne 1) { $kod = 1 }
    # Samma lista som Inställningar, Appar läser (avinstallationsnycklarna).
    $pk = @(Get-Package -ProviderName Programs -Name Blindfold -ErrorAction SilentlyContinue)
    Write-Host "  Get-Package -ProviderName Programs -Name Blindfold: $(@($pk | ForEach-Object { "$($_.Name) $($_.Version)" }) -join ', ')"
    if ($pk.Count -ne 1) { $kod = 1 }
  }
  'app-avinstallera' {
    # Kommandoraden ur posten i Inställningar, Appar, körd som Windows kör
    # den när man väljer Avinstallera (här redan som administratör).
    $s = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold').UninstallString
    Rubrik $s
    $psi = New-Object Diagnostics.ProcessStartInfo (Join-Path $env:SystemRoot 'System32\cmd.exe')
    $psi.Arguments = '/d /s /c "' + $s + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false; $psi.StandardErrorEncoding = $psi.StandardOutputEncoding
    $psi.EnvironmentVariables['BLINDFOLD_INGEN_PAUS'] = '1'
    $t0 = Get-Date
    $p = [Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $fe = $p.StandardError.ReadToEndAsync()
    $ut = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    ($ut + $fe.Result) -split "`r?`n" | Where-Object { $_ -ne '' } | ForEach-Object { Write-Host "  | $_" }
    Write-Host ("  slutkod {0}, {1:N1} s" -f $p.ExitCode, ((Get-Date) - $t0).TotalSeconds)
    if ($p.ExitCode -ne 0 -or -not $ut.Contains('Klart. Blindfold är borttaget')) { $kod = 1 }
  }
  'app-borta' {
    $f = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold'
    $pk = @(Get-Package -ProviderName Programs -Name Blindfold -ErrorAction SilentlyContinue)
    Write-Host "  nyckeln finns: $f; Get-Package hittar: $($pk.Count)"
    if ($f -or $pk.Count -ne 0) { $kod = 1 }
  }
  'kontroll' {
    Rubrik 'uppslag'
    $n = $KONF.provnamn
    $a = Svar $n 'A' '127.0.0.1'; $b = Svar $n 'A' '::1'; $c = Svar $n 'AAAA' '::1'; $d = Svar $n 'A' ''
    Write-Host "  A via 127.0.0.1:  $a"
    Write-Host "  A via ::1:        $b"
    Write-Host "  AAAA via ::1:     $c"
    $n6 = $KONF.provnamn6
    $e = Svar $n6 'AAAA' '::1'; $f = Svar $n6 'AAAA' ''
    Write-Host "  AAAA för ett annat namn ur lager 1 via ::1: $e; via Windows egen namnupplösning: $f"
    if ($e -like 'fel*' -or $e -eq '' -or $e -ne $f) { $kod = 1 }
    Write-Host "  A via Windows egen namnupplösning (utan -Server): $d"
    if ($a -like 'fel*' -or $a -ne $b -or $a -ne $d) { $kod = 1 }
    Rubrik 'nätgränssnittens DNS (Get-DnsClientServerAddress)'
    Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -notlike 'Loopback*' } |
      ForEach-Object { Write-Host ("  {0,-20} {1,-5} {2}" -f $_.InterfaceAlias, $(if ($_.AddressFamily -eq 2) { 'IPv4' } else { 'IPv6' }), ($_.ServerAddresses -join ',')) }
    Rubrik 'tjänsten'
    $s = Get-CimInstance Win32_Service -Filter "Name='blindfold'"
    Write-Host "  State $($s.State), StartMode $($s.StartMode), StartName $($s.StartName), ProcessId $($s.ProcessId)"
    Write-Host "  PathName $($s.PathName)"
    (sc.exe qfailure blindfold) + (sc.exe qfailureflag blindfold) | Where-Object { $_ -match 'RESTART|RESET|FAILURE_ACTIONS_ON' } | ForEach-Object { Write-Host "  $($_.Trim())" }
    Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  UDP $($_.LocalAddress):53 pid $($_.OwningProcess)" }
    Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  TCP $($_.LocalAddress):53 pid $($_.OwningProcess)" }
    Write-Host "  händelsekällan blindfold: $([Diagnostics.EventLog]::SourceExists('blindfold'))"
    Rubrik "åtkomst för $DATA och tillstand"
    (Oem { icacls $DATA }) | Where-Object { $_.Trim() } | ForEach-Object { Write-Host "  $_" }
    (Oem { icacls (Join-Path $DATA 'tillstand') }) | Where-Object { $_.Trim() } | ForEach-Object { Write-Host "  $_" }
    $sidT = (New-Object Security.Principal.NTAccount 'NT SERVICE\blindfold').Translate([Security.Principal.SecurityIdentifier]).Value
    $h = (New-Object Security.Cryptography.SHA1Managed).ComputeHash([Text.Encoding]::Unicode.GetBytes('BLINDFOLD'))
    $sidR = 'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($h, $_ * 4) }) -join '-')
    Rubrik 'tjänstens konto'
    Write-Host "  NT SERVICE\blindfold = $sidT; uträknat av installationen: $sidR; sc.exe showsid: $(((Oem { sc.exe showsid blindfold }) | Where-Object { $_ -match 'S-1-5-80' }) -replace '.*(S-1-5-80[-0-9]+).*', '$1')"
    if ($sidT -ne $sidR) { $kod = 1 }
    $skriv = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($p in $DATA, (Join-Path $DATA 'dns-fore.json'), (Join-Path $DATA 'witness.json'), (Join-Path $DATA 'tillstand')) {
      $r = @((Get-Acl -LiteralPath $p).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $sidT })
      $s = @($r | Where-Object { [int64]$_.FileSystemRights -band $skriv })
      Write-Host ("  {0}: poster för tjänsten {1}, varav med skrivrätt {2}" -f $p, $r.Count, $s.Count)
      if ($p -like '*tillstand') { if ($s.Count -eq 0) { $kod = 1 } } elseif ($r.Count -gt 0) { $kod = 1 }
    }
    Rubrik 'processer med tjänstens SID (installationens egen sökning)'
    $Torrkorning = $false; $Rot = ''
    . (Join-Path $PROG 'gemensamt.ps1')
    $ErrorActionPreference = 'Stop'
    $alla = @(Sys 'Lista-Processer')
    $hittade = @($alla | Where-Object { $_.Sid -eq $sidT })
    Write-Host ("  {0} processer; utan SID: {1}" -f $alla.Count, ((@($alla | Where-Object { -not $_.Sid }) | ForEach-Object { "pid $($_.Id) namn '$($_.Namn)' förälder $($_.Foralder)" }) -join '; '))
    $tpid = [int](Get-CimInstance Win32_Service -Filter "Name='blindfold'").ProcessId
    Write-Host ("  {0}; tjänstens process enligt tjänsthanteraren: {1}" -f (($hittade | ForEach-Object { "$($_.Namn) ($($_.Id))" }) -join ', '), $tpid)
    if (@($hittade | Where-Object { [int]$_.Id -eq $tpid }).Count -ne 1) { $kod = 1 }
    Rubrik 'filer som tjänsten har skrivit i tillstand'
    $filer = @(Get-ChildItem -LiteralPath (Join-Path $DATA 'tillstand') -Force)
    foreach ($f in $filer) { Write-Host ("  {0,-26} ägare {1}" -f $f.Name, (Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value) }
    $cur = $filer | Where-Object { $_.Name -eq 'CURRENT' }
    if (-not $cur -or (Get-Acl -LiteralPath $cur.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sidT) { $kod = 1 }
    if (@(Get-ChildItem -LiteralPath $DATA -Force | Where-Object { $_.Name -notin 'dns-fore.json', 'dns-fore-aterstalld.json', 'witness.json', 'tillstand' }).Count -gt 0) {
      Write-Host "  andra poster i $($DATA): $((Get-ChildItem -LiteralPath $DATA -Force).Name -join ', ')"; $kod = 1
    }
  }
  'andra-kanalen' {
    Rubrik 'den andra kanalen i blindfold status'
    $rader = @(& (Join-Path $PROG 'blindfold.exe') status 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -like '*andra kanal*' })
    $rader | ForEach-Object { Write-Host "  | $_" }
    if (-not ($rader -contains "andra kanalen: på ($($KONF.vittne2))")) { $kod = 1 }
    if (-not ($rader | Where-Object { $_ -like 'andra kanalen nåddes senast:*' })) { $kod = 1 }
    if (-not ($rader -contains 'inga versioner väntar på andra kanalen')) { $kod = 1 }
    Rubrik 'andra-kanalen.json'
    Get-Content -LiteralPath (Join-Path $DATA 'tillstand\andra-kanalen.json') -Raw -Encoding UTF8 | Write-Host
  }
  'status' {
    Rubrik 'blindfold status'
    & (Join-Path $PROG 'blindfold.exe') status 2>&1 | ForEach-Object { Write-Host "  | $_" }
    Write-Host "  slutkod $LASTEXITCODE"
    $varn = @(& (Join-Path $PROG 'blindfold.exe') status 2>&1 | Where-Object { "$_" -like 'varning: nätgränssnitt*' -or "$_" -like 'obs: DNS går genom Mullvad*' })
    if ($Arg -eq 'varning' -and $varn.Count -eq 0) { $kod = 1 }
    if ($Arg -eq 'ingen' -and $varn.Count -ne 0) { $kod = 1 }
  }
  'krasch' {
    $p1 = (Get-CimInstance Win32_Service -Filter "Name='blindfold'").ProcessId
    Rubrik "tjänstens process $p1 avbryts (taskkill /F)"
    taskkill.exe /F /PID $p1 | Out-Null
    $t0 = Get-Date
    $ok = Vanta-Pa 60 { $p2 = (Get-CimInstance Win32_Service -Filter "Name='blindfold'").ProcessId; $p2 -gt 0 -and $p2 -ne $p1 -and ((Svar $KONF.provnamn 'A' '') -notlike 'fel*') }
    $p2 = (Get-CimInstance Win32_Service -Filter "Name='blindfold'").ProcessId
    Write-Host ("  ny process {0}, svarar genom Windows namnupplösning efter {1:N1} s: {2}" -f $p2, ((Get-Date) - $t0).TotalSeconds, $ok)
    if (-not $ok) { $kod = 1 }
  }
  'kort-av-pa' {
    $k = Get-NetAdapter -Name $Arg
    Rubrik "nätkortet $Arg stängs av och slås på"
    Disable-NetAdapter -Name $Arg -Confirm:$false
    Write-Host "  avstängt: $((Get-NetAdapter -Name $Arg).Status)"
    Enable-NetAdapter -Name $Arg -Confirm:$false
    $ok = Vanta-Pa 60 { (Get-NetAdapter -Name $Arg).Status -eq 'Up' -and (Get-NetIPAddress -InterfaceIndex $k.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' }) }
    Write-Host "  påslaget: $((Get-NetAdapter -Name $Arg).Status), DNS IPv4 $((Get-DnsClientServerAddress -InterfaceIndex $k.ifIndex -AddressFamily IPv4).ServerAddresses -join ','), IPv6 $((Get-DnsClientServerAddress -InterfaceIndex $k.ifIndex -AddressFamily IPv6).ServerAddresses -join ',')"
    $s = Svar $KONF.provnamn 'A' ''
    Write-Host "  A via Windows egen namnupplösning: $s"
    if (-not $ok -or $s -like 'fel*') { $kod = 1 }
  }
  'vanta-kort' {
    # Väntar på nätkortet med MAC-adressen ARG (uppe och med en IPv4-adress från DHCP).
    $ok = Vanta-Pa 120 { $k = Kort-Mac $Arg; $k -and $k.Status -eq 'Up' -and (Get-NetIPAddress -InterfaceIndex $k.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' }) }
    $k = Kort-Mac $Arg
    if ($k) { Write-Host "  nätkortet $Arg är $($k.Name) ($($k.InterfaceGuid)), $($k.Status), DNS IPv4 $((Get-DnsClientServerAddress -InterfaceIndex $k.ifIndex -AddressFamily IPv4).ServerAddresses -join ',')" }
    if (-not $ok) { Write-Host "  nätkortet $Arg kom inte upp"; $kod = 1 }
  }
  'vanta-borta' {
    $ok = Vanta-Pa 60 { -not (Get-NetAdapter -IncludeHidden | Where-Object { $_.MacAddress -eq $Arg -and $_.Status -ne 'Not Present' }) }
    Write-Host "  nätkortet $Arg är borta: $ok"
    if (-not $ok) { $kod = 1 }
  }
  'kort-mac-av' { $k = Kort-Mac $Arg; Disable-NetAdapter -Name $k.Name -Confirm:$false; Write-Host "  $($k.Name) avstängt: $((Get-NetAdapter -Name $k.Name).Status)" }
  'kort-mac-pa' {
    $k = Get-NetAdapter | Where-Object { $_.MacAddress -eq $Arg } | Select-Object -First 1
    Enable-NetAdapter -Name $k.Name -Confirm:$false
    $ok = Vanta-Pa 60 { (Get-NetAdapter -Name $k.Name).Status -eq 'Up' }
    Write-Host "  $($k.Name) påslaget: $((Get-NetAdapter -Name $k.Name).Status)"
    if (-not $ok) { $kod = 1 }
  }
  'nrpt-pa' {
    Add-DnsClientNrptRule -Namespace $KONF.provnamn -NameServers '192.0.2.1'
    Write-Host '  en regel för namnupplösning (NRPT) skickar provnamnet till 192.0.2.1, som inte svarar'
  }
  'nrpt-av' {
    Get-DnsClientNrptRule | Remove-DnsClientNrptRule -Force
    Write-Host "  NRPT-regler kvar: $(@(Get-DnsClientNrptRule).Count)"
  }
  'tjanst' {
    $s = Get-CimInstance Win32_Service -Filter "Name='blindfold'"
    if ($s) { Write-Host "  tjänsten blindfold: State $($s.State), StartMode $($s.StartMode)" } else { Write-Host '  tjänsten blindfold finns inte' }
    if ($Arg -eq 'stoppad' -and (-not $s -or $s.State -ne 'Stopped' -or $s.StartMode -ne 'Disabled')) { $kod = 1 }
    if ($Arg -eq 'saknas' -and $s) { $kod = 1 }
  }
  'borta' {
    Rubrik 'efter avinstallationen'
    $s = Get-Service blindfold -ErrorAction SilentlyContinue
    $k = [Diagnostics.EventLog]::SourceExists('blindfold')
    $p = Test-Path -LiteralPath $PROG
    Write-Host "  tjänsten finns: $([bool]$s); händelsekällan finns: $k; $PROG finns: $p"
    if (Test-Path -LiteralPath $DATA) {
      Write-Host "  $DATA ligger kvar:"
      Get-ChildItem -LiteralPath $DATA -Force | ForEach-Object { Write-Host "    $($_.Name)" }
    } else { Write-Host "  $DATA finns inte" }
    if ($s -or $k -or $p) { $kod = 1 }
    if ($Arg -eq 'rensad' -and (Test-Path -LiteralPath $DATA)) { $kod = 1 }
  }
  default { Write-Host "okänt steg: $Steg"; $kod = 2 }
}
exit $kod
