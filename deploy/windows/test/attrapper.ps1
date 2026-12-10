# Attrapper för torrkörningen av installera.ps1 och avinstallera.ps1.
#
# Läses in med punkt av testet (deploy/windows/test/test-installera.ps1)
# innan skriptet körs. Varje attrapp har samma namn som kommandot den står
# för. Inget i datorn läses eller ändras: tillståndet (nätgränssnitt, tjänst,
# händelsekälla, Mullvad) ligger i JSON-filen ATTRAPP_TILLSTAND, och varje
# kommando som ändrar något skrivs som en rad i ATTRAPP_LOGG, med sökvägen
# ATTRAPP_W utbytt mot W. mullvad finns bara när ATTRAPP_MULLVAD är 1, och
# skripten kör den bara när testet också har lagt en mullvad.exe med rätt
# ägare och åtkomstlista under -Rot (eller på ATTRAPP_MULLVAD_PLATS).
#
# Fel och avvikelser styrs med miljövariabler:
#   ATTRAPP_HEADER=fel          servern svarar inte på /v1/header
#   ATTRAPP_SVARAR=nej|inte-v6  tjänsten svarar inte (alls, eller inte på ::1)
#   ATTRAPP_PROVNAMN=saknas     tjänsten svarar SERVFAIL på provnamnet
#   ATTRAPP_SVAR6=annat         ::1 ger ett annat svar än 127.0.0.1
#   ATTRAPP_EXAKT=nej           svaret upprepar inte frågan exakt
#   ATTRAPP_TJANST_KOR_INTE=1   tjänsten stannar direkt efter start
#   ATTRAPP_PORT=annan|jokare|tom  lyssnarna på port 53
#   ATTRAPP_SET_FEL=INDEX       växlingen till 127.0.0.1 misslyckas på gränssnittet
#   ATTRAPP_SET_IGNORERA=INDEX  växlingen "lyckas" men ändrar inget
#   ATTRAPP_ATERSTALL_FEL=INDEX ResetServerAddresses misslyckas på gränssnittet
#   ATTRAPP_SYSTEM=annan        Windows namnupplösning går någon annanstans
#   ATTRAPP_MULLVAD_GET=blockad|egen|okand|okand_forst
#   ATTRAPP_MULLVAD_FEL=custom|default
#   ATTRAPP_MULLVAD_SIGN=osignerad|annan|ogiltig  signaturen på mullvad.exe (annars giltig, Mullvad VPN AB)
#   ATTRAPP_MULLVAD_PLATS=KATALOG  InstallLocation i Mullvads avinstallationsnyckel
#   ATTRAPP_STOPP_FEL=1         tjänsten går inte att stoppa (och blir kvar efter sc.exe delete)
#   ATTRAPP_PROC_FEL=1          processerna går inte att räkna upp
#   ATTRAPP_NULLSID=1           en process utan SID (oläsbart konto)
#   ATTRAPP_TA_BORT_FEL=1       borttagningen av tillstand misslyckas (inget tas bort)
#   ATTRAPP_BARN=envis|dor      en barnprocess som tjänstens konto blir kvar efter stoppet;
#                               envis går inte att avsluta, dor avslutas av Stop-Process

function Attrapp-Las { return (Get-Content -LiteralPath $env:ATTRAPP_TILLSTAND -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Attrapp-Spara($T) {
  [IO.File]::WriteAllText($env:ATTRAPP_TILLSTAND, (ConvertTo-Json -InputObject $T -Depth 8), (New-Object Text.UTF8Encoding $false))
}
function Attrapp-Logga([string]$Rad) {
  if ($env:ATTRAPP_W) { $Rad = $Rad.Replace($env:ATTRAPP_W, 'W') }
  [IO.File]::AppendAllText($env:ATTRAPP_LOGG, $Rad + "`n", (New-Object Text.UTF8Encoding $false))
}
function Attrapp-Varde($V) {
  if ($V -is [array]) { return (@($V) -join ',') }
  if ($V -is [hashtable]) { return (($V.Keys | Sort-Object | ForEach-Object { "$_=$($V[$_])" }) -join ';') }
  if ($V -is [Management.Automation.SwitchParameter] -or $V -is [bool]) { return '' }
  return [string]$V
}
# NAMN -Param värde ... med parametrarna i bokstavsordning, utan ErrorAction.
function Attrapp-Rad([string]$Namn, $Bundna) {
  $d = @($Namn)
  foreach ($k in ($Bundna.Keys | Sort-Object)) {
    if ($k -eq 'ErrorAction' -or $k -eq 'WarningAction') { continue }
    $v = Attrapp-Varde $Bundna[$k]
    if ($v -eq '') { $d += "-$k" } else { $d += "-$k $v" }
  }
  return ($d -join ' ')
}
function Attrapp-Delad($T) {
  if ($null -eq $T) { return ,([string[]]@()) }
  return ,([string[]]@(([string]$T).Trim() -split '[,\s]+' | Where-Object { $_ -ne '' }))
}
function Attrapp-Adapter($T, [int]$Index) { return (@($T.adaptrar) | Where-Object { [int]$_.ifIndex -eq $Index } | Select-Object -First 1) }
function Attrapp-Bunden($A) { return ($A -and ($A.Status -eq 'Up' -or $A.Status -eq 'Disconnected')) }
function Attrapp-Eff($A, [int]$Familj) {
  if ($Familj -eq 4) { $r = $A.reg4; $d = $A.dhcp4 } else { $r = $A.reg6; $d = $A.dhcp6 }
  $l = Attrapp-Delad $r
  if ($l.Count -gt 0) { return ,$l }
  return ,(Attrapp-Delad $d)
}
function Attrapp-Dnsfel([int]$Kod) { throw (New-Object ComponentModel.Win32Exception $Kod) }

# --- Nätgränssnitten -----------------------------------------------------------

function Get-NetAdapter {
  [CmdletBinding()] param([switch]$IncludeHidden)
  # Status Borttagen: kortet är borta men Windows har kvar dess nyckel i registret.
  foreach ($a in @((Attrapp-Las).adaptrar | Where-Object { $_.Status -ne 'Borttagen' })) {
    [pscustomobject]@{ Name = $a.Name; ifIndex = [int]$a.ifIndex; InterfaceGuid = $a.InterfaceGuid; Status = $a.Status; InterfaceDescription = $a.InterfaceDescription }
  }
}

function Get-NetIPInterface {
  [CmdletBinding()] param([int]$InterfaceIndex = 0)
  $t = Attrapp-Las
  $l = @([pscustomobject]@{ ifIndex = 1; InterfaceAlias = 'Loopback Pseudo-Interface 1'; AddressFamily = 'IPv4'; ConnectionState = 'Connected' },
         [pscustomobject]@{ ifIndex = 1; InterfaceAlias = 'Loopback Pseudo-Interface 1'; AddressFamily = 'IPv6'; ConnectionState = 'Connected' })
  foreach ($a in @($t.adaptrar)) {
    if (-not (Attrapp-Bunden $a)) { continue }
    $cs = 'Disconnected'; if ($a.Status -eq 'Up') { $cs = 'Connected' }
    if ($a.v4) { $l += [pscustomobject]@{ ifIndex = [int]$a.ifIndex; InterfaceAlias = $a.Name; AddressFamily = 'IPv4'; ConnectionState = $cs } }
    if ($a.v6) { $l += [pscustomobject]@{ ifIndex = [int]$a.ifIndex; InterfaceAlias = $a.Name; AddressFamily = 'IPv6'; ConnectionState = $cs } }
  }
  $l | Where-Object { $InterfaceIndex -eq 0 -or $_.ifIndex -eq $InterfaceIndex }
}

function Attrapp-Nyckel([string]$Path) {
  if ($Path -notmatch '\\Services\\(Tcpip6?)\\Parameters\\Interfaces\\(\{[0-9A-Fa-f-]+\})$') { throw "attrapp: oväntad registernyckel $Path" }
  $f = 4; if ($Matches[1] -eq 'Tcpip6') { $f = 6 }
  return @{ Familj = $f; Guid = $Matches[2] }
}

function Get-ItemProperty {
  [CmdletBinding()] param([string]$Path)
  $n = Attrapp-Nyckel $Path
  $a = @((Attrapp-Las).adaptrar) | Where-Object { $_.InterfaceGuid -eq $n.Guid } | Select-Object -First 1
  if (-not $a) { return }
  if ($n.Familj -eq 4) { $r = $a.reg4; $d = $a.dhcp4 } else { $r = $a.reg6; $d = $a.dhcp6 }
  $o = [pscustomobject]@{ DhcpNameServer = $d }
  if ($null -ne $r) { $o | Add-Member -NotePropertyName NameServer -NotePropertyValue $r }
  return $o
}

function Set-ItemProperty {
  [CmdletBinding()] param([string]$Path, [string]$Name, [object]$Value)
  Attrapp-Logga (Attrapp-Rad 'Set-ItemProperty' $PSBoundParameters)
  if ($Name -ne 'NameServer') { throw "attrapp: oväntat värde $Name" }
  $n = Attrapp-Nyckel $Path
  $t = Attrapp-Las
  $a = @($t.adaptrar) | Where-Object { $_.InterfaceGuid -eq $n.Guid } | Select-Object -First 1
  if (-not $a) { throw "attrapp: nyckeln finns inte: $Path" }
  if ($n.Familj -eq 4) { $a.reg4 = [string]$Value } else { $a.reg6 = [string]$Value }
  Attrapp-Spara $t
}

function Get-DnsClientServerAddress {
  [CmdletBinding()] param([int]$InterfaceIndex, [string]$AddressFamily)
  $a = Attrapp-Adapter (Attrapp-Las) $InterfaceIndex
  if (-not (Attrapp-Bunden $a)) { return }
  $f = 4; if ($AddressFamily -eq 'IPv6') { $f = 6 }
  if (($f -eq 4 -and -not $a.v4) -or ($f -eq 6 -and -not $a.v6)) { return }
  [pscustomobject]@{ InterfaceIndex = $InterfaceIndex; AddressFamily = $AddressFamily; ServerAddresses = (Attrapp-Eff $a $f) }
}

function Set-DnsClientServerAddress {
  [CmdletBinding()] param([int]$InterfaceIndex, [string[]]$ServerAddresses, [switch]$ResetServerAddresses)
  Attrapp-Logga (Attrapp-Rad 'Set-DnsClientServerAddress' $PSBoundParameters)
  $t = Attrapp-Las
  $a = Attrapp-Adapter $t $InterfaceIndex
  if (-not (Attrapp-Bunden $a)) { throw "attrapp: inget gränssnitt med index $InterfaceIndex" }
  if ($ResetServerAddresses) {
    if ($env:ATTRAPP_ATERSTALL_FEL -eq [string]$InterfaceIndex) { throw 'attrapp: ResetServerAddresses misslyckades' }
    $a.reg4 = ''; $a.reg6 = ''
  } else {
    if ($env:ATTRAPP_SET_FEL -eq [string]$InterfaceIndex -and $ServerAddresses -contains '127.0.0.1') { throw 'attrapp: Set-DnsClientServerAddress misslyckades' }
    if ($env:ATTRAPP_SET_IGNORERA -eq [string]$InterfaceIndex -and $ServerAddresses -contains '127.0.0.1') { return }
    $v4 = @($ServerAddresses | Where-Object { $_ -notmatch ':' })
    $v6 = @($ServerAddresses | Where-Object { $_ -match ':' })
    if ($v4.Count -gt 0) { $a.reg4 = $v4 -join ',' }
    if ($v6.Count -gt 0) { $a.reg6 = $v6 -join ',' }
  }
  Attrapp-Spara $t
}

function Clear-DnsClientCache { [CmdletBinding()] param() Attrapp-Logga 'Clear-DnsClientCache' }

# --- Namnupplösning ---------------------------------------------------------------

function Attrapp-Tjansten-Svarar([string]$Adress) {
  $t = Attrapp-Las
  if (-not $t.tjanst -or $t.tjanst.Status -ne 'Running') { return $false }
  if ($env:ATTRAPP_SVARAR -eq 'nej') { return $false }
  if ($env:ATTRAPP_SVARAR -eq 'inte-v6' -and $Adress -eq '::1') { return $false }
  return $true
}

function Resolve-DnsName {
  [CmdletBinding()] param([string]$Name, [string]$Type, [string]$Server, [switch]$DnsOnly, [switch]$QuickTimeout)
  $t = Attrapp-Las
  $tillTjansten = $false
  if ($Server -eq '127.0.0.1' -or $Server -eq '::1') { $tillTjansten = $true }
  elseif (-not $Server -and $env:ATTRAPP_SYSTEM -ne 'annan') {
    if ($t.PSObject.Properties['mullvad'] -and $t.mullvad -eq 'custom') { $tillTjansten = $true }
    else {
      $uppe = @($t.adaptrar | Where-Object { $_.Status -eq 'Up' -and $_.v4 })
      if ($uppe.Count -gt 0 -and @($uppe | Where-Object { (Attrapp-Eff $_ 4)[0] -ne '127.0.0.1' }).Count -eq 0) { $tillTjansten = $true }
    }
  }
  if (-not $tillTjansten) {
    return [pscustomobject]@{ Name = $Name; Type = 'A'; IPAddress = '203.0.113.7' }
  }
  $adr = $Server; if (-not $adr) { $adr = '127.0.0.1' }
  if (-not (Attrapp-Tjansten-Svarar $adr)) { Attrapp-Dnsfel 1460 }
  if ($Name -like '*.blindfold-prov.invalid') { Attrapp-Dnsfel 9003 }
  if ($env:ATTRAPP_PROVNAMN -eq 'saknas') { Attrapp-Dnsfel 9002 }
  $ip = '192.0.2.10'
  if ($env:ATTRAPP_SVAR6 -eq 'annat' -and $adr -eq '::1') { $ip = '192.0.2.99' }
  return @([pscustomobject]@{ Name = $Name; Type = 'CNAME'; NameHost = 'x' },
           [pscustomobject]@{ Name = $Name; Type = 'A'; IPAddress = $ip },
           [pscustomobject]@{ Name = $Name; Type = 'A'; IPAddress = '192.0.2.11' })
}

function Fraga-Dns {
  [CmdletBinding()] param([string]$Adress, [string]$Namn, [int]$Typ)
  if (-not (Attrapp-Tjansten-Svarar $Adress)) { return $null }
  $exakt = $env:ATTRAPP_EXAKT -ne 'nej'
  if ($Namn -like '*.blindfold-prov.invalid') { return [pscustomobject]@{ Rcode = 3; Exakt = $exakt; Adresser = [string[]]@() } }
  if ($env:ATTRAPP_PROVNAMN -eq 'saknas') { return [pscustomobject]@{ Rcode = 2; Exakt = $exakt; Adresser = [string[]]@() } }
  $ip = '192.0.2.10'
  if ($env:ATTRAPP_SVAR6 -eq 'annat' -and $Adress -eq '::1') { $ip = '192.0.2.99' }
  return [pscustomobject]@{ Rcode = 0; Exakt = $exakt; Adresser = [string[]]@(@($ip, '192.0.2.11') | Sort-Object) }
}

function Attrapp-Lyssnare([string]$Proto) {
  $t = Attrapp-Las
  if (-not $t.tjanst -or $t.tjanst.Status -ne 'Running') { return }
  $l = @()
  switch ($env:ATTRAPP_PORT) {
    'tom' { }
    'annan' { $l = @(@('127.0.0.1', 999), @('::1', 4242)) }
    'jokare' { $l = @(@('127.0.0.1', 4242), @('::1', 4242), @('0.0.0.0', 31)) }
    default { $l = @(@('127.0.0.1', 4242), @('::1', 4242), @('192.168.122.50', 77)) }
  }
  foreach ($x in $l) { [pscustomobject]@{ LocalAddress = $x[0]; LocalPort = 53; OwningProcess = $x[1] } }
}
function Get-NetUDPEndpoint { [CmdletBinding()] param([int]$LocalPort) Attrapp-Lyssnare 'udp' }
function Get-NetTCPConnection { [CmdletBinding()] param([int]$LocalPort, [string]$State) Attrapp-Lyssnare 'tcp' }

function Invoke-WebRequest {
  [CmdletBinding()] param([string]$Uri, [switch]$UseBasicParsing, [int]$TimeoutSec)
  # Ett värdnamn skulle slås upp genom datorns DNS: det får skriptet aldrig göra.
  if ($Uri -match '^https?://[^/\[]*[A-Za-z]') { Attrapp-Logga "Invoke-WebRequest med värdnamn $Uri"; throw "attrapp: Invoke-WebRequest med värdnamn $Uri" }
  if ($env:ATTRAPP_HEADER -eq 'fel') { throw 'attrapp: anslutningen nekades' }
  if ($Uri -notmatch '/v1/header$') { throw "attrapp: oväntad URL $Uri" }
  return [pscustomobject]@{ StatusCode = 200; Content = '{"db_version": 1}' }
}

# --- Tjänsten -----------------------------------------------------------------------

function Get-Service {
  [CmdletBinding()] param([string]$Name)
  $t = Attrapp-Las
  if (-not $t.tjanst) {
    if ($ErrorActionPreference -ne 'SilentlyContinue') { throw "attrapp: tjänsten $Name finns inte" }
    return
  }
  [pscustomobject]@{ Name = $Name; Status = $t.tjanst.Status; StartType = $t.tjanst.StartType }
}

function New-Service {
  [CmdletBinding()] param([string]$Name, [string]$DisplayName, [string]$Description, [string]$BinaryPathName, [string]$StartupType)
  Attrapp-Logga (Attrapp-Rad 'New-Service' $PSBoundParameters)
  $t = Attrapp-Las
  if ($t.tjanst) { throw 'attrapp: tjänsten finns redan' }
  $t.tjanst = [pscustomobject]@{ BinPath = $BinaryPathName; StartType = $StartupType; Status = 'Stopped'; StartName = 'LocalSystem' }
  Attrapp-Spara $t
}

# Processerna (pid, namn, ägarens SID) ligger i tillståndets lista processer.
function Attrapp-Tjanst-Sid {
  $h = (New-Object Security.Cryptography.SHA1Managed).ComputeHash([Text.Encoding]::Unicode.GetBytes('BLINDFOLD'))
  return 'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($h, $_ * 4) }) -join '-')
}
function Attrapp-Processer($T) { if ($T.PSObject.Properties['processer']) { @($T.processer) | Where-Object { $_ -and $_.PSObject.Properties['Id'] } } }
function Attrapp-Satt-Processer($T, $L) {
  if ($T.PSObject.Properties['processer']) { $T.processer = @($L) } else { $T | Add-Member -NotePropertyName processer -NotePropertyValue @($L) }
}

function Start-Service {
  [CmdletBinding()] param([string]$Name)
  Attrapp-Logga (Attrapp-Rad 'Start-Service' $PSBoundParameters)
  $t = Attrapp-Las
  if (-not $t.tjanst) { throw 'attrapp: ingen tjänst' }
  if ($t.tjanst.StartType -eq 'Disabled') { throw 'attrapp: tjänsten är Disabled och kan inte startas' }
  $t.tjanst.Status = 'Running'
  $l = @(Attrapp-Processer $t | Where-Object { [int]$_.Id -ne 4242 })
  $l += [pscustomobject]@{ Id = 4242; Namn = 'blindfold-daemon'; Sid = (Attrapp-Tjanst-Sid); Envis = $false }
  if ($env:ATTRAPP_TJANST_KOR_INTE -eq '1') { $t.tjanst.Status = 'Stopped'; $l = @($l | Where-Object { [int]$_.Id -ne 4242 }) }
  Attrapp-Satt-Processer $t $l
  Attrapp-Spara $t
}

# Alla processer: kärnans (PID 0 utan SID, PID 4 som SYSTEM), tjänstens och
# andras ur tillståndet, och med ATTRAPP_NULLSID=1 en process utan SID.
# ATTRAPP_PROC_FEL=1: uppräkningen misslyckas.
function Lista-Processer {
  [CmdletBinding()] param()
  if ($env:ATTRAPP_PROC_FEL -eq '1') { throw 'attrapp: WTSEnumerateProcessesEx misslyckades' }
  [pscustomobject]@{ Id = 0; Namn = ''; Sid = $null; Foralder = 0 }
  [pscustomobject]@{ Id = 4; Namn = 'System'; Sid = 'S-1-5-18'; Foralder = 0 }
  [pscustomobject]@{ Id = 700; Namn = 'csrss.exe'; Sid = 'S-1-5-18'; Foralder = 600 }
  [pscustomobject]@{ Id = 900; Namn = 'explorer.exe'; Sid = 'S-1-5-21-1-2-3-1001'; Foralder = 800 }
  if ($env:ATTRAPP_NULLSID -eq '1') { [pscustomobject]@{ Id = 6161; Namn = 'okand.exe'; Sid = $null; Foralder = 900 } }
  @(Attrapp-Processer (Attrapp-Las)) | ForEach-Object { [pscustomobject]@{ Id = [int]$_.Id; Namn = $_.Namn; Sid = $_.Sid; Foralder = 600 } }
}

# Borttagningen genom handtag görs på riktigt under testets rot (gemensamt.ps1
# är inläst i skriptet som anropar). Med ATTRAPP_TA_BORT_FEL=1 misslyckas den
# för tillstand utan att något tas bort och utan att något handtag är öppet.
function Ta-Bort-Genom-Handtag {
  [CmdletBinding()] param([string]$Sokvag)
  Attrapp-Logga ('Ta-Bort-Genom-Handtag ' + (Split-Path -Leaf $Sokvag))
  if ($env:ATTRAPP_TA_BORT_FEL -eq '1' -and (Split-Path -Leaf $Sokvag) -eq 'tillstand') { throw 'attrapp: en post gick inte att ta bort' }
  Ta-Bort-Via-Handtag $Sokvag
}

function Stop-Process {
  [CmdletBinding()] param([int]$Id, [switch]$Force)
  Attrapp-Logga (Attrapp-Rad 'Stop-Process' $PSBoundParameters)
  $t = Attrapp-Las
  $p = @(Attrapp-Processer $t) | Where-Object { [int]$_.Id -eq $Id } | Select-Object -First 1
  if (-not $p) { throw "attrapp: ingen process $Id" }
  if ($p.Envis) { throw "attrapp: åtkomst nekad för process $Id" }
  Attrapp-Satt-Processer $t @(Attrapp-Processer $t | Where-Object { [int]$_.Id -ne $Id })
  Attrapp-Spara $t
}

function Stop-Service {
  [CmdletBinding()] param([string]$Name, [switch]$Force)
  Attrapp-Logga (Attrapp-Rad 'Stop-Service' $PSBoundParameters)
  $t = Attrapp-Las
  if (-not $t.tjanst) { throw 'attrapp: ingen tjänst' }
  if ($env:ATTRAPP_STOPP_FEL -eq '1') { throw 'attrapp: tjänsten stannar inte' }
  $t.tjanst.Status = 'Stopped'
  $l = @(Attrapp-Processer $t | Where-Object { [int]$_.Id -ne 4242 })
  if ($env:ATTRAPP_BARN -eq 'envis' -or $env:ATTRAPP_BARN -eq 'dor') {
    if (-not @($l | Where-Object { [int]$_.Id -eq 5151 }).Count) {
      $l += [pscustomobject]@{ Id = 5151; Namn = 'barn'; Sid = (Attrapp-Tjanst-Sid); Envis = ($env:ATTRAPP_BARN -eq 'envis') }
    }
  }
  Attrapp-Satt-Processer $t $l
  Attrapp-Spara $t
}

function Set-Service {
  [CmdletBinding()] param([string]$Name, [string]$StartupType)
  Attrapp-Logga (Attrapp-Rad 'Set-Service' $PSBoundParameters)
  $t = Attrapp-Las
  if (-not $t.tjanst) { throw 'attrapp: ingen tjänst' }
  $t.tjanst.StartType = $StartupType
  Attrapp-Spara $t
}

function Get-CimInstance {
  [CmdletBinding()] param([string]$ClassName, [string]$Filter)
  $t = Attrapp-Las
  if (-not $t.tjanst) { return }
  $p = 0; if ($t.tjanst.Status -eq 'Running') { $p = 4242 }
  [pscustomobject]@{ Name = 'blindfold'; ProcessId = $p; PathName = $t.tjanst.BinPath; StartName = $t.tjanst.StartName }
}

function Invoke-CimMethod {
  [CmdletBinding()] param([object]$InputObject, [string]$MethodName, [hashtable]$Arguments)
  Attrapp-Logga ("Invoke-CimMethod $MethodName " + (Attrapp-Varde $Arguments))
  $t = Attrapp-Las
  if ($MethodName -ne 'Change' -or -not $t.tjanst) { throw 'attrapp: oväntat anrop' }
  $t.tjanst.BinPath = $Arguments.PathName
  Attrapp-Spara $t
  return [pscustomobject]@{ ReturnValue = 0 }
}

function sc.exe {
  Attrapp-Logga ('sc.exe ' + ($args -join ' '))
  $t = Attrapp-Las
  switch ($args[0]) {
    'config' { if ($t.tjanst) { $t.tjanst.StartName = $args[3] } }
    'delete' { if ($env:ATTRAPP_STOPP_FEL -ne '1') { $t.tjanst = $null } }
  }
  Attrapp-Spara $t
  $global:LASTEXITCODE = 0
  '[SC] attrapp SUCCESS'
}

function icacls.exe {
  Attrapp-Logga ('icacls.exe ' + ($args -join ' '))
  $global:LASTEXITCODE = 0
}

function Test-EventLogSource { [CmdletBinding()] param([string]$Source) return [bool](Attrapp-Las).kalla }
function New-EventLog {
  [CmdletBinding()] param([string]$LogName, [string]$Source)
  Attrapp-Logga (Attrapp-Rad 'New-EventLog' $PSBoundParameters)
  $t = Attrapp-Las; $t.kalla = $true; Attrapp-Spara $t
}
function Remove-EventLog {
  [CmdletBinding()] param([string]$Source)
  Attrapp-Logga (Attrapp-Rad 'Remove-EventLog' $PSBoundParameters)
  $t = Attrapp-Las; $t.kalla = $false; Attrapp-Spara $t
}

# --- Administratören och posten i Inställningar, Appar ------------------------------

# Administratör utom med ATTRAPP_ADMIN=0.
function Ar-Administrator { [CmdletBinding()] param() return ($env:ATTRAPP_ADMIN -ne '0') }
# Startar inget. Loggar programmet och kommandoraden; ATTRAPP_UPPHOJ=nej är
# Nej på frågan från Windows.
function Starta-Upphojd {
  [CmdletBinding()] param([string]$Fil, [string]$Argument)
  Attrapp-Logga "Starta-Upphojd $Fil $Argument"
  if ($env:ATTRAPP_UPPHOJ -eq 'nej') { throw 'Åtgärden avbröts av användaren (attrapp)' }
}
# Utdata från blindfold.exe --version: ATTRAPP_VERSION (standard 0.1.0, ingen
# för att den gamla versionen inte har --version).
function Las-Version {
  [CmdletBinding()] param([string]$Fil)
  if ($env:ATTRAPP_VERSION -eq 'ingen') { return $null }
  $v = '0.1.0'; if ($env:ATTRAPP_VERSION) { $v = $env:ATTRAPP_VERSION }
  return "blindfold $v"
}
function Attrapp-Satt-App($T, $V) {
  if ($T.PSObject.Properties['app']) { $T.app = $V } else { $T | Add-Member -NotePropertyName app -NotePropertyValue $V }
}
# Posten sparas som tillståndets app; loggen får värdenas namn i ordning.
function Registrera-App {
  [CmdletBinding()] param($Varden)
  Attrapp-Logga ('Registrera-App ' + (@($Varden.Keys) -join ','))
  $t = Attrapp-Las
  $o = [ordered]@{}
  foreach ($k in @($Varden.Keys)) { $o[$k] = $Varden[$k] }
  Attrapp-Satt-App $t ([pscustomobject]$o)
  Attrapp-Spara $t
}
function Avregistrera-App {
  [CmdletBinding()] param()
  Attrapp-Logga 'Avregistrera-App'
  $t = Attrapp-Las; Attrapp-Satt-App $t $null; Attrapp-Spara $t
}

# --- Mullvad ----------------------------------------------------------------------

# Läser inget: signaturen bestäms av ATTRAPP_MULLVAD_SIGN.
function Get-AuthenticodeSignature {
  [CmdletBinding()] param([string]$LiteralPath)
  $mullvad = 'CN=Mullvad VPN AB, O=Mullvad VPN AB, L=Göteborg, S=Västra Götalands län, C=SE'
  switch ($env:ATTRAPP_MULLVAD_SIGN) {
    'osignerad' { return [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
    'annan' { return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Någon annan AB, O=Mullvad VPN AB Fejk' } } }
    'ogiltig' { return [pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = [pscustomobject]@{ Subject = $mullvad } } }
    default { return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = $mullvad } } }
  }
}
function Mullvad-Installationsplats {
  [CmdletBinding()] param()
  if ($env:ATTRAPP_MULLVAD_PLATS) { $env:ATTRAPP_MULLVAD_PLATS }
}

if ($env:ATTRAPP_MULLVAD -eq '1') {
  function mullvad {
    Attrapp-Logga ('mullvad ' + ($args -join ' '))
    $t = Attrapp-Las
    $global:LASTEXITCODE = 0
    $kom = $args -join ' '
    if ($kom -eq 'dns get') {
      switch ($env:ATTRAPP_MULLVAD_GET) {
        'blockad' { "Custom DNS: no`nBlock ads: true`nBlock trackers: false" }
        'egen' { "Custom DNS: yes`nServers:`n9.9.9.9" }
        'okand' { 'något helt annat' }
        'okand_forst' { "Något nytt: ja`nCustom DNS: no`nBlock ads: false" }
        default {
          if ($t.mullvad -eq 'custom') { "Custom DNS: yes`nServers:`n127.0.0.1`n::1" }
          else { "Custom DNS: no`nBlock ads: false`nBlock trackers: false`nBlock malware: false" }
        }
      }
    } elseif ($kom -eq 'dns set custom 127.0.0.1 ::1') {
      if ($env:ATTRAPP_MULLVAD_FEL -eq 'custom') { $global:LASTEXITCODE = 1; 'attrapp: fel'; return }
      $t.mullvad = 'custom'; Attrapp-Spara $t
    } elseif ($kom -eq 'dns set default') {
      if ($env:ATTRAPP_MULLVAD_FEL -eq 'default') { $global:LASTEXITCODE = 1; 'attrapp: fel'; return }
      $t.mullvad = 'default'; Attrapp-Spara $t
    } else {
      $global:LASTEXITCODE = 64; 'attrapp: oväntat mullvad-kommando'
    }
  }
}
