<#
Installerar Blindfold som datorns DNS på Windows.

  Dubbelklicka på Installera Blindfold.cmd, eller i en PowerShell som
  administratör:
  powershell -ExecutionPolicy Bypass -File installera.ps1 [-Server URL] [-PublicKey HEX] [-Witness FIL_ELLER_URL]

Utan flaggor används den publika tjänsten (https://blindfold.404haven.se,
dess nyckel och dess vittne). Skriptet ligger i katalogen med
blindfold-daemon.exe, blindfold.exe, lager3-standard.json, gemensamt.ps1 och
avinstallera.ps1. Skriptet gör detta i ordning:
  1. kontrollerar att servern svarar på /v1/header (bara när -Server har en
     IP-adress, se nedan) och sparar datorns
     DNS-inställningar i C:\ProgramData\Blindfold\dns-fore.json. Finns
     Mullvad sparas utdatan från mullvad dns get; har Mullvad redan egen DNS
     eller ett blockeringsfilter stannar skriptet, utom med
     -TrotsMullvadInstallning. Annars sparas IPv4- och IPv6-servrarna för
     varje nätgränssnitt som är uppe, och om de är inställda för hand eller
     kommer automatiskt (DHCP);
  2. kopierar programmen till C:\Program Files\Blindfold, lägger in
     Blindfold i Inställningar, Appar (nyckeln Blindfold under
     HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall), skapar tjänsten
     blindfold (kontot NT SERVICE\blindfold, startar med Windows och startas
     om efter ett fel) med statuskatalogen
     C:\ProgramData\Blindfold\tillstand, den enda katalog där tjänsten får
     skriva, och startar den;
  3. väntar högst 30 s på att 127.0.0.1 och ::1 svarar NXDOMAIN på ett namn
     under .invalid, med frågan exakt som den ställdes (frågorna går direkt
     över UDP, inte genom Windows namnupplösning), kontrollerar att
     tjänstens process håller port 53 och att namnet i -Provnamn (ett namn
     ur lager 1 eller lager 2) får samma svar på båda adresserna;
  4. växlar datorns DNS: mullvad dns set custom 127.0.0.1 ::1, eller
     127.0.0.1 och ::1 på varje nätgränssnitt som är uppe;
  5. kontrollerar att gränssnitten pekar på 127.0.0.1 och ::1 och att
     Windows egen namnupplösning ger samma svar som tjänsten.
  Misslyckas steg 3, 4 eller 5 läggs DNS-inställningarna tillbaka direkt och
  tjänsten stoppas. Går det inte att lägga tillbaka DNS får tjänsten köra
  vidare, så att datorn har DNS.

En ny körning startar om tjänsten med de nya filerna och tar med
nätgränssnitt som har tillkommit. En inställning som redan är sparad och som
pekar på Blindfold skrivs aldrig över.

  -Server URL        Blindfold-servern (standard https://blindfold.404haven.se), med IP-adress (http://IP:PORT) eller
                     värdnamn (https://blindfold.404haven.se, ett värdnamn
                     bara med https://, eftersom TLS mot namnet är det som
                     visar att den upplösta adressen är rätt). Ett värdnamn
                     löser tjänsten upp själv, genom lager 1 och annars
                     lager 3, aldrig genom datorns DNS (som pekar på
                     tjänsten). Skriptet slår därför inte upp namnet: med
                     värdnamn hoppas kontrollen av servern i steg 1 över, och
                     servern prövas i steg 3 genom tjänsten på 127.0.0.1.
                     Lokala namn (localhost, .lan, .local med flera) går inte.
  -PublicKey HEX     serverns publika nyckel, 64 hexadecimala tecken
                     (standard den publika tjänstens nyckel
                     f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923)
  -Witness KÄLLA     vittnet: en fil (kopieras) eller en URL, med IP-adress
                     eller värdnamn (ett värdnamn bara med https://), standard
                     https://blindfold.404haven.se/v1/witness.json
  -Vittne2 URL|av    den andra kanalen, standard
                     https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json
                     (vittnesrepot, som Blindfold-servern inte styr). En
                     version används bara om den finns där också, med samma
                     kontrollsumma. Tjänsten löser upp värdnamnet som
                     serverns, genom lager 1 och annars lager 3, aldrig
                     genom datorns DNS, och bara med https:// (http bara
                     till 127.0.0.1 eller ::1). av stänger av den: då vilar
                     skyddet mot delad vy bara på serverns vittne och är
                     villkorat
  -Provnamn NAMN     ett namn ur lager 1 eller lager 2 som tjänsten ska
                     svara på (standard google.com)
  -Binarer KATALOG   katalogen med programmen (standard: skriptets katalog)
  -TrotsMullvadInstallning
                     gå vidare fast Mullvad redan har egen DNS eller ett
                     blockeringsfilter (återställningen slår av dem)
  -Fonster           som dubbelklicket (Installera Blindfold.cmd): tar bort
                     markeringen "hämtad från internet" från paketets filer,
                     ber Windows om administratörsrättigheter när de saknas,
                     säger hur det gick och väntar på en tangent
  -Torrkorning -Rot KATALOG
                     för testet: allt skrivs under KATALOG och varje kommando
                     som rör datorn måste vara en attrapp ur BLINDFOLD_ATTRAPPER

Avinstallera: Inställningar, Appar, Installerade appar, Blindfold, eller
C:\Program Files\Blindfold\avinstallera.ps1
#>
param(
  [string]$Server = 'https://blindfold.404haven.se',
  [string]$PublicKey = 'f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923',
  [string]$Witness = 'https://blindfold.404haven.se/v1/witness.json',
  [string]$Vittne2 = 'https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json',
  [string]$Provnamn = 'google.com',
  [string]$Binarer = $PSScriptRoot,
  [switch]$TrotsMullvadInstallning,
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

if ($Fonster) { Kor-I-Fonster $PSCommandPath $PSBoundParameters $true }

Forbered-Lage

# --- Indata --------------------------------------------------------------------

# Namn som tjänsten svarar på lokalt och aldrig slår upp (samma lista som
# is_local_name i blindfold-client).
$LOKALA_ZONER = @('localhost', 'local', 'localdomain', 'lan', 'home.arpa', 'internal', 'invalid', 'test', 'onion', 'alt', 'in-addr.arpa', 'ip6.arpa')
function Ar-Lokalt-Namn([string]$Namn) {
  $n = $Namn.TrimEnd('.').ToLowerInvariant()
  if ($n -notmatch '\.') { return $true }
  foreach ($z in $LOKALA_ZONER) { if ($n -eq $z -or $n.EndsWith('.' + $z)) { return $true } }
  return $false
}

# En URL till servern eller vittnet. Ger värdnamnet, eller $null när värden
# är en IP-adress. Tjänsten lyssnar på port 53 och datorns DNS pekar på den,
# så ett värdnamn löser tjänsten upp själv genom lager 1 och lager 3 (samma
# regel som i blindfold-daemon). Skriptet slår aldrig upp det.
function Kontrollera-Url([string]$Url, [string]$Vad, [switch]$NamnBaraHttps) {
  $u = $null
  if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u) -or ($u.Scheme -ne 'http' -and $u.Scheme -ne 'https')) {
    Die "$Vad ska vara en URL som börjar med http:// eller https://: $Url"
  }
  if ($Url -match '[\s"]') { Die "$Vad får inte innehålla mellanslag eller citattecken" }
  $ip = $null
  if ([Net.IPAddress]::TryParse($u.Host.Trim('[', ']'), [ref]$ip)) { return $null }
  $namn = $u.Host.TrimEnd('.').ToLowerInvariant()
  if ([string]$u.HostNameType -ne 'Dns' -or $namn -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' -or $namn.Length -gt 253) {
    Die "$Vad har ingen giltig värd: $Url"
  }
  if (Ar-Lokalt-Namn $namn) {
    Die "$Vad har ett lokalt namn som värd ($namn). Tjänsten löser upp serverns namn själv genom lager 1 och lager 3 och kan inte lösa upp lokala namn. Ange IP-adressen i stället: $Url"
  }
  if ($NamnBaraHttps -and $u.Scheme -ne 'https') { Die "$Vad med värdnamn ska börja med https://: $Url" }
  return $namn
}

if (-not $Server -or -not $PublicKey -or -not $Witness) {
  Die 'användning: installera.ps1 [-Server URL] [-PublicKey HEX] [-Witness FIL_ELLER_URL] [-Vittne2 URL|av] [-Provnamn NAMN] [-Binarer KATALOG] [-TrotsMullvadInstallning] [-Fonster] (hjälp: -Hjalp)'
}
$Server = $Server.TrimEnd('/')
$SERVERNAMN = Kontrollera-Url $Server '-Server' -NamnBaraHttps
if ($PublicKey -notmatch '^[0-9a-fA-F]{64}$') { Die '-PublicKey ska vara 64 hexadecimala tecken' }
if ($Provnamn -notmatch '^[A-Za-z0-9.-]+$' -or $Provnamn -notmatch '[A-Za-z0-9]') { Die '-Provnamn är inget namn' }
$VittneUrl = $null
$VittneFil = $null
if ($Witness -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
  Kontrollera-Url $Witness '-Witness' -NamnBaraHttps | Out-Null
  $VittneUrl = $Witness
} else {
  if (-not (Test-Path -LiteralPath $Witness -PathType Leaf)) { Die "vittnet finns inte: $Witness" }
  $VittneFil = (Get-Item -LiteralPath $Witness).FullName
}
# Den andra kanalen: på som standard, som på Linux. Värdnamnet löser tjänsten
# upp själv som serverns; http bara till den egna datorn, som i daemonen.
if (-not $Vittne2) { Die '-Vittne2 ska vara en URL eller av' }
if ($Vittne2 -ne 'av') {
  Kontrollera-Url $Vittne2 '-Vittne2' -NamnBaraHttps | Out-Null
  $u2 = [Uri]$Vittne2
  $ip2 = $null
  if ($u2.Scheme -eq 'http' -and -not ([Net.IPAddress]::TryParse($u2.Host.Trim('[', ']'), [ref]$ip2) -and [Net.IPAddress]::IsLoopback($ip2))) {
    Die "-Vittne2 med http:// går bara till den egna datorn (127.0.0.1 eller ::1). Använd https://: $Vittne2"
  }
  if ($u2.AbsolutePath -eq '/' -or $u2.UserInfo) { Die "-Vittne2 ska ha en sökväg till vittnet och inget användarnamn: $Vittne2" }
}
if (-not $Binarer) { Die '-Binarer saknas' }
$KALLOR = @{}
foreach ($n in 'blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json', 'gemensamt.ps1', 'avinstallera.ps1') {
  $k = $n
  if ($n -like '*.ps1') { $f = Join-Path $PSScriptRoot $n } else { $f = Join-Path $Binarer $n }
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Die "filen $n saknas ($f)" }
  $KALLOR[$k] = $f
}

$EXE = Join-Path $script:PROGRAM 'blindfold-daemon.exe'
$CLI = Join-Path $script:PROGRAM 'blindfold.exe'
$L3 = Join-Path $script:PROGRAM 'lager3-standard.json'
$VITTNE = Join-Path $script:DATA 'witness.json'
$FORE = Fore-Fil
$AVINSTALLERA = Join-Path $script:PROGRAM 'avinstallera.ps1'

# Steg 1: statuskatalogen innan något läses eller skrivs där. En vanlig
# användare kan ha skapat C:\ProgramData\Blindfold före installationen. Utan
# tjänst byter en sådan katalog (en länk, en annan ägare eller en åtkomstlista
# som låter andra än SYSTEM, Administratörer och TrustedInstaller skriva)
# namn i ett enda anrop, utan att gås igenom eller tas bort, och en ny skapas
# med den skyddade åtkomstlistan direkt. Med tjänst stannar skriptet.
function Forbered-Data([bool]$FinnsTjanst) {
  if ($null -ne (Attribut $script:DATA) -and -not (Data-Betrodd)) {
    if ($FinnsTjanst) {
      Die "$($script:DATA) är en länk, ägs inte av SYSTEM eller Administratörer eller låter andra skriva i den. Kontrollera katalogen och datorns DNS för hand."
    }
    $undan = Byt-Namn-Undan $script:DATA
    Skriv "obs: $($script:DATA) fanns redan men var en länk, ägdes av någon annan än SYSTEM eller Administratörer eller lät andra skriva i den. Den har bytt namn till $undan och är inte öppnad eller ändrad i övrigt. En administratör bör kontrollera den och ta bort den för hand."
  }
  if ($null -eq (Attribut $script:DATA)) { Skapa-Skyddad-Katalog $script:DATA }
  # Någon kan ha hunnit skapa katalogen mellan kontrollen och skapandet.
  if (-not (Data-Betrodd)) { Die "$($script:DATA) är en länk, ägs inte av SYSTEM eller Administratörer eller låter andra skriva i den" }
}

# Steg 2: underkatalogen tillstand, den enda där tjänstens konto får skriva.
# Först avslutas varje process som kör som tjänstens konto (finns någon kvar
# stannar skriptet utan att röra tillstand). Det som ligger under tillstand
# ägs av tjänstens SID och kan ha vilken lista som helst, så det rörs inte
# alls här. Katalogen själv granskas och får sin lista genom ett handtag till
# själva posten, aldrig via sökvägen, och gås aldrig igenom. Är
# den en länk, ingen katalog eller ägs av någon annan byter den namn och en ny
# skapas; är bara dess lista fel sätts listan på katalogen själv igen.
function Forbered-Tillstand {
  Krav-Inga-Tjanstprocesser
  $t = $script:TILLSTAND
  if ($null -ne (Attribut $t)) {
    switch (Granska-Tillstand -Ratta) {
      'lank' {
        $undan = Byt-Namn-Undan $t
        Skriv "obs: $t var en länk eller ingen katalog. Den har bytt namn till $undan och är inte öppnad i övrigt, och en ny skapas."
      }
      'agare' {
        $undan = Byt-Namn-Undan $t
        Skriv "obs: $t ägdes av någon annan än SYSTEM eller Administratörer. Den har bytt namn till $undan och är inte öppnad i övrigt, och en ny skapas."
      }
      'rattad' { Skriv "obs: åtkomstlistan för $t var fel och är satt igen (bara på katalogen, inte på filerna i den)." }
    }
  }
  if ($null -eq (Attribut $t)) { Skapa-Skyddad-Katalog $t @($SID_TJANST) }
  if ((Granska-Tillstand) -ne 'ok') { throw "$t har inte den åtkomstlista som tjänsten behöver" }
}

# --- Kontroller ------------------------------------------------------------------

# True när ADRESS svarar NXDOMAIN, utan svar och med frågan exakt som den
# ställdes, på ett slumpat namn under .invalid med blandade stora och små
# bokstäver. Tjänsten svarar så själv, utan trafik.
function Svarar-Lokalt([string]$Adress) {
  $t = [guid]::NewGuid().ToString('N').Substring(0, 12).ToCharArray()
  $namn = 'bf' + (-join ($t | ForEach-Object { if ((Get-Random -Maximum 2) -eq 1) { [char]::ToUpperInvariant($_) } else { $_ } })) + '.Blindfold-Prov.invalid'
  $r = Sys 'Fraga-Dns' @{ Adress = $Adress; Namn = $namn; Typ = 1 }
  return [bool]($r -and $r.Exakt -and $r.Rcode -eq 3 -and @($r.Adresser).Count -eq 0)
}

# A-adresserna för NAMN, sorterade, eller en tom lista. Med ADRESS går frågan
# direkt dit över UDP; utan går den genom Windows egen namnupplösning.
function A-Svar([string]$Namn, [string]$Adress) {
  if ($Adress) {
    $r = Sys 'Fraga-Dns' @{ Adress = $Adress; Namn = $Namn; Typ = 1 }
    if (-not $r -or -not $r.Exakt -or $r.Rcode -ne 0) { return ,([string[]]@()) }
    return ,([string[]]@($r.Adresser | Where-Object { $_ -notmatch ':' }))
  }
  $p = @{ Name = $Namn; Type = 'A'; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
  try { $r = @(Sys 'Resolve-DnsName' $p) } catch { return ,([string[]]@()) }
  $a = @($r | Where-Object { $_ -and $_.PSObject.Properties['IPAddress'] -and $_.PSObject.Properties['Type'] -and [string]$_.Type -eq 'A' } |
    ForEach-Object { [string]$_.IPAddress } | Sort-Object -Unique)
  return ,([string[]]$a)
}

function Vanta-Pa([int]$Sek, [scriptblock]$Prov) {
  $slut = (Get-Date).AddSeconds($Sek)
  while ($true) {
    if (& $Prov) { return $true }
    if ((Get-Date) -ge $slut) { return $false }
    Start-Sleep -Milliseconds 500
  }
}

function Tjanstens-Pid {
  $s = Sys 'Get-CimInstance' @{ ClassName = 'Win32_Service'; Filter = "Name='$TJANST'" }
  if (-not $s) { return 0 }
  return [int]$s.ProcessId
}

# Varje lyssnare på port 53 för 127.0.0.1, ::1 och jokeradresserna är
# tjänstens process, och 127.0.0.1:53 och [::1]:53 finns (UDP).
function Tjansten-Ager-Port53 {
  $tpid = Tjanstens-Pid
  if ($tpid -le 0) { Skriv-Fel 'tjänsten har ingen process'; return $false }
  $v4 = $false; $v6 = $false
  $lyss = @(Sys 'Get-NetUDPEndpoint' @{ LocalPort = 53; ErrorAction = 'SilentlyContinue' }) +
          @(Sys 'Get-NetTCPConnection' @{ LocalPort = 53; State = 'Listen'; ErrorAction = 'SilentlyContinue' })
  foreach ($l in $lyss) {
    if (-not $l) { continue }
    $adr = [string]$l.LocalAddress
    if (@('127.0.0.1', '::1', '0.0.0.0', '::') -notcontains $adr) { continue }
    if ([int]$l.OwningProcess -ne $tpid) { Skriv-Fel "port 53 på $adr hålls av en annan process än tjänsten"; return $false }
    if ($adr -eq '127.0.0.1') { $v4 = $true }
    if ($adr -eq '::1') { $v6 = $true }
  }
  if (-not ($v4 -and $v6)) { Skriv-Fel 'tjänsten lyssnar inte på både 127.0.0.1:53 och [::1]:53'; return $false }
  return $true
}

function Servern-Svarar {
  try {
    $r = Sys 'Invoke-WebRequest' @{ Uri = "$Server/v1/header"; UseBasicParsing = $true; TimeoutSec = 10; ErrorAction = 'Stop' }
    if ([int]$r.StatusCode -ne 200) { return $false }
    $j = [string]$r.Content | ConvertFrom-Json
    return [bool]$j.PSObject.Properties['db_version']
  } catch { return $false }
}

# Posten i Inställningar, Appar (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold).
# Avinstallationen därifrån kör den installerade avinstallera.ps1 med
# -Fonster, som ber Windows om administratörsrättigheter.
function Lagg-In-App {
  $ver = Sys 'Las-Version' @{ Fil = $CLI }
  if ([string]$ver -match '^blindfold ([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)$') { $ver = $Matches[1] } else { $ver = 'okänd' }
  $kb = 0
  foreach ($f in @(Get-ChildItem -LiteralPath $script:PROGRAM -File -Force)) { $kb += $f.Length }
  $ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
  $v = [ordered]@{
    DisplayName = 'Blindfold'
    DisplayVersion = $ver
    Publisher = $UTGIVARE
    Comments = 'Lokal DNS-tjänst på 127.0.0.1 och ::1'
    URLInfoAbout = 'https://blindfold.404haven.se'
    InstallLocation = $script:PROGRAM
    InstallDate = (Get-Date).ToString('yyyyMMdd')
    UninstallString = '"' + $ps + '" -NoProfile -ExecutionPolicy Bypass -File "' + $AVINSTALLERA + '" -Fonster'
    EstimatedSize = [int][Math]::Ceiling($kb / 1024)
    NoModify = 1
    NoRepair = 1
  }
  Sys 'Registrera-App' @{ Varden = $v } | Out-Null
}

# --- Steg 1: servern och DNS-inställningarna före -----------------------------------

$STEG = 0
$KLAR = $false
# True så snart datorns DNS kan peka på tjänsten: före steg 4 vid en ny
# körning över en tidigare installation, annars från steg 4.
$DNS_VAXLAD = $false
# Gränssnitten som steg 4 växlar (utan Mullvad).
$VAXLA = @()
$METOD = ''
$lage = ''

function Aterstall {
  $dnsOk = $false
  Skriv-Fel 'Något gick fel. Datorns DNS läggs tillbaka som före installationen.'
  if ($METOD -eq 'mullvad') {
    $dnsOk = Aterstall-Mullvad
  } elseif ($METOD -eq 'granssnitt' -and $DNS_VAXLAD) {
    $dnsOk = Aterstall-Granssnitt (Las-Fore)
  } else {
    $dnsOk = $true
  }
  if (-not $DNS_VAXLAD -or $dnsOk) {
    try {
      Sys 'Set-Service' @{ Name = $TJANST; StartupType = 'Disabled' } | Out-Null
      Sys 'Stop-Service' @{ Name = $TJANST; Force = $true; WarningAction = 'SilentlyContinue' } | Out-Null
      $kvar = Stoppa-Tjanstprocesser
      if ($kvar.Count -gt 0) { Skriv-Fel "VARNING: processer som kör som NT SERVICE\$TJANST, eller vars konto inte går att läsa, finns kvar: $(Process-Text $kvar)" }
    } catch { Skriv-Fel "VARNING: tjänsten kunde inte stoppas: $($_.Exception.Message)" }
  } else {
    Skriv-Fel 'VARNING: datorns DNS kan peka på tjänsten. Tjänsten får köra vidare, så att datorn har DNS.'
    Skriv-Fel "Lägg tillbaka DNS och ta bort tjänsten med: powershell -ExecutionPolicy Bypass -File `"$AVINSTALLERA`""
  }
  Skriv-Fel "DNS-inställningarna före installationen finns i $FORE."
  Skriv-Fel "Det som installerades ligger kvar. avinstallera.ps1 tar bort det."
}

try {
  Skriv 'Steg 1: servern och datorns DNS-inställningar'
  $STEG = 1
  if ($SERVERNAMN) {
    # Datorns DNS kan redan peka på tjänsten, och namnet ska aldrig gå genom
    # den: servern prövas i steg 3, genom tjänsten.
    Skriv "Servern anges med värdnamnet $SERVERNAMN. Det slås inte upp här, eftersom datorns DNS inte får användas för det. Tjänsten löser upp namnet själv genom lager 1 och lager 3, och servern prövas genom tjänsten i steg 3."
  } elseif (-not (Servern-Svarar)) { Die "servern svarar inte på $Server/v1/header" }

  $finnsTjanst = [bool](Sys 'Get-Service' @{ Name = $TJANST; ErrorAction = 'SilentlyContinue' })
  Forbered-Data $finnsTjanst

  $gammal = Las-Fore
  $mullvad = Har-Mullvad
  if ($mullvad) { $METOD = 'mullvad' } else { $METOD = 'granssnitt' }
  if ($gammal -and $gammal.metod -ne $METOD) {
    if ($gammal.metod -eq 'mullvad') { $forr = 'med Mullvad' } else { $forr = 'utan Mullvad' }
    Die "Blindfold installerades förut $forr och sparade DNS-inställningarna så i $FORE. Kör avinstallera.ps1 först."
  }
  $ny = [ordered]@{ format = 1; metod = $METOD; sparad = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

  if ($METOD -eq 'mullvad') {
    $foreText = (Sys-Prog 'mullvad' @('dns', 'get') 'mullvad dns get').TrimEnd()
    $lage = Mullvad-Lage $foreText
    if ($lage -ne 'standard') { $DNS_VAXLAD = $true }
    if ($gammal -and ($lage -eq 'var' -or (Mullvad-Lage ([string]$gammal.mullvad_fore)) -ne 'standard')) {
      $ny.mullvad_fore = [string]$gammal.mullvad_fore
      $ny.mullvad_senaste = $foreText
      Skriv "Den sparade inställningen i $FORE behålls."
    } else {
      $ny.mullvad_fore = $foreText
    }
    if ($lage -eq 'annat') {
      Skriv-Fil $FORE ((ConvertTo-Json -InputObject $ny -Depth 6) + "`n") -Skyddad
      if ($TrotsMullvadInstallning) {
        Skriv 'obs: Mullvad har egen DNS eller ett blockeringsfilter påslaget. Återställningen slår av det.'
      } else {
        Skriv-Fel 'Mullvad har redan egen DNS eller ett blockeringsfilter påslaget, eller så gick inställningen inte att läsa:'
        Skriv-Fel $foreText
        Skriv-Fel 'Återställningen, mullvad dns set default, skulle slå av det. Inställningen är sparad i'
        Skriv-Fel "$FORE. Kör med -TrotsMullvadInstallning för att gå vidare ändå."
        exit 1
      }
    }
  } else {
    $nu = Las-Granssnitt
    $poster = [ordered]@{}
    if ($gammal) { foreach ($p in @($gammal.granssnitt)) { if ($p) { $poster[[string]$p.guid] = $p } } }
    foreach ($g in @($nu | Where-Object { $_.Uppe })) {
      if ($g.Familjer.Count -eq 0) { continue }
      $VAXLA += $g
      if (Har-Blindfold $g) { $DNS_VAXLAD = $true }
      if ($poster.Contains($g.Guid) -and (Har-Blindfold $g)) { continue }
      if ($finnsTjanst -and (Har-Blindfold $g)) {
        # Tjänsten finns och kortet pekar redan på den, men inställningen före
        # är inte sparad (dns-fore.json saknas eller saknar kortet). Det som
        # står nu är Blindfolds eget, så kortet sparas som automatiskt.
        Skriv "obs: $($g.Namn) pekar redan på 127.0.0.1 eller ::1 men saknar en sparad inställning från före installationen. Den sparas som automatisk (DHCP); en inställning som var gjord för hand sätts tillbaka för hand efter avinstallationen."
        $poster[$g.Guid] = Automatisk-Post $g
        continue
      }
      $poster[$g.Guid] = Som-Post $g
    }
    if ($VAXLA.Count -eq 0) { Die 'inget nätgränssnitt är uppe' }
    $ny.granssnitt = @($poster.Values)
  }
  if (-not ($METOD -eq 'mullvad' -and $lage -eq 'annat')) {
    Skriv-Fil $FORE ((ConvertTo-Json -InputObject $ny -Depth 6) + "`n") -Skyddad
  }
  Skriv "DNS-inställningarna före installationen är sparade i $FORE."

  # --- Steg 2: programmen och tjänsten -------------------------------------------
  Skriv 'Steg 2: tjänsten installeras och startas'
  $STEG = 2
  if ($finnsTjanst) {
    # Tjänsten kör kanske redan som datorns DNS: från här läggs DNS tillbaka
    # om något går fel.
    $STEG = 3
    # Starttypen Disabled under hela steget, så att tjänsthanteraren inte
    # startar tjänsten igen; Automatic sätts tillbaka just före starten.
    Sys 'Set-Service' @{ Name = $TJANST; StartupType = 'Disabled' } | Out-Null
    Sys 'Stop-Service' @{ Name = $TJANST; Force = $true; WarningAction = 'SilentlyContinue' } | Out-Null
    Krav-Inga-Tjanstprocesser
  }
  if (-not (Test-Path -LiteralPath $script:PROGRAM)) { New-Item -ItemType Directory -Path $script:PROGRAM -Force | Out-Null }
  foreach ($n in 'blindfold-daemon.exe', 'blindfold.exe', 'lager3-standard.json', 'gemensamt.ps1', 'avinstallera.ps1') {
    $mal = Join-Path $script:PROGRAM $n
    # Körs skriptet från den installerade kopian ligger filen redan där.
    if ([IO.Path]::GetFullPath($KALLOR[$n]) -ne [IO.Path]::GetFullPath($mal)) { Copy-Item -LiteralPath $KALLOR[$n] -Destination $mal -Force }
    # Kopian får med sig markeringen "hämtad från internet" från en nedladdad
    # zip-fil. I C:\Program Files\Blindfold behövs den inte.
    [void](Avblockera-Fil $mal)
  }
  if ($VittneFil) { $vittneArg = '"' + $VITTNE + '"' } else { $vittneArg = $VittneUrl }
  $bin = '"' + $EXE + '" --service --listen 127.0.0.1:53 --listen [::1]:53 --state "' + $script:TILLSTAND + '"' +
         ' --server ' + $Server + ' --pubkey ' + $PublicKey.ToLowerInvariant() + ' --witness ' + $vittneArg +
         ' --vittne2 ' + $Vittne2 + ' --lager3 "' + $L3 + '"'
  if ($finnsTjanst) {
    $s = Sys 'Get-CimInstance' @{ ClassName = 'Win32_Service'; Filter = "Name='$TJANST'" }
    $r = Sys 'Invoke-CimMethod' @{ InputObject = $s; MethodName = 'Change'; Arguments = @{ PathName = $bin } }
    if ([int]$r.ReturnValue -ne 0) { throw "tjänstens kommandorad kunde inte ändras (Win32_Service.Change gav $($r.ReturnValue))" }
  } else {
    Sys 'New-Service' @{ Name = $TJANST; DisplayName = 'Blindfold DNS'; Description = 'Blindfold: lokal DNS-tjänst på 127.0.0.1 och ::1'; BinaryPathName = $bin; StartupType = 'Disabled' } | Out-Null
  }
  Sys-Prog 'sc.exe' @('config', $TJANST, 'obj=', 'NT SERVICE\blindfold') 'sc.exe config' | Out-Null
  Sys-Prog 'sc.exe' @('failure', $TJANST, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000') 'sc.exe failure' | Out-Null
  Sys-Prog 'sc.exe' @('failureflag', $TJANST, '1') 'sc.exe failureflag' | Out-Null
  # Posten i Inställningar, Appar, så att Blindfold syns och avinstalleras
  # där. Den läggs in redan här, så att det som har installerats går att ta
  # bort därifrån också när ett senare steg misslyckas.
  Lagg-In-App
  # Tjänsten finns nu, är Disabled och kör inte.
  Forbered-Tillstand
  if ($VittneFil) {
    $tmp = Join-Path $script:DATA ('.blindfold-' + [guid]::NewGuid().ToString('N') + '.tmp')
    Copy-Item -LiteralPath $VittneFil -Destination $tmp
    Flytta-Over $tmp $VITTNE
  }
  if (-not (Sys 'Test-EventLogSource' @{ Source = $TJANST })) {
    Sys 'New-EventLog' @{ LogName = 'Application'; Source = $TJANST } | Out-Null
  }
  $STEG = 3   # från här läggs DNS tillbaka och tjänsten stoppas vid ett fel
  Sys 'Set-Service' @{ Name = $TJANST; StartupType = 'Automatic' } | Out-Null
  Sys 'Start-Service' @{ Name = $TJANST } | Out-Null

  # --- Steg 3: tjänsten svarar ----------------------------------------------------
  # Med värdnamn löser tjänsten upp serverns namn genom lager 3 innan den
  # börjar lyssna, vilket kan ta upp till cirka 16 s till.
  if ($SERVERNAMN) { $v = Vanta 60 } else { $v = Vanta 30 }
  Skriv "Steg 3: väntar högst $v s på att tjänsten svarar på 127.0.0.1 och ::1"
  if (-not (Vanta-Pa $v { Svarar-Lokalt '127.0.0.1' })) { Die 'tjänsten svarar inte på 127.0.0.1:53. Se händelseloggen (Program, källan blindfold)' }
  if (-not (Vanta-Pa (Vanta 5) { Svarar-Lokalt '::1' })) { Die 'tjänsten svarar inte på [::1]:53. Se händelseloggen (Program, källan blindfold)' }
  $st = Sys 'Get-Service' @{ Name = $TJANST }
  if ([string]$st.Status -ne 'Running') { Die 'tjänsten blindfold kör inte' }
  # NXDOMAIN kan komma från vem som helst: tjänstens process ska hålla port 53.
  if (-not (Tjansten-Ager-Port53)) { Die 'det är inte Blindfold som svarar på port 53' }
  $script:SVAR = @()
  if (-not (Vanta-Pa $v { $script:SVAR = A-Svar $Provnamn '127.0.0.1'; $script:SVAR.Count -gt 0 })) {
    if ($SERVERNAMN) {
      Die "tjänsten svarar inte på namnet i -Provnamn, så den når troligen inte servern $SERVERNAMN. Se händelseloggen (Program, källan blindfold), raderna om serverns namn och versionshuvudet, och & '$CLI' status"
    }
    Die 'tjänsten svarar inte på namnet i -Provnamn (ett namn ur lager 1 eller lager 2). Se händelseloggen (Program, källan blindfold)'
  }
  $svar6 = A-Svar $Provnamn '::1'
  if (($svar6 -join ',') -ne ($script:SVAR -join ',')) { Die 'tjänsten svarar inte likadant på ::1 som på 127.0.0.1' }

  # --- Steg 4: datorns DNS ----------------------------------------------------------
  Skriv 'Steg 4: datorns DNS växlas till tjänsten'
  $STEG = 4
  $DNS_VAXLAD = $true
  if ($METOD -eq 'mullvad') {
    Sys-Prog 'mullvad' @('dns', 'set', 'custom', '127.0.0.1', '::1') 'mullvad dns set custom' | Out-Null
  } else {
    foreach ($g in $VAXLA) {
      $l = @()
      if ($g.Familjer -contains 'IPv4') { $l += '127.0.0.1' }
      if ($g.Familjer -contains 'IPv6') { $l += '::1' }
      Sys 'Set-DnsClientServerAddress' @{ InterfaceIndex = $g.Index; ServerAddresses = [string[]]$l } | Out-Null
    }
  }
  Sys 'Clear-DnsClientCache' | Out-Null

  # --- Steg 5: kontrollen efter växlingen -------------------------------------------
  Skriv 'Steg 5: Windows namnupplösning går genom tjänsten'
  $STEG = 5
  if ($METOD -eq 'granssnitt') {
    foreach ($g in $VAXLA) {
      if ($g.Familjer -contains 'IPv4' -and ((Las-Effektiva $g.Index 'IPv4') -join ',') -ne '127.0.0.1') { Die "$($g.Namn) pekar inte på 127.0.0.1" }
      if ($g.Familjer -contains 'IPv6' -and ((Las-Effektiva $g.Index 'IPv6') -join ',') -ne '::1') { Die "$($g.Namn) pekar inte på ::1" }
    }
  }
  # Ett namn med många adresser (google.com) får olika urval mellan frågorna.
  # Windows svar räknas som tjänstens när varje adress i det också har kommit
  # från tjänsten, i steg 3 eller i en ny fråga här.
  $sett = @{}
  foreach ($x in $script:SVAR) { $sett[$x] = $true }
  $genomTjansten = {
    foreach ($x in (A-Svar $Provnamn '127.0.0.1')) { $sett[$x] = $true }
    $w = A-Svar $Provnamn ''
    if ($w.Count -eq 0) { return $false }
    foreach ($x in $w) { if (-not $sett.ContainsKey($x)) { return $false } }
    return $true
  }
  if (-not (Vanta-Pa (Vanta 10) $genomTjansten)) {
    Die 'Windows egen namnupplösning ger inte samma svar som tjänsten, så den går inte genom Blindfold (en VPN eller en regel för namnupplösning kan skicka frågorna någon annanstans)'
  }

  $KLAR = $true
} catch {
  Skriv-Fel "fel: $($_.Exception.Message)"
  exit 1
} finally {
  if (-not $KLAR -and $STEG -ge 3) { Aterstall }
}

Skriv ''
Skriv 'Blindfold är nu datorns DNS.'
Skriv "  Status:        & '$CLI' status"
Skriv '  Avinstallera:  Inställningar, Appar, Installerade appar, Blindfold'
Skriv "                 eller powershell -ExecutionPolicy Bypass -File `"$AVINSTALLERA`" som administratör"
Skriv "DNS-inställningarna före installationen finns i $FORE."
Skriv 'Ansluter datorn senare ett nytt nätgränssnitt (till exempel ett annat nätkort) kör installationen igen, så att det också går genom Blindfold.'
Skriv 'Webbläsarens egen säkra DNS (DoH) går förbi tjänsten. Stäng av den i webbläsarens inställningar.'
exit 0
