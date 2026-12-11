# Provar Windows-paketet pa en riktig Windows-dator som far byta DNS (GitHubs
# windows-maskiner i CI). Kors som administrator i Windows PowerShell 5.1:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\prov-windows-ci.ps1 ZIPFIL
#
# 1. Packar upp zip-filen och markerar filerna "hamtad fran internet"
#    (Zone.Identifier), som en webblasare gor.
# 2. Kor "Installera Blindfold.cmd" som ett dubbelklick, utan flaggor.
# 3. Kontrollerar tjansten, uppslag via 127.0.0.1 och ::1, natkortens DNS,
#    statusen, posten i Appar och att markeringen ar borttagen.
# 4. Avinstallerar med UninstallString ur posten i Appar, som Installningar
#    gor, och kontrollerar att DNS ar som fore och att allt ar borta.
# Sista raden ar RESULTAT: GODKANT eller RESULTAT: UNDERKANT.
#
# Texten ar bara ASCII, sa att filen kan lasas utan BOM.
param([Parameter(Mandatory = $true)][string]$Zip)
$ErrorActionPreference = 'Continue'
$script:Fel = 0
function Ok([string]$t) { Write-Output "ok   $t" }
function Fel([string]$t) { Write-Output "FEL  $t"; $script:Fel++ }
function Rubrik([string]$t) { Write-Output ''; Write-Output "=== $t ===" }
$Avreg = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold'

function Dns-Nu {
  Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } |
    Sort-Object InterfaceAlias, AddressFamily |
    ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.AddressFamily, ($_.ServerAddresses -join ',') }
}

Rubrik '1. Paketet'
$kat = Join-Path $env:RUNNER_TEMP 'Hamtade filer'
Remove-Item -Recurse -Force $kat -ErrorAction SilentlyContinue
Expand-Archive -LiteralPath $Zip -DestinationPath $kat
$paket = Join-Path $kat 'blindfold'
Get-ChildItem $paket -File | ForEach-Object {
  Set-Content -LiteralPath $_.FullName -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
}
Get-ChildItem $paket | Format-Table Name, Length -AutoSize | Out-String | Write-Output
$fore = @(Dns-Nu)
$fore | Write-Output

Rubrik '2. Installation (dubbelklick)'
$env:BLINDFOLD_INGEN_PAUS = '1'
$cmd = Join-Path $paket 'Installera Blindfold.cmd'
& $cmd
if ($LASTEXITCODE -eq 0) { Ok 'installationen lyckades' } else { Fel "installationen: slutkod $LASTEXITCODE" }

Rubrik '3. Kontroller'
$s = Get-Service blindfold -ErrorAction SilentlyContinue
if ($s -and $s.Status -eq 'Running') { Ok 'tjansten kor' } else { Fel 'tjansten kor inte' }
foreach ($srv in '127.0.0.1', '::1') {
  foreach ($n in 'google.com', 'wikipedia.org', 'github.com', 'example.com') {
    # Upp till tre forsok: ett namn i lager 3 gar genom utomstaende relaer,
    # och ett enstaka misslyckat par ar vantat.
    $svar = $false
    for ($i = 1; $i -le 3 -and -not $svar; $i++) {
      $r = Resolve-DnsName $n -Server $srv -DnsOnly -ErrorAction SilentlyContinue
      if ($r | Where-Object { $_.IPAddress }) { $svar = $true } else { Start-Sleep -Seconds 1 }
    }
    if ($svar) { Ok "$n via $srv (forsok $($i - 1))" } else { Fel "$n via $srv gav inget svar pa tre forsok" }
  }
}
$andra = Get-DnsClientServerAddress | Where-Object {
  $_.ServerAddresses.Count -gt 0 -and ($_.ServerAddresses | Where-Object { $_ -ne '127.0.0.1' -and $_ -ne '::1' -and $_ -notlike 'fec0:0:0:ffff::*' })
}
$andra | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize | Out-String | Write-Output
if (-not $andra) { Ok 'alla natkort pekar pa Blindfold' } else { Fel 'natkort med andra DNS-servrar finns kvar' }
try {
  $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 https://example.com
  Ok 'https://example.com'
} catch { Fel "https://example.com: $($_.Exception.Message)" }
Start-Sleep -Seconds 65
$status = & 'C:\Program Files\Blindfold\blindfold.exe' status 2>&1
$status | Write-Output
if ($LASTEXITCODE -eq 0) { Ok 'blindfold status' } else { Fel "blindfold status: slutkod $LASTEXITCODE" }
if (Test-Path $Avreg) { Ok 'posten i Appar finns' } else { Fel 'posten i Appar saknas' }
Get-ItemProperty $Avreg -ErrorAction SilentlyContinue | Select-Object DisplayName, DisplayVersion, Publisher, UninstallString | Format-List | Out-String | Write-Output
$markerade = @(Get-ChildItem $paket -File | Where-Object { Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue })
if ($markerade.Count -eq 0) { Ok 'markeringen ar borttagen' } else { Fel "$($markerade.Count) filer har kvar markeringen" }

Rubrik '4. Avinstallation (som fran Appar)'
$u = (Get-ItemProperty $Avreg -ErrorAction SilentlyContinue).UninstallString
if ($u) {
  # Som Appar: hela kommandoraden till cmd /s /c, ordagrant (ArgumentList som en strang).
  $pr = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /s /c `"$u`"" -Wait -PassThru -NoNewWindow
  $LASTEXITCODE = $pr.ExitCode
  if ($LASTEXITCODE -eq 0) { Ok 'avinstallationen lyckades' } else { Fel "avinstallationen: slutkod $LASTEXITCODE" }
} else { Fel 'UninstallString saknas' }
if (-not (Test-Path $Avreg)) { Ok 'posten i Appar borta' } else { Fel 'posten i Appar ligger kvar' }
if (-not (Get-Service blindfold -ErrorAction SilentlyContinue)) { Ok 'tjansten borta' } else { Fel 'tjansten ligger kvar' }
if (-not (Test-Path 'C:\Program Files\Blindfold')) { Ok 'programmen borta' } else { Fel 'C:\Program Files\Blindfold ligger kvar' }
$efter = @(Dns-Nu)
$efter | Write-Output
if (-not (Compare-Object $fore $efter)) { Ok 'DNS som fore' } else { Fel 'DNS skiljer sig fran fore'; Compare-Object $fore $efter | Out-String | Write-Output }
$r = Resolve-DnsName example.com -DnsOnly -ErrorAction SilentlyContinue
if ($r | Where-Object { $_.IPAddress }) { Ok 'uppslag efter avinstallationen' } else { Fel 'inget uppslag efter avinstallationen' }

Write-Output ''
if ($script:Fel -eq 0) { Write-Output 'RESULTAT: GODKANT'; exit 0 }
Write-Output "RESULTAT: UNDERKANT ($script:Fel fel)"; exit 1
