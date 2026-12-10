# Blindfold som datorns DNS på Windows

Den här sidan beskriver skripten för den som granskar eller ändrar dem. Guiden för användare är `docs/testare/windows.md`.

Ta bort Blindfold och lägg tillbaka datorns DNS: Inställningar, Appar, Installerade appar, Blindfold, Avinstallera. Eller med ett kommando i en PowerShell som administratör:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1"
```

Skriptet lägger tillbaka DNS-inställningarna först och tar bort tjänsten först därefter. Går det inte att köra, till exempel för att filen är borttagen, ger det här kommandot varje nätkort automatisk DNS igen (inställningar som var gjorda för hand kommer då inte tillbaka, de står i `C:\ProgramData\Blindfold\dns-fore.json`):

```powershell
Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses
```

Med Mullvad räcker `mullvad dns set default`.

## Filerna

| Fil | Gör |
| --- | --- |
| `Installera Blindfold.cmd` | Dubbelklicket: kör `installera.ps1 -Fonster` ur sin egen mapp, se Dubbelklicket. |
| `Avinstallera Blindfold.cmd` | Dubbelklicket: kör `avinstallera.ps1 -Fonster` ur sin egen mapp. |
| `installera.ps1` | Installerar tjänsten och växlar datorns DNS till den. |
| `avinstallera.ps1` | Lägger tillbaka datorns DNS och tar bort tjänsten. |
| `gemensamt.ps1` | Det som båda skripten använder. |
| `test/test-installera.ps1` | Provar båda skripten i torrkörning, se Test. |
| `test/attrapper.ps1` | Attrapperna som torrkörningen använder. |
| `test/prov-steg.ps1` | Stegen i provet i provmaskinen. |
| `test/mat-steg.ps1` | Stegen i mätningen i provmaskinen (`scripts/mat-windows.sh`, se `docs/etapp6-RESULTAT.md`). |
| `test/provsurf-lista.csv` | Den fasta namnlistan för provsurfningen i mätningen, med SHA-256 i `provsurf-lista.csv.sha256`. |

Skripten är sparade som UTF-8 med BOM, så att Windows PowerShell 5.1 (standard i Windows 10 och 11) läser åäö rätt. De kräver inget annat än det som följer med Windows. `.cmd`-filerna innehåller bara ASCII med CRLF och ingen BOM (`.gitattributes` håller dem byte för byte): `cmd.exe` läser dem i konsolens teckentabell, så alla meddelanden på svenska skrivs av PowerShell.

Skripten behöver hela PowerShell-språket (`Add-Type` för Windows egna anrop och .NET-klasser för åtkomstlistorna). Kör Windows dem i begränsat språkläge (`ConstrainedLanguage`, till exempel under App Control eller AppLocker på en jobbdator, och möjligen med Smart App Control) stannar de direkt, innan något är ändrat, med ett meddelande om det.

## Zip-filen

Release-arkivet `blindfold-windows-x86_64.zip` har toppkatalogen `blindfold\` med `Installera Blindfold.cmd`, `Avinstallera Blindfold.cmd`, `installera.ps1`, `avinstallera.ps1`, `gemensamt.ps1`, `blindfold-daemon.exe`, `blindfold.exe`, `lager3-standard.json`, `LICENSE` och `LASMIG.txt`. Testkatalogen följer inte med.

## Dubbelklicket

`Installera Blindfold.cmd` gör så här:

1. Väljer 64-bitars Windows PowerShell (`%SystemRoot%\Sysnative\...` när `cmd.exe` själv är 32-bitars, annars `System32`) och kontrollerar att `installera.ps1` ligger bredvid. Saknas den, till exempel när filen dubbelklickas inne i zip-filen, säger den att hela zip-filen ska packas upp med Extrahera alla.
2. Kör `powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0installera.ps1" -Fonster %*`. Flaggor efter filnamnet skickas vidare.
3. `-Fonster` (i `Kor-I-Fonster` i `gemensamt.ps1`):
   - tar bort markeringen "hämtad från internet" (Mark of the Web, strömmen `Zone.Identifier`) från paketets egna filer i skriptets mapp, se nedan;
   - utan administratörsrättigheter: startar `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` som administratör (`Start-Process -Verb RunAs`) med samma skript, samma flaggor och `-Upphojd`. Varje värde står inom citattecken (snedstreck sist fördubblas, citattecken i ett värde vägras), och relativa sökvägar i `-Witness`, `-Binarer` och `-Rot` görs fullständiga, eftersom det nya fönstret börjar i en annan mapp. Windows visar frågan från Kontroll av användarkonto för Windows PowerShell (Microsoft Windows). Svarar användaren Nej ändras ingenting. Fönstret utan rättigheter stängs. Har ett fönster med `-Upphojd` ändå inga rättigheter frågar det inte igen utan stannar;
   - med administratörsrättigheter: kör skriptet utan `-Fonster` i samma fönster, säger på svenska hur det gick och väntar på en tangent.
4. Slutkoden är 0 när allt gick bra (eller när fönstret som administratör har startats) och 2 när något gick fel. Vid andra slutkoder, till exempel när PowerShell inte kunde läsa skriptet alls, skriver `.cmd`-filen felkoden och väntar själv på en tangent.

`Avinstallera Blindfold.cmd` gör samma sak med `avinstallera.ps1`. `BLINDFOLD_INGEN_PAUS=1` hoppar över väntan på en tangent (för testerna och provet i provmaskinen).

### Markeringen "hämtad från internet"

En zip-fil som en webbläsare har hämtat får markeringen, och Utforskaren ger varje fil som packas upp ur den samma markering. Så behandlar Windows filerna då:

- **SmartScreen** (Microsoft Defender SmartScreen, på som standard): ett dubbelklick på den markerade `Installera Blindfold.cmd` visar "Windows skyddade datorn" med länken Mer information och sedan knappen Kör ändå, eftersom filen är osignerad och okänd. Det sker bara för `.cmd`-filen, som är det enda användaren startar själv. Fönstret som administratör startas med Windows egen `powershell.exe`, så SmartScreen frågar inte igen.
- **PowerShell**: `-ExecutionPolicy Bypass` på kommandoraden gör att en markerad `.ps1` körs utan fråga. Det gäller bara den körningen och ändrar ingen inställning. En körningsprincip som en organisation har satt med grupprincip (`MachinePolicy` eller `UserPolicy`) går före, och då stoppar PowerShell skriptet med ett eget meddelande; `.cmd`-filen visar det och väntar.
- **Smart App Control** (Windows 11, påslaget bara på vissa nyinstallerade datorer): blockerar markerade `.cmd`- och `.ps1`-filer utan något Kör ändå. Användaren kan då avblockera zip-filen (Egenskaper, Avblockera) innan den packas upp. Det tar bort markeringen bara från den filen och stänger inte av Smart App Control. Om Smart App Control dessutom kör osignerade skript i begränsat språkläge är inte provat; skripten stannar i så fall med ett meddelande innan något ändras.

Skripten tar bort markeringen där de kan, efter en kontroll:

- `-Fonster` tar bort den från paketets filer (listan `PAKETFILER` i `gemensamt.ps1`) i skriptets egen mapp: bara när posten är en vanlig fil (ingen länk, ingen katalog) och har strömmen `Zone.Identifier`. Inget annat i mappen rörs och inget görs rekursivt. Det gör att `Avinstallera Blindfold.cmd` i samma mapp senare startar utan SmartScreen. Den kontrollerar inte att filerna är oförändrade: det gör kontrollsumman, se guiden.
- Installationen tar bort den från kopiorna i `C:\Program Files\Blindfold` (`Copy-Item` tar med strömmen).

## Installera

Dubbelklicka på `Installera Blindfold.cmd` i den uppackade mappen. Utan flaggor gäller den publika tjänsten:

| Flagga | Standard |
| --- | --- |
| `-Server` | `https://blindfold.404haven.se` |
| `-PublicKey` | `f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923` |
| `-Witness` | `https://blindfold.404haven.se/v1/witness.json` |
| `-Vittne2` | `https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json` |
| `-Provnamn` | `google.com` |

En annan server anges med flaggor, antingen efter `.cmd`-filen (`"Installera Blindfold.cmd" -Server URL -PublicKey HEX -Witness KÄLLA` i en kommandotolk) eller direkt till skriptet i en PowerShell som administratör, i mappen med filerna:

```powershell
powershell -ExecutionPolicy Bypass -File .\installera.ps1 -Server https://blindfold.example.se -PublicKey NYCKEL -Witness .\witness.json
```

- `-Server` är Blindfold-servern, med ett värdnamn (`https://blindfold.404haven.se`) eller en IP-adress (`http://IP:PORT`) som värd. Datorns DNS pekar på tjänsten, så serverns namn slås aldrig upp genom den. Tjänsten löser upp namnet själv: genom lager 1 om namnet finns där, annars genom lager 3 med DNSSEC-validering, aldrig genom lager 2 och aldrig genom Windows namnupplösning. Ett värdnamn kräver därför lager 3, och lager 3 är då påslaget också för vanliga uppslag som varken finns i lager 1 eller lager 2. Installationen lägger alltid in listan för lager 3. Raden om serverns adress i `blindfold status` och i händelseloggen säger "inte skyddat av Blindfold" när adressen kom ur lager 3. Anslutningen görs till den upplösta adressen med värdnamnet i TLS (SNI) och i `Host`, och certifikatet kontrolleras mot värdnamnet. Ett osignerat svar används, och händelseloggen säger då "serverns adress är osignerad". Svaret hålls så länge TTL säger, minst 60 s och högst en timme, och namnet löses upp igen när en anslutning misslyckas, högst en gång per 30 s. Går namnet inte att lösa upp är det som när servern är nere: tjänsten svarar bara på namn i lager 1 och på lokala namn, och varje annat uppslag blir ett fel (SERVFAIL), aldrig en väg vidare till lager 3. Lokala namn (`localhost`, `.lan`, `.local` med flera) går inte, eftersom de inte finns i något lager.
- `-PublicKey` är serverns publika nyckel, 64 hexadecimala tecken.
- `-Witness` är vittnet, en fil som kopieras till `C:\ProgramData\Blindfold\witness.json`, eller en URL med en IP-adress eller ett värdnamn som värd (ett värdnamn bara med `https://`). Ett värdnamn löses upp på samma sätt som serverns.
- `-Vittne2` är den andra kanalen, standard `https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json` (vittnesrepot, som Blindfold-servern inte styr), som på Linux. En ny version används bara om den finns där också, med samma kontrollsumma. Tills den finns där behålls den gamla kopian av lager 1, och namn som skulle ha gått till lager 2 går till lager 3. Tjänsten löser upp värdnamnet på samma sätt som serverns, genom lager 1 och annars lager 3, aldrig genom Windows namnupplösning, och bara med `https://` och kontroll av certifikatet (`http://` bara till `127.0.0.1` eller `::1`). `-Vittne2 av` stänger av den, och skyddet mot delad vy vilar då bara på serverns vittne. `blindfold status` visar den andra kanalen och vad som väntar på den (ur `andra-kanalen.json` i `tillstand`).
- `-Provnamn` är ett namn ur lager 1 eller lager 2 som tjänsten ska svara på innan DNS växlas (standard `google.com`). Med ett värdnamn i `-Server` är det här servern prövas, genom tjänsten.
- `-TrotsMullvadInstallning` går vidare fast Mullvad redan har en egen DNS eller ett blockeringsfilter (se Mullvad).

`installera.ps1 -Hjalp` visar alla flaggor. Mappen får ha mellanslag och åäö i namnet.

Skriptet gör detta i ordning:

1. Kontrollerar att servern svarar på `/v1/header`, bara när `-Server` har en IP-adress. Ett värdnamn slås inte upp av skriptet, eftersom datorns DNS kan peka på tjänsten redan; servern prövas då genom tjänsten i steg 3. Sparar datorns DNS-inställningar i `C:\ProgramData\Blindfold\dns-fore.json`. Utan Mullvad sparas för varje nätgränssnitt som är uppe både IPv4- och IPv6-servrarna och om de är inställda för hand eller kommer automatiskt (DHCP). Med Mullvad sparas utdatan från `mullvad dns get`. Filen skapas direkt med ägaren Administratörer och en åtkomstlista där bara SYSTEM och Administratörer får ändra, inte tjänsten. Pekar ett kort redan på `127.0.0.1` eller `::1` när tjänsten finns, men inställningen före saknas (till exempel för att `dns-fore.json` har tagits bort), sparas kortet som automatiskt (DHCP) och inte som `127.0.0.1`, så att avinstallationen aldrig lämnar datorn utan DNS.

   En vanlig användare kan skapa `C:\ProgramData\Blindfold` före installationen. Katalogen räknas som betrodd bara om den inte är en länk, ägs av SYSTEM eller Administratörer och har en egen åtkomstlista (inget ärvt uppifrån) där bara SYSTEM, Administratörer och TrustedInstaller får skriva. Finns en katalog som inte är betrodd, och tjänsten inte finns, byter den namn i ett enda anrop till `C:\ProgramData\Blindfold.ogiltig-SLUMP` (en länk flyttas själv och följs inte), och en ny katalog skapas med den skyddade åtkomstlistan direkt. Den gamla öppnas, gås igenom och tas aldrig bort; skriptet säger var den ligger, och en administratör kontrollerar och tar bort den för hand. Finns tjänsten stannar installationen i stället. En `dns-fore.json` som är en länk, ägs av någon annan eller låter andra skriva läses aldrig: både installationen och avinstallationen stannar.
2. Kopierar programmen och avinstallationen till `C:\Program Files\Blindfold` och tar bort markeringen "hämtad från internet" från kopiorna. Lägger in Blindfold i Inställningar, Appar, se Posten i Inställningar, Appar. Skapar tjänsten `blindfold` (visningsnamn Blindfold DNS) och startar den. Tjänsten kör som det virtuella kontot `NT SERVICE\blindfold`, startar med Windows och startas om 5, 10 och sedan var 30:e sekund efter ett fel. Tjänsten får skriva bara i underkatalogen `C:\ProgramData\Blindfold\tillstand` (`--state`), där den har den lokala kopian av lager 1, statistiken och låsfilen. Där har tjänstens konto rätt att ändra, Administratörer och SYSTEM fullt och Användare läsa, så att `blindfold status` fungerar utan administratör. I `C:\ProgramData\Blindfold` själv (med `dns-fore.json` och vittnet) har tjänsten ingen post i åtkomstlistan. Ingen åtkomstlista sätts någonsin rekursivt: katalogerna och `dns-fore.json` får sin lista när de skapas, och nya filer ärver den. Vid en ny körning får tjänsten starttypen Inaktiverad och stoppas, och varje process som fortfarande kör som `NT SERVICE\blindfold` avslutas. Att tjänsten är stoppad räcker inte, eftersom en barnprocess, eller en process som säger att den har stoppat, kan köra vidare som kontot. Processerna räknas upp med deras användar-SID (`WTSEnumerateProcessesEx`, utan att deras token öppnas), och tjänstens SID räknas ut ur namnet, så att det fungerar också när tjänsten är borttagen. En process utan SID räknas som tjänstens, utom kärnans PID 0 och 4. Finns en sådan process kvar efter 10 s, eller går processerna inte att räkna upp, stannar skriptet utan att röra `tillstand`. Filerna och katalogerna under `tillstand` ägs av tjänstens SID och kan ha vilken åtkomstlista som helst, till exempel en som låter en vanlig användare göra om en katalog till en junction. Därför arbetar inget av skripten med dem via sökvägar. `tillstand` själv granskas genom ett handtag till posten (som öppnar en länk utan att följa den). Är den en länk, ingen katalog eller ägs av någon annan byter den namn till `tillstand.ogiltig-SLUMP` och en ny skapas; är bara listan fel sätts den igen på handtaget, på katalogen själv och inte på filerna i den. Starttypen Automatisk sätts tillbaka just före starten. Händelseloggens källa `blindfold` registreras.
3. Väntar högst 30 s (60 s med värdnamn i `-Server`, eftersom tjänsten först löser upp namnet genom lager 3) på att `127.0.0.1` och `::1` svarar NXDOMAIN på ett slumpat namn under `blindfold-prov.invalid`, med frågan exakt som den ställdes. Frågorna går direkt över UDP, inte genom Windows namnupplösning. Sedan kontrolleras att tjänsten kör, att varje lyssnare på port 53 för `127.0.0.1`, `::1` och jokeradresserna är tjänstens process, och att namnet i `-Provnamn` får samma svar på båda adresserna.
4. Växlar datorns DNS: varje nätgränssnitt som är uppe får `127.0.0.1` för IPv4 och `::1` för IPv6, eller, med Mullvad, `mullvad dns set custom 127.0.0.1 ::1`.
5. Kontrollerar att gränssnitten pekar på `127.0.0.1` och `::1` och att Windows egen namnupplösning ger samma svar på provnamnet som tjänsten.

Misslyckas steg 3, 4 eller 5 läggs DNS-inställningarna tillbaka direkt, precis som de var sparade, och tjänsten stoppas och får starttypen Inaktiverad. Går DNS inte att lägga tillbaka när den kan peka på tjänsten får tjänsten köra vidare, så att datorn har DNS, och skriptet säger hur avinstallationen körs. Filerna ligger kvar och tas bort med avinstallationen.

Kontrollera efteråt med:

```powershell
& 'C:\Program Files\Blindfold\blindfold.exe' status
```

Med ett värdnamn i `-Server` börjar `status` med serverns värdnamn, adressen som tjänsten löste upp det till, lagret som gav den (lager 1 eller lager 3) och om den var validerad med DNSSEC. Tjänsten skriver det i `C:\ProgramData\Blindfold\tillstand\server.json` varje gång namnet löses upp.

## Posten i Inställningar, Appar

Installationen skapar nyckeln `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold` (64-bitarsvyn, där bara administratörer kan skriva) med:

| Värde | Innehåll |
| --- | --- |
| `DisplayName` | `Blindfold` |
| `DisplayVersion` | versionen ur `blindfold.exe --version` (till exempel `0.1.0`), eller `okänd` |
| `Publisher` | `404-persona` |
| `Comments` | `Lokal DNS-tjänst på 127.0.0.1 och ::1` |
| `URLInfoAbout` | `https://blindfold.404haven.se` |
| `InstallLocation` | `C:\Program Files\Blindfold` |
| `InstallDate` | dagens datum, `ÅÅÅÅMMDD` |
| `UninstallString` | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1" -Fonster` |
| `EstimatedSize` | storleken på filerna i `C:\Program Files\Blindfold` i KB (DWORD) |
| `NoModify`, `NoRepair` | 1 (DWORD): bara Avinstallera visas |

Nyckeln skrivs i steg 2, direkt efter att tjänsten har skapats, så att det som har installerats går att ta bort från Inställningar också när ett senare steg misslyckas. En ny körning skriver över värdena. Avinstallera i Inställningar kör `UninstallString`. Windows startar den utan administratörsrättigheter, så `-Fonster` ber om dem, se Dubbelklicket. Avinstallationen tar bort nyckeln sist, när DNS är tillbaka och tjänsten och `C:\Program Files\Blindfold` är borta. Går något av det inte ligger nyckeln kvar, så att avinstallationen kan köras igen därifrån.

## Avinstallera

Inställningar, Appar, Installerade appar, Blindfold, Avinstallera (Windows 10: Appar och funktioner). Eller dubbelklicka på `Avinstallera Blindfold.cmd` i den uppackade mappen. Eller i en PowerShell som administratör:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1"          # C:\ProgramData\Blindfold ligger kvar
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1" -Rensa   # tar bort även den
```

Avinstallationen lägger alltid tillbaka DNS först, så att den kommer tillbaka direkt:

- Utan Mullvad får varje nätgränssnitt i `dns-fore.json` tillbaka precis det som var sparat, för IPv4 och IPv6 var för sig: servrarna som var inställda för hand, eller automatisk DNS. Efteråt kontrolleras att varje gränssnitt är som det var sparat.
- Med Mullvad körs `mullvad dns set default`. Hade Mullvad en egen DNS eller ett blockeringsfilter före installationen visar skriptet den sparade inställningen, som sätts tillbaka för hand.

Går DNS inte att lägga tillbaka helt får tjänsten köra vidare, så att datorn har DNS, och skriptet stannar. Annars stoppas och tas tjänsten bort, liksom händelseloggens källa, `C:\Program Files\Blindfold` och sist posten i Inställningar, Appar. `C:\ProgramData\Blindfold` ligger kvar med `tillstand` (den lokala kopian av lager 1 och statistiken), vittnet och de sparade inställningarna, som då heter `dns-fore-aterstalld.json` (en ny installation läser dem aldrig). Tjänsten får starttypen Inaktiverad innan den stoppas, och varje process som kör som `NT SERVICE\blindfold` avslutas. `-Rensa` tar bort katalogen bara när ingen sådan process finns kvar och katalogen är betrodd, och tar bort `tillstand` genom handtag: varje post öppnas relativt till sin katalogs handtag utan att en länk följs, en länk eller fil tas bort på sitt eget handtag och en katalog sist, när den är tom. En junction tas bort som länk, och en hård länk som namn, utan att det den pekar på rörs. Går något inte att ta bort byter resten av `tillstand` namn till `tillstand.ogiltig-SLUMP`, skriptet stannar med slutkod 1 och inget mer tas bort. Finns en process kvar stannar skriptet och katalogen ligger kvar. Varje länk tas bort själv utan att det den pekar på rörs, och vanliga filer och kataloger tas bort nerifrån och upp.

`Stop-Service blindfold` stoppar tjänsten, men datorns DNS pekar fortfarande på den, så datorn har då ingen DNS. Stoppa därför aldrig tjänsten ensam. Använd avinstallationen.

## Byte av nät

DNS-inställningen sitter på nätkortet, inte på nätet. Byter datorn trådlöst nät, eller stängs ett nätkort av och slås på igen, pekar kortet fortfarande på tjänsten.

- **Ett nytt nätkort** (en USB-adapter, en dockningsstation, ett nytt virtuellt kort) får sin DNS automatiskt och går förbi Blindfold. `blindfold status` varnar och namnger kortet. Kör installationen igen: den tar med det nya kortet, startar om tjänsten och behåller de inställningar som redan är sparade.
- **Ett nätkort som var avstängt** vid installationen ändras inte och står inte i `dns-fore.json`. Det går förbi Blindfold när det slås på, tills installationen körs igen.
- **Vid avinstallationen** får ett sparat nätkort som är avstängt eller borttaget men som Windows har kvar sin inställning för tillbaka den inställningen, så att kortet har sin vanliga DNS när det kommer tillbaka. Windows ger ofta ett nytt kort samma identitet som ett borttaget. Ett sparat kort som inte finns alls hoppas över med ett meddelande. Ett kort som inte var med vid installationen men pekar på `127.0.0.1` eller `::1` får automatisk DNS.

## Mullvad

Skripten kör som administratör och letar därför aldrig efter `mullvad` i PATH, där en vanlig användares egna kataloger ingår. De använder bara `C:\Program Files\Mullvad VPN\resources\mullvad.exe`, och finns den inte, `resources\mullvad.exe` under den plats som Mullvads avinstallationsnyckel i HKLM anger. Filen körs bara om den är en vanlig fil (ingen länk), om den och varje katalog ovanför den (utom enhetens rot) ägs av SYSTEM, Administratörer eller TrustedInstaller och bara de får ändra dem, och om dess Authenticode-signatur är giltig och undertecknad av Mullvad VPN AB. Finns filen inte räknas Mullvad som inte installerat. Finns den men klarar inte kontrollen stannar installationen i steg 1 innan något ändras, och avinstallationen låter tjänsten köra vidare och stannar. Meddelandet säger vilken fil och varför.

Är Mullvad VPN installerat görs växlingen med `mullvad dns set custom 127.0.0.1 ::1`, som på Linux, och nätkorten rörs inte. Har Mullvad redan en egen DNS eller ett blockeringsfilter påslaget stannar installationen, eftersom återställningen, `mullvad dns set default`, skulle slå av det. Inställningen är då redan sparad. `-TrotsMullvadInstallning` går vidare ändå. En sparad inställning som inte är Mullvads standard skrivs aldrig över av en ny körning.

Mullvad sätter DNS på sin tunnel, och det fysiska nätkortet behåller routerns DNS. `blindfold status` säger då att DNS går genom Mullvads tunnel och namnger det andra kortet, i stället för att varna. När Mullvad inte är ansluten används nätkortets egen DNS och frågorna går inte genom Blindfold. Det syns som en varning i `blindfold status`.

Installeras Mullvad efter Blindfold, eller tas bort, vägrar en ny installation tills Blindfold har avinstallerats, eftersom de sparade inställningarna gäller det andra sättet.

## IPv6

Varje nätgränssnitt får `::1` för IPv6, även när det inte hade någon IPv6-server, så att Windows inte frågar en DNS-server som routern annonserar för IPv6. Tjänsten lyssnar på `[::1]:53`, och installationen kontrollerar att den svarar där.

## Om tjänsten kraschar

En tjänst som avbryts startas om efter 5 s (provat: svarade igen efter cirka 7 s). Ett fel i starten, till exempel att port 53 är upptagen, räknas också som ett fel och ger ett nytt försök, sist var 30:e sekund. Under tiden har datorn ingen DNS. Det finns ingen reserv till vanlig DNS: hellre ett fel än ett oskyddat uppslag.

## Bra att veta

- **Webbläsarens egen säkra DNS går förbi tjänsten.** En webbläsare med DNS över HTTPS (DoH) påslagen frågar sin egen server och använder aldrig Blindfold. Stäng av den i webbläsarens inställningar, som i `deploy/README.md`. `blindfold status` säger det också.
- **Regler för namnupplösning.** En VPN eller en företagsregel (NRPT) kan skicka vissa namn till en egen server. Installationen märker det om provnamnet berörs (steg 5) och lägger då tillbaka DNS.
- **Loggen** finns i Loggboken under Windows-loggar, Program, källan `blindfold`. Den innehåller aldrig något uppslaget namn.
- **Stopp.** Tjänsten avslutar inom cirka 15 s efter en stoppbegäran, oftast inom några sekunder.

## Test

`test/test-installera.ps1` körs i Windows PowerShell 5.1 på Windows, inte med `pwsh` på Linux: det använder riktiga junctions, åtkomstlistor, 32-bitars PowerShell och `cmd.exe`. Det kör båda skripten i torrkörning (`-Torrkorning -Rot KATALOG`) i en katalog under `%TEMP%` med mellanslag och åäö i namnet:

```powershell
powershell -ExecutionPolicy Bypass -File .\test\test-installera.ps1 [-V]
```

Varje kommando som läser eller ändrar datorn (nätkorten och deras DNS, registret, tjänsthanteraren, `sc.exe`, händelseloggen, DNS-frågorna och `mullvad`) är en attrapp ur `test/attrapper.ps1`. Torrkörningen vägrar att starta om något av de kommandona inte är en attrapp ur katalogen i `BLINDFOLD_ATTRAPPER`, så den ändrar aldrig datorn. Testet kontrollerar kommandona i rätt ordning, filerna, de sparade inställningarna, att DNS läggs tillbaka exakt när steg 3, 4 eller 5 misslyckas och vid avinstallationen, byte av nät, Mullvad, främmande kataloger och länkar (med riktiga junctions och en katalog utanför som aldrig får röras), att ett `mullvad.exe` som ligger först i PATH aldrig körs och att en osignerad, felaktigt undertecknad eller skrivbar `mullvad.exe` vägras (med testets egna filer och åtkomstlistor; signaturen och avinstallationsnyckeln är attrapper, och två fall körs utan torrkörning med den riktiga signaturkontrollen under `C:\Program Files`), att inget sätts rekursivt och att skripten är UTF-8 med BOM och går att läsa i Windows PowerShell 5.1. Det provar också standardvärdena (installationen utan `-Server`, `-PublicKey` och `-Witness`), posten i Inställningar, Appar (värdena, att den ligger kvar när DNS inte går att lägga tillbaka och att avinstallationen tar bort den), att kopiorna i `Program Files` saknar markeringen "hämtad från internet", `-Fonster` med och utan administratörsrättigheter (kommandoraden till fönstret som administratör ordagrant, ett Nej på frågan, `-Upphojd` utan rättigheter, att markeringen tas bort bara från paketets filer och aldrig genom en länk), begränsat språkläge (sessionen sätts till `ConstrainedLanguage` innan skriptet körs), `.cmd`-filernas innehåll (ASCII, CRLF, kommandoraden) och de riktiga `.cmd`-filerna i `cmd.exe` från en mapp med mellanslag och åäö.

I utvecklingsmiljön gör `scripts/prov-windows.sh` hela provet i en virtuell provmaskin: torrkörningen, dubbelklicket (paketets filer markerade som hämtade från internet, `Installera Blindfold.cmd` i `cmd.exe`, posten i Inställningar, Appar och avinstallationen med dess kommandorad), installation från `C:\Users\Public\Åsa Ö\blindfold`, uppslag via `127.0.0.1` och `::1`, en krasch, byte av nät, avinstallation med jämförelse av DNS-inställningarna före och efter, och tre fel.
