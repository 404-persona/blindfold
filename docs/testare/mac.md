# Blindfold på Mac

Blindfold är en DNS-tjänst som körs på din egen dator. När ett program frågar efter adressen till en webbplats svarar tjänsten ur en lokal kopia av de vanligaste namnen, eller frågar Blindfold-servern på ett sätt som gör att servern inte får veta vilket namn det gällde. Den här sidan beskriver hur du installerar tjänsten på en Mac, ser att den fungerar och tar bort den igen.

Mac-versionen är ny. Den är byggd och provad på Apples datorer hos GitHub (de som GitHub hyr ut för automatiska byggen), men ännu inte på en vanlig Mac som någon använder varje dag. Du är alltså bland de första som kör den på riktigt. Rapportera gärna allt som ser konstigt ut, även små saker, som ett ärende på https://github.com/404-persona/blindfold/issues.

Om nätet slutar fungera: läs avsnittet [Om nätet slutar fungera](#om-nätet-slutar-fungera) längst ner. Där står kommandot som tar bort Blindfold och ett sätt att få tillbaka nätet för hand.

## Det här behöver du

- macOS 11 (Big Sur) eller senare, på en Mac med Apple-processor (M1 och senare) eller Intel-processor. Samma filer fungerar på båda.
- Ett konto som är administratör på datorn, eftersom installationen körs med `sudo`.
- Programmet Terminal (finns i Program > Verktygsprogram). Allt annat följer med macOS.

Använder du iCloud Privat reläservice, en VPN eller en profil med krypterad DNS (till exempel från arbetsgivaren eller en DNS-tjänst), läs [VPN, iCloud Privat reläservice och krypterad DNS](#vpn-icloud-privat-reläservice-och-krypterad-dns) innan du installerar.

## 1. Hämta och kontrollera filerna

Det enklaste är att låta ett kommando hämta, kontrollera och installera allt. Öppna Terminal och kör:

```sh
curl -fsSL https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh | sudo bash
```

Kommandot hämtar `blindfold-macos.tar.gz` från GitHub, kontrollerar filens kontrollsumma (SHA-256) mot listan `SHA256SUMS` i samma release och kör sedan installationen i avsnitt 2. Vill du läsa skriptet först, hämta det till en fil och öppna den innan du kör den med `sudo bash`.

Vill du göra stegen för hand, hämta `blindfold-macos.tar.gz` och `SHA256SUMS` från https://github.com/404-persona/blindfold/releases/latest och kontrollera filen:

```sh
cd ~/Downloads
grep ' blindfold-macos.tar.gz$' SHA256SUMS | shasum -a 256 -c -
```

Svaret ska vara `blindfold-macos.tar.gz: OK`. Står det något annat ska du inte använda filen.

Packa sedan upp filen. Den innehåller en katalog som heter `blindfold`, som hamnar i din hemkatalog:

```sh
tar -xzf ~/Downloads/blindfold-macos.tar.gz -C ~
ls ~/blindfold
```

Katalogen ska innehålla de här filerna:

- `installera.sh`
- `avinstallera.sh`
- `gemensamt.sh`
- `se.404haven.blindfold.plist`
- `blindfold-daemon`
- `blindfold`
- `lager3-standard.json`
- `LICENSE`, `TREDJEPART.txt` och `LASMIG.txt`

Programmen är inte signerade av Apple, så macOS känner inte igen dem. Det är därför kontrollsumman behövs. Du behöver aldrig dubbelklicka på programmen. Installationen startar dem som en tjänst.

En fil som har hämtats i en webbläsare får en karantänmarkering av macOS. Installationen tar bort markeringen från sina egna kopior av programmen, eftersom tjänsten annars inte får starta. Andra filer på datorn rör den inte.

## 2. Installera

Gå till katalogen och kör installationen:

```sh
cd ~/blindfold
sudo ./installera.sh
```

Terminal frågar efter ditt lösenord till datorn. Inget syns medan du skriver det. Det är normalt.

Utan flaggor används den publika Blindfold-servern, `https://blindfold.404haven.se`, med dess publika nyckel och vittne. Alla flaggor visas med `./installera.sh -h`.

Installationen tar oftast under en minut och går igenom fem steg:

1. Den kontrollerar filerna och att inget annat program redan svarar på DNS-porten, och sparar DNS-inställningen för varje påslagen nättjänst (Wi-Fi, Ethernet och så vidare), också om ingen DNS-server är inställd. Avinstallationen lägger sedan tillbaka exakt det.
2. Den skapar en dold systemanvändare som heter `_blindfold`, kopierar programmen och startar tjänsten. Tjänsten kör som `_blindfold`, aldrig som administratör.
3. Den väntar på att tjänsten svarar på `127.0.0.1` och `::1` och provar att den kan slå upp ett vanligt namn.
4. Först då pekas varje påslagen nättjänst om till tjänsten, och DNS-cachen töms.
5. Till sist kontrolleras att datorns egen namnuppslagning verkligen går genom tjänsten.

Går något fel i steg 3, 4 eller 5 lägger skriptet tillbaka DNS-inställningarna direkt och stoppar tjänsten, så att datorns DNS är som förut. Filerna ligger då kvar. Kör avinstallationen (avsnitt 5) för att ta bort dem. Meddelandet säger vad som gick fel.

När allt har gått bra slutar utskriften med raden `Blindfold är nu datorns DNS.` Tjänsten startar sedan av sig själv varje gång datorn startar, och startas om av macOS om den skulle stanna.

Det här installeras:

- programmen och avinstallationen i `/usr/local/lib/blindfold`
- tjänstens beskrivning i `/Library/LaunchDaemons/se.404haven.blindfold.plist`
- de sparade DNS-inställningarna i `/Library/Application Support/Blindfold/dns-fore.txt`, som du kan läsa med `cat`
- tjänstens statistik i `/Library/Application Support/Blindfold/tillstand`
- tjänstens logg i `/Library/Logs/Blindfold/blindfold-daemon.log`
- systemanvändaren och gruppen `_blindfold`

## 3. Se att det fungerar

Kör:

```sh
sudo /usr/local/lib/blindfold/blindfold status
```

`sudo` behövs eftersom tjänstens statistik bara får läsas av tjänsten själv och av administratören.

Statusen läser bara uppgifter på datorn och skickar ingenting någonstans. Den innehåller inga namn som du har slagit upp, så du kan visa hela utskriften för den som hjälper dig. Raderna `lager 1`, `lager 2` och `lager 3` visar hur många av datorns frågor varje lager har svarat på. Raden `skyddade` är andelen frågor som besvarades utan att namnet lämnade datorn eller blev känt för någon. Vad raderna betyder i detalj står i guiden för Windows, under [Se att det fungerar](windows.md#3-se-att-det-fungerar). Utskriften är densamma på Mac.

Står det `varning: resolv.conf (/etc/resolv.conf) pekar inte på 127.0.0.1 eller ::1` går datorns DNS-frågor inte genom Blindfold. Oftast beror det på en nättjänst som har tillkommit efter installationen, till exempel en USB-adapter eller en dockningsstation, eller på en VPN. Kör installationen igen i katalogen där du packade upp filerna, så tas nya nättjänster med.

Du kan också se vilken DNS en nättjänst har, till exempel Wi-Fi:

```sh
networksetup -getdnsservers Wi-Fi
```

Efter installationen ska svaret vara `127.0.0.1` och `::1`. Alla nättjänsternas namn visas med `networksetup -listallnetworkservices`.

Tjänstens logg läser du med `cat /Library/Logs/Blindfold/blindfold-daemon.log`. Den innehåller aldrig något namn som du har slagit upp.

## 4. Stäng av webbläsarens egen säkra DNS

Många webbläsare kan använda egen säker DNS (DNS över HTTPS, DoH). Då frågar webbläsaren sin egen server direkt och går helt förbi Blindfold. Det går inte att se från datorn. Stäng av inställningen i varje webbläsare som du använder:

- Firefox: skriv `about:preferences#privacy` i adressfältet, gå till avsnittet DNS över HTTPS och välj Av.
- Chrome: skriv `chrome://settings/security` i adressfältet och stäng av Använd säker DNS.
- Edge: skriv `edge://settings/privacy` i adressfältet, sök efter `DNS` och stäng av Använd säker DNS.
- Safari har ingen egen sådan inställning och använder datorns DNS, så länge iCloud Privat reläservice är avstängd (se nästa avsnitt).

Starta om webbläsaren efteråt.

## VPN, iCloud Privat reläservice och krypterad DNS

Några saker på en Mac tar över DNS och går förbi Blindfold. Installationen upptäcker det i steg 5 och backar då. Så här hänger det ihop:

- iCloud Privat reläservice skickar DNS-frågorna från Safari och från program som inte krypterar sin trafik genom Apples egen krypterade DNS, och struntar då i DNS-servrar som är inställda för hand. Apple skriver det själva. Stäng av den i Systeminställningar > ditt namn > iCloud > Privat reläservice om du vill att de frågorna ska gå genom Blindfold. För en enskild nättjänst går den också att stänga av i nättjänstens inställningar, under inställningen för att begränsa spårning av IP-adressen.
- En VPN sätter ofta sin egen DNS-server och går då förbi Blindfold så länge den är ansluten. Vissa VPN-program stoppar dessutom all DNS som inte går till deras egen server.
- En konfigurationsprofil eller ett program som ställer in krypterad DNS (DNS över HTTPS eller TLS) går före de DNS-servrar som är inställda för nättjänsterna. Profiler visas i Systeminställningar > Integritet och säkerhet > Profiler (Allmänt > Enhetshantering i nyare macOS).

## 5. Avinstallera

Kör:

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh
```

Avinstallationen lägger först tillbaka DNS-inställningarna för varje nättjänst exakt som de var före installationen, också "inga satta". En nättjänst som du har ändrat själv efter installationen rörs inte. Först därefter stoppar den tjänsten och tar bort allt som installationen lade dit: programmen, tjänstens beskrivning, statistiken, loggen, de sparade inställningarna och användaren `_blindfold`.

Går det inte att lägga tillbaka DNS-inställningarna stannar avinstallationen och låter tjänsten köra vidare, så att datorn fortfarande har DNS. Meddelandet säger vad som gick fel.

Stoppa aldrig bara tjänsten, till exempel med `launchctl`. Datorns DNS pekar då fortfarande på tjänsten, och datorn kan inte slå upp några namn alls. Använd alltid avinstallationen.

## Om nätet slutar fungera

Blindfold har ingen reserv till vanlig DNS. Om tjänsten inte svarar går inga namn att slå upp, och webbplatser öppnas inte fast nätet i sig fungerar. Det är ett medvetet val: hellre ett fel än ett uppslag som du tror är skyddat men inte är det. Efter ett fel startar macOS om tjänsten av sig själv, oftast inom några sekunder.

Når tjänsten inte Blindfold-servern fungerar bara namnen i lager 1, alltså de mest besökta webbplatserna, och lokala namn. Alla andra namn ger fel. Det ser ut som att nätet delvis har slutat fungera, och i `blindfold status` växer raden `fel` medan lager 2 och lager 3 står stilla.

Fungerar nätet inte efter någon minut, eller vill du bara få tillbaka det direkt, kör avinstallationen:

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh
```

Fungerar inte avinstallationen kan du ge nättjänsten DNS från nätet igen för hand. För Wi-Fi:

```sh
sudo networksetup -setdnsservers Wi-Fi Empty
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder
```

Byt `Wi-Fi` mot namnet på nättjänsten som du använder. Namnen visas med `networksetup -listallnetworkservices`. Står namnet med mellanslag skriver du det inom citattecken, till exempel `"USB 10/100/1000 LAN"`. Samma sak går att göra i Systeminställningar > Nätverk > (nättjänsten) > Detaljer > DNS: ta bort `127.0.0.1` och `::1` ur listan och klicka OK.

`Empty` betyder att DNS-servrarna kommer från routern. Hade du ställt in egna DNS-servrar för hand före installationen står de i filen `/Library/Application Support/Blindfold/dns-fore.txt`, som du kan läsa med:

```sh
cat "/Library/Application Support/Blindfold/dns-fore.txt"
```

Avinstallationen lägger tillbaka dem när den väl går att köra.

## Vad Blindfold lovar och inte lovar

Det är samma tjänst och samma löften som på Windows och Linux. De står i guiden för Windows, under [Vad Blindfold lovar](windows.md#vad-blindfold-lovar) och [Vad Blindfold inte lovar](windows.md#vad-blindfold-inte-lovar).
