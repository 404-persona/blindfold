# Blindfold på Linux

Blindfold är en DNS-tjänst som körs på din egen dator. När ett program frågar efter adressen till en webbplats svarar tjänsten ur en lokal kopia av de vanligaste namnen, eller frågar Blindfold-servern på ett sätt som gör att servern inte får veta vilket namn det gällde. Den här sidan beskriver hur du installerar tjänsten, ser att den fungerar och tar bort den igen.

Om nätet slutar fungera: kör `sudo /usr/local/lib/blindfold/avinstallera.sh`. Den lägger tillbaka datorns DNS som den var före installationen. Mer står i avsnittet [Om nätet slutar fungera](#om-nätet-slutar-fungera) längst ner.

## Krav

- Linux med systemd, på en vanlig pc (x86_64) eller en ARM-dator (aarch64). `uname -m` visar vilken du har.
- Ett system som är ungefär lika nytt som Ubuntu 24.04, Debian 13 eller Fedora 41. Programmen kräver en ny version av C-biblioteket (glibc). På ett äldre system startar tjänsten inte, och installationen backar då till läget före.
- `sudo`, alltså ett konto som får köra kommandon som root.
- Ingen annan DNS-tjänst på `127.0.0.1:53` eller `[::1]:53`, till exempel dnsmasq, unbound eller Pi-hole. Då stannar installationen och säger vilket program det är. systemd-resolved går bra: den lyssnar på `127.0.0.53` och får vara kvar.

Installationen känner själv igen hur datorns DNS sköts. Det här fungerar:

| Datorn | Vanligt på | Vad installationen ändrar |
|---|---|---|
| systemd-resolved och NetworkManager | Ubuntu och Fedora på skrivbordet | En fil i `/etc/systemd/resolved.conf.d/` och en i `/etc/NetworkManager/conf.d/` |
| systemd-resolved och systemd-networkd | Ubuntu-server, molnservrar | En fil i `/etc/systemd/resolved.conf.d/` |
| NetworkManager utan systemd-resolved | Debian på skrivbordet, Mint | En fil i `/etc/NetworkManager/conf.d/` och `/etc/resolv.conf` |
| Bara en vanlig `/etc/resolv.conf` | Debian-server, äldre system | `/etc/resolv.conf`, och en krok som hindrar dhclient från att skriva över den |
| Mullvad VPN | | Mullvads DNS-inställning, med `mullvad dns set custom 127.0.0.1 ::1` |

Varje fil som installationen lägger till heter `99-blindfold.conf` eller `blindfold` och börjar med en rad som säger att Blindfold skrev den. Finns redan en fil med samma namn som någon annan har skrivit stannar installationen utan att ändra något.

## 1. Hämta och kontrollera filerna

Hämta arkivet för din dator, `blindfold-linux-x86_64.tar.gz` eller `blindfold-linux-aarch64.tar.gz`, och dess kontrollsumma (SHA-256). Kontrollsumman visar att filen är exakt den som gavs ut och inte har ändrats på vägen. Kontrollera den innan du packar upp något:

```sh
sha256sum blindfold-linux-x86_64.tar.gz
```

Den första kolumnen ska vara samma summa som den som gavs ut med arkivet. Stämmer den inte ska du inte använda filen.

Packa sedan upp arkivet och gå till mappen:

```sh
tar xzf blindfold-linux-x86_64.tar.gz
cd blindfold
```

Mappen innehåller de två programmen `blindfold-daemon` och `blindfold`, installationen `installera.sh`, avinstallationen `avinstallera.sh`, hjälpfilen `gemensamt.sh`, tjänstens enhetsfil `blindfold-daemon.service` och listan för lager 3, `lager3-standard.json`.

## 2. Installera

```sh
sudo ./installera.sh
```

Utan flaggor används Blindfolds publika tjänst, `https://blindfold.404haven.se`, med dess publika nyckel och vittne. `./installera.sh --help` visar alla flaggor. En annan server anges med `--server`, `--pubkey` och `--vittne`, eller i filen `~/.config/blindfold/server.env` hos den som kör `sudo`.

Installationen går igenom sex steg och skriver ut vart och ett:

0. Den tar reda på hur datorns DNS sköts och skriver vad som kommer att ändras. Den kontrollerar att port 53 är ledig.
1. Den sparar det som ska ändras i `/etc/blindfold/`: en kopia av `/etc/resolv.conf`, eller Mullvads DNS-inställning. Vad som ändras skrivs i `/etc/blindfold/installerat` innan det görs.
2. Den kopierar programmen till `/usr/local/bin/`, avinstallationen och listan för lager 3 till `/usr/local/lib/blindfold/`, och installerar och startar tjänsten `blindfold-daemon.service`.
3. Den väntar på att tjänsten svarar på `127.0.0.1:53` och `[::1]:53` och på att den kan slå upp `google.com`. Det kan ta upp till en minut första gången.
4. Först nu pekas datorns DNS om till tjänsten.
5. Den kontrollerar att inga frågor kan gå förbi tjänsten (se nedan).
6. Den slår upp `google.com` på det vanliga sättet, som alla program gör.

Går något fel i steg 3 till 6 lägger installationen tillbaka datorns DNS som den var och stoppar tjänsten. Programmen ligger då kvar, avstängda. Kör avinstallationen (avsnitt 6) för att ta bort dem. Meddelandet säger vad som gick fel.

När allt har gått bra skriver installationen `Blindfold är nu datorns DNS.` Tjänsten startar sedan av sig själv när datorn startar.

### Inga frågor förbi tjänsten

Ett nätkort får ofta egna DNS-servrar från routern (DHCP) eller från NetworkManager. Installationen ser till att de inte används:

- Med systemd-resolved får tjänsten alla namn (`DNS=127.0.0.1 ::1` och `Domains=~.`). Ett nätkort som har DNS-servrar men inga egna domäner får då inga frågor alls. NetworkManager slutar ge resolved nätkortens servrar (`dns=none`), och de servrar som redan fanns tas bort.
- Har ett nätkort egna domäner, till exempel från ett företags-VPN eller routerns `lan`, går namn under de domänerna till nätkortets server och inte till Blindfold. Då stannar installationen i steg 5 och backar, och säger vilka domäner det gäller. Vill du ha det så, kör `sudo ./installera.sh --tillat-delad-dns`. Namnen under de domänerna går då förbi Blindfold, och installationen skriver vilka de är.
- Har ett nätkort `~.`, alltså alla namn, stannar installationen alltid. Det gör ofta ett VPN som vill ta hand om all DNS.
- Med en vanlig `/etc/resolv.conf` står bara `nameserver 127.0.0.1` och `nameserver ::1` kvar. NetworkManager och dhclient skriver inte över filen så länge Blindfold är installerat.

### Docker

Docker läser datorns DNS när en behållare startar, men kan inte använda `127.0.0.1` inne i en behållare. Därför:

- Behållare på Dockers standardbrygga får i stället Googles DNS, `8.8.8.8` och `8.8.4.4`, och deras uppslag går förbi Blindfold.
- Behållare på egna nät (till exempel med Docker Compose) frågar Dockers egen resolver, som skickar vidare till Blindfold på datorn.
- Behållare som redan körde behåller sin gamla DNS tills de startas om.
- Med systemd-resolved läser Docker resolveds lista över alla servrar. Med systemd-networkd (vanligt på servrar) står nätkortets server från routern kvar i den listan, och behållarna kan då fråga den servern förbi Blindfold. `blindfold status` visar servern på en rad som börjar med `obs:`.

Efter avinstallationen listar skriptet de behållare som fortfarande pekar på Blindfold. De har ingen DNS förrän de startas om. Med `--prov-behallare NAMN` (eller `alla`) provar installationen också att namn går att slå upp inne i behållarna före och efter växlingen.

## 3. Se att det fungerar

```sh
sudo blindfold status
```

Statusen läser bara uppgifter på datorn och skickar ingenting någonstans. Den innehåller inga namn som du har slagit upp. Så här kan början se ut. Siffrorna och adressen är exempel:

```text
server: https://blindfold.404haven.se (värdnamn blindfold.404haven.se)
serverns adress: 203.0.113.10 (ur lager 3, inte skyddat av Blindfold, validerad med DNSSEC)
serverns adress löstes upp: 2026-12-01 09:12 UTC, används till 2026-12-01 09:17 UTC
Serverns värdnamn löses upp av daemonen själv, genom lager 1 och annars lager 3, aldrig genom lager 2 eller datorns DNS. Ett värdnamn kräver därför lager 3, och lager 3 är då påslaget också för andra uppslag som varken finns i lager 1 eller lager 2.
statistik sedan: 2026-12-01 08:00 UTC (senast skriven 2026-12-01 09:14 UTC)
unika namn sedan: 2026-12-01 08:00 UTC (räkningen av unika namn börjar om när tjänsten eller datorn startas om)
frågor: 1000, cirka 200 unika namn
lager 1: 70,0 % av alla frågor, 60,0 % av unika namn (700 frågor, varav 300 ur cachen, cirka 120 unika namn)
lager 2: 15,0 % av alla frågor, 22,5 % av unika namn (150 frågor, varav 40 ur cachen, cirka 45 unika namn)
lager 3: 6,0 % av alla frågor, 12,5 % av unika namn (60 frågor, varav 20 ur cachen, cirka 25 unika namn)
```

Efter det följer raderna `lokalt`, `vanlig DNS` och `fel`, andelen frågor som besvarades ur cachen, raden `skyddade`, raderna om den andra kanalen och en påminnelse om webbläsarens säkra DNS. Statistiken skrivs en gång i minuten, så siffrorna kommer en stund efter installationen.

De första raderna gäller servern. Datorns DNS pekar på tjänsten, så tjänsten kan inte fråga datorns DNS efter serverns adress. Den slår därför upp serverns namn själv, i den lokala kopian (lager 1) eller annars genom lager 3. Kom adressen ur lager 3 står det `inte skyddat av Blindfold` på raden. `validerad med DNSSEC` betyder att svaret är kontrollerat mot domänens signatur. `osignerad, inte validerad` betyder att domänen inte är signerad och att adressen därför kan ha ändrats på vägen. Anslutningen till servern är ändå krypterad, och servern måste visa ett giltigt certifikat för `blindfold.404haven.se`.

Eftersom serverns namn behöver lager 3 är lager 3 påslaget också för dina vanliga uppslag. Ett namn som varken finns i lager 1 eller lager 2 slås upp genom lager 3 och räknas som oskyddat. Vad det innebär står under [Vad Blindfold lovar](#vad-blindfold-lovar).

Raderna `lager 1`, `lager 2` och `lager 3` visar hur många av datorns frågor varje lager har svarat på. Vilket namn som gick till vilket lager sparas aldrig, så statusen visar bara antal och andelar. Raden `skyddade` är andelen frågor som besvarades utan att namnet lämnade datorn eller blev känt för någon.

Status kan också skriva varningar. De vanligaste:

- `varning: resolv.conf (/etc/resolv.conf) pekar inte på 127.0.0.1 eller ::1` betyder att datorns frågor inte går genom Blindfold, till exempel för att Mullvad inte är ansluten.
- `varning: resolv.conf pekar på systemd-resolved, som inte skickar frågorna till 127.0.0.1 eller ::1` betyder att resolved inte har Blindfolds inställning. Kör installationen igen.
- `obs: datorns DNS går genom systemd-resolved till Blindfold, men resolved känner också till ...` betyder att ett nätkort har egna servrar bredvid Blindfold. De får bara frågor för nätkortets egna domäner, se [Inga frågor förbi tjänsten](#inga-frågor-förbi-tjänsten).
- `varning: statistiken är äldre än 3 minuter` betyder att tjänsten troligen inte kör.
- `väntar på andra kanalen: ...` betyder att servern har en ny version som ännu inte finns i vittnesrepot, eller att tjänsten inte når repot. Tjänsten använder då inte den nya versionen: den lokala kopian behålls, och namn som skulle ha gått till lager 2 slås upp genom lager 3 under tiden. Det brukar gå över inom några minuter.
- `varning: serverns namn kunde inte lösas upp senast` betyder att tjänsten inte hittade serverns adress. Under tiden svarar den bara på namn i lager 1 och på lokala namn. Andra namn går inte att slå upp förrän servern nås igen, och de räknas på raden `fel`.

Med systemd-resolved visar `resolvectl status` att den globala DNS-servern är `127.0.0.1` och `::1` med domänen `~.`. Annars visar `cat /etc/resolv.conf` bara de två adresserna.

Tjänstens logg visas med `sudo journalctl -u blindfold-daemon`. Den innehåller aldrig något namn som du har slagit upp.

Tjänsten kör som en tillfällig systemanvändare som systemd skapar när tjänsten startar (`DynamicUser`). Den får bara binda port 53 och bara skriva i `/var/lib/blindfold` och `/run/blindfold`, och den kommer inte åt hemkatalogerna. Den lokala kopian, statistiken och de versioner som har bekräftats i den andra kanalen ligger i `/var/lib/blindfold`.

## 4. Stäng av webbläsarens egen säkra DNS

Många webbläsare kan använda egen säker DNS (DNS över HTTPS, DoH). Då frågar webbläsaren sin egen server direkt och går helt förbi Blindfold. Det går inte att se från datorn, och därför påminner statusen om det varje gång. Stäng av inställningen i varje webbläsare som du använder:

- Firefox: skriv `about:preferences#privacy` i adressfältet, gå till avsnittet DNS över HTTPS och välj Av. Du kan också skriva `about:config` i adressfältet och sätta `network.trr.mode` till `5`.
- Chrome och Chromium: skriv `chrome://settings/security` i adressfältet och stäng av Använd säker DNS. Alternativet Med din nuvarande tjänsteleverantör fungerar också, eftersom webbläsaren då använder datorns DNS.
- Edge: skriv `edge://settings/privacy` i adressfältet, sök efter `DNS` i sökrutan för inställningarna och stäng av Använd säker DNS.

Andra webbläsare har ofta en liknande inställning under sekretess eller säkerhet. Starta om webbläsaren efteråt.

## 5. Nya versioner

Servern ger ut en ny version av databasen, normalt en gång per natt. Du behöver inte göra något. Tjänsten hämtar vittnet från servern och listan i vittnesrepot av sig själv och börjar använda den nya versionen när den finns i båda. Tills dess behålls den gamla kopian av lager 1, och namn som skulle ha gått till lager 2 slås upp genom lager 3. Det brukar ta några minuter, och raden `väntar på andra kanalen` i `blindfold status` visar det under tiden.

En version som redan är bekräftad sparas på datorn. Efter en omstart används den direkt, också om tjänsten då inte når GitHub.

En ny version av själva programmen installeras genom att köra `sudo ./installera.sh` i den nya mappen. Den gamla installationen skrivs över, och det som sparades första gången behålls.

## 6. Avinstallera

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh
```

Avinstallationen ligger kvar på datorn, så mappen som du installerade från behövs inte. Den lägger först tillbaka datorns DNS precis som den var före installationen: den tar bort filerna som installationen lade till, lägger tillbaka `/etc/resolv.conf` (också om det var en länk) eller kör `mullvad dns set default`, och läser om systemd-resolved och NetworkManager. Först när datorns DNS inte längre pekar på tjänsten stoppas och tas tjänsten, programmen och `/usr/local/lib/blindfold` bort. Ingen användare behöver tas bort, eftersom ingen lades till.

`/var/lib/blindfold` ligger kvar, med den lokala kopian och statistiken. Vill du ta bort också den kör du i stället:

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh --rensa
```

Pekar datorns DNS fortfarande på tjänsten efter tio sekunder stannar avinstallationen och låter tjänsten köra vidare, så att datorn fortfarande har DNS. Den skriver då vad som inte gick att lägga tillbaka.

Hade Mullvad en egen DNS-inställning före installationen kommer den inte tillbaka av sig själv: installationen vägrar normalt i det läget. Den står i `/etc/blindfold/mullvad-dns-fore.txt` och ställs in igen i Mullvad för hand.

Stoppa aldrig bara tjänsten med `systemctl stop`. Datorns DNS pekar då fortfarande på tjänsten, och datorn kan inte slå upp några namn alls. Använd alltid avinstallationen.

## Om nätet slutar fungera

Blindfold har ingen reserv till vanlig DNS. Om tjänsten inte svarar går inga namn att slå upp, och webbplatser öppnas inte fast nätet i sig fungerar. Det är ett medvetet val: hellre ett fel än ett uppslag som du tror är skyddat men inte är det. Har tjänsten stannat startas den om av sig själv efter två sekunder.

Fungerar bara de mest besökta webbplatserna, och raden `fel` växer i `blindfold status`, når tjänsten inte servern. Då fungerar bara namnen i lager 1 och lokala namn.

Fungerar nätet inte efter någon minut, eller vill du bara få tillbaka det direkt, kör avinstallationen:

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh
```

Den fungerar också när tjänsten har stannat eller installationen gick fel halvvägs. Går den inte att köra visar `/etc/blindfold/installerat` vad som ändrades, och det går att lägga tillbaka för hand:

- `del=mullvad`: kör `mullvad dns set default`.
- `del=resolved`: ta bort `/etc/systemd/resolved.conf.d/99-blindfold.conf` och kör `sudo systemctl restart systemd-resolved`.
- `del=networkmanager`: ta bort `/etc/NetworkManager/conf.d/99-blindfold.conf` och kör `sudo systemctl reload NetworkManager`.
- `del=resolvfil`: kopiera `/etc/blindfold/resolv.conf.fore` till `/etc/resolv.conf`. Var det en länk står målet i `/etc/blindfold/resolv.conf.lank`, och då återskapas länken med `sudo ln -sfn MÅLET /etc/resolv.conf`.
- `del=dhclient`: ta bort `/etc/dhcp/dhclient-enter-hooks.d/blindfold`.

## Vad Blindfold lovar

Tjänsten svarar på varje fråga ur ett av tre lager, alltid i samma ordning.

Lager 1 är en lokal kopia av namnen för de cirka 50 000 mest besökta webbplatserna i Tranco-listan, de cirka 20 000 vanligaste övriga värdnamnen (som `fonts.gstatic.com`, ur listorna Cisco Umbrella och Chrome UX Report) och de namn som inte fick plats i lager 2. Ett namn som finns där slås upp på din dator, och ingenting om uppslaget lämnar datorn. Kopian uppdateras var sjätte timme. Servern ser då att din dator hämtade samma filer som alla andra kan hämta, vilken version kopian hade förut och från vilken IP-adress. Kopian är signerad, och tjänsten kontrollerar signaturen med den publika nyckeln innan den används.

Lager 2 är en blind fråga till Blindfold-servern för namnen för webbplatserna på plats 50 001 till 500 000 i Tranco-listan och för ytterligare vanliga värdnamn ur samma två listor. Frågan är krypterad så att servern kan räkna fram svaret utan att få veta vilket namn det gällde. Skyddet är matematiskt och gäller även om servern skulle vara fientlig. Servern ser att du gjorde ett uppslag, när och från vilken IP-adress. Servern står bakom Cloudflare, som också ser din IP-adress men inte namnet.

Lager 3 tar resten, alltså namn som varken finns i lager 1 eller lager 2. Frågan går då inte till Blindfold. Den skickas genom ett utomstående ombud till en utomstående resolver. Ombudet ser din IP-adress men inte namnet, och resolvern ser namnet men inte din IP-adress. Skyddet bygger alltså på att ombudet och resolvern inte samarbetar, och därför räknas lager 3 som oskyddat av Blindfold. Lager 3 använder aldrig Cloudflare. Serverns eget namn, `blindfold.404haven.se`, slås också upp på det här sättet.

Svaren kontrolleras med DNSSEC när domänen är signerad. Därför stänger installationen av DNSSEC och DNS över TLS i systemd-resolved: kontrollen görs i tjänsten. Loggen innehåller aldrig något namn, och statistiken på disken innehåller bara antal. För att räkna ungefär hur många olika namn du har slagit upp använder tjänsten en räknare med en hemlig nyckel. Räknaren och nyckeln ligger i `/run/blindfold`, som bara finns i minnet och töms när tjänsten stoppas eller datorn startas om. Med nyckeln skulle det gå att pröva om ett namn som man gissar på finns i räknaren.

## Vad Blindfold inte lovar

- När din dator har fått adressen ansluter den till webbplatsen. Nätet ser då IP-adressen och oftast webbplatsens namn, utom när webbplatsen stöder Encrypted Client Hello (ECH). Blindfold skyddar uppslaget, inte anslutningen.
- Program som gör egna DNS-uppslag förbi systemet skyddas inte, till exempel en webbläsare med egen säker DNS påslagen (se avsnitt 4) eller behållare på Dockers standardbrygga (se [Docker](#docker)).
- Namn som slås upp i det lokala nätet utan DNS, med LLMNR eller mDNS (till exempel `skrivare.local`), rör installationen inte.
- Tidsmönster syns. Att en blind fråga kommer precis när en sida laddas visar att du besökte något som inte finns i lager 1, men inte vad.
- Skyddet mot en server som visar just dig en egen version av databasen vilar på vittnesrepot. Tjänsten jämför varje version med serverns vittne och med en andra kanal som Blindfold-servern inte styr, det publika git-repot `github.com/404-persona/blindfold-vittne`. En version används bara om den finns i båda med samma kontrollsumma, och en egen version för just dig skulle då synas i repots historik. Repot skyddar däremot inte mot den som har skrivnyckeln, alltså byggmaskinen, som kan ändra både servern och repot. Tjänsten hämtar repots lista från GitHub (`raw.githubusercontent.com`) en gång för varje ny version, och när tjänsten startar bara om den inte redan har sparat en bekräftelse. GitHub ser då din IP-adress och att datorn kör Blindfold, men inget namn som du har slagit upp. Når tjänsten inte repot används den nya versionen inte än: den gamla kopian av lager 1 behålls, och namn som skulle ha gått till lager 2 går till lager 3 tills versionen finns i repot. En version som redan är bekräftad sparas på datorn och används också efter en omstart när repot inte nås.
- Lager 3 är inte skyddat av Blindfold, se ovan.
- Sidan Vad servern ser på `blindfold.404haven.se` visar för alla vilka blinda frågor servern har tagit emot de senaste 15 minuterna: när varje fråga kom, hur stor den var och en kort kontrollsumma. Dina uppslag i lager 2 står också där. Med få användare kan en utomstående därför se när någon är aktiv, men inte vilket namn som slogs upp.
- En fientlig server kan inte se vilket namn du frågar efter i lager 2. Den kan däremot svara så att uppslaget räknas som att namnet inte finns i lager 2. Uppslaget går då vidare till lager 3. Det syns som att andelen för lager 3 växer i statusen.
- Namn som bara finns i ditt eget nät, till exempel en skrivare eller en NAS med ett namn som slutar på `.lan`, eller namn som bara finns i ett företagsnät, finns inte i något lager. Svaret blir att de inte finns, om du inte installerar med `--tillat-delad-dns` så att de domänerna går till nätkortets server.
