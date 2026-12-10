# Blindfold

Blindfold är en DNS-tjänst där leverantören inte kan se vilka namn som slås upp. Klienten krypterar frågan med PIR (private information retrieval, här HintlessPIR från Google) innan den lämnar datorn. Servern räknar på hela databasen för varje fråga och svarar med ett krypterat resultat. Frågan döljer vilken kolumn, och därmed vilket namn, som efterfrågas, och bara klienten kan läsa svaret. Skyddet är matematiskt och gäller även om servern är fientlig, med de skydd som designen beskriver. Ett av dem saknas ännu, se Kända begränsningar.

![Så fungerar Blindfold](docs/bilder/sa-fungerar-blindfold.png)

*In English:* Blindfold is a DNS service where the provider cannot see which names you look up. The client encrypts each query with private information retrieval (Google's HintlessPIR) and the server answers without learning which name was asked for. Install it on Linux or Mac with `curl -fsSL https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh | sudo bash`, or on Windows by unzipping `blindfold-windows-x86_64.zip` from [Releases](https://github.com/404-persona/blindfold/releases/latest) and double-clicking `Installera Blindfold.cmd`. Instructions in English: https://blindfold.404haven.se/en/installera.html. The rest of this document is in Swedish.

Den publika tjänsten finns på https://blindfold.404haven.se, med en testsida där vem som helst kan göra ett blint uppslag i webbläsaren. Tjänsten `blindfold-daemon` gör Blindfold till datorns DNS. Lager 1 och 2 innehåller riktiga namn ur Tranco-listan och två listor med vanliga värdnamn. Blindfold har tre lager:

1. **Lager 1**, en lokal signerad kopia av namnlistan som svarar utan nätverkstrafik.
2. **Lager 2**, det blinda uppslaget mot servern med PIR.
3. **Lager 3**, en reserv utanför Blindfold för namn som saknas i lager 1 och 2. Klienten skickar då frågan via ett utomstående ombud till en utomstående resolver, med Anonymized DNSCrypt eller Oblivious DoH (ODoH), och kontrollerar svaret med DNSSEC själv. I tjänsten är lager 3 påslaget som standard. I kommandot `blindfold` är det av och slås på med `--lager3 FIL`.

## Installera

Färdiga paket för Linux (x86_64 och aarch64), Mac (Apple-chip och Intel) och Windows finns under [Releases](https://github.com/404-persona/blindfold/releases/latest). Steg för steg står på https://blindfold.404haven.se/installera.html.

- Linux och Mac, i en terminal:

  ```sh
  curl -fsSL https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh | sudo bash
  ```

  Skriptet (`scripts/blindfold-installera.sh`) hämtar paketet för datorn, kontrollerar kontrollsumman mot `SHA256SUMS` och kör paketets `installera.sh`. Se att det fungerar med `sudo blindfold status`. Ta bort allt med `sudo /usr/local/lib/blindfold/avinstallera.sh`, som först lägger tillbaka datorns DNS som den var.
- Windows: ladda ner `blindfold-windows-x86_64.zip`, packa upp och dubbelklicka på `Installera Blindfold.cmd`. Ta bort Blindfold under Inställningar, Appar.

Guiderna för varje system finns i `docs/testare/` (`linux.md`, `mac.md` och `windows.md`).

### Granska paketen

Paketen byggs av GitHub Actions ur den här koden (`.github/workflows/bygg.yml`) och provas där på riktiga maskiner med Ubuntu, macOS och Windows: installation, uppslag, en kontroll med tcpdump att ingen DNS går förbi Blindfold, och avinstallation. Varje fil i en release har ett intyg om vilken commit och vilket arbetsflöde som byggde den:

```sh
gh attestation verify blindfold-linux-x86_64.tar.gz --repo 404-persona/blindfold
```

Programmen har serverns publika nyckel inbyggd (`BLINDFOLD_PUBKEY` i arbetsflödet). Licenserna för biblioteken som byggs in står i `TREDJEPART.txt` i varje paket.

## Löftet

Lager 1 och 2 skyddas av Blindfold:

| Lager | Vad servern får veta | Vad servern inte får veta |
|---|---|---|
| 1. Lokal kopia | Att klienten hämtar kopian. Alla klienter hämtar samma filer för samma version, och hämtningen säger inget om enskilda uppslag | Alla uppslag. Ett uppslag som träffar lager 1 ger ingen nätverkstrafik alls |
| 2. PIR | Att ett uppslag skett, när, från vilken IP-adress, och att namnet inte fanns i lager 1 | Vilket namn som slogs upp. Servern får inte heller något bestående klient-id som kopplar ihop uppslag när klientens IP-adress byts |

GitHub, där vittnesrepot för skyddet mot delad vy ligger (se nedan), ser varje installerad klients IP-adress när den hämtar listan, att datorn kör Blindfold och hur ofta den hämtar: en gång per ny version (medan en version väntar högst en gång per minut), och när tjänsten startar bara om den inte har sparat någon bekräftelse. GitHub ser inget namn som slås upp. Klienten hittar GitHubs adress i lager 1, och bara när kopian saknar den i lager 3, där resolvern då ser just det namnet.

Lager 3 skyddas inte av Blindfold. Skyddet där är villkorat: det håller bara så länge ombudet och resolvern inte samarbetar. I tjänsten är lager 3 påslaget, och det är där de namn hamnar som inte finns i lager 1 och 2 (i mätningen cirka en tredjedel av frågorna). `blindfold status` visar hur stor andel som gick dit.

| Part i lager 3 | Får veta | Får inte veta |
|---|---|---|
| Ombudet | Klientens IP-adress och att ett uppslag skett | Namnet, som är krypterat till resolvern |
| Resolvern | Namnet och svaret | Klientens IP-adress, som ombudet döljer |
| Blindfold-servern | Ingenting om lager 3. Den ser bara PIR-frågan i lager 2, som ser likadan ut vare sig namnet fanns eller inte | Att lager 3 användes, vilket namn det gällde och om det lyckades |

Delar ombudet och resolvern sina loggar kan de koppla ihop IP-adress och namn. Därför väljer klienten bara par där ombud och resolver har olika operatör, och aldrig Cloudflare eller någon annan som står framför Blindfold. För Anonymized DNSCrypt får de inte heller ligga i samma nät. För ODoH jämförs inga nät, eftersom målets stämpel inte har någon adress. Listans `deny_operators` innehåller i dag bara Cloudflare. Värden för Blindfolds egen drift läggs till där när den är bestämd. Varje svar ur lager 3 märks med `lager: 3 (inte skyddat av Blindfold)`. Lager 3 används bara efter att lager 2 svarat att namnet saknas, aldrig parallellt med PIR-frågan. Det finns ingen reserv till vanlig DNS: kan lager 3 inte svara blir det ett fel.

Mot delad vy skyddar en andra kanal. Servern kan i teorin ge en enskild klient en egen version av kopian eller PIR-databasen och se vilka frågor som kommer. Byggaren skriver därför en vittnesfil (`witness.json`) med kontrollsumman för varje ögonblicksbild, delta och PIR-huvud. Servern delar ut den (`/v1/witness.json`), och nattbygget pushar samma fil till det publika git-repot `github.com/404-persona/blindfold-vittne` innan den nya versionen tas i bruk. Repot är den andra kanalen, som Blindfold-servern inte styr. Den installerade klienten hämtar `https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json` och använder en version bara om den finns med samma kontrollsumma både i serverns vittne och i repot. Saknas den i repot behåller klienten den senaste godkända kopian av lager 1, och ett PIR-huvud som saknas används inte: de namnen går till lager 3, utan någon fråga eller något felbesked till servern. GitHub kan cacha filen i några minuter, så en ny version prövas igen senare, och nattbygget byter in en ny version först när repots publika adress visar den (högst 10 minuters väntan). Tjänsten sparar de poster som båda vittnena har bekräftat i statuskatalogen (`andra-kanalen-bekraftat.json`), så en version som redan är bekräftad används också efter en omstart utan att repot nås. Repots adress slås upp i lager 1 och lager 3, aldrig med datorns vanliga DNS, och HTTPS med certifikatkontroll gör att en som ljuger om adressen bara kan hindra kontrollen. En hindrad kontroll räknas som en version som saknas.

Repot skyddar mot att servern visar en enskild användare en egen version utan att det syns i repots historik. Det skyddar inte mot den som har skrivnyckeln till repot, alltså byggmaskinen, som kan ändra både servern och repot. Det fulla skyddet kommer med en transparenslogg i en senare etapp. Med `--vittne2 av` vilar skyddet bara på serverns vittne och är då villkorat, och testsidan i webbläsaren kontrollerar inte repot, så där är skyddet också villkorat. Utan `--witness` visar klienten "delad vy: ej kontrollerad" vid varje uppslag.

Utanför löftet:

- Efter uppslaget ansluter enheten till en IP-adress. Nätet ser adressen och oftast servernamnet, utom när webbplatsen stöder Encrypted Client Hello (ECH).
- Program som gör egna DNS-uppslag förbi systemet, till exempel webbläsare med egen säker DNS påslagen, skyddas inte förrän den inställningen pekas om eller stängs av.
- Tidsmönster: att ett PIR-uppslag sker exakt när en sida laddas avslöjar att något utanför lager 1 besöktes. Täckningstrafik kommer senare.

Klienten skickar aldrig namnet i klartext, inte heller i felrapporter, loggar eller mätdata. Ett svar som inte går att avkoda behandlas som "finns inte" och rapporteras inte till servern.

## Arkitektur

- `native/` är det inbyggda lagret i C++. HintlessPIR ligger under tre små patchar (`native/patches/`: fasta frön, utfyllnadscache, återvinning av rader). `native/wire/` har trådformatet med fast längd, `native/capi/` ett C-gränssnitt för klienten och `native/pird/` demonen `pird` som räknar svaren.
- `crates/blindfold-proto` har typerna på Rust-sidan: versionshuvudet, namnnormalisering, kolumn- och taggval samt postformatet. Trådformatet ligger i `native/wire` (C++).
- `crates/blindfold-pir` binder mot C-gränssnittet.
- `crates/blindfold-builder` bygger databasen och versionshuvudet från en namnlista, skapar signeringsnyckeln (`keygen`), bygger signerade ögonblicksbilder, deltor och vittnesfilen (`snapshot`), slår upp namnen i Tranco-listan med DNSSEC-kontroll (`tranco`) och tar fram listan för lager 3 (`lager3-list`).
- `crates/blindfold-server` är HTTP-fronten framför `pird`. Med `--snapshot-dir` levererar den också ögonblicksbilder och deltor.
- `crates/blindfold-core` är klientkärnan: kontrollerar och håller den lokala kopian (lager 1), bygger frågan och avkodar svaret, och har en cache i minnet för den kommande daemonen.
- `crates/blindfold-l3` är lager 3: serverlistan och DNS-stämplarna, valet av par, Anonymized DNSCrypt, ODoH och DNSSEC-valideringen.
- `crates/blindfold-client` är uppslagsflödet med cache, lager 1, lager 2 och lager 3, som både kommandot och tjänsten använder, och statistiken utan namn.
- `crates/blindfold-daemon` är tjänsten `blindfold-daemon`: DNS över UDP och TCP och bakgrundsjobben (synk av lager 1, nytt versionshuvud, mätning av paren i lager 3, statistik).
- `crates/blindfold-cli` är kommandot `blindfold` (`sync`, `lookup`, `bench`, `status`).
- `crates/blindfold-testenv` och `testenv/` är den lokala testmiljön för lager 3 (signerade testzoner, ODoH-mål och ombud, DNSCrypt via `encrypted-dns`), se `testenv/README.md`.
- `config/lager3-standard.json` är standardlistan över ombud och resolvrar för lager 3.

Kedjan för lager 2 är `blindfold` till `blindfold-server` till `pird`. Servern ser bara ramar av en enda fast storlek. Lager 1 hämtas med `blindfold sync` och kontrolleras mot en publik Ed25519-nyckel (`--pubkey`), så en kopia med fel signatur, kontrollsumma eller vittne används aldrig och den gamla behålls. Lager 3 ansluter alltid till IP-adressen i ombudets stämpel och gör aldrig något DNS-uppslag via operativsystemet.

## Standardlistan för lager 3

`config/lager3-standard.json` byggdes 2026-11-27T15:29:38Z ur DNSCrypt-projektets minisign-signerade listor. Byggaren kontrollerar signaturen innan den läser listorna. Klienten hämtar inga listor själv, och listan går att granska i repot.

- Anonymized DNSCrypt: 344 resolvrar och 259 ombud, 38 874 möjliga par.
- ODoH: 121 mål och 2 ombud, 242 möjliga par.
- Cloudflare är uteslutet efter operatör, värdnamn och IP-adress, även för ODoH-mål i Cloudflares nät.
- Ett par godtas bara om ombud och resolver har olika operatör. För Anonymized DNSCrypt får de inte heller dela IP-adress, IPv4 /24 eller IPv6 /48. För ODoH görs ingen sådan jämförelse, eftersom målets stämpel saknar adress.
- Resolvern ska enligt stämpeln ha DNSSEC, inga loggar och ingen filtrering. Resolvrar som blockerar eller skriver om svar är uteslutna, så att samma namn ger samma svar vilket par som än dras.
- Adresser som inte når en server på internet vägras, både i stämplarna och i de adresser byggaren slår upp för ODoH-ombuden: loopback, ospecificerat, privata nät (RFC 1918), 100.64.0.0/10, länklokala adresser, multicast, fc00::/7 och ::/8, även skrivna som IPv4 i IPv6. Klienten godtar loopback bara när både ombud och resolver ligger där, vilket bara testmiljön använder.
- Klienten väljer ett par slumpvis för hela uppslaget, även DNSSEC-kedjans frågor. Vid nätverksfel prövas ett nytt par, högst tre. Vid DNSSEC-fel prövas inget nytt par, så att namnet inte sprids. DNSCrypt väljs före ODoH, eftersom ODoH har få oberoende ombud. ODoH används bara om listan har färre än tre DNSCrypt-par.
- Kommandot `blindfold` väljer paret jämnt bland alla par, inte bland operatörer. dnscry.pt står på ena sidan, som ombud eller resolver, i 36 412 av 38 874 DNSCrypt-par (94 %), och CryptoStorm tillsammans med dnscry.pt utgör 76 %. Drygt nio av tio sådana uppslag går alltså genom dnscry.pt. Tjänsten mäter i stället 40 par, valda jämnt per operatörspar, vid start och varje timme, behåller de 8 snabbaste friska och väljer bland dem jämnt per operatörspar.
- Lager 3 ger upp efter cirka 10 s. Ett utbyte som redan har börjat får löpa till sin egen tidsgräns. För DNSCrypt kan det vara certifikatfrågan, UDP och TCP med 2 s vardera, så i värsta fall tar ett misslyckat uppslag cirka 16 s.
- Parvalet kostar nästan ingenting med standardlistan (release-bygge, Ryzen 9 5900X): listan läses in på 0,4 ms och paren räknas fram en gång per process på 3,2 ms. Valet av par för ett uppslag tar några mikrosekunder. Tidsgränsen räknas från efter valet.

Listans `deny_operators` innehåller i dag bara Cloudflare. Värden för Blindfolds egen drift läggs till där när den är bestämd. Listan byggs om med `blindfold-builder lager3-list`.

## Bygga och köra lokalt

Krav: Rust (se `rust-toolchain.toml`), clang och bazelisk. Alla kommandon körs från repots rot. Arbetsfilerna läggs i `$TMPDIR`. Exemplen nedan går bara över loopback.

Bygg `pird` med Bazel:

```sh
cd native && CC=clang CXX=clang++ ~/.local/bin/bazelisk build --jobs=8 -c opt --copt=-march=native --copt=-Wno-c2y-extensions --config=static //pird:pird && cd ..
```

Bygg Rust-binärerna och testverktygen för lager 3:

```sh
~/.cargo/bin/cargo build --release
~/.cargo/bin/cargo build -p blindfold-testenv
```

Bygg en databas av testnamnen i storleken 256 × 64:

```sh
W=$(mktemp -d)
target/release/blindfold-builder pir --input fixtures/names-small.csv --rows 256 --cols 64 \
  --hash-key 000102030405060708090a0b0c0d0e0f --out $W/db
```

Skapa en signeringsnyckel och en signerad ögonblicksbild av samma namn. `keygen` skriver den publika nyckeln i hex. Nyckelfilen får aldrig ligga i repot. Ögonblicksbilden fäster PIR-huvudet och byggaren skriver vittnesfilen:

```sh
PUB=$(target/release/blindfold-builder keygen --out $W/key)
target/release/blindfold-builder snapshot --input fixtures/names-small.csv --key $W/key \
  --out $W/snap --pir-header $W/db/header.json --witness $W/witness.json
```

Starta `pird` och servern (kommandona förutsätter ett och samma skal):

```sh
native/bazel-bin/pird/pird --db $W/db/db.bin --header $W/db/header.json --socket $W/pird.sock &
PIRD_PID=$!
target/release/blindfold-server --listen 127.0.0.1:8053 --pird-socket $W/pird.sock \
  --header $W/db/header.json --snapshot-dir $W/snap &
SERVER_PID=$!
```

Hämta den lokala kopian. Utan `--pubkey` vägrar `sync`. Med `--witness` kontrolleras också att versionen finns i vittnet, utan det blir statusen "vittne: ej kontrollerad". Är vittnet en URL jämför klienten det också med den andra kanalen, vittnesrepot (`--vittne2 URL` väljer en annan adress, `--vittne2 av` stänger av den). Med en vittnesfil, som här, är den andra kanalen av om den inte anges:

```sh
target/release/blindfold sync --server http://127.0.0.1:8053 --state $W/state \
  --pubkey $PUB --witness $W/witness.json
```

### Lager 1: lokal kopia

Ett namn ur den lokala kopian ger svar utan nätverkstrafik:

```sh
target/release/blindfold lookup example.se --server http://127.0.0.1:8053 \
  --state $W/state --pubkey $PUB --witness $W/witness.json
```

```
namn:          example.se
lager:         1 (lokal kopia)
adress:        192.0.2.10
adress:        192.0.2.11
adress:        2001:db8::10
adress:        2001:db8::11
TTL:           300 s
DNSSEC:        osignerat
delad vy: kontrollerad
```

Utan `--witness` står där "delad vy: ej kontrollerad".

### Lager 2: blind fråga

Samma namn slås upp blint i lager 2 när `--state` utelämnas:

```sh
target/release/blindfold lookup example.se --server http://127.0.0.1:8053
```

```
namn:          example.se
lager:         2 (blind fråga)
delad vy: ej kontrollerad
adress:        192.0.2.10
adress:        192.0.2.11
adress:        2001:db8::10
adress:        2001:db8::11
TTL:           300 s
DNSSEC:        osignerat
kontrollsumma: 800ee823
tid fråga:     6.9 ms
tid server:    181.1 ms
tid avkodning: 1.5 ms
skickat:       369040 byte
mottaget:      185462 byte
```

Kontrollsumman går att jämföra med listan på `/v1/seen`. Ett namn som saknas i båda lagren ger "inte i lager 2 (lager 3 är inte påslaget)" och slutkod 2 när lager 3 är av.

### Lager 3: reserv utanför Blindfold

Lager 3 provas här mot den lokala testmiljön: testzonerna i `bf-testdns` och en DNSCrypt-resolver och ett ombud på loopback. Uppslagen går bara över loopback. Första gången hämtar `dnscrypt-up.sh` `encrypted-dns` från crates.io och installerar det under `testenv/.bin/`. Skriptet skriver listan `lager3.json` med de lokala servrarna:

```sh
target/debug/bf-testdns --listen 127.0.0.1:5399 --anchor-out $W/anchor.ds &
TESTDNS_PID=$!
testenv/dnscrypt-up.sh $W/l3 5399
target/release/blindfold lookup www.secure.blindfold.test --server http://127.0.0.1:8053 \
  --lager3 $W/l3/lager3.json --trust-anchor $W/anchor.ds
```

Namnet saknas i lager 2, så klienten går vidare till lager 3 via ombudet:

```
namn:          www.secure.blindfold.test
lager:         3 (inte skyddat av Blindfold)
ombud:         test-relay (test-relay)
resolver:      test-resolver (test-resolver)
delad vy: ej kontrollerad
kontrollsumma: 6876e3bc
adress:        192.0.2.53
adress:        2001:db8::53
TTL:           3600 s
DNSSEC:        validerat
tid lager 3:   2.3 ms
```

`--trust-anchor` behövs bara i testmiljön, där testzonerna har ett eget ankare. Utan flaggan använder klienten rotens nycklar. `www.insecure.blindfold.test` ger `DNSSEC: osignerat`, `nope.secure.blindfold.test` ger "svar: namnet finns inte" med `DNSSEC: validerat` och slutkod 2, `nsec3.blindfold.test`, som finns men saknar adresser, ger "svar: inga adresser" med `DNSSEC: validerat` och slutkod 2, och `www.bogus.blindfold.test` ger "fel: lager 3 kunde inte svara: DNSSEC-kontrollen underkände svaret" och slutkod 5.

Stäng av allt med `testenv/dnscrypt-down.sh $W/l3` och `kill $TESTDNS_PID $PIRD_PID $SERVER_PID` och ta bort `$W` när du är klar.

`--lager3 config/lager3-standard.json` skickar frågor till riktiga ombud och resolvrar utanför datorn. De första 25 sådana uppslagen gjordes 2026-11-27.

### Slutkoder för `blindfold lookup`

| Kod | Betydelse |
|---|---|
| 0 | Svar |
| 1 | Fel i användningen eller i indata, till exempel en lista som inte går att läsa |
| 2 | Inga adresser. Med lager 3: validerat NXDOMAIN ("namnet finns inte"), validerat NODATA eller ett osignerat svar utan adresser ("inga adresser"). Utan lager 3: inte i lager 2 |
| 3 | Ogiltigt namn. Ingenting skickas |
| 4 | Vittnet eller fästet stämmer inte, versionen används inte |
| 5 | Lager 3 kunde inte svara, eller DNSSEC underkände svaret |

### Tester och mätning

Hela kedjan för lager 1 och 2 testas med `tests/e2e.sh`. Tester körs alltid med `scripts/test-capped.sh` (samma argument som `cargo test`), som sätter tak för minne och processor. Integritetstesterna för alla tre lagren körs med `scripts/test-capped.sh -p blindfold-cli --features testenv --test layer3`. Kommandot `blindfold bench --server URL --names FIL --n 50` mäter många uppslag i lager 2 med samma klient, och `scripts/mat-lager3.sh` mäter lager 3 i testmiljön.

## Använd Blindfold som datorns DNS

Återställ datorns DNS med ett enda kommando, när som helst:

```sh
sudo /usr/local/lib/blindfold/avinstallera.sh
```

Den lokala tjänsten `blindfold-daemon` svarar på `127.0.0.1:53` och `[::1]:53`. Utan flaggor använder den Blindfolds publika tjänst, `https://blindfold.404haven.se`, som levererar lager 1, lager 2 och vittnet ur den aktuella versionen. Vittnet jämförs med den andra kanalen, vittnesrepot på GitHub, se Löftet. Installationen känner själv igen hur datorns DNS sköts (systemd-resolved, NetworkManager, en vanlig `/etc/resolv.conf` eller Mullvad VPN), sparar det som fanns och backar allt vid fel.

```sh
cargo build --release -p blindfold-daemon -p blindfold-cli
sudo scripts/installera.sh                        # i release-arkivet: sudo ./installera.sh
sudo blindfold status
sudo /usr/local/lib/blindfold/avinstallera.sh     # lägger tillbaka DNS först, tar sedan bort tjänsten
```

`--server URL` eller `--port PORT` väljer en annan server, `--pubkey HEX` dess nyckel, `--vittne URL|FIL` ett annat vittne och `--vittne2 URL|av` en annan andra kanal eller ingen. `blindfold status` visar om den andra kanalen nåddes, när, och vilka versioner som väntar på den. En egen server som användartjänster startas med `scripts/installera-server.sh`.

Installationen väntar på att tjänsten svarar innan DNS växlas och kontrollerar efteråt att inga frågor kan gå förbi tjänsten, inte heller till de DNS-servrar som DHCP eller NetworkManager ger nätkorten. Går något fel läggs datorns DNS tillbaka och tjänsten stoppas. Avinstallationen väntar på att datorns DNS har slutat peka på tjänsten innan den stoppas. Stoppa aldrig tjänsten ensam med `systemctl stop` medan DNS pekar på den. Guiden för den som installerar är `docs/testare/linux.md`, och `scripts/test-installera.sh` provar hela gången i torrkörning.

Vad tjänsten skyddar och inte:

- Skyddat: A och AAAA för namn i lager 1 (ingen trafik alls) och lager 2 (servern ser att ett uppslag skedde, inte vilket namn). HTTPS, SVCB, PTR och lokala namn (`localhost`, `.local`, `.lan`, `.home.arpa`, `.internal` och liknande) besvaras i datorn och lämnar den aldrig. `localhost` får `127.0.0.1` och `::1`, de andra NXDOMAIN.
- Inte skyddat av Blindfold: namn som saknas i lager 1 och 2, och alla andra posttyper (MX, TXT, SRV och så vidare), går till lager 3, där ombudet ser datorns IP-adress och resolvern namnet. `blindfold status` visar andelen. Det finns ingen reserv till vanlig DNS som standard: kan lager 3 inte svara blir det SERVFAIL.
- Skyddet mot delad vy: serverns vittne jämförs med vittnesrepot, en andra kanal. Det skyddar inte mot den som har repots skrivnyckel, alltså byggmaskinen, se Löftet. Med `--vittne2 av` är skyddet villkorat.
- Utanför: anslutningen efter uppslaget, program med egen DNS över HTTPS och Docker-behållare på standardbryggan, se nedan.

Bra att veta:

- Daemonen frågar aldrig operativsystemet om ett namn, eftersom datorns DNS pekar på den själv. `--server` och en URL till vittnet kan ha en IP-adress som värd, till exempel `http://127.0.0.1:18490`, eller ett värdnamn, till exempel `https://blindfold.404haven.se`. Ett värdnamn löser daemonen upp själv: genom lager 1 om namnet finns där, annars genom lager 3 med DNSSEC-validering, aldrig genom lager 2 (som behöver servern) och aldrig genom systemet. Ett värdnamn kräver därför en lista för lager 3, och då är lager 3 påslaget också för vanliga uppslag som varken finns i lager 1 eller lager 2. Saknas listan startar daemonen inte, och felet säger hur det rättas: ange `--lager3 FIL` eller ange servern med IP-adress. Anslutningen görs till den upplösta adressen med värdnamnet i TLS (SNI) och i `Host`, och certifikatet kontrolleras mot värdnamnet med samma rotlista som annars. Svaret hålls så länge TTL säger, minst 60 s och högst en timme. Misslyckas en anslutning löses namnet upp igen, högst en gång per 30 s, och alla adresser prövas i tur och ordning (A före AAAA). Ett osignerat svar används, och journalen säger "serverns adress är osignerad". Går namnet inte att lösa upp svarar daemonen som när servern är nere, och de senast funna adresserna prövas om det finns några. `localhost` är `127.0.0.1` och `::1` utan något uppslag, som förut. Andra lokala namn (`.lan`, `.local`, `.localhost` med flera) vägras, eftersom de inte finns i något lager. `blindfold status` visar serverns värdnamn, adressen, lagret som gav den och om den var validerad (ur `server.json` i statuskatalogen).
- Den andra kanalens värdnamn (`raw.githubusercontent.com`) löses upp på samma sätt, med samma regler, också på Windows. Det kräver inte lager 3 så länge en kopia av lager 1 finns: utan lager 3 slås det upp bara i lager 1, och finns det inte där väntar varje ny version på den andra kanalen (journalen säger det vid start). En version som redan är bekräftad används ändå, också efter en omstart. Utan både lager 3 och en kopia av lager 1 startar daemonen inte, eftersom ingen version då skulle kunna bekräftas och lager 1 aldrig skulle kunna synkas. Felet säger hur det rättas: ange `--lager3 FIL`, ange den andra kanalen med IP-adress eller stäng av den med `--vittne2 av`.
- När kön för frågor som behöver nätet är full svarar daemonen SERVFAIL direkt.
- En webbläsare med egen säker DNS (DoH) går förbi tjänsten. I Firefox: Inställningar, Sekretess och säkerhet, DNS över HTTPS, välj Av. I Chrome: Inställningar, Sekretess och säkerhet, Säkerhet, Använd säker DNS, stäng av eller välj Med din nuvarande tjänsteleverantör (systemets DNS).
- Docker: behållare på standardbryggan får Dockers egna resolvrar (`8.8.8.8` och `8.8.4.4`) och går förbi Blindfold. Behållare som redan kör behåller sina gamla uppströms tills de startas om. Installationen skriver en förklaring om det. Med Mullvad växlas DNS aldrig medan behållare körs, utom med `--trots-docker`, eftersom Mullvads brandvägg då bara släpper DNS till `127.0.0.1` och `::1`.

## Windows

På Windows är `blindfold-daemon.exe` tjänsten `blindfold` (visningsnamn Blindfold DNS). Den svarar på `127.0.0.1:53` och `[::1]:53` som på Linux och kör som det virtuella kontot `NT SERVICE\blindfold`. `deploy/windows/installera.ps1` installerar tjänsten och växlar datorns DNS till den, per nätgränssnitt eller med Mullvad, och `avinstallera.ps1` lägger tillbaka de sparade inställningarna. Vad skripten gör och i vilken ordning står i `deploy/windows/README.md`, och guiden för den som installerar (zip-filen, dubbelklick på `Installera Blindfold.cmd`, avinstallation i Inställningar, Appar) finns i `docs/testare/windows.md`.

```sh
scripts/bygg-windows.sh -p blindfold-daemon -p blindfold-cli   # korsbygge med zig 0.15.2 och cargo-zigbuild
```

Skripten provas i torrkörning med `deploy/windows/test/test-installera.ps1` i Windows PowerShell 5.1.

## Mac

På Mac är `blindfold-daemon` en systemtjänst hos launchd (`se.404haven.blindfold`) och kör som den dolda användaren `_blindfold`. En process utan root får inte binda port 53 till en bestämd adress på macOS, så launchd binder `127.0.0.1:53` och `[::1]:53` åt tjänsten och lämnar över uttagen (`--launchd`). `deploy/macos/installera.sh` pekar varje nättjänsts DNS på Blindfold och `avinstallera.sh` lägger tillbaka den. Skripten är skrivna för macOS egen bash 3.2 och provas i torrkörning med `scripts/test-installera-mac.sh`. Guiden är `docs/testare/mac.md`.

## Testsidan i webbläsaren

Sidan i `web/` gör ett blint uppslag i lager 2 direkt i webbläsaren. PIR-klienten är byggd till WebAssembly, och namnet normaliseras och krypteras i webbläsaren. Sidan skickar bara `GET /v1/header`, `POST /v1/pir` och `GET /v1/seen` till sin egen server. Sidan Vad servern ser visar minuten, storleken och kontrollsumman för varje fråga de senaste 15 minuterna. Lager 1 och 3 finns inte på testsidan. Sidan säger själv att den visar tekniken och att det fulla skyddet kommer från den installerade klienten (`web/om.html`).

```sh
scripts/bygg-web.sh $W/sida          # wasm med scripts/bygg-wasm.sh, sidans filer och SHA256SUMS
scripts/bygg-web.sh --rent $W/sida2  # Rust och C++ från början (ny cargo-katalog och Bazel-bas), för att jämföra SHA256SUMS
target/release/blindfold-server --listen 127.0.0.1:8053 --pird-socket $W/pird.sock \
  --header $W/db/header.json --web $W/sida/web
```

`scripts/bygg-web.sh` bygger i en fast miljö: emsdk 7.0.1 på en fast commit, Rust enligt `rust-toolchain.toml` och `SOURCE_DATE_EPOCH` från senaste commit. Två byggen av samma commit gav samma `SHA256SUMS`, även när det andra byggdes från början. Sidans tester körs med `scripts/test-capped.sh -p blindfold-wasm`, och `scripts/mat-sida.sh --csv FIL` mäter sidan i Chromium.

Den publika servern kör `pird` och `blindfold-server` bakom Caddy på en VPS. Enheterna, Caddy-konfigurationen och brandväggen finns i `deploy/vps/`. Caddy skriver ingen åtkomstlogg och ingen fellogg, bara loggarna om certifikaten, så ingen IP-adress sparas. Sidan är publicerad sedan 2026-11-28, på svenska och engelska. Sedan 2026-12-10 går trafiken direkt till VPS:en, utan Cloudflare eller något annat CDN framför.

## Mätta siffror

Tjänsten. Mätningen gjordes 2026-11-30 mot riktiga data (version 2: 103 409 namn i lager 1, 1 013 598 i PIR-databasen) och riktig trafik i lager 3, med 1 000 frågor i vågor om 30 och namn dragna ur Tranco-listan med en Zipf-fördelning, 10 % påhittade:

- Lager 1 och cachen: median 0,2 ms, p95 0,5 ms, hela turen över loopback.
- Lager 2: median cirka 0,6 s med 4 till 5 samtidiga frågor, 0,2 s en i taget.
- Lager 3 efter uppvärmning: median 0,94 s, p95 2,1 s (före uppvärmning 1,07 och 3,7 s).
- I de två körningarna med Tranco-namn, enligt tjänstens statistik: lager 1 55 %, lager 2 14 %, lager 3 30 % (varav cirka 10 procentenheter påhittade namn). Med värdnamn ur Cisco Umbrella-listan i stället kom 31 % av frågorna från de extra värdnamnen i lager 1 och 2.

Lager 2. Mätningen gjordes mot en syntetisk databas med 1 000 000 namn i formen 2048 × 40960, allt på en dator över loopback:

- Uppslag med varm klient: median cirka 190 ms, p95 cirka 214 till 218 ms (server cirka 170 ms).
- Fråga 532 624 byte, svar 377 044 byte, versionshuvud 518 byte.
- Överflöd: 6 750 av 1 000 000 namn (0,675 %) fick inte plats i databasen.

Lager 1. Mätningen gjordes mot syntetiska kopior med 100 000 namn, på en dator över loopback:

- Ögonblicksbild: 1,4 till 3,3 MB beroende på hur svårkomprimerade adresserna är (mål högst 50 MB). Delta vid 1 % ändrade och 0,5 % borttagna namn: 17 till 39 kB (mål högst 5 MB).
- `blindfold sync`, median cirka 96 ms för hel ögonblicksbild och cirka 182 ms via delta.
- Uppslag i lager 1: cirka 0,20 µs i minnet. Ett enskilt anrop av `blindfold lookup` tar cirka 42 ms, varav cirka 26 ms är inläsning och signaturkontroll av kopian.

Lager 3. Mätningen gjordes i den lokala testmiljön, allt över loopback i en egen nätverksnamnrymd:

- Anonymized DNSCrypt: tid i lager 3, median 2,4 ms i en signerad zon (7 frågor via ombudet, certifikatfrågan inräknad) och 1,7 ms i en osignerad (5 frågor). Väggklockan för hela anropet av `blindfold lookup` var 6,1 och 5,3 ms.
- ODoH mot testverktyget `bf-odoh`: tid i lager 3, median 52,3 ms (6 frågor) och 35,6 ms (4 frågor). Väggklockan var 56,1 och 39,8 ms.
- Över ett riktigt nät tog 20 uppslag via DNSCrypt mellan 0,5 och 4,9 s (median 2,7 s), eftersom hela DNSSEC-kedjan valideras från roten och paret väljs var som helst i världen.

Windows-tjänsten. Mätningen gjordes i en virtuell Windows 11-maskin (4 kärnor, 6 GB) mot en provserver med den riktiga databasens version 1:

- Installationen tar cirka 23 MB på disk, varav 22 MB är de två programmen och 1 MB den lokala kopian av lager 1.
- Tjänsten svarar på ett namn ur lager 1 cirka 2,0 s efter start och ur lager 2 cirka 2,3 s efter start, med servern angiven med IP-adress. Med ett värdnamn löser tjänsten dessutom upp serverns namn innan den svarar, och den tiden är inte mätt. Ett nytt namn ur lager 2 tar sedan 220 till 250 ms, med servern på samma dator.
- Arbetsminnet är cirka 250 MB, i vila och efter en provsurfning med 716 namn.
- Varje namn i provsurfningen fick svar från det lager där det finns i versionen. Lager 3 kunde inte nås från provmaskinen.

Testsidan. Mätningen gjordes i headless Chromium mot en databas i full form 2048 × 40960 med 80 590 namn, allt på en dator över loopback:

- Första uppslaget: cirka 2,5 till 2,6 s, varav cirka 2,2 till 2,3 s för att bygga klienten. Följande uppslag: median cirka 240 ms.
- Toppminne i webbläsarens renderare: 363 till 364 MB efter första uppslaget och 382 till 383 MB efter sex. Sidans filer är 1,9 MB första gången, och varje uppslag hämtar cirka 380 kB och skickar cirka 533 kB.
- Med fyra gånger långsammare processor (uppskattning): cirka 9 s för första uppslaget och 0,4 s för de följande. Bygget av klienten klarar då inte gränsen på 5 s.
- Över det riktiga nätet mot den publicerade sidan med databasen version 2 (2026-11-30, från en dator i Sverige, två körningar med sex uppslag): första uppslaget cirka 3,3 s, varav 2,4 s för att bygga klienten, och följande median cirka 430 ms.

## Vad som saknas

- En vecka med vanlig surfning genom `blindfold-daemon` på en dator som används varje dag, och den mätta täckningen för lager 1 och 2.
- Prov av testare på riktiga datorer med Windows och Mac. Mac-versionen är hittills provad på GitHubs maskiner, Linux-installationen i virtuella maskiner med Ubuntu, Debian och Fedora.
- Kodsignering: programmen är inte signerade, så Windows SmartScreen visar "Okänd utgivare" och macOS känner inte igen dem.
- Senare: Android, iPhone, täckningstrafik och transparenslogg.

## Kända begränsningar

- Klientens utfyllnadscache tar cirka 229 MB minne.
- Kallstart: första uppslaget med en ny klient tar cirka 1,4 s och ett enskilt anrop av `blindfold lookup` i lager 2 cirka 3,4 s, eftersom klienten byggs om varje gång.
- Kapaciteten är uppmätt till cirka 28 till 30 uppslag per sekund med 8 samtidiga på samma dator. Siffran kommer från en tidig mätning av HintlessPIR och är inte ommätt på den här kedjan.
- Skyddet mot delad vy vilar på vittnesrepot `github.com/404-persona/blindfold-vittne`. Byggmaskinen har repots skrivnyckel och kan ändra både servern och repot. Det syns i repots historik men stoppas inte förrän en transparenslogg finns. Utan `--witness` visar kommandot "delad vy: ej kontrollerad", och med `--vittne2 av` är skyddet villkorat.
- Tjänsten håller lager 1 aktuellt själv (synk vid start och var sjätte timme). Ett enskilt anrop av `blindfold lookup --state` läser och kontrollerar däremot hela kopian varje gång (cirka 42 ms).
- Lager 2 i tjänsten tar cirka 0,6 s när flera frågor kommer samtidigt, troligen eftersom servern räknar på dem i tur och ordning (en i taget tar 0,2 s). Tjänsten tar cirka 0,7 GB minne, mest PIR-klientens utfyllnadscache.
- Den publika nyckeln anges med `--pubkey` vid varje körning eller byggs in vid kompilering med `BLINDFOLD_PUBKEY`. Klienten litar aldrig på en nyckel den ser första gången.
- Skyddet mot selektivt fel finns på plats: alla fel efter en skickad fråga blir "inte i lager 2", och klienten ställer ingen ny fråga till servern.
- Namn som inte får plats i sin kolumn i PIR-databasen (överflöd) läggs i lager 1 i stället, så de saknas inte.
- Lager 3 skyddar bara så länge ombud och resolver inte samarbetar. Det är prövat med 25 riktiga uppslag, vilket inte räcker för att säga hur stor del av standardlistans par som svarar.
- ODoH har liten mångfald: 2 ombud, och alla 121 mål drivs av dnscry.pt. Därför väljs DNSCrypt först.
- Även DNSCrypt-paren domineras av en operatör: dnscry.pt står på ena sidan i 94 % av dem. Kommandot `blindfold` väljer jämnt bland par och går därför oftast via dnscry.pt. Tjänsten väljer jämnt per operatörspar bland de snabbaste paren.
- Ungefär 40 % av DNSCrypt-ombuden och 50 % av resolvrarna har bara IPv6, så på ett nät utan IPv6 fungerar färre par.
- Den inbäddade ODoH-konfigurationen och ombudens adresser blir inaktuella när operatören ändrar dem, och då måste listan byggas om. Operatören läses ur listornas fritext.
- DNSSEC valideras av klienten bara i lager 3. Lager 1 och 2 visar byggarens flagga, "kontrollerat av byggaren" eller "osignerat", eftersom klienten inte kan validera de posterna utan att fråga utomstående om namnet. Byggaren går själv DNSSEC-kedjan när den slår upp namnen. 8,7 % av namnen i lager 1 och 6,5 % i lager 2 var signerade.
- Koden är forskningskod och inte granskad av utomstående.

## Licens

Blindfold har licensen GNU Affero General Public License version 3 (AGPL-3.0), se `LICENSE`. Den som kör en ändrad version som tjänst åt andra ska erbjuda dem källkoden till den versionen. HintlessPIR och shell-encryption är Googles och har licensen Apache-2.0. Patcharna i `native/patches/` ändrar HintlessPIR och har samma licens som det de ändrar. Licenserna för biblioteken som byggs in i programmen följer med i varje paket, i filen `TREDJEPART.txt`.
