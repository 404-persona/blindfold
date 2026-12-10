# Blindfold på Windows

Blindfold är en DNS-tjänst som körs på din egen dator. När ett program frågar efter adressen till en webbplats svarar tjänsten ur en lokal kopia av de vanligaste namnen, eller frågar Blindfold-servern på ett sätt som gör att servern inte får veta vilket namn det gällde. Den här sidan beskriver hur du installerar tjänsten, ser att den fungerar och tar bort den igen.

Du behöver Windows 10 eller Windows 11 (64-bitars) och ett konto som får köra program som administratör, eller lösenordet till ett sådant konto. Allt annat följer med Windows.

Om nätet slutar fungera: läs avsnittet [Om nätet slutar fungera](#om-nätet-slutar-fungera). Där står hur du tar bort Blindfold och hur du får tillbaka nätet för hand.

## 1. Ladda ner

Hämta zip-filen `blindfold-windows-x86_64.zip` från https://blindfold.404haven.se, eller direkt från GitHub:

https://github.com/404-persona/blindfold/releases/latest/download/blindfold-windows-x86_64.zip

Programmen är inte kodsignerade, så Windows känner inte igen dem. Därför är det bra att kontrollera att filen är exakt den som har publicerats. På sidan med versionen på GitHub (https://github.com/404-persona/blindfold/releases/latest) står en kontrollsumma (SHA-256) vid varje fil. Öppna PowerShell (Start, skriv `powershell` och välj Windows PowerShell) och kör:

```powershell
Get-FileHash -Algorithm SHA256 "$env:USERPROFILE\Downloads\blindfold-windows-x86_64.zip"
```

Raden `Hash` ska vara samma summa som på GitHub. Stämmer den inte ska du inte använda filen: ta bort den och hämta den igen.

## 2. Packa upp

Högerklicka på zip-filen i Utforskaren, välj Extrahera alla och sedan Extrahera. Det blir en mapp som heter `blindfold`, med de här filerna:

- `Installera Blindfold.cmd`, som du dubbelklickar på för att installera
- `Avinstallera Blindfold.cmd`, som tar bort Blindfold igen
- `installera.ps1`, `avinstallera.ps1` och `gemensamt.ps1`, skripten som gör arbetet
- `blindfold-daemon.exe`, tjänsten, och `blindfold.exe`, som visar statusen
- `lager3-standard.json`, listan för lager 3
- `LICENSE` och `LASMIG.txt`

Packa upp hela zip-filen. Dubbelklickar du på `Installera Blindfold.cmd` inne i zip-filen utan att packa upp den hittar den inte skripten och säger det. Mappen får ligga var som helst, och namnet får innehålla mellanslag och å, ä och ö.

Du behöver aldrig dubbelklicka på programmen. Installationen startar dem som en tjänst.

## 3. Installera

Dubbelklicka på `Installera Blindfold.cmd`. Så här går det till:

1. **Windows skyddade datorn.** Eftersom filen kommer från internet och inte är signerad visar Windows en blå ruta: "Microsoft Defender SmartScreen förhindrade att en okänd app startades." Klicka på **Mer information**. Rutan visar då App: `Installera Blindfold.cmd` och Utgivare: Okänd utgivare. Klicka på **Kör ändå**. Står det något annat filnamn ska du klicka på Kör inte.

   Saknar datorn kontakt med internet just då visar Windows i stället den blå rutan "SmartScreen kan inte nås för tillfället", med Utgivare: Okänd utgivare, Filtyp: .cmd och App: Installera Blindfold.cmd. Klicka på **Kör**. Visar Windows rutan "Öppna fil - säkerhetsvarning" med frågan om du vill köra filen, klicka också på **Kör**. Visar Windows "Smart App Control blockerade en app som kan vara osäker", se [Om Windows stoppar filen](#om-windows-stoppar-filen).

2. **Ett svart fönster** öppnas en kort stund. Det säger att Windows nu frågar om Windows PowerShell får göra ändringar på enheten.

3. **Kontroll av användarkonto.** Skärmen blir mörk, och Windows frågar "Tillåter du att den här appen får göra ändringar på enheten?" för Windows PowerShell, med Verifierad utgivare: Microsoft Windows. Klicka på **Ja**. Är ditt konto inte administratör frågar Windows i stället efter ett administratörskontos namn och lösenord. Klickar du på Nej ändras ingenting, och det svarta fönstret säger det.

4. **Installationen** fortsätter i ett nytt, blått fönster med namnet Blindfold, som administratör. Den tar oftast under en minut men kan ta upp till två, och går igenom fem steg. Den sparar först datorns DNS-inställningar, så att avinstallationen kan lägga tillbaka dem exakt. Sedan installerar och startar den tjänsten, som heter Blindfold DNS, och provar att den svarar. Först därefter pekas datorns DNS om till tjänsten, och till sist kontrolleras att Windows verkligen frågar tjänsten.

5. **Klart.** Fönstret slutar med:

   ```text
   Klart. Blindfold är installerat och är nu datorns DNS.
   Blindfold finns i Inställningar, Appar, Installerade appar. Där avinstallerar du det också.

   Tryck på valfri tangent för att stänga fönstret.
   ```

   Tryck på en tangent. Tjänsten startar sedan av sig själv varje gång Windows startar.

Går något fel står det i fönstret vad som hände, följt av "Installationen blev inte klar". Når tjänsten inte servern står det till exempel att tjänsten inte svarar på provnamnet och därför troligen inte når servern. Går det fel i något av de tre sista stegen lägger installationen tillbaka datorns DNS-inställningar direkt och stoppar tjänsten, så att datorns DNS är som förut. Tjänsten och filerna ligger då kvar, avstängda, och tas bort med avinstallationen (avsnitt 6). Bara om det står VARNING i fönstret kan datorns DNS fortfarande peka på Blindfold. Då säger fönstret vad du ska göra.

Vad installationen ändrar på datorn, och hur varje ändring tas bort, står i [Vad installationen ändrar](#vad-installationen-ändrar).

## 4. Se att det fungerar

Öppna en webbplats som vanligt. Fungerar den går namnuppslaget genom Blindfold.

Statusen visar mer. Tryck Windows-tangenten och R, skriv det här och tryck Retur:

```text
cmd /k "C:\Program Files\Blindfold\blindfold.exe" status
```

Det öppnar ett fönster med statusen, som stannar kvar tills du stänger det. Du behöver inte vara administratör. I PowerShell går det också: `& 'C:\Program Files\Blindfold\blindfold.exe' status`.

Statusen läser bara uppgifter på datorn och skickar ingenting någonstans. Den innehåller inga namn som du har slagit upp, så du kan visa hela utskriften för någon som hjälper dig. Så här kan den se ut. Siffrorna och adressen är exempel:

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
lokalt: 8,0 % av alla frågor, 5,0 % av unika namn (80 frågor, cirka 10 unika namn)
vanlig DNS: 0,0 % av alla frågor, 0,0 % av unika namn (0 frågor, cirka 0 unika namn)
fel: 1,0 % av alla frågor, 2,5 % av unika namn (10 frågor, cirka 5 unika namn)
HTTPS och SVCB: 240 frågor (webbläsarens följdfrågor, besvaras lokalt)
Andelarna av unika namn är räknade var för sig: samma namn kan förekomma i flera lager.
ur cachen: 36,0 % av alla frågor (360 frågor, räknade ovan under sitt lager)
skyddade: 93,0 % av alla frågor (930 frågor ur lager 1, lager 2 eller lokalt; lager 3 och vanlig DNS räknas som oskyddade)
lokalt betyder lokala namn, PTR och frågor som inte stöds, besvarade utan att något lämnar datorn.
Det som räknas är frågor till daemonen, inte uppslag: A och AAAA för samma namn är två frågor. HTTPS och SVCB ingår inte i andelarna.
andra kanalen: på (https://raw.githubusercontent.com/404-persona/blindfold-vittne/main/witness.json)
andra kanalen nåddes senast: 2026-12-01 09:12 UTC
inga versioner väntar på andra kanalen
Om webbläsaren använder sin egen DNS över HTTPS (DoH) går dess DNS-frågor förbi Blindfold, och det går inte att upptäcka härifrån. Stäng av den i webbläsarens inställningar.
```

De första raderna gäller servern. Datorns DNS pekar på tjänsten, så tjänsten kan inte fråga datorns DNS efter serverns adress. Den slår därför upp serverns namn själv, i den lokala kopian (lager 1) eller annars genom lager 3. Kom adressen ur lager 3 står det `inte skyddat av Blindfold` på raden. `validerad med DNSSEC` betyder att svaret är kontrollerat mot domänens signatur. `osignerad, inte validerad` betyder att domänen inte är signerad och att adressen därför kan ha ändrats på vägen. Anslutningen till servern är ändå krypterad, och servern måste visa ett giltigt certifikat för `blindfold.404haven.se`.

Eftersom serverns namn behöver lager 3 är lager 3 påslaget också för dina vanliga uppslag. Ett namn som varken finns i lager 1 eller lager 2 slås upp genom lager 3 och räknas som oskyddat. Vad det innebär står under [Vad Blindfold lovar](#vad-blindfold-lovar).

Raderna `lager 1`, `lager 2` och `lager 3` visar hur många av datorns frågor varje lager har svarat på. Vilket namn som gick till vilket lager sparas aldrig, så statusen visar bara antal och andelar. Raden `skyddade` är andelen frågor som besvarades utan att namnet lämnade datorn eller blev känt för någon.

Statusen kan också skriva varningar. De vanligaste:

- `varning: nätgränssnittet "NAMN" har andra DNS-servrar än 127.0.0.1 och ::1` betyder att ett nätkort går förbi Blindfold, oftast ett kort som har tillkommit efter installationen, till exempel en USB-adapter eller en dockningsstation. Det gäller också ett nätkort som inte var anslutet när du installerade, till exempel en nätsladd som var urdragen. Dubbelklicka på `Installera Blindfold.cmd` igen, så tas kortet med. De inställningar som redan är sparade behålls.
- `varning: statistiken är äldre än 3 minuter` betyder att tjänsten troligen inte kör.
- `väntar på andra kanalen: ...` betyder att servern har en ny version som ännu inte finns i vittnesrepot, eller att tjänsten inte når repot. Tjänsten använder då inte den nya versionen: den lokala kopian behålls, och namn som skulle ha gått till lager 2 slås upp genom lager 3 under tiden. Det brukar gå över inom några minuter. Står raden kvar i mer än en timme kan servern ha gett ut en version som inte finns i repot, och då är det rätt att tjänsten inte använder den.
- `varning: serverns namn kunde inte lösas upp senast` betyder att den senaste upplösningen av serverns namn misslyckades. Har tjänsten adresser sedan förut fortsätter den med dem, och fungerar servern på de adresserna märks inget. Har den inga adresser sedan förut (raden som börjar med `serverns adress: okänd`) svarar den under tiden bara på namn i lager 1 och på lokala namn. Andra namn går då inte att slå upp förrän servern nås igen, och de räknas på raden `fel`.

Tjänstens egen logg finns i Loggboken: Windows-loggar, Program, källan `blindfold`. Den innehåller aldrig något namn som du har slagit upp.

## 5. Stäng av webbläsarens egen säkra DNS

Många webbläsare kan använda egen säker DNS (DNS över HTTPS, DoH). Då frågar webbläsaren sin egen server direkt och går helt förbi Blindfold. Det går inte att se från datorn, och därför påminner statusen om det varje gång. Stäng av inställningen i varje webbläsare som du använder:

- Firefox: skriv `about:preferences#privacy` i adressfältet, gå till avsnittet DNS över HTTPS och välj Av. Du kan också skriva `about:config` i adressfältet och sätta `network.trr.mode` till `5`.
- Chrome: skriv `chrome://settings/security` i adressfältet och stäng av Använd säker DNS. Alternativet Med din nuvarande tjänsteleverantör fungerar också, eftersom Chrome då använder datorns DNS.
- Edge: skriv `edge://settings/privacy` i adressfältet, sök efter `DNS` i sökrutan för inställningarna och stäng av Använd säker DNS.

Andra webbläsare har ofta en liknande inställning under sekretess eller säkerhet. Starta om webbläsaren efteråt.

Samma sak gäller program med egen VPN eller egen DNS-inställning. Deras frågor går inte genom Blindfold.

## 6. Avinstallera

Öppna Start, Inställningar, Appar, Installerade appar (i Windows 10: Inställningar, Appar, Appar och funktioner). Blindfold står i listan med versionen, utgivaren 404-persona och datumet för installationen. Klicka på de tre punkterna till höger om Blindfold och välj **Avinstallera**. Windows säger "Den här appen och relaterad information avinstalleras." Klicka på **Avinstallera** en gång till. I Windows 10 klickar du på Blindfold och sedan på Avinstallera.

Windows frågar som vid installationen "Tillåter du att den här appen får göra ändringar på enheten?" för Windows PowerShell. Klicka på **Ja**. Avinstallationen fortsätter i ett blått fönster med namnet Blindfold och slutar med:

```text
Klart. Blindfold är borttaget och datorns DNS är som före installationen.
```

Tryck på en tangent för att stänga fönstret. Har du kvar mappen från zip-filen kan du i stället dubbelklicka på `Avinstallera Blindfold.cmd` där. Det gör samma sak.

Avinstallationen lägger först tillbaka datorns DNS-inställningar precis som de var före installationen, för varje nätkort och för både IPv4 och IPv6. Först därefter tar den bort tjänsten, `C:\Program Files\Blindfold` och Blindfold ur listan över appar. Går det inte att lägga tillbaka DNS-inställningarna stannar avinstallationen och låter tjänsten köra vidare, så att datorn fortfarande har DNS. Fönstret säger vad som gick fel, och Blindfold finns kvar i listan över appar så att du kan försöka igen.

Mappen `C:\ProgramData\Blindfold` ligger kvar efter avinstallationen. Den innehåller den lokala kopian av namnlistan (cirka 1 MB), statistiken med bara antal och dina sparade DNS-inställningar, men inga namn som du har slagit upp. Vill du ta bort också den, öppna PowerShell som administratör (Start, skriv `powershell`, högerklicka på Windows PowerShell och välj Kör som administratör) före avinstallationen och kör:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Blindfold\avinstallera.ps1" -Rensa
```

Har du redan avinstallerat kan du köra samma kommando med `avinstallera.ps1` ur mappen från zip-filen, till exempel `powershell -ExecutionPolicy Bypass -File "C:\Users\DITT_KONTO\Downloads\blindfold\avinstallera.ps1" -Rensa`.

Stoppa aldrig bara tjänsten, till exempel i Tjänster eller med `Stop-Service`. Datorns DNS pekar då fortfarande på tjänsten, och datorn kan inte slå upp några namn alls. Använd alltid avinstallationen.

## Om Windows stoppar filen

Zip-filen kommer från internet, och Windows märker den och allt som packas upp ur den. Så här ser det ut, och så här gör du:

- **Windows skyddade datorn** (Microsoft Defender SmartScreen): klicka på Mer information och sedan på Kör ändå, som i avsnitt 3. Det gäller bara den här filen. SmartScreen är fortfarande påslaget.
- **Smart App Control blockerade en app som kan vara osäker**: Smart App Control finns i Windows 11 och är påslaget på vissa datorer. Den rutan har ingen knapp för att köra ändå. Har du kontrollerat filen (avsnitt 1) kan du ta bort märkningen från just den filen: ta bort den uppackade mappen, högerklicka på zip-filen, välj Egenskaper, kryssa i **Avblockera** längst ner på fliken Allmänt och klicka på OK. Packa sedan upp zip-filen igen och dubbelklicka på `Installera Blindfold.cmd`. Smart App Control är fortfarande påslaget för alla andra filer.
- **Fönstret säger "begränsat läge (ConstrainedLanguage)"**: Windows kör skripten med en begränsning som Blindfold inte klarar, oftast på en jobbdator där organisationen styr vilka program som får köras. Inget har ändrats. Blindfold går inte att installera på den datorn med de här skripten.
- **Fönstret säger att skriptet inte kan läsas in eftersom körning av skript är inaktiverad**, eller att körningsprincipen är satt av en grupprincip: organisationen som sköter datorn har bestämt det. Inget har ändrats.

Stäng inte av SmartScreen, Smart App Control eller något annat skydd för att installera Blindfold.

## Om nätet slutar fungera

Blindfold har ingen reserv till vanlig DNS. Om tjänsten inte svarar går inga namn att slå upp, och webbplatser öppnas inte fast nätet i sig fungerar. Det är ett medvetet val: hellre ett fel än ett uppslag som du tror är skyddat men inte är det. Efter ett fel startas tjänsten om av sig själv, oftast inom några sekunder.

Når tjänsten inte Blindfold-servern fungerar bara namnen i lager 1, alltså de mest besökta webbplatserna, och lokala namn. Alla andra namn ger fel, också de som annars skulle ha gått till lager 3. Det ser ut som att nätet delvis har slutat fungera, och i statusen växer raden `fel` medan lager 2 och lager 3 står stilla.

Fungerar nätet inte efter någon minut, eller vill du bara få tillbaka det direkt, avinstallera Blindfold som i avsnitt 6. Avinstallationen behöver inte nätet.

Fungerar inte avinstallationen finns det två sätt att få tillbaka nätet för hand. Vilket som gäller beror på om Mullvad VPN är installerat, inte på om du använder det just nu. Är du osäker, öppna `C:\ProgramData\Blindfold\dns-fore.json` i Anteckningar. Står det `mullvad` efter `metod` gäller Mullvad-sättet, och står det `granssnitt` gäller sättet utan Mullvad.

Är Mullvad VPN installerat har installationen bara pekat om Mullvads DNS och inte rört nätkorten, också om Mullvad inte är anslutet. Kör då det här i en PowerShell som administratör, och inget annat. Kommandot nedanför, för datorer utan Mullvad, ska du inte köra: det tar bort DNS-servrar som du har ställt in för hand, och de är inte sparade.

```powershell
& 'C:\Program Files\Mullvad VPN\resources\mullvad.exe' dns set default
```

Kommandot gäller när Mullvad är installerat på den vanliga platsen. Finns filen inte där, öppna Mullvad och slå av den egna DNS-servern i inställningarna för VPN.

Utan Mullvad pekar nätkorten på tjänsten. Det här kommandot, i en PowerShell som administratör, ger alla nätkort automatisk DNS igen. Det fungerar också om filerna i `C:\Program Files\Blindfold` är borta:

```powershell
Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses
```

Automatisk DNS är den som routern delar ut. Hade du ställt in egna DNS-servrar för hand på ett nätkort före installationen tar kommandot bort dem också. De står i filen `C:\ProgramData\Blindfold\dns-fore.json`, som du kan öppna och läsa i Anteckningar, och avinstallationen lägger tillbaka dem när den väl går att köra. Vill du hellre behålla dem kan du ställa om bara det kort som du använder, med kommandot för ett enskilt kort eller med `ncpa.cpl` längre ner.

Kontrollera efteråt att inget kort pekar på tjänsten längre. Det här kommandot ska inte skriva ut något:

```powershell
Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' -or $_.ServerAddresses -contains '::1' }
```

Skriver det ut en rad, ge det kortet automatisk DNS med dess nummer ur kolumnen `InterfaceIndex`:

```powershell
Set-DnsClientServerAddress -InterfaceIndex NUMMER -ResetServerAddresses
```

Samma sak går att göra utan PowerShell, ett kort i taget. Tryck Windows-tangenten och R, skriv `ncpa.cpl` och tryck Retur. Högerklicka på nätkortet och välj Egenskaper. Markera Internet Protocol Version 4 (TCP/IPv4), välj Egenskaper och sedan Erhåll adress till DNS-server automatiskt. Gör likadant för Internet Protocol Version 6 (TCP/IPv6).

Avinstallera Blindfold när du kan, även om nätet redan fungerar igen. Avinstallationen lägger tillbaka de inställningar som du hade före installationen, tar bort tjänsten och städar efter sig. Ta aldrig bort filer under `C:\ProgramData\Blindfold` för hand. Använd avinstallationen, med `-Rensa` om mappen också ska bort.

## Vad installationen ändrar

Installationen ändrar bara det här. Inget annat i Windows, i brandväggen eller i ditt konto rörs.

| Vad | Var | Hur det tas bort |
| --- | --- | --- |
| Programmen och skripten för avinstallationen | `C:\Program Files\Blindfold` | Avinstallationen tar bort mappen. |
| Tjänsten Blindfold DNS (`blindfold`), som kör som kontot `NT SERVICE\blindfold`, startar med Windows och startas om efter ett fel | Tjänster | Avinstallationen stoppar och tar bort den. |
| Händelseloggens källa `blindfold` | Loggboken, Program | Avinstallationen tar bort den. |
| Datorns DNS: varje nätkort som är anslutet pekar på `127.0.0.1` och `::1`. Med Mullvad VPN ändras i stället Mullvads DNS till samma adresser, och nätkorten rörs inte. | Nätkortens inställningar | Avinstallationen lägger tillbaka det som var sparat, för varje kort och för IPv4 och IPv6 var för sig, och kontrollerar efteråt att det stämmer. |
| Inställningarna före installationen, den lokala kopian av namnlistan och statistiken (bara antal) | `C:\ProgramData\Blindfold` (`dns-fore.json`, `tillstand`) | Ligger kvar efter avinstallationen, med de sparade inställningarna i `dns-fore-aterstalld.json`. `-Rensa` tar bort mappen, se avsnitt 6. |
| Blindfold i listan över appar | Registret, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blindfold` | Avinstallationen tar bort nyckeln sist. |
| Märkningen att filerna kommer från internet tas bort från Blindfolds egna filer i mappen från zip-filen och i `C:\Program Files\Blindfold` | Filerna | Behöver inte tas bort. Filerna i mappen kan du ta bort när du vill. |

Tjänsten får skriva bara i `C:\ProgramData\Blindfold\tillstand`. Allt annat som installationen skapar kan bara administratörer ändra.

## Vad Blindfold lovar

Tjänsten svarar på varje fråga ur ett av tre lager, alltid i samma ordning.

Lager 1 är en lokal kopia av namnen för de cirka 50 000 mest besökta webbplatserna i Tranco-listan, de cirka 20 000 vanligaste övriga värdnamnen (som `fonts.gstatic.com`, ur listorna Cisco Umbrella och Chrome UX Report) och de namn som inte fick plats i lager 2. Ett namn som finns där slås upp på din dator, och ingenting om uppslaget lämnar datorn. Kopian uppdateras var sjätte timme. Servern ser då att din dator hämtade samma filer som alla andra kan hämta, vilken version kopian hade förut och från vilken IP-adress. Kopian är signerad, och tjänsten kontrollerar signaturen med serverns publika nyckel innan den används.

Lager 2 är en blind fråga till Blindfold-servern för namnen för webbplatserna på plats 50 001 till 500 000 i Tranco-listan och för ytterligare vanliga värdnamn ur samma två listor. Frågan är krypterad så att servern kan räkna fram svaret utan att få veta vilket namn det gällde. Skyddet är matematiskt och gäller även om servern skulle vara fientlig. Servern ser att du gjorde ett uppslag, när och från vilken IP-adress. Servern står bakom Cloudflare, som också ser din IP-adress men inte namnet.

Lager 3 tar resten, alltså namn som varken finns i lager 1 eller lager 2. Frågan går då inte till Blindfold. Den skickas genom ett utomstående ombud till en utomstående resolver. Ombudet ser din IP-adress men inte namnet, och resolvern ser namnet men inte din IP-adress. Skyddet bygger alltså på att ombudet och resolvern inte samarbetar, och därför räknas lager 3 som oskyddat av Blindfold. Lager 3 använder aldrig Cloudflare. Serverns eget namn, `blindfold.404haven.se`, slås också upp på det här sättet.

Svaren kontrolleras med DNSSEC när domänen är signerad. Loggen innehåller aldrig något namn, och statistiken på disken innehåller bara antal. För att räkna ungefär hur många olika namn du har slagit upp använder tjänsten en räknare med en hemlig nyckel. Räknaren och nyckeln finns bara i tjänstens minne och försvinner när tjänsten eller datorn startas om. Med nyckeln skulle det gå att pröva om ett namn som man gissar på finns i räknaren.

## Vad Blindfold inte lovar

- När din dator har fått adressen ansluter den till webbplatsen. Nätet ser då IP-adressen och oftast webbplatsens namn, utom när webbplatsen stöder Encrypted Client Hello (ECH). Blindfold skyddar uppslaget, inte anslutningen.
- Program som gör egna DNS-uppslag förbi Windows skyddas inte, till exempel en webbläsare med egen säker DNS påslagen. Se avsnitt 5.
- Tidsmönster syns. Att en blind fråga kommer precis när en sida laddas visar att du besökte något som inte finns i lager 1, men inte vad.
- Skyddet mot en server som visar just dig en egen version av databasen vilar på vittnesrepot. Tjänsten jämför varje version med serverns vittne och med en andra kanal som Blindfold-servern inte styr, det publika git-repot `github.com/404-persona/blindfold-vittne`. En version används bara om den finns i båda med samma kontrollsumma, och en egen version för just dig skulle då synas i repots historik. Repot skyddar däremot inte mot den som har skrivnyckeln, alltså byggmaskinen, som kan ändra både servern och repot. Tjänsten hämtar repots lista från GitHub (`raw.githubusercontent.com`) en gång för varje ny version, och när tjänsten startar bara om den inte redan har sparat en bekräftelse. GitHub ser då din IP-adress och att datorn kör Blindfold, men inget namn som du har slagit upp. Når tjänsten inte repot används den nya versionen inte än: den gamla kopian av lager 1 behålls, och namn som skulle ha gått till lager 2 går till lager 3 tills versionen finns i repot. En version som redan är bekräftad sparas på datorn och används också efter en omstart när repot inte nås.
- Lager 3 är inte skyddat av Blindfold, se ovan.
- Sidan Vad servern ser på `blindfold.404haven.se` visar för alla vilka blinda frågor servern har tagit emot de senaste 15 minuterna: när varje fråga kom, hur stor den var och en kort kontrollsumma. Dina uppslag i lager 2 står också där. Med få användare kan en utomstående därför se när någon är aktiv, men inte vilket namn som slogs upp.
- En fientlig server kan inte se vilket namn du frågar efter i lager 2. Den kan däremot svara så att uppslaget räknas som att namnet inte finns i lager 2. Uppslaget går då vidare till lager 3. Det syns som att andelen för lager 3 växer i statusen.
- Namn som bara finns i ditt eget nät, till exempel en skrivare eller en NAS med ett namn som slutar på `.lan`, eller namn som bara finns i ett företagsnät, finns inte i något lager. Svaret blir att de inte finns.
- Programmen och skripten är inte kodsignerade. Att filerna är de publicerade visar bara kontrollsumman i avsnitt 1. Skripten är vanlig text och går att läsa i Anteckningar innan du kör dem.

## Bra att veta

- Ett nytt nätkort, till exempel en USB-adapter eller en dockningsstation, får vanlig DNS och går förbi Blindfold. Statusen varnar och säger vilket kort det gäller. Dubbelklicka på `Installera Blindfold.cmd` igen, så tas det nya kortet med. De inställningar som redan är sparade behålls.
- Detsamma gäller ett nätkort som inte var anslutet när du installerade, till exempel ett Ethernet-uttag med urdragen nätsladd. Bara kort som var anslutna då pekades om till Blindfold. Dubbelklicka på `Installera Blindfold.cmd` igen med sladden i, så tas kortet med.
- Byter du trådlöst nät fortsätter Blindfold att gälla, eftersom inställningen sitter på nätkortet och inte på nätet.
- Är Mullvad VPN installerat pekar installationen om Mullvads DNS i stället för nätkortens. Har Mullvad redan en egen DNS eller ett blockeringsfilter påslaget stannar installationen innan något ändras, eftersom avinstallationen skulle slå av det. När Mullvad inte är ansluten går datorns frågor inte genom Blindfold, och statusen säger det.
- En ny installation ovanpå en gammal är ofarlig. Den startar om tjänsten med de nya filerna och behåller de sparade inställningarna. Så uppdaterar du också Blindfold: hämta den nya zip-filen, packa upp den och dubbelklicka på `Installera Blindfold.cmd`.

## För den som vill använda en annan server

Utan flaggor används den publika tjänsten: servern `https://blindfold.404haven.se`, dess publika nyckel `f02d284c46d9901dd9ade7698b2027b90613f7e0e9de1c78bb0a3cf8e1856923` och dess vittne `https://blindfold.404haven.se/v1/witness.json`. En annan server anges med flaggor till skriptet, i en PowerShell som administratör i mappen från zip-filen:

```powershell
powershell -ExecutionPolicy Bypass -File .\installera.ps1 -Server https://blindfold.example.se -PublicKey NYCKEL -Witness https://blindfold.example.se/v1/witness.json
```

- `-Server` är Blindfold-servern.
- `-PublicKey` är serverns publika nyckel. Med den kontrollerar tjänsten att den lokala kopian av namnlistan är signerad av servern.
- `-Witness` är vittnet, en lista över de versioner av databasen som servern har gett ut. En version som inte står i vittnet används aldrig.

`-ExecutionPolicy Bypass` gäller bara den körningen och ändrar inget i Windows inställningar. Alla flaggor visas med `powershell -ExecutionPolicy Bypass -File .\installera.ps1 -Hjalp`. Samma flaggor går att skriva efter `.cmd`-filen i en kommandotolk: `"Installera Blindfold.cmd" -Server URL -PublicKey NYCKEL -Witness KÄLLA`. Vad skripten gör steg för steg står i `deploy/windows/README.md` i källkoden.
