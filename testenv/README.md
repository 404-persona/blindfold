# Lokal testmiljö för lager 3

Allt här körs på loopback och skickar ingenting till utomstående. Verktygen är
testverktyg och ska inte användas utanför utveckling.

## Delar

- `bf-testdns --listen 127.0.0.1:PORT --anchor-out FIL [--top ZON]` svarar över
  UDP och TCP med de signerade testzonerna (`blindfold.test` och dess barn).
  Nycklarna skapas vid varje start. Ankarets DS-post skrivs till FIL och läses av
  klienten med `--trust-anchor FIL`. Med `--top blindfold.example` ligger zonerna
  under `blindfold.example` i stället. Det behövs för tester genom `blindfold`
  och daemonen, som besvarar namn under `.test` lokalt och aldrig slår upp dem.
- `bf-odoh target --listen 127.0.0.1:P --upstream 127.0.0.1:DNSPORT --config-out FIL`
  är ett ODoH-mål (RFC 9230): `POST /dns-query` och
  `GET /.well-known/odohconfigs`. Målets stämpel skrivs till FIL. Stämpeln har
  adressen `127.0.0.1:P` som värdnamn och bärs över vanlig http.
- `bf-odoh relay --listen 127.0.0.1:P --allow-plain-target 127.0.0.1 [--stamp-out FIL]`
  är ett ODoH-ombud: `POST /proxy?targethost=H&targetpath=/dns-query`. Flaggan
  `--allow-plain-target IP` gör att ombudet använder `http` i stället för
  `https` mot det målet, så att inga certifikat behövs. Flaggan finns bara i
  testverktyget. Utan den går allt över `https`. Ombudet vidarebefordrar bara POST. Målets ODoH-konfiguration hämtas aldrig av
  klienten: den fästs i serverlistan (`"odoh_config"` på målets post). `bf-odoh target
  --odoh-config-out FIL` skriver den som base64 och `bf-stamp list ... --odoh-config B64`
  bäddar in den i `lager3.json`.
- `bf-stamp` skriver DNS-stämplar och en `lager3.json` (används av skripten).
- `dnscrypt-up.sh RUNDIR DNSPORT` startar en DNSCrypt-resolver på
  `127.0.0.1:5443` (uppström `127.0.0.1:DNSPORT`) och ett Anonymized
  DNSCrypt-ombud på `127.0.0.1:5444`, och skriver `RUNDIR/lager3.json` med
  operatörerna `test-resolver` och `test-relay`, loggar och PID-filer.
- `dnscrypt-down.sh RUNDIR` stoppar dem via PID-filerna (aldrig `pkill -f`).

## Ombudet måste tillåta loopback

`encrypted-dns` 0.9.22 vägrar vidarebefordra till adresser som inte är globala
(`anonymized_dns.rs`, `IpExt::is_global`) och har ingen inställning som tillåter
loopback eller privata adresser. Skriptet bygger därför en patchad kopia
(`testenv/.bin/loopback/bin/encrypted-dns`) där den raden även släpper igenom
`ip.is_loopback()`. Resolvern kör den vanliga, opatchade binären
(`testenv/.bin/bin/encrypted-dns`). Ombudets enda ändring gäller loopback, så
privata nät (till exempel 10.0.0.0/8) tillåts fortfarande inte.
Ombudets konfiguration har `[anonymized_dns] enabled = true`, och port 5443 finns
redan i standardlistan över tillåtna portar.

## Användning

```
mkdir -p testenv/run
target/debug/bf-testdns --listen 127.0.0.1:5399 --anchor-out testenv/run/anchor.ds &
testenv/dnscrypt-up.sh testenv/run 5399
# kör klienten med --lager3 testenv/run/lager3.json --trust-anchor testenv/run/anchor.ds
testenv/dnscrypt-down.sh testenv/run
```

Första körningen installerar `encrypted-dns` under `testenv/.bin/` (under
minnestak via `systemd-run`) och bygger testverktygen med `cargo build -p
blindfold-testenv`. `testenv/.bin/` och `testenv/run/` ligger i `.gitignore`.
Stoppa `bf-testdns` via dess PID (`kill PID`), inte med `pkill -f`.

## Integrationstestet för Anonymized DNSCrypt

`crates/blindfold-l3/tests/dnscrypt.rs` kör `DnsCryptUpstream` mot den här
miljön. Testet körs bara med funktionen `testenv`, så att en vanlig körning av
hela arbetsytan (`scripts/test-capped.sh --workspace`) hoppar över det på en ny
utcheckning. Så här körs det:

```
systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% -- \
  env CARGO_BUILD_JOBS=8 ~/.cargo/bin/cargo build -p blindfold-testenv
mkdir -p testenv/run && testenv/dnscrypt-up.sh testenv/run 5399 && testenv/dnscrypt-down.sh testenv/run
scripts/test-capped.sh -p blindfold-l3 --features testenv --test dnscrypt
```

Raden med `dnscrypt-up.sh` behövs bara första gången: den installerar
`encrypted-dns` och bygger den patchade kopian. Bygg om `blindfold-testenv`
när testzonerna i `blindfold-l3` har ändrats, annars kör testet mot en gammal
`bf-testdns`. Testet startar och stoppar själv `bf-testdns`, resolvern och
ombudet för varje deltest, i en egen katalog under `$TMPDIR`, och kör
deltesten ett i taget eftersom portarna 5443 och 5444 är fasta. Det letar efter
`bf-testdns` och `bf-stamp` i `$CARGO_TARGET_DIR/debug` och annars i
`target/debug`. `dnscrypt-up.sh` gör likadant med `bf-stamp`.

## Integrationstestet för ODoH

`crates/blindfold-l3/tests/odoh.rs` kör `OdohUpstream` mot `bf-testdns`, `bf-odoh target`
och `bf-odoh relay`. Det startar och stoppar dem själv på lediga portar, så det kan
köras tillsammans med DNSCrypt-testet. Det kräver bara att testverktygen är byggda:

```
scripts/test-capped.sh -p blindfold-l3 --features testenv --test odoh
```

## Integrationstestet för klienten med alla tre lagren

`crates/blindfold-cli/tests/layer3.rs` kör `blindfold lookup` med lager 1, 2 och 3.
Det startar själv den riktiga byggaren, `pird` och `blindfold-server` (som
`e2e.rs`), `bf-testdns`, resolvern och ombudet (via `dnscrypt-up.sh`), och
stoppar dem för varje deltest. Deltesten körs ett i taget eftersom portarna
5443 och 5444 är fasta. Det kräver samma förberedelser som DNSCrypt-testet
ovan (testverktygen byggda och `encrypted-dns` installerat), och att `pird`
går att bygga med Bazel eller finns i `BLINDFOLD_PIRD`:

```
systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% -- \
  env CARGO_BUILD_JOBS=8 ~/.cargo/bin/cargo build -p blindfold-testenv
scripts/test-capped.sh -p blindfold-cli --features testenv --test layer3
```

Testet att inget går till vanlig DNS startar klienten i en egen användar- och
monteringsnamnrymd (`unshare -rm`, kräver att vanliga användare får skapa
användarnamnrymder). Där ersätts `/etc/nsswitch.conf`, `/etc/hosts`,
`/etc/resolv.conf` och `/etc/host.conf` med egna kopior som bevakas med
inotify. Varje uppslag via systemets resolver läser `nsswitch.conf`. Kopiorna
tillåter bara `hosts: files`, så även en felaktig klient skickar ingenting.
Systemets egna filer ändras inte, ändringen syns bara i den tillfälliga
namnrymden.
