# Oblivious DoH servers list (test fixture)

Signed with the test key in test-minisign.pub.

--


## odoh-theta

Theta ODoH target. No logs, DNSSEC.
Operated by Theta.

sdns://BQcAAAAAAAAAEm9kb2gudGhldGEuZXhhbXBsZQovZG5zLXF1ZXJ5


## odoh-badsuite

Publishes only an HPKE suite that odoh-rs does not support.
Operated by Badsuite.

sdns://BQcAAAAAAAAAEGJhZHN1aXRlLmV4YW1wbGUKL2Rucy1xdWVyeQ


## odoh-nocfg

Its odohconfigs cannot be fetched.
Operated by Nocfg.

sdns://BQcAAAAAAAAADW5vY2ZnLmV4YW1wbGUKL2Rucy1xdWVyeQ


## odoh-iota

Runs under an edge network host name.
Operated by Iota.

sdns://BQcAAAAAAAAAF29kb2guY2xvdWRmbGFyZS1kbnMuY29tCi9kbnMtcXVlcnk


## odoh-logs

DNSSEC, but keeps logs.
Operated by Odohlogs.

sdns://BQUAAAAAAAAAEWxvZ3Mub2RvaC5leGFtcGxlCi9kbnMtcXVlcnk


## odoh-nu

Its host name resolves into an edge network range.
Operated by Nu.

sdns://BQcAAAAAAAAAD251Lm9kb2guZXhhbXBsZQovZG5zLXF1ZXJ5


## odoh-private

Its host name resolves into a private network.
Operated by Privtarget.

sdns://BQcAAAAAAAAAFHByaXZhdGUub2RvaC5leGFtcGxlCi9kbnMtcXVlcnk


## odoh-filtering

DNSSEC, no logs, but filters.
Operated by Filtertarget.

sdns://BQMAAAAAAAAAE2ZpbHRlci5vZG9oLmV4YW1wbGUKL2Rucy1xdWVyeQ
