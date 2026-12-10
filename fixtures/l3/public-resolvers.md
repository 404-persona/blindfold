# public-resolvers (test fixture)

Small signed test list in the DNSCrypt v3 format. Signed with the test key
in test-minisign.pub, never with a real key.

--


## alpha-resolver

Alpha test resolver. No logs, DNSSEC.
Operated by Alpha DNS. Service page: https://alpha.example/

sdns://AQcAAAAAAAAAEDE5OC41MS4xMDAuMTo0NDMgAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEdMi5kbnNjcnlwdC1jZXJ0LmFscGhhLmV4YW1wbGU


## beta-resolver-ipv6

Beta test resolver, IPv6 endpoint.
Non-logging, DNSSEC, maintained by Beta Org (@beta) and hosted by Somewhere.

sdns://AQcAAAAAAAAAElsyMDAxOmRiODo6Ml06ODQ0MyACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAhwyLmRuc2NyeXB0LWNlcnQuYmV0YS5leGFtcGxl


## no-dnssec-resolver

No logs, but no DNSSEC validation.
Operated by Nodnssec Net.

sdns://AQYAAAAAAAAADDE5OC41MS4xMDAuMyADAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAyAyLmRuc2NyeXB0LWNlcnQubm9kbnNzZWMuZXhhbXBsZQ


## logging-resolver

DNSSEC, but keeps logs.
Operated by Logs Inc.

sdns://AQUAAAAAAAAADDE5OC41MS4xMDAuNCAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBBwyLmRuc2NyeXB0LWNlcnQubG9ncy5leGFtcGxl


## anonymous-resolver

No logs, DNSSEC. Nobody says who runs it.

sdns://AQcAAAAAAAAADDE5OC41MS4xMDAuNSAFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBRwyLmRuc2NyeXB0LWNlcnQubm9vcC5leGFtcGxl


## edge-resolver

No logs, DNSSEC.
Operated by CloudFlare.

sdns://AQcAAAAAAAAADDE5OC41MS4xMDAuNiAGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBhwyLmRuc2NyeXB0LWNlcnQuY2ZvcC5leGFtcGxl


## gamma-resolver

No logs, DNSSEC. The address lies in an edge network range.
Operated by Gamma Net.

sdns://AQcAAAAAAAAACjEwNC4xNi4wLjcgBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwccMi5kbnNjcnlwdC1jZXJ0LmNmaXAuZXhhbXBsZQ


## delta-resolver

Maintained by Delta. Cached via Cloudflare. No logs, DNSSEC.

sdns://AQcAAAAAAAAADDE5OC41MS4xMDAuOCAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICB4yLmRuc2NyeXB0LWNlcnQuY2FjaGVkLmV4YW1wbGU


## denied-resolver

No logs, DNSSEC.
Operated by the Denied Org. Homepage: https://denied.example

sdns://AQcAAAAAAAAADDE5OC41MS4xMDAuOSAJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCR4yLmRuc2NyeXB0LWNlcnQuZGVuaWVkLmV4YW1wbGU


## filtering-resolver

DNSSEC, no logs, but blocks ads and malware.
Operated by Filter Co.

sdns://AQMAAAAAAAAADTE5OC41MS4xMDAuMTEgCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwseMi5kbnNjcnlwdC1jZXJ0LmZpbHRlci5leGFtcGxl


## private-resolver

No logs, DNSSEC. The address is in a private network.
Operated by Private Net.

sdns://AQcAAAAAAAAADDEwLjAuMC41OjQ0MyAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDB8yLmRuc2NyeXB0LWNlcnQucHJpdmF0ZS5leGFtcGxl


## mapped-loopback-resolver

No logs, DNSSEC. The address is loopback written as IPv4-mapped IPv6.
Operated by Mapped Net.

sdns://AQcAAAAAAAAAFls6OmZmZmY6MTI3LjAuMC4xXTo0NDMgDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0eMi5kbnNjcnlwdC1jZXJ0Lm1hcHBlZC5leGFtcGxl


## alpha-doh

DNS-over-HTTPS, not supported by layer 3.
Operated by Alpha DNS.

sdns://AgcAAAAAAAAADTE5OC41MS4xMDAuMTAAC2RvaC5leGFtcGxlCi9kbnMtcXVlcnk
