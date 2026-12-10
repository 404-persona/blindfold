Blindfold är en DNS-tjänst där servern inte ser vilka namn du slår upp. Klienten installeras på datorn och tar över datorns DNS.

**Installera**

- Windows: ladda ner `blindfold-windows-x86_64.zip`, packa upp och dubbelklicka på `Installera Blindfold.cmd`.
- Mac och Linux: kör i Terminal

  ```
  curl -fsSL https://github.com/404-persona/blindfold/releases/latest/download/blindfold-installera.sh | sudo bash
  ```

Mer hjälp finns på https://blindfold.404haven.se/installera.html.

**Kontrollera paketen**

`SHA256SUMS` har kontrollsumman för varje fil. Varje fil har också ett intyg om att den byggdes av GitHub Actions ur den här taggen:

```
gh attestation verify blindfold-linux-x86_64.tar.gz --repo 404-persona/blindfold
```

---

Blindfold is a DNS service where the server does not see which names you look up. The client is installed on the computer and takes over its DNS. Installation instructions in English: https://blindfold.404haven.se/en/installera.html
