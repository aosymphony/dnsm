---
translated_from: {source: ../README.md, sha256: 66fcda6eb8d89f3d3c883e646e639e58e2dd3f465cfa99505126f63b208324a0, lang: de}
---

# dnsm — DNS-Verwaltung

**Die Zonen und Einträge des Bestands bei ihren DNS-Providern, als Sollzustand gehalten: Die Einträge einer Zone stehen in einer Datei, `plan` sagt, worin der Provider abweicht, `apply` stellt den Sollzustand her — ein Probelauf, sofern nicht anders angewiesen, Vier-Augen-Prinzip für eine Produktionszone, jede Änderung eine Zeile eines hash-verketteten Audits — und `check` fragt die eigenen Nameserver der Zone, bis alle so antworten.**

- Die Objekte: Zonen, Einträge (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS — ein Provider schreibt die Typen, die er kennt), Provider.
- Eine kanonische Form für jeden Eintrag, gleich aus welchem Provider oder welcher Datei er stammt: Namen relativ zur Zone (`@` die Zone), Hosts absolut ohne abschließenden Punkt, MX `10 host`, SRV `10 5 443 host`, CAA `0 issue "letsencrypt.org"`.
- Der Sollzustand einer Zone ist eine Datei, `$AO_HOME/config/dnsm/zones/<zone>.yaml`: Ein Eintragssatz, den sie nennt, wird genau so wie in der Datei gesetzt; ein Satz, den sie nicht nennt, bleibt (oder wird mit `prune: true` entfernt — nie die `_acme-challenge`-Einträge von cert, nie die NS der Zone).
- `plan zone` listet die Änderungen in der Reihenfolge, in der apply sie ausführt (ein CNAME, der wegfällt, zuerst, Adressen vor dem, was auf sie zeigt, das Entfernen von Adressen zuletzt), und ihren Digest (12 Hex-Ziffern von SHA-256); ein CNAME neben anderen Einträgen ist ein Konflikt, den apply abweist.
- `apply zone`, `create record`, `delete record`, `set ttl` sind Probeläufe, sofern nicht `--dry-run false`; eine Produktionszone (der Standard — `production: false` sagt etwas anderes) braucht die Freigabe einer zweiten Person für genau diesen Digest (`aoex usrm authorize --four-eyes true`), übergeben mit `--changes-approval`.
- Jede Änderung ist eine Zeile von `$AO_DATA/dnsm/audit.jsonl`, per SHA-256 verkettet (das Journal der Flotte): wer, wann, die Zone, die Änderung, der Digest, die Freigabe, das Ergebnis — nie ein Secret; `list audit` zeigt es und weist die Kette nach.
- `check record | zone` fragt jeden autoritativen Server der Zone direkt (keine Rekursion, kein Cache) und wartet bis zu `--wait-for` Sekunden, bis alle das antworten, was dort stehen soll.
- `import zone` schreibt die Sollzustandsdatei einer Zone aus dem, was ihr Provider hält, oder aus einer BIND-Zonendatei; `export zone` schreibt eine Zone als Sollzustandsdatei oder als Zonendatei.
- Provider: **ClouDNS** (seine HTTP-API, der API-Benutzer oder ein API-Unterbenutzer nach Nummer oder Name; live gelesen beim echten Dienst, das Schreiben von dnsm nur gegen einen Ersatz nachgewiesen), **RFC 2136** (live gegen BIND 9.20 in einem Container: TSIG-signierte Updates und Transfers; andere Server, die sie annehmen — Knot, PowerDNS, Windows DNS — sind nicht nachgewiesen), **PowerDNS API** (live: aufgezeichnet gegen PowerDNS Authoritative 5.0.11 in podman), **Infoblox WAPI** (gebaut: getestet gegen einen WAPI-Ersatz; ein echter NIOS-Lauf braucht eine Lizenz), **Amazon Route 53**, **Azure DNS**, **Google Cloud DNS**, **Cloudflare** (gebaut: ihre HTTP-APIs, getestet gegen lokalen Ersatz; nicht live geprüft) ([providers.md](docs/md/providers.md)).
- Secrets werden per Referenz benannt (`file:`, `env:`, `safe://`, `vault:`, `credential:`) und gelesen, wenn ein Provider erzeugt wird — nie ausgegeben, nie in einer Meldung, nie im Audit.
- Die Bibliothek gehört auch cert: `dnsm-core` trägt den Challenge-Hook (`challenge::set_txt` / `clear_txt`), und das ACME dns-01 von cert nimmt einen Provider aus dnsm.yaml (die Provider-Art `dnsm`); daneben trägt cert noch seine eigenen Clients für ClouDNS und RFC 2136.

## Was hier liegt

| Crate | Was es enthält |
|---|---|
| `dnsm-core` | das Modell, die Sollzustandsdatei, der Plan und sein Digest, dnsm.yaml, die Provider-Nahtstelle und ihr Katalog, die DNS-Nachrichten (Anfragen, RFC-2136-Updates, AXFR, TSIG), die Prüfung gegen die autoritativen Server, Zonendateien, das Audit, der Challenge-Hook, Secret-Referenzen |
| `dnsm-cloudns` | der ClouDNS-Provider |
| `dnsm-rfc2136` | der RFC-2136-Provider |
| `dnsm-powerdns` | der PowerDNS-Provider (die HTTP-API des Authoritative Server) |
| `dnsm-infoblox` | der Infoblox-NIOS-Provider (WAPI) |
| `dnsm-cloud` | die Cloud-Provider: Amazon Route 53 (SigV4), Azure DNS, Google Cloud DNS, Cloudflare |
| `aoex-dnsm` | `aoex dnsm list zones \| records \| providers \| audit`, `show record`, `plan zone`, `apply zone`, `create record`, `delete record`, `set ttl`, `check record \| zone \| drift \| dnssec`, `import zone`, `export zone` |

> **Substrat · Plattform** · Art Dienst · Oberflächen: CLI (`aoex dnsm`), GUI (Estate › DNS und die eigenen Ansichten der Familie)

## Verwendung

```sh
aoex dnsm list providers
aoex dnsm list zones
aoex dnsm list records --zone aomation.net
aoex dnsm import zone --zone aomation.net
aoex dnsm plan zone --zone aomation.net
aoex dnsm apply zone --zone aomation.net
aoex usrm request approval --for "aoex dnsm apply-zone --changes <digest>" --reason 'the wiki moves'
aoex dnsm apply zone --zone aomation.net --dry-run false --changes-approval <id>
aoex dnsm check zone --zone aomation.net --wait-for 300
aoex dnsm list audit --zone aomation.net
```

## Dokumentation

- [design.md](docs/md/design.md) — das Modell, der Sollzustand, der Plan und seine Reihenfolge, Vier-Augen-Prinzip, das Audit, mehrere Provider und Sichten, Drift, die Prüfung, DNSSEC, die Bibliothek, die cert nutzt
- [commands.md](docs/md/commands.md) — jedes Kommando
- [providers.md](docs/md/providers.md) — ClouDNS, RFC 2136, Route 53, Azure DNS, Google Cloud DNS, Cloudflare, PowerDNS, Infoblox
- [configs.md](docs/md/configs.md) — dnsm.yaml, die Sollzustandsdatei, die Einstellungen
- [scripts.md](docs/md/scripts.md) — der Einstiegspunkt und die Shell-Formen der Karten
- [tests.md](docs/md/tests.md) — die Tests

## Diagramme

- Jedes Bild unten wird von `aoex diag` aus einer Quelle erzeugt, die AO hält — nie von Hand gezeichnet; `aoex diag export --docs` auf dieser Seite zeichnet sie neu, und die Flotten-Prüfung check-doc-diagrams schlägt bei einem veralteten Bild fehl.
- Die Begriffe: Ein DAG (gerichteter azyklischer Graph) hat Pfeile in eine Richtung und keinen Pfad, der zurückkommt — eine Karte, eine Build-Reihenfolge, eine Kette; ein DG (gerichteter Graph) darf einen haben — die Abhängigkeiten der Familien, ein Netzwerk, ein Zustandsautomat.

- Als UML-Komponente: was sie nutzt, wer sie nutzt, die Daemons, die sie mitliefert.

<!-- diag:view uml_component_dnsm -->
![UML: dnsm — Komponenten](docs/diagrams/types/uml_component_dnsm.svg)
