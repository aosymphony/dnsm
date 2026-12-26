---
kind: design
topic: dns
translated_from: {source: md/design.md, sha256: f0eb345d612e0e57c5a6b16b6242acdc08054c4b84d455f8f5785fac4855b341, lang: de}
---

# DNS-Verwaltung als Sollzustand

*Der Entwurf der Familie dnsm: was sie verwaltet, wie die Einträge einer Zone als Sollzustand gehalten werden, der Plan und seine Reihenfolge, das Vier-Augen-Prinzip, das Audit, die Prüfung gegen die Nameserver und die Bibliothek, auf der das dns-01 von cert steht.*

## Die Objekte

| Objekt | Was es ist | Wo es ist |
|---|---|---|
| Provider | ein DNS-Dienst, bei dem eine Zone liegt, von einer Art, die dnsm spricht (cloudns, rfc2136; Entwürfe: powerdns, route53, infoblox) | `providers:` von `$AO_HOME/config/dnsm/dnsm.yaml` |
| Zone | eine DNS-Zone, die der Bestand verwaltet (`aomation.net`), bei einem Provider, Produktion oder nicht | `zones:` von dnsm.yaml, die eigenen Listen der Provider, die Sollzustandsdateien |
| Eintrag | ein Name, ein Typ, ein Wert, eine Lebensdauer (TTL) | beim Provider; als Soll in der Datei der Zone |
| Eintragssatz | die Einträge eines Namens und eines Typs (`www A`) – was der Plan vergleicht | — |

- Die Typen: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR. Andere Typen, die ein Provider hält (SOA, ALIAS, Web-Weiterleitungen, DNSKEY …), bleiben aus jeder Liste heraus und werden nie angefasst.
- Eine Zone ist Produktion, außer ihre Datei oder dnsm.yaml sagt `production: false`.

## Die kanonische Form

Jeder Eintrag wird in einer Form gehalten, gleich von welchem Provider oder aus welcher Datei er kam; so sind gleiche Einträge beim Vergleich gleich:

| Teil | Form |
|---|---|
| Name | relativ zur Zone, kleingeschrieben, `@` die Zone selbst (`www`, `_acme-challenge.ao`, `*.apps`) |
| Host in einem Wert | absolut, kleingeschrieben, ohne den abschließenden Punkt; `@` die Zone; `.` die Wurzel |
| A, AAAA | die Adresse, wie die Standardbibliothek sie schreibt (`2001:db8::1`) |
| MX | `<preference> <host>` – `0 .` der Null-MX (RFC 7505) |
| SRV | `<priority> <weight> <port> <target>` |
| CAA | `<flags> <tag> "<value>"` |
| TXT | der Text, ohne Anführungszeichen, jede Länge (auf der Leitung wird er in Zeichenketten zu 255 geteilt) |

## Der Sollzustand

- Eine Datei je Zone: `$AO_HOME/config/dnsm/zones/<zone>.yaml` (neben dnsm.yaml; `--file` nennt eine andere).
- Sie nennt die Zone, optional ihren Provider und ihr Produktions-Flag, eine Standard-TTL, `prune`, `keep` und die Einträge – `value:` einen, `values:` mehrere.
- Ein Eintragssatz, den die Datei nennt, ist VERWALTET: Er erhält genau die Werte und die TTL der Datei.
- Ein Satz, den die Datei nicht nennt, wird GELASSEN – entfernt nur mit `prune: true`, und dann nie ein Name, der auf `keep` passt (Standard `_acme-challenge*`: die dns-01-Einträge von cert), noch der eigene NS-Satz der Zone.
- Geprüft, bevor irgendetwas geplant wird: Ein CNAME steht allein an seinem Namen und nie an der Zone selbst; die Werte eines Satzes teilen eine TTL; ein Wert wird einmal genannt.
- `import zone` schreibt die Datei aus dem, was der Provider hält (ein Plan direkt danach meldet nichts zu ändern), oder aus einer BIND-Zonendatei; eine bereits vorhandene Datei wird nie überschrieben.

## Der Plan

- Die Einträge des Providers werden gelesen, die der Datei Satz für Satz verglichen: Ein fehlender Wert ist ein ADD, ein Wert, den die Datei nicht nennt, ein REMOVE, eine abweichende TTL ein SET-TTL.
- DIE REIHENFOLGE sorgt dafür, dass jeder Name beantwortet wird und die Prüfungen jedes Servers erfüllt sind, während die Änderungen eine nach der anderen eingehen:
  1. ein CNAME, der wegfällt – ein CNAME steht allein, sein Name ist dann frei;
  2. die hinzugefügten Adressen (A, AAAA) – ein danach hinzugefügter MX, SRV oder CNAME darf auf sie zeigen (BIND weist einen MX auf einen Namen in der Zone ohne Adresse ab);
  3. jede andere Hinzufügung;
  4. die TTLs;
  5. das Entfernen der anderen Einträge;
  6. die entfernten Adressen, zuletzt – nichts zeigt mehr auf sie.
- Eine Änderung, die einen CNAME neben anderen Einträgen ließe, ist ein KONFLIKT: Der Plan sagt es, apply weist den ganzen Plan ab.
- DER DIGEST: 12 Hex-Ziffern SHA-256 über die Zone und die Änderungszeilen – derselbe Plan, derselbe Digest; ein anderer Plan, ein anderer.

## Anwenden, nach dem Vier-Augen-Prinzip

- `apply zone`, `create record`, `delete record` und `set ttl` sind Probeläufe, außer mit `--dry-run false`: Der Probelauf gibt die Änderungen und den Digest aus, ändert nichts und schreibt kein Audit.
- Eine Produktionszone braucht die Genehmigung genau dieses Digests durch eine zweite Person. dnsm fragt die Kontenebene so, wie es der Ceph-Sollzustand tut: `aoex usrm authorize --family dnsm --verb <apply-zone | create-record | delete-record | set-ttl> --param changes=<digest> --permission change --grade change --plan-digest <digest> --four-eyes true [--approval <id>]`.
- Die Änderungen einer Zone haben den Grad `change` (die Zone bleibt; ein Plan lässt sich zurück anwenden); der Digest des Plans wird der Kontenebene genannt, die ihn in ihr Audit schreibt.
- Die Genehmigung wird mit `aoex usrm request approval --for "aoex dnsm apply-zone --changes <digest>"` angefragt, von einem anderen Konto mit dem Recht approve erteilt und dnsm mit `--changes-approval <id>` übergeben (`--approval` ist das eigene Flag des Routers, geprüft gegen die ganze Kommandozeile).
- Ohne sie wird nichts geändert (DNSM1006E, Exit 3), und DNSM1023I sagt, wie man anfragt; ein Bestand ohne Konten ist offen (gemeldet, DNSM1024W).
- Eine Zone mit `production: false` fragt niemanden.
- Die Änderungen werden eine nach der anderen gemacht; eine Änderung, die fehlschlägt, stoppt das Anwenden dort (Exit 1) – die gemachten bleiben, jede im Audit.
- Danach wird die Zone erneut geplant; was noch abweicht, wird gemeldet (DNSM1011W).

## Das Audit

- `$AO_DATA/dnsm/audit.jsonl`: ein JSON-Objekt je Änderung, jede Zeile trägt die SHA-256-Verkettung zur Zeile davor (`prev`) – das Journal der Flotte (`fndn_prim::journal`, Kette AUDIT, Modus 0600), das Muster des dns-01-Audits von cert.
- Eine Zeile: `at`, `by`, `action` (add, remove, set-ttl), `zone`, `provider`, `name`, `type`, `value`, `ttl` (`old_ttl` für set-ttl), `digest`, `approval`, `outcome` (applied, failed), `error`.
- Nie steht ein Secret in einer Zeile.
- `list audit` zeigt es, das Neueste zuerst, und beweist die Kette: Eine nachträglich geänderte Zeile wird genannt (DNSM1022E, Exit 3).

## Die Prüfung gegen die Nameserver

- Eine Änderung ist veröffentlicht, wenn jeder autoritative Server der Zone sie beantwortet – nicht, wenn der Provider sie angenommen hat.
- `check record` fragt jeden Server direkt (keine Rekursion, kein Cache dazwischen) nach einem Namen und Typ; was dort sein soll, ist `--value`, sonst der Satz der Sollzustandsdatei, sonst was der Provider hält.
- `check zone` fragt jeden Satz der Sollzustandsdatei ab; mit keinem Provider wird gesprochen.
- Die Server sind die NS-Einträge der Zone (bei den Resolvern dieses Hosts erfragt) oder `--nameservers host[:port],…`.
- `--wait-for N` fragt erneut nach 1 s, 2 s, … bis zu 10 s Abstand, bis alle es beantworten oder N Sekunden vergangen sind; Exit 1 nennt jeden Server, der es nicht beantwortet.

## Secrets

- Die Secrets eines Providers werden in dnsm.yaml per Verweis genannt – `file:/path` (Modus 0600), `env:NAME`, `safe://<backend>/<path>#<field>`, `vault:…`, `credential:<name>` – die eine Grammatik und Auflösung der Flotte (`fndn_prim::secret`; `safe://` über den Resolver von safe, seine Richtlinie und seine Audit-Zeile).
- Ein Wert, der dort steht, wo ein Verweis hingehört, wird abgewiesen, ohne den Wert zu wiederholen.
- Der Wert wird gelesen, wenn der Provider erstellt wird, für das Kommando gehalten, nie ausgegeben, nie in einer Meldung, nie im Audit.
- `list providers` zeigt die Verweise, nie einen Wert, und liest kein Secret.

## Die Bibliothek, auf der cert steht

- Der ACME-dns-01-Treiber von cert trägt eigene Clients für ClouDNS und RFC 2136; dnsm hat sie übernommen (`dnsm-cloudns`, `dnsm-rfc2136`, die DNS-Nachrichten in `dnsm_core::wire`) und von einem TXT-Eintrag auf jeden verwalteten Typ erweitert.
- `dnsm_core::challenge` ist der Haken, den eine dns-01-Bestellung braucht: `set_txt` (der Eintrag, hinzugefügt neben dem, was der Name hält) und `clear_txt` (genau dieser Eintrag entfernt, gefunden über seinen Wert).
- Sobald cert von dnsm-core und den Provider-Crates abhängt, fallen seine eigenen Kopien weg: ein Client je Provider in der Flotte ([die Fortsetzung](#the-follow-up)).

## Die Fortsetzung

- Das dns-01 von cert auf der Bibliothek von dnsm: cert-drv-acme hängt von dnsm-core, dnsm-cloudns und dnsm-rfc2136 ab (alle MPL-2.0, offen); sein `DnsProvider` wird über `dnsm_core::challenge` zu `dnsm_core::Provider`; der Block `dns01:` seiner Verbindung behält seine Schlüssel (die Provider-Einträge sind dieselben Schlüssel); `dns01/cloudns.rs`, `rfc2136.rs`, `wire.rs` von cert werden entfernt; das Audit von cert bleibt sein eigenes.
- Die geplante DNS-Arbeit des Bestands als Sollzustandsänderungen von `aomation.net` ([specs/example/zones/](../../specs/example/zones/)): die CNAMEs für das Wiki und `*.apps`, die Umschaltung der GUI-Namen auf die Floating-Adresse, die MailerSend-Einträge – jede eine Änderung der Datei, ein Plan, eine Genehmigung ihres Digests, ein Anwenden, eine Prüfung.
