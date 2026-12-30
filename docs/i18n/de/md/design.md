---
kind: design
topic: dns
translated_from: {source: md/design.md, sha256: 30f4518ed436d6aeeee686547fff827d6a8d3f2d429ae4f0e660cec1874aa26f, lang: de}
---

# DNS-Verwaltung als Sollzustand

*Der Entwurf der Familie dnsm: was sie verwaltet, wie die Einträge einer Zone als Sollzustand gehalten werden, der Plan und seine Reihenfolge, das Vier-Augen-Prinzip und die Rechte je Zone, das Audit, eine Zone bei mehreren Providern und ihre Sichten, Drift, die Prüfung gegen die Nameserver, DNSSEC und die Bibliothek, die das dns-01 von cert nutzen kann.*

## Die Objekte

| Objekt | Was es ist | Wo es ist |
|---|---|---|
| Provider | ein DNS-Dienst, bei dem eine Zone liegt, von einer Art, die dnsm spricht (cloudns, rfc2136, powerdns, infoblox, route53, azure, google, cloudflare) | `providers:` von `$AO_HOME/config/dnsm/dnsm.yaml` |
| Zone | eine DNS-Zone, die der Bestand verwaltet (`aomation.net`), bei ihrem primären Provider (und den Providern ihrer Spiegel und Sichten), Produktion oder nicht | `zones:` von dnsm.yaml, die eigenen Listen der Provider, die Sollzustandsdateien |
| Ziel | ein Provider, bei dem die Einträge einer Zone geschrieben werden, und die Sicht, die er bedient (primär, Spiegel, Sicht) | `provider:`, `mirrors:`, `views:` der Zone in dnsm.yaml |
| Sicht | die Antworten, die ein Publikum erhält (Split Horizon: `internal`, `external`) – die gemeinsamen Einträge und die eigenen der Sicht | `view:` eines Eintrags in der Sollzustandsdatei |
| Eintrag | ein Name, ein Typ, ein Wert, eine Lebensdauer (TTL) | beim Provider; als Soll in der Datei der Zone |
| Eintragssatz | die Einträge eines Namens und eines Typs (`www A`) – was der Plan vergleicht | — |

- Die Typen: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS. Andere Typen, die ein Provider hält (SOA, DNSKEY, RRSIG, Web-Weiterleitungen …), bleiben aus jeder Liste heraus und werden nie angefasst.
- ALIAS ist ein Typ des Providers (Apex-Flattening): keine Form auf der Leitung, nie durch ein RFC-2136-Update geschrieben, nie bei einem Nameserver erfragt (`check zone` lässt ihn aus); neben A, AAAA und CNAME steht er allein.
- Ein Provider schreibt die Typen, die er kennt: der ClouDNS-Provider die neun und ALIAS (die anderen bei ClouDNS bleiben und werden nie angefasst; einen zu schreiben wird vor jedem Aufruf abgewiesen), der RFC-2136-Provider jeden Typ außer ALIAS.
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
| TLSA | `<usage> <selector> <matching type> <hex>` – die Hex-Ziffern kleingeschrieben, ein Wort |
| SSHFP | `<algorithm> <fingerprint type> <hex>` |
| DS | `<key tag> <algorithm> <digest type> <hex>` |
| NAPTR | `<order> <preference> "<flags>" "<services>" "<regexp>" <replacement>` – die Zeichenketten in Anführungszeichen (kein Anführungszeichen und kein Backslash darin), der Ersatz ein Host oder `.` |
| SVCB, HTTPS | `<priority> <target> [<key>=<value> …]` – das Ziel ein Host oder `.`, die Parameter in der Reihenfolge ihrer Nummern (mandatory, alpn, no-default-alpn, port, ipv4hint, ech, ipv6hint, key<N>), Werte ohne Anführungszeichen; Priorität 0 (die Alias-Form) nimmt keine |
| ALIAS | der Ziel-Host |

## Der Sollzustand

- Eine Datei je Zone: `$AO_HOME/config/dnsm/zones/<zone>.yaml` (neben dnsm.yaml; `--file` nennt eine andere).
- Sie nennt die Zone, optional ihren Provider und ihr Produktions-Flag, eine Standard-TTL, `prune`, `keep` und die Einträge – `value:` einen, `values:` mehrere.
- Ein Eintragssatz, den die Datei nennt, ist VERWALTET: Er erhält genau die Werte und die TTL der Datei.
- Ein Satz, den die Datei nicht nennt, wird GELASSEN – entfernt nur mit `prune: true`, und dann nie ein Name, der auf `keep` passt (Standard `_acme-challenge*`: die dns-01-Einträge von cert), noch der eigene NS-Satz der Zone.
- `prune: true` ohne einen Eintrag wird abgewiesen, für die Datei und für jeden Provider: Es würde dort jeden Eintrag entfernen.
- Geprüft, bevor irgendetwas geplant wird: Ein CNAME steht allein an seinem Namen und nie an der Zone selbst; die Werte eines Satzes teilen eine TTL; ein Wert wird einmal genannt.
- Ein Eintrag kann eine `view:` nennen – gehalten nur von den Zielen, die diese Sicht bedienen; einen Eintrag ohne sie hält jedes Ziel. Die Regeln oben gelten je Sicht (die gemeinsamen Einträge und die eigenen der Sicht).
- `import zone` schreibt die Datei aus dem, was der Provider hält (ein Plan direkt danach meldet nichts zu ändern), oder aus einer BIND-Zonendatei; eine bereits vorhandene Datei wird nie überschrieben.
- `import zone --from kubernetes --cluster C --file F` liest die Objekte eines Clusters, wie dessen API sie ausgibt (JSON; Ingress, OKD-Route, HTTPRoute mit ihrem Gateway, Service vom Typ LoadBalancer; die Annotationen `external-dns.alpha.kubernetes.io/hostname`, `target`, `ttl`), und schreibt ihre Namen nach `zones/from-kubernetes/<zone>/<cluster>.yaml` (`lib/core/src/kube.rs`). dnsm meldet sich an keinem Cluster an und beobachtet keinen: Ein Workflow fragt den Cluster und startet den Import. Die eigene Datei der Zone wird nie angefasst und geht dem Eintrag eines Clusters vor. Ein Name, dessen Objekt noch keine Adresse hat, behält seinen Eintrag; einer, dessen Objekt weg ist, wandert nach `gone:`, und der nächste Plan entfernt genau diese Werte. Eine einzelne Seite einer Liste, eine Fehlerantwort und eine leere Antwort (ohne `--allow-empty true`) werden abgewiesen. Ohne `apply zone` mit seinen Rechten und der zweiten Person erreicht nichts einen Provider.

## Der Plan

- Die Einträge des Providers werden gelesen, die der Datei Satz für Satz verglichen: Ein fehlender Wert ist ein ADD, ein Wert, den die Datei nicht nennt, ein REMOVE, eine abweichende TTL ein SET-TTL.
- DIE REIHENFOLGE sorgt dafür, dass jeder Name beantwortet wird und die Prüfungen jedes Servers erfüllt sind, während die Änderungen eine nach der anderen eingehen:
  1. ein CNAME, der wegfällt, und die anderen Einträge eines Namens, der ein CNAME wird – ein CNAME steht allein, sein Name muss frei sein (ein Server kann die Änderung annehmen und den CNAME weglassen);
  2. die hinzugefügten Adressen (A, AAAA) – ein danach hinzugefügter MX, SRV oder CNAME darf auf sie zeigen (BIND weist einen MX auf einen Namen in der Zone ohne Adresse ab);
  3. jede andere Hinzufügung;
  4. die TTLs;
  5. das Entfernen der anderen Einträge;
  6. die entfernten Adressen, zuletzt – nichts zeigt mehr auf sie.
- Eine Änderung, die einen CNAME neben anderen Einträgen ließe, ist ein KONFLIKT: Der Plan sagt es, apply weist den ganzen Plan ab.
- Ein Satz, den der Provider in einer Form hält, die dnsm nicht ändert – ein Alias, eine Routing-Richtlinie, ein deaktivierter Eintrag oder ein Host-Eintrag von Infoblox, ein nicht lesbarer Wert –, fehlt in jeder Liste und wird genannt (DNSM1035W); eine Änderung an ihm oder ein CNAME neben ihm ist ein KONFLIKT. Ein solcher Eintrag verbirgt die anderen nicht.
- Eine unterwegs abgeschnittene Antwort oder eine ohne ihre Liste der Einträge ist ein Fehler, nie eine leere Zone.
- DER DIGEST: 12 Hex-Ziffern SHA-256 über die Zone und die Änderungszeilen – derselbe Plan, derselbe Digest; ein anderer Plan, ein anderer.

## Eine Zone bei mehreren Providern, und ihre Sichten

- Der Eintrag einer Zone in dnsm.yaml kann `mirrors:` nennen (Provider, die dieselben Einträge halten wie der primäre: ein zweiter Provider, ein Secondary bei einem anderen Dienst) und `views:` (der Name einer Sicht → ihr Provider; Split Horizon: die internen Antworten beim internen Server); der primäre und seine Spiegel bedienen die `view:` der Zone (Standard `default`).
- Jedes Ziel wird gegen seine Sicht des Sollzustands geplant; `plan zone` nennt jeden Plan (DNSM1004I) und einen Digest über alle (DNSM1034I) – eine Genehmigung deckt genau diese Änderungen bei genau diesen Providern.
- Ein Provider erhält nur die gemeinsamen Einträge und die der Sicht, die er bedient, auch wenn er der einzige der Zone ist; `list records`, `show record`, `check record`, `check zone` und `export zone` vergleichen mit dieser Sicht. Eine Sicht, die kein Provider bedient, wird abgewiesen.
- `apply zone` führt sie Ziel für Ziel aus (den primären zuerst), jede Änderung eine Audit-Zeile, die ihren Provider nennt; ein Konflikt in einem der Pläne weist alle ab.
- `--provider` nennt ein Ziel: Nur dieses wird geplant, angewendet, gelistet.
- `create record`, `delete record` und `set ttl` werden bei einer Zone mit mehreren Zielen abgewiesen, außer `--provider` nennt eines: Ein Eintrag, der bei einem Provider geändert wird, lässt die anderen zurück – die Sollzustandsdatei und `apply zone` ändern sie alle.

## Drift

- `check drift` plant jede Zone mit einer Sollzustandsdatei (jedes Ziel): Eine Zone, deren Provider von ihrer Datei abweichen, hat eine DRIFT (DNSM1030W, Exit 1); geändert wird nichts.
- Es läuft nach einem Zeitplan als seine Karte: `aoex wfen define schedule --schedule dns-drift --calendar 'every 1h'`, dann `aoex wfen schedule map assign --family dnsm --command 'check drift' --schedule dns-drift`.
- Drift wird über den Benachrichtiger gemeldet (Familie ntfr, `aoex ntfr send`): das Ereignis `dnsm.zone.drift` (Warnung; die Zone als Label, die Änderungen und der Digest im Text, ein Alarm je Zone über ihren Dedup-Schlüssel) und, beim ersten Lauf, bei dem die Zone wieder ihrer Datei entspricht, `dnsm.zone.drift.resolved`; was gemeldet wurde, steht in `$AO_DATA/dnsm/drift.json`. `--notify false` meldet niemandem etwas.
- Eine Zone, deren Provider oder deren Datei nicht gelesen werden kann, wird genannt und gezählt (Exit 1), nie als Drift.

## Anwenden, nach dem Vier-Augen-Prinzip

- `apply zone`, `create record`, `delete record` und `set ttl` sind Probeläufe, außer mit `--dry-run false`: Der Probelauf gibt die Änderungen und den Digest aus, ändert nichts und schreibt kein Audit.
- Eine Produktionszone braucht die Genehmigung genau dieses Digests durch eine zweite Person. dnsm fragt die Kontenebene so, wie es der Ceph-Sollzustand tut: `aoex usrm authorize --family dnsm --verb <apply-zone | create-record | delete-record | set-ttl> --param changes=<digest> --permission change --grade change --plan-digest <digest> --four-eyes true [--approval <id>]`.
- Die Änderungen einer Zone haben den Grad `change` (die Zone bleibt; ein Plan lässt sich zurück anwenden); der Digest des Plans wird der Kontenebene genannt, die ihn in ihr Audit schreibt.
- Die Genehmigung wird mit `aoex usrm request approval --for "aoex dnsm apply-zone --changes <digest>"` angefragt, von einem anderen Konto mit dem Recht approve erteilt und dnsm mit `--changes-approval <id>` übergeben (`--approval` ist das eigene Flag des Routers, geprüft gegen die ganze Kommandozeile).
- Ohne sie wird nichts geändert (DNSM1006E, Exit 3), und DNSM1023I sagt, wie man anfragt; ein Bestand ohne Konten ist offen (gemeldet, DNSM1024W).
- Eine Zone mit `production: false` fragt niemanden nach dem Vier-Augen-Prinzip.
- DAS RECHT AN DER ZONE: Jede Änderung einer Zone (Produktion oder nicht) fragt die Kontenebene, ob der Aufrufer die Berechtigung `change` am Objekt der Zone `ao:dnsm:zone:<zone>` hält – `aoex usrm check access --account <caller> --permission change --on ao:dnsm:zone:<zone>` – neben dem Recht am Kommando, das der Router prüft. Eine Erteilung auf `ao` oder `ao:dnsm` deckt jede Zone; ein Verbot auf `ao:dnsm:zone:aomation.net` oder eine Rolle, die nur auf `ao:dnsm:zone:lab.*` erteilt ist, begrenzt ein Konto auf seine Zonen. Abgewiesen: DNSM1028E nennt das Objekt und wie ein Administrator es erteilt; gesendet wird nichts. Die Einstellung `dnsm.zones.rights` auf off überlässt es dem Recht am Kommando.
- Die Änderungen werden eine nach der anderen gemacht; eine Änderung, die fehlschlägt, stoppt das Anwenden dort (Exit 1) – die gemachten bleiben, jede im Audit.
- Danach wird jedes geänderte Ziel erneut gelesen und geplant: Was noch abweicht, wird gemeldet (DNSM1011W), eine Zone, die nicht erneut gelesen werden kann, ebenso (DNSM1036E); beides endet mit Exit 1.
- Eine Änderung einer Zone zur selben Zeit auf einem Knoten (`$AO_DATA/dnsm/locks/<zone>.lock`). Gegen Änderungen von anderswo: Route 53 erhält den gelesenen und den neuen Satz in einem Auftrag, Azure DNS den etag, Google Cloud DNS den alten Satz als Löschung – jeder weist ab, wenn der Satz sich inzwischen geändert hat; PowerDNS hat keine solche Bedingung, der Satz wird direkt vor dem Schreiben gelesen.
- Eine Änderung wird nur gemacht, wenn das Audit geschrieben werden kann; kann ihre Zeile nicht geschrieben werden, stoppt das Anwenden (Exit 1).
- `delete record` ohne `--value` entfernt nie die eigenen Nameserver der Zone.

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

## DNSSEC

- `check dnssec` fragt jeden autoritativen Server der Zone nach ihrem DNSKEY und ihrem SOA mit dem DO-Bit (EDNS0) und die Server der übergeordneten Zone (`--parent-nameservers`, sonst die NS-Einträge der übergeordneten Zone) nach dem DS der Zone.
- Das Key-Tag ist das von RFC 4034, der DS-Digest SHA-1, SHA-256 oder SHA-384 über den Besitzernamen in seiner Form auf der Leitung und den Schlüssel; ein DS der übergeordneten Zone nennt einen Schlüssel, wenn Tag, Algorithmus und Digest übereinstimmen.
- Die Zustände: `unsigned` (kein Schlüssel, kein DS), `unanchored` (signiert, kein DS bei der übergeordneten Zone – der zu veröffentlichende DS wird genannt, SHA-256 jedes Key-Signing-Keys), `secure` (jeder Server signiert mit denselben Schlüsseln, ein DS nennt einen Key-Signing-Key), `broken` (DS-Einträge nennen keinen Schlüssel, oder DS ohne Schlüssel – prüfende Resolver weisen die Zone ab), `inconsistent` (die Server unterscheiden sich, oder einer signiert nicht). Exit 0 bei secure oder unsigned, sonst 1.
- Der DS wird bei der übergeordneten Zone als ihr Eintrag veröffentlicht, wo dnsm sie verwaltet (`create record --type DS` oder die Sollzustandsdatei der übergeordneten Zone).
- `list steering` liest die Record-Sets einer Routing-Policy, und `set weight` ändert das Gewicht eines davon, auf Route 53: Das Set wird so, wie es gelesen wurde, gelöscht und mit dem neuen Gewicht wieder angelegt, in einem Batch; ein Set, das inzwischen jemand geändert hat, wird abgewiesen. Policies und Health-Checks anzulegen ist nicht gebaut; jedes andere Kommando lässt solche Sets in Ruhe.
- `set signing --enabled true|false` schaltet das Signieren beim Provider ein oder aus, mit Schlüsseln, die der Provider macht und behält: PowerDNS (ein gemeinsamer Signierschlüssel, die Zone danach berichtigt), Cloudflare, Google Cloud DNS, Azure DNS; ein Probelauf als Vorgabe, Vier-Augen-Prinzip für eine Produktionszone, eine Zeile im Audit. `show signing` liest den Zustand und den DS, den der Provider nennt.
- Das Signieren endet erst, wenn die übergeordnete Zone keinen DS mehr hält: ein DS, der noch da ist, oder eine übergeordnete Zone, die nicht gefragt werden konnte, führt zur Ablehnung (`--parent-nameservers` nennt ihre Server). Bei PowerDNS werden die Schlüssel der Zone dann gelöscht.
- Von dnsm nicht geschaltet: Route 53 (es braucht einen eigenen Schlüssel des Kontos in AWS KMS), rfc2136 (der Server signiert nach seiner eigenen Einstellung, `dnssec-policy` von BIND), ClouDNS und Infoblox (nicht gebaut).

## Secrets

- Die Secrets eines Providers werden in dnsm.yaml per Verweis genannt – `file:/path` (Modus 0600), `env:NAME`, `safe://<backend>/<path>#<field>`, `vault:…`, `credential:<name>` – die eine Grammatik und Auflösung der Flotte (`fndn_prim::secret`; `safe://` über den Resolver von safe, seine Richtlinie und seine Audit-Zeile).
- Ein Wert, der dort steht, wo ein Verweis hingehört, wird abgewiesen, ohne den Wert zu wiederholen.
- Der Wert wird gelesen, wenn der Provider erstellt wird, für das Kommando gehalten, nie ausgegeben, nie in einer Meldung, nie im Audit.
- `list providers` zeigt die Verweise, nie einen Wert, und liest kein Secret.

## Die Bibliothek, die cert nutzt

- `dnsm_core::challenge` ist der Haken, den eine dns-01-Bestellung braucht: `set_txt` (der Eintrag, hinzugefügt neben dem, was der Name hält) und `clear_txt` (genau dieser Eintrag entfernt, gefunden über seinen Wert).
- Der ACME-Treiber von cert hängt von dnsm-core, dnsm-cloudns und dnsm-rfc2136 ab (alle MPL-2.0, offen): Seine dns-01-Provider-Art `dnsm` nennt einen Provider aus dnsm.yaml (`cert/lib/acme/src/dns01/dnsm.rs`), sodass eine Bestellung ihren Challenge-Eintrag mit dem Client und der Anmeldung von dnsm schreibt.
- Die eigenen Clients von cert für ClouDNS und RFC 2136 (`dns01/cloudns.rs`, `rfc2136.rs`, `wire.rs`) sind daneben noch vorhanden; die von dnsm wurden aus ihnen übernommen und von einem TXT-Eintrag auf jeden verwalteten Typ erweitert.
- Nicht getan: die eigenen Kopien von cert zu entfernen, sodass die Flotte einen Client je Provider hat.
- Das Audit von cert bleibt sein eigenes.
