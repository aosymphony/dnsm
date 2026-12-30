---
kind: design
topic: dns
---

# DNS management as desired state

*The design of the family dnsm: what it manages, how a zone's records are kept as desired state, the plan and its order, four eyes and the rights per zone, the audit, a zone on several providers and its views, drift, the check against the name servers, DNSSEC, and the library cert's dns-01 can use.*

## The objects

| Object | What it is | Where it is |
|---|---|---|
| provider | a DNS service a zone lives at, of a kind dnsm speaks (cloudns, rfc2136, powerdns, infoblox, route53, azure, google, cloudflare) | `providers:` of `$AO_HOME/config/dnsm/dnsm.yaml` |
| zone | a DNS zone the estate manages (`aomation.net`), at its primary provider (and its mirrors and views' providers), production or not | `zones:` of dnsm.yaml, the providers' own lists, the desired-state files |
| target | one provider a zone's records are written to, and the view it serves (primary, mirror, view) | `provider:`, `mirrors:`, `views:` of the zone in dnsm.yaml |
| view | the answers one audience gets (split horizon: `internal`, `external`) — the common records and the view's own | `view:` of a record in the desired-state file |
| record | one name, one type, one value, one time to live | at the provider; desired in the zone's file |
| record set | the records of one name and one type (`www A`) — what the plan compares | — |

- The types: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS. Other types a provider holds (SOA, DNSKEY, RRSIG, web redirects …) are left out of every list and never touched.
- ALIAS is a provider's type (apex flattening): no wire form, never written by an RFC 2136 update, never asked of a name server (`check zone` leaves it out); it stands alone beside A, AAAA and CNAME.
- A provider writes the types it knows: the ClouDNS provider the nine and ALIAS (the others at ClouDNS are left and never touched; writing one is refused before any call), the RFC 2136 provider every type but ALIAS.
- A zone is production unless its file or dnsm.yaml says `production: false`.

## The canonical form

Every record is held in one form, whichever provider or file it came from, so that equal records compare equal:

| Part | Form |
|---|---|
| name | relative to the zone, lower case, `@` the zone itself (`www`, `_acme-challenge.ao`, `*.apps`) |
| host in a value | absolute, lower case, without the final dot; `@` the zone; `.` the root |
| A, AAAA | the address as the standard library writes it (`2001:db8::1`) |
| MX | `<preference> <host>` — `0 .` the null MX (RFC 7505) |
| SRV | `<priority> <weight> <port> <target>` |
| CAA | `<flags> <tag> "<value>"` |
| TXT | the text, without quotes, any length (the wire splits it into strings of 255) |
| TLSA | `<usage> <selector> <matching type> <hex>` — the hex lower case, one word |
| SSHFP | `<algorithm> <fingerprint type> <hex>` |
| DS | `<key tag> <algorithm> <digest type> <hex>` |
| NAPTR | `<order> <preference> "<flags>" "<services>" "<regexp>" <replacement>` — the strings quoted (no quote or backslash inside), the replacement a host or `.` |
| SVCB, HTTPS | `<priority> <target> [<key>=<value> …]` — the target a host or `.`, the parameters in the order of their numbers (mandatory, alpn, no-default-alpn, port, ipv4hint, ech, ipv6hint, key<N>), values unquoted; priority 0 (the alias form) takes none |
| ALIAS | the target host |

## The desired state

- One file per zone: `$AO_HOME/config/dnsm/zones/<zone>.yaml` (beside dnsm.yaml; `--file` names another).
- It names the zone, optionally its provider and production flag, a default time to live, `prune`, `keep`, and the records — `value:` one, `values:` several.
- A record set the file names is MANAGED: made exactly the file's values and time to live.
- A set the file does not name is LEFT — removed only with `prune: true`, and then never a name matching `keep` (default `_acme-challenge*`: cert's dns-01 records) nor the zone's own NS set.
- Checked before anything is planned: a CNAME stands alone at its name and never at the zone itself; the values of one set share one time to live; a value is named once.
- `prune: true` without a record is refused, for the file and for each provider: it would remove every record there.
- A record may name a `view:` — held only by the targets serving that view; a record without one is held by every target. The rules above hold per view (the common records and the view's own).
- `import zone` writes the file from what the provider holds (a plan right after says nothing to change) or from a BIND zone file; a file there already is never overwritten.
- `import zone --from kubernetes --cluster C --file F` reads the objects of a cluster as its API answers them (JSON; Ingress, OKD Route, HTTPRoute with its Gateway, Service of the type LoadBalancer; the annotations `external-dns.alpha.kubernetes.io/hostname`, `target`, `ttl`) and writes their names into `zones/from-kubernetes/<zone>/<cluster>.yaml` (`lib/core/src/kube.rs`). dnsm signs in to no cluster and watches none: a workflow asks the cluster and runs the import. The zone's own file is never touched and wins over a cluster's entry. A name whose object has no address yet keeps its entry; one whose object is gone moves to `gone:`, and the next plan removes exactly these values. A page of a list, an error answer and an empty answer (without `--allow-empty true`) are refused. Nothing reaches a provider without `apply zone`, its rights and its second person.

## The plan

- The provider's records are read, the file's compared set by set: a missing value is an ADD, a value the file does not name a REMOVE, a differing time to live a SET-TTL.
- THE ORDER keeps every name answered and every server's checks satisfied while the changes go in one by one:
  1. a CNAME that goes, and the other records of a name that becomes a CNAME — a CNAME stands alone, its name must be free (a server may take the update and leave the CNAME out);
  2. the addresses added (A, AAAA) — an MX, SRV or CNAME added next may point at them (BIND refuses an MX to an in-zone name without an address);
  3. every other addition;
  4. the times to live;
  5. the removals of the other records;
  6. the addresses removed, last — nothing points at them any more.
- A change that would leave a CNAME beside other records is a CONFLICT: the plan says it, apply refuses the whole plan.
- A set the provider holds in a form dnsm does not change — an alias, a routing policy, a disabled record or a host record of Infoblox, a value it cannot read — is left out of every list and said (DNSM1035W); a change of it, or a CNAME beside it, is a CONFLICT. One such record does not hide the others.
- An answer cut on its way, or without its list of records, is an error, never an empty zone.
- THE DIGEST: 12 hex digits of SHA-256 over the zone and the change lines — the same plan, the same digest; another plan, another.

## A zone on several providers, and its views

- A zone's entry in dnsm.yaml may name `mirrors:` (providers holding the same records as the primary: a second provider, a secondary at another service) and `views:` (a view's name → its provider; split horizon: the internal answers at the internal server); the primary and its mirrors serve the zone's `view:` (default `default`).
- A provider only gets the common records and those of the view it serves, also when it is the only one of the zone; `list records`, `show record`, `check record`, `check zone` and `export zone` compare with that view. A view no provider serves is refused.
- Each target is planned against its view of the desired state; `plan zone` says each plan (DNSM1004I) and one digest over all of them (DNSM1034I) — one approval covers exactly these changes at exactly these providers.
- `apply zone` makes them target by target (the primary first), each change an audit line naming its provider; a conflict in any plan refuses them all.
- `--provider` names one target: that one is planned, applied, listed.
- `create record`, `delete record` and `set ttl` on a zone with several targets are refused unless `--provider` names one: one record changed at one provider leaves the others behind — the desired-state file and `apply zone` change them all.

## Drift

- `check drift` plans every zone with a desired-state file (every target): a zone whose providers differ from its file has DRIFTED (DNSM1030W, exit 1); nothing is changed.
- It runs on a schedule as its card: `aoex wfen define schedule --schedule dns-drift --calendar 'every 1h'`, then `aoex wfen schedule map assign --family dnsm --command 'check drift' --schedule dns-drift`.
- Drift is told through the notifier (family ntfr, `aoex ntfr send`): the event `dnsm.zone.drift` (warning; the zone as its label, the changes and the digest in the text, one alert per zone by its dedup key) and, the first run the zone holds its file again, `dnsm.zone.drift.resolved`; what was told is kept in `$AO_DATA/dnsm/drift.json`. `--notify false` tells nobody.
- A zone whose provider or whose file cannot be read is said and counted (exit 1), never drift.

## Applying, under four eyes

- `apply zone`, `create record`, `delete record` and `set ttl` are dry runs unless `--dry-run false`: the dry run prints the changes and the digest, changes nothing, writes no audit.
- A production zone needs a second person's approval of exactly the digest. dnsm asks the account plane as the Ceph desired state does: `aoex usrm authorize --family dnsm --verb <apply-zone | create-record | delete-record | set-ttl> --param changes=<digest> --permission change --grade change --plan-digest <digest> --four-eyes true [--approval <id>]`.
- The changes of a zone are of the grade `change` (the zone stays; a plan can be applied back); the plan's digest is named to the account plane, which writes it to its audit.
- The approval is asked with `aoex usrm request approval --for "aoex dnsm apply-zone --changes <digest>"`, granted by another account holding approve, and given to dnsm with `--changes-approval <id>` (`--approval` is the router's own flag, checked against the whole command line).
- Without it nothing is changed (DNSM1006E, exit 3) and DNSM1023I says how to ask; an estate without accounts is open (said, DNSM1024W).
- A zone with `production: false` asks nobody for four eyes.
- THE RIGHT ON THE ZONE: every change of a zone (production or not) asks the account plane whether the caller holds the `change` permission on the zone's object `ao:dnsm:zone:<zone>` — `aoex usrm check access --account <caller> --permission change --on ao:dnsm:zone:<zone>` — beside the right on the command the router checks. A grant on `ao` or `ao:dnsm` covers every zone; a deny on `ao:dnsm:zone:aomation.net`, or a role granted only on `ao:dnsm:zone:lab.*`, scopes an account to its zones. Refused: DNSM1028E names the object and how an administrator grants it; nothing is sent. The setting `dnsm.zones.rights` off leaves it to the command's right.
- The changes are made one by one; a change that fails stops the apply there (exit 1) — the made ones stay, each in the audit.
- Afterwards every changed target is read and planned again: what still differs is said (DNSM1011W), a zone that cannot be read again too (DNSM1036E); both end with exit 1.
- One change of a zone at a time on a node (`$AO_DATA/dnsm/locks/<zone>.lock`). Against changes made elsewhere: Route 53 gets the set as it was read and the new one in one batch, Azure DNS the etag, Google Cloud DNS the old set as a deletion — each refuses when the set changed meanwhile; PowerDNS has no such condition, the set is read right before it is written.
- A change is made only when the audit can be written; one whose line cannot be written stops the apply (exit 1).
- `delete record` without `--value` never removes the zone's own name servers.

## The audit

- `$AO_DATA/dnsm/audit.jsonl`: one JSON object per change, each line carrying the SHA-256 link of the line before (`prev`) — the fleet's journal (`fndn_prim::journal`, chain AUDIT, mode 0600), the pattern of cert's dns-01 audit.
- A line: `at`, `by`, `action` (add, remove, set-ttl), `zone`, `provider`, `name`, `type`, `value`, `ttl` (`old_ttl` for set-ttl), `digest`, `approval`, `outcome` (applied, failed), `error`.
- No secret is ever in a line.
- `list audit` shows it newest first and proves the chain: a line changed afterwards is named (DNSM1022E, exit 3).

## The check against the name servers

- A change is published when every authoritative server of the zone answers it — not when the provider took it.
- `check record` asks each server directly (no recursion, no cache between) for one name and type; what should be there is `--value`, else the desired-state file's set, else what the provider holds.
- `check zone` asks every set of the desired-state file; no provider is spoken to.
- The servers are the zone's NS records (asked of this host's resolvers), or `--nameservers host[:port],…`.
- `--wait-for N` asks again after 1 s, 2 s, … up to 10 s apart until all answer it or N seconds have passed; exit 1 names every server that does not answer it.

## DNSSEC

- `check dnssec` asks every authoritative server of the zone its DNSKEY and its SOA with the DO bit (EDNS0), and the parent's servers (`--parent-nameservers`, else the parent zone's NS records) the zone's DS.
- The key tag is RFC 4034's, the DS digest SHA-1, SHA-256 or SHA-384 over the owner's wire name and the key; a DS of the parent names a key when tag, algorithm and digest agree.
- The states: `unsigned` (no key, no DS), `unanchored` (signed, no DS at the parent — the DS to publish is said, SHA-256 of each key-signing key), `secure` (every server signs with the same keys, a DS names a key-signing key), `broken` (DS records name no key, or DS without keys — validators refuse the zone), `inconsistent` (servers differ, or one does not sign). Exit 0 secure or unsigned, 1 otherwise.
- The DS is published at the parent as a record of the parent zone where dnsm manages it (`create record --type DS`, or the parent's desired-state file).
- `list steering` reads the record sets of a routing policy and `set weight` changes the weight of one, on Route 53: the set as it was read is deleted and made again with the new weight in one batch, so a set somebody changed meanwhile is refused. Creating policies and health checks is not built; every other command leaves such sets alone.
- `set signing --enabled true|false` switches the signing at the provider, with keys the provider makes and keeps: PowerDNS (a combined signing key, the zone rectified), Cloudflare, Google Cloud DNS, Azure DNS; a dry run by default, four eyes for a production zone, one line in the audit. `show signing` reads the state and the DS the provider names.
- Signing ends only when the parent holds no DS any more: a DS that is there, or a parent that could not be asked, refuses it (`--parent-nameservers` names the parent's servers). On PowerDNS the zone's keys are deleted then.
- Not switched by dnsm: Route 53 (it needs a key of the account's own in AWS KMS), rfc2136 (the server signs by its own setting, BIND's `dnssec-policy`), ClouDNS and Infoblox (not built).

## Secrets

- A provider's secrets are named by reference in dnsm.yaml — `file:/path` (mode 0600), `env:NAME`, `safe://<backend>/<path>#<field>`, `vault:…`, `credential:<name>` — the fleet's one grammar and resolution (`fndn_prim::secret`; `safe://` through safe's resolver, its policy and its audit line).
- A value written where a reference belongs is refused, the value not repeated.
- The value is read when the provider is made, held for the command, never printed, never in a message, never in the audit.
- `list providers` shows the references, never a value, and reads no secret.

## The library cert uses

- `dnsm_core::challenge` is the hook a dns-01 order needs: `set_txt` (the record added beside what the name holds) and `clear_txt` (exactly that record removed, found by its value).
- cert's ACME driver depends on dnsm-core, dnsm-cloudns and dnsm-rfc2136 (all MPL-2.0, open): its dns-01 provider kind `dnsm` names a provider of dnsm.yaml (`cert/lib/acme/src/dns01/dnsm.rs`), so an order writes its challenge record with dnsm's client and login.
- cert's own ClouDNS and RFC 2136 clients (`dns01/cloudns.rs`, `rfc2136.rs`, `wire.rs`) are still there beside it; dnsm's were taken over from them and widened from one TXT record to every managed type.
- Not done: removing cert's own copies, so that the fleet has one client per provider.
- cert's audit stays its own.
