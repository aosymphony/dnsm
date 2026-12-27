# dnsm — DNS management

**The estate's zones and records at their DNS providers, kept as desired state: a zone's records are written down in a file, `plan` says how the provider differs, `apply` makes it so — a dry run unless told, four eyes for a production zone, every change a line of a hash-chained audit — and `check` asks the zone's own name servers until they all answer it.**

- The objects: zones, records (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS — a provider writes the types it knows), providers.
- One canonical form for every record, whichever provider or file it came from: names relative to the zone (`@` the zone), hosts absolute without the final dot, MX `10 host`, SRV `10 5 443 host`, CAA `0 issue "letsencrypt.org"`.
- The desired state of a zone is one file, `$AO_HOME/config/dnsm/zones/<zone>.yaml`: a record set it names is made exactly the file's; a set it does not name is left (or removed with `prune: true` — never cert's `_acme-challenge` records, never the zone's NS).
- `plan zone` lists the changes in the order apply makes them (a CNAME that goes first, addresses before what points at them, removals of addresses last) and their digest (12 hex digits of SHA-256); a CNAME beside other records is a conflict apply refuses.
- `apply zone`, `create record`, `delete record`, `set ttl` are dry runs unless `--dry-run false`; a production zone (the default — `production: false` says otherwise) needs a second person's approval of exactly the digest (`aoex usrm authorize --four-eyes true`), given with `--changes-approval`.
- Every change is a line of `$AO_DATA/dnsm/audit.jsonl`, SHA-256-chained (the fleet's journal): who, when, the zone, the change, the digest, the approval, the outcome — never a secret; `list audit` shows it and proves the chain.
- `check record | zone` asks every authoritative server of the zone directly (no recursion, no cache) and waits up to `--wait-for` seconds until all answer what should be there.
- `import zone` writes a zone's desired-state file from what its provider holds or from a BIND zone file; `export zone` writes a zone as a desired-state file or a zone file.
- Providers: **ClouDNS** (its HTTP API, the API user or an API sub-user by number or by name; read live from the real service, dnsm's writes proven against a stand-in only), **RFC 2136** (live against BIND 9.20 in a container: TSIG-signed updates and transfers; other servers that take them — Knot, PowerDNS, Windows DNS — are not proven), **PowerDNS API** (live: recorded against PowerDNS Authoritative 5.0.11 in podman), **Infoblox WAPI** (built: tested against a WAPI stand-in; a real NIOS run needs a licence), **Amazon Route 53**, **Azure DNS**, **Google Cloud DNS**, **Cloudflare** (built: their HTTP APIs, tested against local stand-ins; live-unverified) ([providers.md](docs/md/providers.md)).
- Secrets are named by reference (`file:`, `env:`, `safe://`, `vault:`, `credential:`) and read when a provider is made — never printed, never in a message, never in the audit.
- The library is cert's too: `dnsm-core` carries the challenge hook (`challenge::set_txt` / `clear_txt`), and cert's ACME dns-01 takes a provider of dnsm.yaml (the provider kind `dnsm`); cert still carries its own ClouDNS and RFC 2136 clients beside it.

## What is here

| Crate | What it holds |
|---|---|
| `dnsm-core` | the model, the desired-state file, the plan and its digest, dnsm.yaml, the provider seam and its catalogue, the DNS messages (questions, RFC 2136 updates, AXFR, TSIG), the check against the authoritative servers, zone files, the audit, the challenge hook, secret references |
| `dnsm-cloudns` | the ClouDNS provider |
| `dnsm-rfc2136` | the RFC 2136 provider |
| `dnsm-powerdns` | the PowerDNS provider (the Authoritative Server's HTTP API) |
| `dnsm-infoblox` | the Infoblox NIOS provider (WAPI) |
| `dnsm-cloud` | the cloud providers: Amazon Route 53 (SigV4), Azure DNS, Google Cloud DNS, Cloudflare |
| `aoex-dnsm` | `aoex dnsm list zones \| records \| providers \| audit`, `show record`, `plan zone`, `apply zone`, `create record`, `delete record`, `set ttl`, `check record \| zone \| drift \| dnssec`, `import zone`, `export zone` |

> **substrate · platform** · kind service · surfaces: CLI (`aoex dnsm`), GUI (Estate › DNS, and the family's own views)

## Usage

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

## Documentation

- [design.md](docs/md/design.md) — the model, the desired state, the plan and its order, four eyes, the audit, several providers and views, drift, the check, DNSSEC, the library cert uses
- [commands.md](docs/md/commands.md) — every command
- [providers.md](docs/md/providers.md) — ClouDNS, RFC 2136, Route 53, Azure DNS, Google Cloud DNS, Cloudflare, PowerDNS, Infoblox
- [configs.md](docs/md/configs.md) — dnsm.yaml, the desired-state file, the settings
- [scripts.md](docs/md/scripts.md) — the entry point and the shell forms of the cards
- [tests.md](docs/md/tests.md) — the tests

## Diagrams

- Every picture below is generated by `aoex diag` from a source AO holds — never drawn by hand; `aoex diag export --docs` on this page redraws them, and the fleet gate check-doc-diagrams fails on a stale one.
- The terms: a DAG (directed acyclic graph) has arrows one way and no path that comes back — a card, a build order, a chain; a DG (directed graph) may have one — the families' needs, a network, a state machine.

- As a UML component: what it uses, what uses it, the daemons it ships.

<!-- diag:view uml_component_dnsm -->
![UML: dnsm — components](docs/diagrams/types/uml_component_dnsm.svg)
