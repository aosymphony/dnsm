---
kind: reference
topic: commands
---

# DNSM commands

*Every command of the DNS family, `aoex dnsm` (binary `aoex-dnsm`). Sources: the clap tree in `cli/src/main.rs`, the generated surface spec `specs/run/cli/cli.yaml`, the cards in `specs/run/wf/atomic/`.*

## How the commands are classified

| Command | Sub-command | Group | Purpose |
|---|---|---|---|
| `list` | `zones` | execute | the zones the providers hold and the configuration names |
| `list` | `records` | execute | a zone's records at its provider |
| `list` | `providers` | execute | the provider kinds dnsm knows and the configured providers |
| `list` | `audit` | execute | every change dnsm made, the chain proved |
| `show` | `record` | execute | one name's records, at the provider and in the file |
| `plan` | `zone` | execute | the desired-state file against the provider: changes and digest |
| `apply` | `zone` | execute | the plan made (dry run unless told; four eyes for production) |
| `add` | `record` | execute | one record added |
| `remove` | `record` | execute | a record removed (one value or the set) |
| `set` | `ttl` | execute | a record set's time to live |
| `check` | `record` | execute | one name and type asked of the zone's name servers, waited for |
| `check` | `zone` | execute | every set of the desired-state file asked of the name servers |
| `import` | `zone` | execute | the zone's desired-state file written from the provider or a zone file |
| `export` | `zone` | execute | a zone as a desired-state file or a zone file |
| `set` | `policy` | govern | a parameter policy of a command |
| `get` | `policy` | govern | the stored policies |

- Every command is **atomic**: one compiled command, one generated card in `specs/run/wf/atomic/`.
- `list`, `show`, `plan`, `check` and `export` are reads: they change nothing at a provider.
- `apply`, `add`, `remove`, `set ttl` change a provider: a dry run unless `--dry-run false`; four eyes for a production zone (`--changes-approval`); every change an audit line.
- `import zone` writes one local file (the desired state); `--dry-run` prints it.
- Every command takes `--output text | json | yaml` (default text).
- Exit: 0 · 1 a check that does not match, a change that failed · 2 usage · 3 refused (the configuration, a file, the provider, four eyes, a conflict).

## list zones

```sh
aoex dnsm list zones [--provider P] [--output …]
```

- Every configured provider is asked for the zones its login reaches (ClouDNS: the zones delegated to the sub-user); an RFC 2136 server lists none — its zones are those dnsm.yaml gives it.
- The table: ZONE, PROVIDER, KIND, PRODUCTION, DESIRED STATE (the records its file names), SOURCE (provider, configuration, desired-state file).
- A provider not answering is said on stderr; its configured zones are still listed.

## list records

```sh
aoex dnsm list records --zone Z [--type T] [--name N] [--provider P] [--output …]
```

- The zone's records at its provider, canonical; `--type` and `--name` narrow them (a name relative, `@`, or full).
- MANAGED says whether the zone's desired-state file names the record's set (`-` without a file).
- JSON carries the provider's id of each record (ClouDNS).

## list providers

```sh
aoex dnsm list providers [--output …]
```

- The kinds (cloudns live, rfc2136 built, bind = rfc2136; powerdns, route53, infoblox designs) with their keys.
- The configured providers with their kind, their zones and the references they name — no secret is read, no provider spoken to.

## list audit

```sh
aoex dnsm list audit [--zone Z] [--limit 50] [--output …]
```

- Every change dnsm made, newest first: AT, BY, ZONE, ACTION, RECORD, DIGEST, APPROVAL, OUTCOME.
- The chain is proved: DNSM1027I whole; DNSM1022E names the first broken line (exit 3).

## show record

```sh
aoex dnsm show record --zone Z --name N [--type T] [--provider P] [--output …]
```

- One name's records at the provider and what the desired-state file says of them (AT THE PROVIDER, IN THE FILE).
- No record at either: DNSM1020E, exit 3.

## plan zone

```sh
aoex dnsm plan zone [--zone Z] [--file F] [--provider P] [--output …]
```

- The desired-state file (the zone's in the store, or `--file`) against the provider: every change in apply's order, the unchanged and left counts, the conflicts, the digest (DNSM1004I).
- A zone without a file: DNSM1025E.
- A time to live the provider does not take is refused here (ClouDNS: 60, 300, 900, 1800, 3600, …).

## apply zone

```sh
aoex dnsm apply zone [--zone Z] [--file F] [--provider P] [--dry-run true|false] [--changes-approval ID] [--output …]
```

- `--dry-run` defaults to **true**: the plan and its digest, `DNSM8120I DRY RUN: nothing changed`, and what four eyes will ask.
- `--dry-run false`: a conflict refuses the plan; a production zone needs the approval of exactly the digest (`--changes-approval`); the changes are made one by one (DNSM1008I each; DNSM1009E stops at a failure, exit 1); DNSM1010I counts them; the zone planned again (DNSM1011W what still differs).
- Nothing to change: DNSM1021I.

## create record

```sh
aoex dnsm create record --zone Z --name N --type T --value V [--ttl 3600] [--provider P] [--dry-run true|false] [--changes-approval ID] [--output …]
```

- The value in its type's form (A `192.0.2.1`, MX `10 mail.example.net`, SRV `10 5 443 host`, CAA `0 issue "letsencrypt.org"`).
- A CNAME beside other records is refused before anything is sent; a record there already is no change (DNSM1021I).
- When the zone's file manages the set, the next apply makes it the file's again — said.
- Four eyes: `--verb create-record --param changes=<digest>`.
- `add record` is an alias of `create record` for one release: the call runs as `create record` after one line that names it.

## delete record

```sh
aoex dnsm delete record --zone Z --name N --type T [--value V] [--provider P] [--dry-run true|false] [--changes-approval ID] [--output …]
```

- One value, or every value of the name and type (`--value` empty).
- Nothing there: no change. Four eyes: `--verb delete-record`.
- `remove record` is an alias of `delete record` for one release, in the same way.

## set ttl

```sh
aoex dnsm set ttl --zone Z --name N --type T --ttl S [--provider P] [--dry-run true|false] [--changes-approval ID] [--output …]
```

- Every value of the set gets the time to live; no such set: DNSM1020E. Four eyes: `--verb set-ttl`.

## check record

```sh
aoex dnsm check record --zone Z --name N --type T [--value V] [--wait-for 0] [--nameservers H[:P],…] [--provider P] [--output …]
```

- Each authoritative server asked directly; what should be there: `--value`, else the file's set, else the provider's records.
- DNSM1012I every server answers it (exit 0); DNSM1013W per server that does not, DNSM1014E (exit 1).
- `--wait-for N` asks again until all answer it or N seconds have passed.

## check zone

```sh
aoex dnsm check zone [--zone Z] [--file F] [--wait-for 0] [--nameservers H[:P],…] [--output …]
```

- Every set of the desired-state file at every server; no provider is spoken to (no configuration needed).
- The table: NAME, TYPE, EXPECTED, SERVERS MATCHING.

## import zone

```sh
aoex dnsm import zone --zone Z [--from provider|file] [--file F] [--provider P] [--dry-run] [--output …]
```

- `--from provider` (default): the provider's records; `--from file`: a BIND zone file (`--file`).
- Writes `$AO_HOME/config/dnsm/zones/<zone>.yaml` (DNSM1016I): every set as it is, `prune: false`, `keep: [_acme-challenge*]`; the provider only where dnsm.yaml does not name it.
- A file there already: DNSM1017E. Types dnsm does not manage: counted, left out (DNSM1019W).

## export zone

```sh
aoex dnsm export zone --zone Z [--from provider|desired] [--format yaml|bind] [--file F] [--provider P]
```

- yaml: a desired-state file (with the provider and the production flag); bind: a zone file (`$ORIGIN`, `$TTL`, hosts with their final dot, TXT strings quoted and split at 255).
- `--file` empty: stdout; else DNSM1018I.

## set policy, get policy

- The fleet's parameter policies (ao-clap policy-lib), as every family: `aoex dnsm set policy --command "list records" --name <n> --zone aomation.net --type CNAME --output json`, read back with `get policy`.
