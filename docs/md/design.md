---
kind: design
topic: dns
---

# DNS management as desired state

*The design of the family dnsm: what it manages, how a zone's records are kept as desired state, the plan and its order, four eyes, the audit, the check against the name servers, and the library cert's dns-01 stands on.*

## The objects

| Object | What it is | Where it is |
|---|---|---|
| provider | a DNS service a zone lives at, of a kind dnsm speaks (cloudns, rfc2136; designs: powerdns, route53, infoblox) | `providers:` of `$AO_HOME/config/dnsm/dnsm.yaml` |
| zone | a DNS zone the estate manages (`aomation.net`), at one provider, production or not | `zones:` of dnsm.yaml, the providers' own lists, the desired-state files |
| record | one name, one type, one value, one time to live | at the provider; desired in the zone's file |
| record set | the records of one name and one type (`www A`) — what the plan compares | — |

- The types: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR. Other types a provider holds (SOA, ALIAS, web redirects, DNSKEY …) are left out of every list and never touched.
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

## The desired state

- One file per zone: `$AO_HOME/config/dnsm/zones/<zone>.yaml` (beside dnsm.yaml; `--file` names another).
- It names the zone, optionally its provider and production flag, a default time to live, `prune`, `keep`, and the records — `value:` one, `values:` several.
- A record set the file names is MANAGED: made exactly the file's values and time to live.
- A set the file does not name is LEFT — removed only with `prune: true`, and then never a name matching `keep` (default `_acme-challenge*`: cert's dns-01 records) nor the zone's own NS set.
- Checked before anything is planned: a CNAME stands alone at its name and never at the zone itself; the values of one set share one time to live; a value is named once.
- `import zone` writes the file from what the provider holds (a plan right after says nothing to change) or from a BIND zone file; a file there already is never overwritten.

## The plan

- The provider's records are read, the file's compared set by set: a missing value is an ADD, a value the file does not name a REMOVE, a differing time to live a SET-TTL.
- THE ORDER keeps every name answered and every server's checks satisfied while the changes go in one by one:
  1. a CNAME that goes — a CNAME stands alone, its name is then free;
  2. the addresses added (A, AAAA) — an MX, SRV or CNAME added next may point at them (BIND refuses an MX to an in-zone name without an address);
  3. every other addition;
  4. the times to live;
  5. the removals of the other records;
  6. the addresses removed, last — nothing points at them any more.
- A change that would leave a CNAME beside other records is a CONFLICT: the plan says it, apply refuses the whole plan.
- THE DIGEST: 12 hex digits of SHA-256 over the zone and the change lines — the same plan, the same digest; another plan, another.

## Applying, under four eyes

- `apply zone`, `create record`, `delete record` and `set ttl` are dry runs unless `--dry-run false`: the dry run prints the changes and the digest, changes nothing, writes no audit.
- A production zone needs a second person's approval of exactly the digest. dnsm asks the account plane as the Ceph desired state does: `aoex usrm authorize --family dnsm --verb <apply-zone | create-record | delete-record | set-ttl> --param changes=<digest> --permission change --grade change --plan-digest <digest> --four-eyes true [--approval <id>]`.
- The changes of a zone are of the grade `change` (the zone stays; a plan can be applied back); the plan's digest is named to the account plane, which writes it to its audit.
- The approval is asked with `aoex usrm request approval --for "aoex dnsm apply-zone --changes <digest>"`, granted by another account holding approve, and given to dnsm with `--changes-approval <id>` (`--approval` is the router's own flag, checked against the whole command line).
- Without it nothing is changed (DNSM1006E, exit 3) and DNSM1023I says how to ask; an estate without accounts is open (said, DNSM1024W).
- A zone with `production: false` asks nobody.
- The changes are made one by one; a change that fails stops the apply there (exit 1) — the made ones stay, each in the audit.
- Afterwards the zone is planned again; what still differs is said (DNSM1011W).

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

## Secrets

- A provider's secrets are named by reference in dnsm.yaml — `file:/path` (mode 0600), `env:NAME`, `safe://<backend>/<path>#<field>`, `vault:…`, `credential:<name>` — the fleet's one grammar and resolution (`fndn_prim::secret`; `safe://` through safe's resolver, its policy and its audit line).
- A value written where a reference belongs is refused, the value not repeated.
- The value is read when the provider is made, held for the command, never printed, never in a message, never in the audit.
- `list providers` shows the references, never a value, and reads no secret.

## The library cert stands on

- cert's ACME dns-01 driver carries its own ClouDNS and RFC 2136 clients; dnsm took them over (`dnsm-cloudns`, `dnsm-rfc2136`, the DNS messages in `dnsm_core::wire`) and widened them from one TXT record to every managed type.
- `dnsm_core::challenge` is the hook a dns-01 order needs: `set_txt` (the record added beside what the name holds) and `clear_txt` (exactly that record removed, found by its value).
- Once cert depends on dnsm-core and the provider crates, its own copies go: one client per provider in the fleet ([the follow-up](#the-follow-up)).

## The follow-up

- cert's dns-01 on dnsm's library: cert-drv-acme depends on dnsm-core, dnsm-cloudns and dnsm-rfc2136 (all MPL-2.0, open); its `DnsProvider` becomes `dnsm_core::Provider` through `dnsm_core::challenge`; its connection's `dns01:` block keeps its keys (the provider entries are the same keys); cert's `dns01/cloudns.rs`, `rfc2136.rs`, `wire.rs` are removed; cert's audit stays its own.
- The estate's planned DNS work as desired-state changes of `aomation.net` ([specs/example/zones/](../../specs/example/zones/)): the wiki and `*.apps` CNAMEs, the floating-address switch of the GUI names, the MailerSend records — each a change of the file, a plan, an approval of its digest, an apply, a check.
