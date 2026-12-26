---
kind: reference
topic: providers
---

# DNSM providers

*The DNS providers dnsm speaks, built and designed, and what each needs in dnsm.yaml. They contribute to dnsm's extension point `dnsm.dns-provider@1` (`specs/extension-points.yaml`); each has its manifest part in `specs/providers/`.*

| Kind | State | Reads | Writes | Zones listed |
|---|---|---|---|---|
| `cloudns` | live | `dns/records.json` | `add-record`, `mod-record`, `delete-record` | `dns/list-zones.json` |
| `rfc2136` (`bind`) | built, tested against BIND 9.20 | a TSIG-signed AXFR | TSIG-signed updates | none — the zones dnsm.yaml gives it |
| `powerdns` | live, recorded against PowerDNS Authoritative 5.0.11 in podman (scenario `powerdns-api`) | `GET …/zones/<zone>.` (the record sets) | `PATCH …/zones/<zone>.` (`REPLACE` \| `DELETE` per set) | `GET …/zones` |
| `route53` | design | — | — | — |
| `infoblox` | built, tested against a WAPI stand-in; not yet against an appliance | `GET record:<type>` per zone and view | `POST record:<type>`, `PUT <_ref>`, `DELETE <_ref>` | `GET zone_auth` of the view |

- A provider of a design kind (route53) is accepted in dnsm.yaml; every call to it says it is not built yet and how it will work.

## ClouDNS

```yaml
providers:
  cloudns:
    kind: cloudns
    sub_auth_user_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-sub-auth-user'
    auth_password_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-auth-password'
```

| Key | Default | What |
|---|---|---|
| `auth_id_ref` · `sub_auth_id_ref` · `sub_auth_user_ref` | — (exactly one) | the API user's id, an API sub-user's number, or an API sub-user's name — by reference |
| `auth_password_ref` | — | its password, by reference |
| `api` | `https://api.cloudns.net` | the API (https; http only on the loopback, for the tests' stand-in) |
| `min_interval_ms` | 250 | the least pause between two calls of the process (ClouDNS allows 20 a second per address) |
| `retries` | 3 | how often a call refused for the rate limit is asked again (after 2 s, 4 s, 8 s) |

- A sub-user reaches only the zones delegated to it, from the addresses on its IP whitelist; a refusal says which of these it is (the login, the whitelist, the delegation, the rate limit).
- The time to live is one of 60, 300, 900, 1800, 3600, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000 — another is refused before any call.
- MX carries `priority`, SRV `priority`, `weight`, `port`, CAA `caa_flag`, `caa_type`, `caa_value`; an empty MX or SRV host is the root (`0 .`, the null MX).
- The types written: the nine and ALIAS (the apex flattening ClouDNS offers); its TLSA, SSHFP, NAPTR, DS, SVCB and HTTPS records are left out of every list and never touched, and writing one is refused before any call.
- `is-updated` is the provider's word that the zone is published on all ClouDNS name servers.
- The estate's login is the sub-user of cert's dns-01 (`sub-auth-user`), whitelisted for the nodes' addresses.

## RFC 2136 (BIND, Knot, PowerDNS, Windows DNS)

```yaml
providers:
  lab-bind:
    kind: rfc2136
    server: 10.0.0.53
    key_name: ao-dnsm
    secret_ref: 'safe://bao/kv/ao/dnsm/lab-bind#tsig'
zones:
  lab.example.net: { provider: lab-bind, production: false }
```

| Key | Default | What |
|---|---|---|
| `server` | — | the zone's primary, where updates go (`host` or `host:port`) |
| `key_name` | — | the TSIG key's name as the server knows it |
| `algorithm` | `hmac-sha256` | `hmac-sha256`, `hmac-sha384` or `hmac-sha512` |
| `secret_ref` | — | the key's secret (base64, as `tsig-keygen` writes it), by reference |
| `transfer_server` | `server` | the server the zone is transferred from |
| `unsigned` | false | true: no TSIG (no `key_name`, no `secret_ref`) — updates and transfers admitted by the server by address alone |

- The server must let the key update the zone and transfer it — BIND: `update-policy { grant ao-dnsm zonesub ANY; }; allow-transfer { key ao-dnsm; };`.
- Every message of a transfer is verified (the first over the request's MAC, the later ones over the prior MAC, the last one signed); an update's answer counts only with the key's signature.
- A refusal is said in the server's code: REFUSED, NOTAUTH, BADSIG (the secret differs), BADKEY (the key is unknown), BADTIME.
- A set-ttl is one update that deletes and adds the record: the server applies both or neither.
- BIND refuses an MX or SRV that points at an in-zone name without an address: the plan adds addresses first.
- Every type but ALIAS is written (HTTPS, SVCB, TLSA, SSHFP, NAPTR and DS in their wire forms, tested against BIND 9.20).
- WINDOWS DNS: its secure updates are GSS-TSIG (Kerberos), which dnsm does not speak; a lab zone set to take nonsecure updates and to transfer to the dnsm host is reached with `unsigned: true` — anyone the server admits by address can then change the zone, so never a production zone. The recorded run is the scenario `rfc2136-windows-dns` (it needs a Windows Server lab host).

## PowerDNS Authoritative (HTTP API)

```yaml
providers:
  lab-pdns:
    kind: powerdns
    api: 'https://pdns.example.net'
    server_id: localhost
    api_key_ref: 'safe://bao/kv/ao/dnsm/lab-pdns#api-key'
zones:
  lab.example.net: { provider: lab-pdns, production: false }
```

| Key | Default | What |
|---|---|---|
| `api` | — | the API's address without `/api/v1` (https; http only on the loopback — PowerDNS's own webserver speaks http: reach it through a TLS proxy or on the host itself) |
| `server_id` | `localhost` | the server's id in the API |
| `api_key_ref` | — | the server's `api-key`, by reference; sent as the `X-API-Key` header, never in a URL or a message |

- The server needs `api=yes`, `webserver=yes`, `api-key`, and this host in `webserver-allow-from`.
- Zones: `GET /api/v1/servers/<server_id>/zones`; Native and Primary zones are `primary`, Secondary zones `secondary`.
- Records: `GET …/zones/<zone>.`; every record set of a managed type, its `content` read as a zone-file value (hosts with their final dot, TXT quoted strings joined); SOA, DNSKEY and other types are left out; a disabled record is not read.
- Writes: `PATCH …/zones/<zone>.` with one record set — `changetype: REPLACE` with the whole set after the change (an add, a removal of one of several values, a time to live), `DELETE` when its last value goes.
- A set holds one time to live: a record added with another ttl gives it the whole set.
- A disabled record of a set is sent back as it is: dnsm never enables or drops it.
- TXT longer than 255 bytes is sent as quoted strings of 255.
- A refusal is said in PowerDNS's words with its meaning: 401 (the API key is not the server's), 403 (this host is not in `webserver-allow-from`), 404 (the zone is not on the server, or `server_id` is wrong), 422 (a set the server does not take, such as a CNAME beside other data).
- Published: PowerDNS serves a change from its backend at once; whether its secondaries have it the API does not say (`zone_updated` answers nothing) — `aoex dnsm check zone` asks the name servers.
- Tested: pdns-auth 5.0 (sqlite3 backend) in podman, scenario `powerdns-api` (zones, import, apply of every managed type, check zone at the server, set ttl, delete, a wrong key refused).
- Also reachable with `kind: rfc2136` (`dnsupdate=yes`, `allow-dnsupdate-from`, the key's `TSIG-ALLOW-DNSUPDATE` metadata, `allow-axfr-ips` or `TSIG-ALLOW-AXFR`).

## Route 53 (design)

- `ListHostedZones`, `ListResourceRecordSets`, `ChangeResourceRecordSets` (UPSERT of a set; DELETE of a set's last value), `GetChange` INSYNC as the zone's published answer.
- Requests signed SigV4 by `fndn_prim::sigv4`.
- Keys: `access_key_id_ref`, `secret_access_key_ref`, `region`; the hosted zone id per zone in `zones:`.

## Infoblox NIOS (WAPI)

```yaml
providers:
  grid:
    kind: infoblox
    api: 'https://gm.example.net'
    wapi_version: v2.12
    view: default
    username_ref: 'safe://bao/kv/ao/dnsm/grid#user'
    password_ref: 'safe://bao/kv/ao/dnsm/grid#password'
    ca_file: /appl/ao/config/dnsm/grid-ca.pem
zones:
  corp.example.net: { provider: grid }
```

| Key | Default | What |
|---|---|---|
| `api` | — | the grid master's address without `/wapi` (https; http only on the loopback) |
| `wapi_version` | `v2.12` | the WAPI version in every path |
| `view` | `default` | the DNS view the zones lie in |
| `username_ref` | — | the WAPI user's name, by reference |
| `password_ref` | — | its password, by reference; both sent as HTTP basic authentication, never in a URL or a message |
| `ca_file` | — | the appliance's CA (PEM, absolute path), beside the system's roots |

- Zones: `GET zone_auth?view=<view>`; forward zones only (a reverse zone named by its network is left out).
- Records: `GET record:a`, `record:aaaa`, `record:cname`, `record:txt`, `record:mx`, `record:caa`, `record:srv`, `record:ns`, `record:ptr` with `zone=` and `view=`, paged (`_paging=1`, `_max_results=1000`, `_page_id`); a record's `_ref` is its id.
- A record that inherits its time to live (`use_ttl: false`) reads with the zone's `soa_default_ttl`.
- A WAPI version without `record:caa` reads no CAA records.
- Writes: `POST record:<type>` with `name`, `view`, the type's fields, `ttl` and `use_ttl: true`; `PUT <_ref>` with `ttl` and `use_ttl: true`; `DELETE <_ref>`.
- The WAPI user's admin group needs API access and read/write permission on the zones.
- A refusal is said in the WAPI's words (`text`, `code`) with its meaning: 401 (the login), 403 or `Client.Ibap.Auth` (the admin group's permissions), `Client.Ibap.Data.Conflict` (the record is there already, or its name takes none beside it), `Unknown object type` (the WAPI version).
- Tested: a WAPI stand-in (`specs/test/cli/fixtures/standins/infoblox-wapi.py`), scenario `infoblox-wapi`; not yet run against an appliance (live-unverified).
