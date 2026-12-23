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
| `powerdns` | design | — | — | — |
| `route53` | design | — | — | — |
| `infoblox` | design | — | — | — |

- A provider of a design kind is accepted in dnsm.yaml; every call to it says it is not built yet and how it will work.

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

## PowerDNS (design)

- Today: a PowerDNS Authoritative server is reached with `kind: rfc2136` (`dnsupdate=yes`, `allow-dnsupdate-from`, the key's `TSIG-ALLOW-DNSUPDATE` metadata, `allow-axfr-ips` or `TSIG-ALLOW-AXFR`).
- The API provider: `GET /api/v1/servers/<server_id>/zones` (zones), `GET …/zones/<zone>.` (the record sets), `PATCH …/zones/<zone>.` with `changetype: REPLACE` (a set sent whole: an add, a removal of one value, a time to live) or `DELETE` (the last value).
- Keys: `api`, `server_id` (default `localhost`), `api_key_ref`.
- Testable in podman: `powerdns/pdns-auth` with the sqlite backend and the API on the loopback.

## Route 53 (design)

- `ListHostedZones`, `ListResourceRecordSets`, `ChangeResourceRecordSets` (UPSERT of a set; DELETE of a set's last value), `GetChange` INSYNC as the zone's published answer.
- Requests signed SigV4 by `fndn_prim::sigv4`.
- Keys: `access_key_id_ref`, `secret_access_key_ref`, `region`; the hosted zone id per zone in `zones:`.

## Infoblox NIOS (design)

- WAPI: `GET zone_auth` (zones of a view), `GET record:<type>` with `zone` and `view` (records), `POST record:<type>` (add), `PUT <_ref>` with `ttl` and `use_ttl` (set-ttl), `DELETE <_ref>` (remove).
- Keys: `api`, `wapi_version`, `view`, `username_ref`, `password_ref`, `ca_file`.
