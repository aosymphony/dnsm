---
kind: reference
topic: providers
---

# DNSM providers

*The DNS providers dnsm speaks, what each is proven against, and what each needs in dnsm.yaml. They contribute to dnsm's extension point `dnsm.dns-provider@1` (`specs/extension-points.yaml`); each has its manifest part in `specs/providers/`.*

| Kind | State | Reads | Writes | Zones listed |
|---|---|---|---|---|
| `cloudns` | reads live from the real service; writes tested against a stand-in only | `dns/records.json` | `add-record`, `mod-record`, `delete-record` | `dns/list-zones.json` |
| `rfc2136` (`bind`) | live against BIND 9.20 in a container; no other server proven | a TSIG-signed AXFR | TSIG-signed updates | none — the zones dnsm.yaml gives it |
| `powerdns` | live, recorded against PowerDNS Authoritative 5.0.11 in podman (scenario `powerdns-api`) | `GET …/zones/<zone>.` (the record sets) | `PATCH …/zones/<zone>.` (`REPLACE` \| `DELETE` per set) | `GET …/zones` |
| `route53` | built, tested against a stand-in | `ListResourceRecordSets` | `ChangeResourceRecordSets` (UPSERT, DELETE of a set) | `ListHostedZones` |
| `azure` | built, tested against a stand-in | `recordsets` | PUT, DELETE of a record set | `dnsZones` of the resource group |
| `google` | built, tested against a stand-in | `rrsets` | `changes` (deletions, additions of a set) | `managedZones` of the project |
| `cloudflare` | built, tested against a stand-in | `dns_records` | POST, PATCH (ttl), DELETE of a record | `zones` |
| `infoblox` | built, tested against a WAPI stand-in; not yet against an appliance | `GET record:<type>` per zone and view | `POST record:<type>`, `PUT <_ref>`, `DELETE <_ref>` | `GET zone_auth` of the view |

- A provider of a kind that is only a design (none today) is accepted in dnsm.yaml; every call to it says it is not built yet and how it will work.
- The four cloud kinds (`route53`, `azure`, `google`, `cloudflare`) are built and tested against local stand-ins of their APIs only (unit tests against fake APIs on the loopback; the CLI scenario `cloud-providers` against `specs/test/cli/fixtures/standins/cloud-apis.py`). They are LIVE-UNVERIFIED: a run against the real service needs a cloud account of the estate.
- The four cloud kinds read and write the nine common types (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR); HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS and ALIAS are left unmanaged there and a change of one is refused before any call.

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
- WINDOWS DNS: its secure updates are GSS-TSIG (Kerberos), which dnsm does not speak; a lab zone set to take nonsecure updates and to transfer to the dnsm host is reached with `unsigned: true` — anyone the server admits by address can then change the zone, so never a production zone. Prepared, not run yet: the scenario `rfc2136-windows-dns` (it needs a Windows Server lab host).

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

## The cloud kinds — common to all four

- Every endpoint is a key (`api`, and `login` or `token_uri` where a token is bought): https, plain http only on the loopback (127.0.0.1, [::1], localhost) for a stand-in; a URL with a login, a query or a fragment in it is refused unrepeated.
- Every secret is named by a reference (`env:`, `file:` 0600, `safe://`, `vault:`, `credential:`), read when the provider is made, and struck from every message dnsm says (`<secret>`) — also when a service repeats it in its answer.
- A refusal is said in the service's own words, then what it means for the estate: the login refused (which keys to check), no rights to the zone (which role or permission it needs), the zone or set not there, the rate limit, the service failing.
- The rate limit (HTTP 429, and the service's own throttling codes) is waited out — the service's Retry-After or 2 s, 4 s, 8 s, at most 30 s — and asked again `retries` times (default 3); the message then says how often it was asked.
- Records of a type dnsm does not manage (SOA, HTTPS, SVCB, …), alias records and record sets of a routing policy are left out of `list records` and never touched.
- Route 53, Azure DNS and Google Cloud DNS hold RECORD SETS (one name, one type, one time to live): an add reads the set and writes it with the value added (the set takes the record's time to live); a removal writes it without the value, or deletes the set when it was the last; a time to live is the set's. Cloudflare holds single records.
- A zone is found by its name, unless the entry pins one zone (`hosted_zone_id`, `managed_zone`, `zone_id`): then that one, and its name is checked against the zone asked for (an entry pinned to one zone never writes another). Two zones of one name (a public and a private one) are refused until one is pinned.

## Route 53

```yaml
providers:
  route53:
    kind: route53
    access_key_id_ref: 'safe://bao/kv/ao/dnsm/route53#access-key-id'
    secret_access_key_ref: 'safe://bao/kv/ao/dnsm/route53#secret-access-key'
zones:
  example.net: { provider: route53 }
```

| Key | Default | What |
|---|---|---|
| `access_key_id_ref` | — | the access key's id, by reference |
| `secret_access_key_ref` | — | the access key's secret, by reference |
| `session_token_ref` | none | a session token (temporary credentials), by reference |
| `hosted_zone_id` | none (found by name) | the one hosted zone of this entry (`Z…`) |
| `region` | `us-east-1` | the signing region (Route 53 is global) |
| `api` | `https://route53.amazonaws.com` | the API |
| `retries` | 3 | how often a throttled call is asked again |

- `GET /2013-04-01/hostedzone` (zones), `GET …/hostedzone/<id>/rrset` (sets, page by page; one set by `name` and `type`), `POST …/hostedzone/<id>/rrset/` (one change: UPSERT of the whole set, or DELETE of the set as it is), `GET …/change/<id>` (INSYNC).
- Every request is signed AWS Signature Version 4 by `fndn_prim::sigv4` (service `route53`; `host`, `content-type`, `x-amz-date` and the session token signed).
- The provider's zone-updated answer (the seam `dnsm.dns-provider@1`): GetChange of the last change this process made — INSYNC means on all of Route 53's name servers; `check record` asks the name servers themselves.
- The IAM policy needs `route53:ListHostedZones`, `ListResourceRecordSets`, `ChangeResourceRecordSets`, `GetChange` (and `GetHostedZone` with `hosted_zone_id`).
- Refusals: `InvalidClientTokenId`, `SignatureDoesNotMatch` (the key, or this host's clock — a signature holds 5 minutes), `AccessDenied`, `NoSuchHostedZone`, `InvalidChangeBatch` (nothing of the batch made), `Throttling` and `PriorRequestNotComplete` (5 requests a second per account, waited out).

## Azure DNS

```yaml
providers:
  azure:
    kind: azure
    tenant_id: 72f988bf-86f1-41af-91ab-2d7cd011db47
    subscription_id: 00000000-1111-2222-3333-444444444444
    resource_group: rg-dns
    client_id_ref: 'safe://bao/kv/ao/dnsm/azure#client-id'
    client_secret_ref: 'safe://bao/kv/ao/dnsm/azure#client-secret'
```

| Key | Default | What |
|---|---|---|
| `tenant_id` | — | the Entra ID tenant (its id or its domain) |
| `subscription_id` | — | the subscription of the zones |
| `resource_group` | — | the resource group of the zones |
| `client_id_ref` | — | the app registration's client id, by reference |
| `client_secret_ref` | — | its client secret, by reference |
| `login` | `https://login.microsoftonline.com` | Entra ID (the token: `<login>/<tenant>/oauth2/v2.0/token`) |
| `api` | `https://management.azure.com` | Azure Resource Manager |
| `retries` | 3 | how often a rate-limited call is asked again |

- A bearer token for `https://management.azure.com/.default` by client credentials, asked once per command.
- api-version `2018-05-01`: `GET …/dnsZones` (zones), `GET …/dnsZones/<zone>/recordsets` (sets, `nextLink` followed only on the API's own origin — the token is never sent elsewhere), `GET | PUT | DELETE …/dnsZones/<zone>/<TYPE>/<name>` (one set read, written whole, deleted).
- The types as Azure writes them: `ARecords`, `AAAARecords`, `CNAMERecord`, `TXTRecords` (strings of 255), `MXRecords`, `caaRecords`, `SRVRecords`, `NSRecords`, `PTRRecords`; an alias set (`targetResource`) is left alone.
- The app needs the role DNS Zone Contributor on the zone or its resource group.
- Azure DNS publishes a change on its name servers within seconds and says nothing about it: the provider's zone-updated answer is "cannot say"; `check record` asks the name servers themselves.
- Refusals: `invalid_client` (AADSTS7000215: the client secret — they expire), `InvalidAuthenticationToken`, `AuthorizationFailed`, `ResourceGroupNotFound`, `ParentResourceNotFound`, `TooManyRequests`.

## Google Cloud DNS

```yaml
providers:
  google:
    kind: google
    project: ao-lab
    credentials_ref: 'safe://bao/kv/ao/dnsm/google#service-account-json'
```

| Key | Default | What |
|---|---|---|
| `project` | — | the project of the managed zones |
| `credentials_ref` · `access_token_ref` | — (exactly one) | a service account's JSON key, or a bearer token minted elsewhere — by reference |
| `managed_zone` | none (found by DNS name) | the one managed zone of this entry (its name, `example-net`) |
| `token_uri` | the key's `token_uri` | where the JWT is exchanged for a token |
| `api` | `https://dns.googleapis.com/dns/v1` | the API |
| `retries` | 3 | how often a rate-limited call is asked again |

- With a key: a JWT (`iss` the account, `aud` the token URI, `scope` `ndev.clouddns.readwrite`, one hour) signed RS256 by aws-lc-rs, exchanged once per command; a key whose `token_uri` is plain http off the loopback is refused.
- `GET …/managedZones` (zones; by `dnsName`), `GET …/managedZones/<zone>/rrsets` (sets; one by `name` and `type`), `POST …/managedZones/<zone>/changes` (the set as it is among `deletions`, as it shall be among `additions`), `GET …/changes/<id>` (`done`).
- The provider's zone-updated answer: the last change this process made — `done` means on all of Cloud DNS's name servers.
- A set of a routing policy (no `rrdatas`) is left alone.
- The service account needs DNS Administrator (`roles/dns.admin`) on the project; the Cloud DNS API must be enabled there.
- Refusals: `invalid_grant` (the key deleted or disabled, or this host's clock), `authError` (a token expired), `forbidden`, `notFound`, `conditionNotMet` and `alreadyExists` (the set changed meanwhile: plan again), `rateLimitExceeded`.

## Cloudflare

```yaml
providers:
  cloudflare:
    kind: cloudflare
    api_token_ref: 'safe://bao/kv/ao/dnsm/cloudflare#api-token'
```

| Key | Default | What |
|---|---|---|
| `api_token_ref` | — | the API token (Zone:Read and DNS:Edit on the zones), by reference |
| `zone_id` | none (found by name) | the one zone of this entry (32 hexadecimal characters) |
| `api` | `https://api.cloudflare.com/client/v4` | the API |
| `retries` | 3 | how often a rate-limited call is asked again |

- `GET /zones` (zones; by `name`), `GET /zones/<id>/dns_records` (records, page by page), `POST` (add), `PATCH` with `ttl` (set ttl), `DELETE` (remove) — one record at a time, by its id (found by its value when the plan has none).
- MX carries `priority`; SRV and CAA their `data` (`priority`, `weight`, `port`, `target`; `flags`, `tag`, `value`); TXT goes as quoted strings of 255.
- THE PROXY IS NEVER TOUCHED: a record is created with `proxied: false` (A, AAAA, CNAME); a proxied record's time to live is Cloudflare's own (automatic) — a set ttl on it is refused, the proxy left as it is.
- A time to live is 1 (Cloudflare's "automatic") or 60 to 86400 seconds (30 for an Enterprise zone); another is refused before any call.
- Refusals: `9109` (the token invalid), `10000` (no rights to the zone), `81057`/`81058` (an identical record is there), `971` and HTTP 429 (1 200 requests in 5 minutes per user).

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
