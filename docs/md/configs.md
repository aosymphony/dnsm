---
kind: reference
topic: configs
---

# DNSM configuration

*Where dnsm finds its providers, its zones and their desired state, and its settings.*

## The files

| File | What | Who writes it |
|---|---|---|
| `$AO_HOME/config/dnsm/dnsm.yaml` | the providers (kind, keys, secrets by reference) and the zones (provider, production) | the administrator |
| `$AO_HOME/config/dnsm/zones/<zone>.yaml` | a zone's desired state | the administrator; `aoex dnsm import zone` writes the first one |
| `$AO_HOME/config/dnsm/dnsm.env` | the settings (below) | `aoex cfgs set key` |
| `$AO_DATA/dnsm/audit.jsonl` | the audit of every change (0600, hash-chained) | dnsm |
| `$AO_DATA/dnsm/drift.json` | the zones `check drift` told the notifier about (to send their resolve once) | dnsm |

## dnsm.yaml

```yaml
providers:
  cloudns:
    kind: cloudns
    sub_auth_user_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-sub-auth-user'
    auth_password_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-auth-password'
zones:
  aomation.net: { provider: cloudns, production: true }
  example.org: { provider: cloudns, mirrors: [r53], view: external, views: { internal: lab-bind } }
```

- A provider's name: letters, digits, `-`, `_`, `.` (at most 63); its kind one of the catalogue's; its other keys its kind's ([providers.md](providers.md)), unknown keys refused.
- A zone's name: lower case, without the final dot; its provider one of `providers:`.
- No file: no provider yet (`list providers` says so).
- A zone's `mirrors:` hold the same records as its primary; its `views:` map a view's name to the provider serving it; the primary and its mirrors serve `view:` (default `default`). A provider is named once per zone; mirrors and views need the primary (`provider:`).
- A zone's provider and production flag may stand in dnsm.yaml or in its desired-state file; where both say one they must agree. Neither names a provider: the only provider when there is one, else refused. Neither says production: production.

## The desired-state file

```yaml
zone: aomation.net
ttl: 3600
prune: false
keep: ["_acme-challenge*"]
records:
  - { name: wiki, type: CNAME, value: ao02.aomation.net, ttl: 300 }
  - { name: '@', type: MX, value: '0 .' }
  - { name: www, type: A, values: [185.35.147.18, 185.35.147.19] }
```

| Key | Default | What |
|---|---|---|
| `zone` | — | the zone |
| `provider` | dnsm.yaml's | the provider |
| `production` | dnsm.yaml's, else true | four eyes for every change |
| `ttl` | 3600 | the time to live of a record that names none |
| `prune` | false | true: sets the file does not name are removed (not `keep`, not the zone's NS) |
| `keep` | `[_acme-challenge*]` | names prune never removes (`*` any run of characters) |
| `records` | — | `name`, `type`, `value` or `values`, `ttl`, `note`, `view` (the one view holding it; none = every view) |

## The settings

| Setting | Variable | Default | What |
|---|---|---|---|
| `dnsm.config.file` | `AO_DNSM_CONFIG_FILE` | (empty) = `$AO_HOME/config/dnsm/dnsm.yaml` | the file of providers and zones; `zones/` beside it |
| `dnsm.provider.timeout` | `AO_DNSM_PROVIDER_TIMEOUT` | 30 | seconds a provider's call may take (1–600); a name server's answer waits at most 10 |
| `dnsm.four-eyes.aoex` | `AO_DNSM_FOUR_EYES_AOEX` | `aoex` | the program four eyes are asked through (`usrm authorize`) |
| `dnsm.zones.rights` | `AO_DNSM_ZONES_RIGHTS` | `on` | on: every change asks `usrm check access … --permission change --on ao:dnsm:zone:<zone>`; off: the command's right alone |

- In `$AO_HOME/config/dnsm/dnsm.env`; the process environment wins; a change applies at the next command.
