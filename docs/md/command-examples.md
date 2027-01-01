---
kind: reference
title: DNSM — examples of every command
---

# DNSM: examples of every command

20 commands, 57 examples. Find the task in the list, copy the call, change the names.

Names, paths and addresses are examples (`example.com`, `192.0.2.x`, `/srv/demo`). A secret is always a reference (`safe://…`, `file:…`, `env:…`), never a value.

What stands behind an example:

- **tested in** a scenario: the test suite runs a call with these parameters; names and paths are replaced here. *Needs the real system* means the scenario runs only where that system is present.
- **checked against the command's parameters**: every name and value is accepted, but nobody ran this call in a test.

Every parameter of a command: `aoex dnsm <command> --help`. The tests: [`tests.md`](tests.md).

## Find a task

**Look** (see, changing nothing)

| You want to | Command |
|---|---|
| Every change dnsm made at a provider, newest first | [`list audit`](#dnsm-list-audit) |
| The provider kinds dnsm knows | [`list providers`](#dnsm-list-providers) |
| A zone's records at its provider | [`list records`](#dnsm-list-records) |
| One name's records at the provider | [`show record`](#dnsm-show-record) |
| Whether the provider signs the zone | [`show signing`](#dnsm-show-signing) |
| The record sets of a routing policy at a zone's provider | [`list steering`](#dnsm-list-steering) |
| The zones the providers hold and the zones the configuration names | [`list zones`](#dnsm-list-zones) |
| The zone's desired-state file against what its provider holds | [`plan zone`](#dnsm-plan-zone) |

**Check** (judge whether it is right)

| You want to | Command |
|---|---|
| The zone's DNSSEC | [`check dnssec`](#dnsm-check-dnssec) |
| Every zone with a desired-state file planned against its provider | [`check drift`](#dnsm-check-drift) |
| What each authoritative server of the zone answers for one name and type, against what should be there | [`check record`](#dnsm-check-record) |
| Every record set of the zone's desired-state file asked of every authoritative server | [`check zone`](#dnsm-check-zone) |

**Run** (start or steer work)

| You want to | Command |
|---|---|
| Make the provider hold what the zone's desired-state file says | [`apply zone`](#dnsm-apply-zone) |

**Make & delete** (AO makes something new, or deletes it)

| You want to | Command |
|---|---|
| One record added beside what its name holds | [`create record`](#dnsm-create-record) |
| A record removed | [`delete record`](#dnsm-delete-record) |

**Change** (change something that exists)

| You want to | Command |
|---|---|
| The signing of a zone | [`set signing`](#dnsm-set-signing) |
| A record set's time to live | [`set ttl`](#dnsm-set-ttl) |
| The weight of one weighted record set | [`set weight`](#dnsm-set-weight) |

**Move data** (content in or out)

| You want to | Command |
|---|---|
| A zone's records written out | [`export zone`](#dnsm-export-zone) |
| The zone's desired-state file | [`import zone`](#dnsm-import-zone) |

## Look

### dnsm list audit

**Every change dnsm made at a provider, newest first**

```sh
aoex dnsm list audit
```

Result: Exit 0; 3 the chain is broken (the line is named). Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex dnsm list audit --output json
```

Shows: `--output json`. Result: JSON with `chain` = `whole`. Tested in [`routing-policies`](../../specs/test/cli/wf/routing-policies.yaml).

**Only the changes of this zone**

```sh
aoex dnsm list audit --zone lab.example.net --output json
```

Shows: `--zone`. Result: JSON; its fields include `chain`. Tested in [`multi-provider-views-drift`](../../specs/test/cli/wf/multi-provider-views-drift.yaml).

### dnsm list providers

**The provider kinds dnsm knows**

```sh
aoex dnsm list providers
```

Result: Exit 0; 3 the configuration does not hold. Tested in [`cloud-providers`](../../specs/test/cli/wf/cloud-providers.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm list providers --output json
```

Shows: `--output json`. Tested in [`cloud-providers`](../../specs/test/cli/wf/cloud-providers.yaml).

### dnsm list records

**A zone's records at its provider**

```sh
aoex dnsm list records --zone example.net
```

Result: Exit 0; 3 the zone, the configuration or the provider does not hold. Tested in [`read-zones-records`](../../specs/test/cli/wf/read-zones-records.yaml).

**With the provider; empty = the zone's (its file, dnsm.yaml); the one with this name**

```sh
aoex dnsm list records --zone lab.example.net --provider c --name app
```

Shows: `--provider`, `--name`. Tested in [`multi-provider-views-drift`](../../specs/test/cli/wf/multi-provider-views-drift.yaml).

**Only records of this type**

```sh
aoex dnsm list records --zone example.net --type cname
```

Shows: `--type`. Tested in [`read-zones-records`](../../specs/test/cli/wf/read-zones-records.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm list records --zone example.net --name www.example.net. --output json
```

Shows: `--output json`. Tested in [`read-zones-records`](../../specs/test/cli/wf/read-zones-records.yaml).

### dnsm show record

**One name's records at the provider**

```sh
aoex dnsm show record --zone example.net --name demo
```

Result: Exit 0; 3 the zone or the provider does not hold, or the name holds no record (DNSM1020E). Checked against the command's parameters.

**Only this type**

```sh
aoex dnsm show record --zone example.net --name @ --type NS
```

Shows: `--type`. Tested in [`read-zones-records`](../../specs/test/cli/wf/read-zones-records.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm show record --zone example.net --name demo --output json
```

Shows: `--output json`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex dnsm show record --zone example.net --name www.example.org.
```

Shows: a call that fails. Result: The text `does not lie in the zone example.net`. Tested in [`read-zones-records`](../../specs/test/cli/wf/read-zones-records.yaml).

### dnsm show signing

**Whether the provider signs the zone**

```sh
aoex dnsm show signing --zone dnsm.example.com
```

Result: The text `not signed`. Tested in [`powerdns-api`](../../specs/test/cli/wf/powerdns-api.yaml) (needs the real system).

**The answer as JSON, for a script**

```sh
aoex dnsm show signing --zone dnsm.example.com --output json
```

Shows: `--output json`. Tested in [`powerdns-api`](../../specs/test/cli/wf/powerdns-api.yaml) (needs the real system).

### dnsm list steering

**The record sets of a routing policy at a zone's provider**

```sh
aoex dnsm list steering --zone geo.example.net
```

Result: Exit 0; 3 the provider is not read for policies. Tested in [`routing-policies`](../../specs/test/cli/wf/routing-policies.yaml).

**The answer as JSON, for a script; the one with this name**

```sh
aoex dnsm list steering --zone geo.example.net --name api --output json
```

Shows: `--name`, `--output json`. Tested in [`routing-policies`](../../specs/test/cli/wf/routing-policies.yaml).

### dnsm list zones

**The zones the providers hold and the zones the configuration names**

```sh
aoex dnsm list zones
```

Result: Exit 0; 3 the configuration does not hold. Tested in [`infoblox-wapi`](../../specs/test/cli/wf/infoblox-wapi.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm list zones --output json
```

Shows: `--output json`. Checked against the command's parameters.

### dnsm plan zone

**The zone's desired-state file against what its provider holds**

```sh
aoex dnsm plan zone --zone example.net
```

Shows: `--zone`. Result: The text `plan example.net: 0 change(s), 7 unchanged, 0 left`. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm plan zone --zone example.net --output json
```

Shows: `--output json`. Tested in [`cloud-providers`](../../specs/test/cli/wf/cloud-providers.yaml).

**A call that ends with an error**

```sh
aoex dnsm plan zone --file /srv/demo/bad.yaml
```

Shows: a call that fails. Result: The text `priority 0 is the alias form: it takes no parameters`. Tested in [`zone-rights-types`](../../specs/test/cli/wf/zone-rights-types.yaml).

## Check

### dnsm check dnssec

**The zone's DNSSEC**

```sh
aoex dnsm check dnssec --zone dnsm.example.com
```

Result: Exit 0 secure or unsigned; 1 unanchored, broken or inconsistent; 3 refused. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex dnsm check dnssec --zone dnsm.example.com --output json
```

Shows: `--output json`. Checked against the command's parameters.

### dnsm check drift

**Every zone with a desired-state file planned against its provider**

```sh
aoex dnsm check drift
```

Result: Exit 0 no drift; 1 a zone drifted or could not be read; 3 refused. Tested in [`multi-provider-views-drift`](../../specs/test/cli/wf/multi-provider-views-drift.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm check drift --output json
```

Shows: `--output json`. Checked against the command's parameters.

### dnsm check record

**What each authoritative server of the zone answers for one name and type, against what should be there**

```sh
aoex dnsm check record --zone dnsm.example.com --name demo --type cname
```

Result: Exit 0 every server answers it; 1 not after the wait; 3 refused. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex dnsm check record --zone dnsm.example.com --name demo --type cname --output json
```

Shows: `--output json`. Checked against the command's parameters.

**With the one value expected**

```sh
aoex dnsm check record --zone dnsm.example.com --name demo --type cname --value www.dnsm.example.com
```

Shows: `--value`. Checked against the command's parameters.

### dnsm check zone

**Every record set of the zone's desired-state file asked of every authoritative server**

```sh
aoex dnsm check zone
```

Result: Exit 0 all answer it; 1 not after the wait; 3 the zone has no file (DNSM1025E) or refused. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex dnsm check zone --output json
```

Shows: `--output json`. Checked against the command's parameters.

**With the zone; empty = the zone the file names**

```sh
aoex dnsm check zone --zone dnsm.example.com
```

Shows: `--zone`. Checked against the command's parameters.

## Run

### dnsm apply zone

**Make the provider hold what the zone's desired-state file says**

```sh
aoex dnsm apply zone --zone example.net
```

Shows: `--zone`. Result: The dry run (the default) prints the plan and its digest. Tested in [`plan-apply-four-eyes`](../../specs/test/cli/wf/plan-apply-four-eyes.yaml).

**Take the definition from a file**

```sh
aoex dnsm apply zone --file /srv/demo/input.yaml --dry-run false
```

Shows: `--file`, `--dry-run false`. Tested in [`plan-apply-four-eyes`](../../specs/test/cli/wf/plan-apply-four-eyes.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm apply zone --output json
```

Shows: `--output json`. Checked against the command's parameters.

## Make & delete

### dnsm create record

**One record added beside what its name holds**

```sh
aoex dnsm create record --zone dnsm.example.com --name demo --type cname --value 'hello from dnsm'
```

Result: Exit 0; 1 the provider refused the change; 3 refused. Checked against the command's parameters.

**With the time to live, seconds**

```sh
aoex dnsm create record --zone dnsm.example.com --name r1 --type A --value 192.0.2.71 --ttl 300
```

Shows: `--ttl`. Result: The text `the right: change on ao:dnsm:zone:lab.example.net`. Tested in [`zone-rights-types`](../../specs/test/cli/wf/zone-rights-types.yaml).

**Make the change**

```sh
aoex dnsm create record \
  --zone ddi.example.com \
  --name app \
  --type A \
  --value 192.0.2.80 \
  --ttl 300 \
  --dry-run false
```

Shows: `--dry-run false`. Tested in [`infoblox-wapi`](../../specs/test/cli/wf/infoblox-wapi.yaml).

**A call that ends with an error**

```sh
aoex dnsm create record --zone lab.example.net --name x --type A --value 192.0.2.1 --dry-run false
```

Shows: a call that fails. Result: The text `is held by 3 providers (a, b, c)`. Tested in [`multi-provider-views-drift`](../../specs/test/cli/wf/multi-provider-views-drift.yaml).

### dnsm delete record

**A record removed**

```sh
aoex dnsm delete record --zone dnsm.example.com --name demo --type cname
```

Result: Exit 0; 1 the provider refused; 3 refused. Checked against the command's parameters.

**Make the change**

```sh
aoex dnsm delete record --zone dnsm.example.com --name r1 --type A --dry-run false
```

Shows: `--dry-run false`. Tested in [`zone-rights-types`](../../specs/test/cli/wf/zone-rights-types.yaml).

**Only this value**

```sh
aoex dnsm delete record \
  --zone dnsm.example.com \
  --name www \
  --type A \
  --value 192.0.2.7 \
  --dry-run false
```

Shows: `--value`. Tested in [`record-changes-check`](../../specs/test/cli/wf/record-changes-check.yaml).

## Change

### dnsm set signing

**The signing of a zone**

```sh
aoex dnsm set signing --zone dnsm.example.com --enabled true
```

Result: Exit 0; 1 the provider refused; 3 refused. Tested in [`powerdns-api`](../../specs/test/cli/wf/powerdns-api.yaml) (needs the real system).

**Make the change**

```sh
aoex dnsm set signing --zone dnsm.example.com --enabled true --dry-run false
```

Shows: `--dry-run false`. Tested in [`powerdns-api`](../../specs/test/cli/wf/powerdns-api.yaml) (needs the real system).

**The answer as JSON, for a script**

```sh
aoex dnsm set signing --zone dnsm.example.com --enabled true --output json
```

Shows: `--output json`. Checked against the command's parameters.

### dnsm set ttl

**A record set's time to live**

```sh
aoex dnsm set ttl --zone dnsm.example.com --name demo --type cname --ttl 600
```

Result: Exit 0; 1 the provider refused; 3 refused (no such set: DNSM1020E). Checked against the command's parameters.

**Make the change**

```sh
aoex dnsm set ttl --zone dnsm.example.com --name www --type A --ttl 60 --dry-run false
```

Shows: `--dry-run false`. Result: The text `applied: set-ttl www A 192.0.2.7 300 → 60`. Tested in [`record-changes-check`](../../specs/test/cli/wf/record-changes-check.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm set ttl --zone dnsm.example.com --name demo --type cname --ttl 600 --output json
```

Shows: `--output json`. Checked against the command's parameters.

### dnsm set weight

**The weight of one weighted record set**

```sh
aoex dnsm set weight --zone geo.example.net --name www --type A --set-id ber --weight 0
```

Result: Exit 0; 1 the provider refused; 3 refused. Tested in [`routing-policies`](../../specs/test/cli/wf/routing-policies.yaml).

**The answer as JSON, for a script**

```sh
aoex dnsm set weight \
  --zone geo.example.net \
  --name www \
  --type A \
  --set-id ber \
  --weight 0 \
  --dry-run false \
  --output json
```

Shows: `--dry-run false`, `--output json`. Result: JSON with `changes` = `0`. Tested in [`routing-policies`](../../specs/test/cli/wf/routing-policies.yaml).

**With the id of the approval another account granted for exactly this change**

```sh
aoex dnsm set weight \
  --zone geo.example.net \
  --name demo \
  --type cname \
  --set-id ber \
  --weight 0 \
  --changes-approval ap-1
```

Shows: `--changes-approval`. Checked against the command's parameters.

## Move data

### dnsm export zone

**A zone's records written out**

```sh
aoex dnsm export zone --zone example.net
```

Result: Exit 0; 3 refused. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

**Set the from**

```sh
aoex dnsm export zone --zone lab.example.net --from desired
```

Shows: `--from desired`. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

**Take the definition from a file**

```sh
aoex dnsm export zone --zone example.net --file /srv/demo/ex.zone
```

Shows: `--file`. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

### dnsm import zone

**The zone's desired-state file**

```sh
aoex dnsm import zone --zone ddi.example.com --from provider
```

Shows: `--zone`. Result: The text `imported ddi.test: 2 record(s) from the provider grid`. Tested in [`infoblox-wapi`](../../specs/test/cli/wf/infoblox-wapi.yaml).

**See what would happen, and change nothing**

```sh
aoex dnsm import zone \
  --zone example.net \
  --from kubernetes \
  --cluster okd1 \
  --file /srv/demo/input.yaml \
  --dry-run true
```

Shows: `--from kubernetes`, `--cluster`, `--file`, `--dry-run true`. Result: The text `console`. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

**Set the from**

```sh
aoex dnsm import zone --zone lab.example.net --from file --file /srv/demo/lab.example.net.zone
```

Shows: `--from file`. Result: The text `imported lab.example.net: 7 record(s) from the zone file `. Tested in [`import-export`](../../specs/test/cli/wf/import-export.yaml).

## Without an example

- `delete policy`, `get policy`, `set policy`: the same in every family
