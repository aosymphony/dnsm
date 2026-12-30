//! The commands' work: the estate's paths and settings, the configuration,
//! the providers made from it, the plans, the four eyes, the audit, the
//! checks, the imports and exports — and what each says.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use dnsm_core::config::{zone_ctx, Config, Paths, Target, ZoneCtx};
use dnsm_core::desired::{check_sets, Desired, DesiredFile};
use dnsm_core::model::{fqdn, rel_name, RType, Record};
use dnsm_core::plan::{self, Change, Op, Plan};
use dnsm_core::provider::{self, Provider};
use dnsm_core::{audit, check, zonefile};
use serde_json::{json, Value};

use crate::{ExportFormat, ExportFrom, ImportFrom, Output, MESSAGES};

/// A failure: its exit code and its catalog message.
pub struct Fail(pub u8, pub String);

/// The catalog's text of message `n`, `{name}` filled from `args`.
pub fn msg(n: u32, args: &[(&str, &str)]) -> String {
    // the catalogue's one parse and render: msgh_lib::Catalog
    match u16::try_from(n).ok().and_then(|n| msgh_lib::Catalog::from_yaml(MESSAGES).ok()?.render(n, args).ok()) {
        Some((id, text)) => format!("{id} {text}"),
        None => format!("DNSM{n:04}E (no text)"),
    }
}

pub fn say(n: u32, args: &[(&str, &str)]) {
    eprintln!("{}", msg(n, args));
}

fn fail(code: u8, n: u32, args: &[(&str, &str)]) -> Fail {
    Fail(code, msg(n, args))
}

/// The estate: its paths and the family's settings (the process
/// environment, else `$AO_HOME/config/dnsm/dnsm.env`).
pub struct Env {
    pub paths: Paths,
    /// Seconds a provider's call or a name server's answer may take.
    pub timeout: u64,
    /// The program the four eyes are asked through (`aoex`).
    pub aoex: String,
    /// Whether a change asks the account plane for the `change` permission
    /// on the zone's object `ao:dnsm:zone:<zone>` (setting
    /// dnsm.zones.rights, default on).
    pub zone_rights: bool,
}

impl Env {
    pub fn here() -> Env {
        let home = command_spec::access_token::ao_home(&|k| std::env::var(k).ok());
        let data = command_spec::access_token::ao_data_here();
        let envfile = std::fs::read_to_string(home.join("config").join("dnsm").join("dnsm.env")).unwrap_or_default();
        let setting = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty()).or_else(|| fndn_prim::envfile::value(&envfile, k).map(str::to_string)).unwrap_or_default();
        let timeout = setting("AO_DNSM_PROVIDER_TIMEOUT").trim_end_matches('s').parse::<u64>().ok().filter(|t| (1..=600).contains(t)).unwrap_or(30);
        let aoex = {
            let a = setting("AO_DNSM_FOUR_EYES_AOEX");
            if a.is_empty() {
                "aoex".into()
            } else {
                a
            }
        };
        let zone_rights = !matches!(setting("AO_DNSM_ZONES_RIGHTS").trim(), "off" | "false" | "0");
        Env { paths: Paths::new(&home, &data, &setting("AO_DNSM_CONFIG_FILE")), timeout, aoex, zone_rights }
    }
}

fn config(env: &Env) -> Result<Config, Fail> {
    Config::load(&env.paths.config).map_err(|e| fail(3, 1001, &[("reason", &e)]))
}

/// THE PROVIDER of a configuration entry, its secrets read now.
pub fn make_provider(cfg: &Config, name: &str, timeout: u64) -> Result<Box<dyn Provider>, Fail> {
    let e = cfg.provider(name).map_err(|r| fail(3, 1003, &[("provider", name), ("reason", &r)]))?;
    let made: Result<Box<dyn Provider>, String> = match e.kind.as_str() {
        "cloudns" => dnsm_cloudns::CloudnsConfig::from_options(&e.options).and_then(|c| dnsm_cloudns::Cloudns::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "rfc2136" | "bind" => dnsm_rfc2136::Rfc2136Config::from_options(&e.options).and_then(|c| dnsm_rfc2136::Rfc2136::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "powerdns" => dnsm_powerdns::PowerdnsConfig::from_options(&e.options).and_then(|c| dnsm_powerdns::Powerdns::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "infoblox" => dnsm_infoblox::InfobloxConfig::from_options(&e.options).and_then(|c| dnsm_infoblox::Infoblox::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "route53" => dnsm_cloud::Route53Config::from_options(&e.options).and_then(|c| dnsm_cloud::Route53::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "azure" => dnsm_cloud::AzureConfig::from_options(&e.options).and_then(|c| dnsm_cloud::Azure::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "google" => dnsm_cloud::GoogleConfig::from_options(&e.options).and_then(|c| dnsm_cloud::Google::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        "cloudflare" => dnsm_cloud::CloudflareConfig::from_options(&e.options).and_then(|c| dnsm_cloud::Cloudflare::new(&c, timeout)).map(|p| Box::new(p) as Box<dyn Provider>),
        k => match provider::kind(k) {
            Some(kind) => Ok(Box::new(provider::Designed(kind))),
            None => Err(format!("kind `{k}` is none dnsm knows")),
        },
    };
    made.map_err(|r| fail(3, 1003, &[("provider", name), ("reason", &r)]))
}

fn zone(env: &Env, cfg: &Config, zone: &str, file: &str, provider: &str) -> Result<ZoneCtx, Fail> {
    let z = (!zone.is_empty()).then_some(zone);
    let f = (!file.is_empty()).then(|| PathBuf::from(file));
    if let Some(f) = &f {
        if !f.exists() {
            return Err(fail(3, 1015, &[("file", file), ("reason", "no such file")]));
        }
    }
    zone_ctx(cfg, &env.paths, z, f.as_deref(), provider).map_err(|e| fail(3, 1002, &[("zone", if zone.is_empty() { file } else { zone }), ("reason", &e)]))
}

fn records_of(p: &dyn Provider, provider: &str, zone: &str) -> Result<Vec<Record>, Fail> {
    let r = p.list_records(zone).map_err(|e| fail(3, 1003, &[("provider", provider), ("reason", &e)]))?;
    let left = p.left_out();
    if !left.is_empty() {
        let mut sets: Vec<String> = left.iter().take(5).map(|l| format!("{} {} ({})", l.name, l.rtype, l.why)).collect();
        if left.len() > sets.len() {
            sets.push(format!("{} more", left.len() - sets.len()));
        }
        say(1035, &[("zone", zone), ("provider", provider), ("count", &left.len().to_string()), ("sets", &sets.join("; "))]);
    }
    Ok(r)
}

/// ONE CHANGE OF A ZONE AT A TIME on this node: held until the command ends, so that no plan is made from what another
/// command is just changing.
fn hold(env: &Env, zone: &str) -> Result<std::fs::File, Fail> {
    let dir = env.paths.audit.with_file_name("locks");
    let path = dir.join(format!("{zone}.lock"));
    let made = std::fs::create_dir_all(&dir).and_then(|_| std::fs::OpenOptions::new().create(true).append(true).open(&path)).and_then(|f| f.lock().map(|_| f));
    made.map_err(|e| fail(3, 1026, &[("reason", &format!("the lock of the zone {zone} ({}): {e}", path.display()))]))
}

/// Writes `v` (json, yaml) or `text`.
fn out(output: Output, v: &Value, text: &str) {
    match output {
        Output::Json => println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()),
        Output::Yaml => print!("{}", serde_yaml::to_string(v).unwrap_or_default()),
        Output::Text => {
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }
}

/// Text tables: columns two spaces apart, each as wide as its widest cell.
pub fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut w: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate().take(w.len()) {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            s.push_str(c);
            if i + 1 < cells.len() {
                s.push_str(&" ".repeat(w[i] - c.chars().count() + 2));
            }
        }
        s.trim_end().to_string()
    };
    let mut lines = vec![line(head.to_vec())];
    lines.extend(rows.iter().map(|r| line(r.iter().map(String::as_str).collect())));
    lines.join("\n")
}

fn rtype_opt(t: &str) -> Result<Option<RType>, Fail> {
    if t.is_empty() {
        Ok(None)
    } else {
        RType::parse(t).map(Some).map_err(|e| fail(3, 1026, &[("reason", &format!("--type {e}"))]))
    }
}

fn rec_json(r: &Record, zone: &str, managed: Option<bool>) -> Value {
    let mut v = json!({"name": r.name, "fqdn": r.fqdn(zone), "type": r.rtype.word(), "value": r.value, "ttl": r.ttl});
    if let Some(id) = &r.id {
        v["id"] = json!(id);
    }
    if let Some(m) = managed {
        v["managed"] = json!(m);
    }
    v
}

// ── list ─────────────────────────────────────────────────────────────

pub fn list_zones(env: &Env, only: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    if !only.is_empty() {
        cfg.provider(only).map_err(|r| fail(3, 1003, &[("provider", only), ("reason", &r)]))?;
    }
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    let mut unreached = Vec::new();
    for (name, e) in cfg.providers.iter().filter(|(n, _)| only.is_empty() || *n == only) {
        match make_provider(&cfg, name, env.timeout).and_then(|p| p.list_zones().map_err(|r| fail(3, 1003, &[("provider", name), ("reason", &r)]))) {
            Ok(zones) => {
                for z in zones {
                    rows.insert(z.name.clone(), json!({"zone": z.name, "provider": name, "kind": e.kind, "role": z.kind, "source": "provider"}));
                }
            }
            Err(Fail(_, m)) => {
                eprintln!("{m}");
                unreached.push(name.clone());
            }
        }
    }
    for (z, e) in &cfg.zones {
        let p = e.provider.clone().unwrap_or_default();
        if !only.is_empty() && p != only {
            continue;
        }
        let row = rows
            .entry(z.clone())
            .or_insert_with(|| json!({"zone": z, "provider": p, "kind": cfg.providers.get(&p).map(|x| x.kind.clone()).unwrap_or_default(), "role": "", "source": "configuration"}));
        row["configured"] = json!(true);
    }
    // the zones with a desired-state file
    if let Ok(rd) = std::fs::read_dir(&env.paths.zones) {
        for f in rd.flatten() {
            let p = f.path();
            if p.extension().and_then(|x| x.to_str()) != Some("yaml") {
                continue;
            }
            let read = DesiredFile::read(&p);
            if let Err(e) = &read {
                say(1015, &[("file", &p.display().to_string()), ("reason", e)]);
                unreached.push(p.display().to_string());
            }
            if let Ok(d) = read {
                let prov = d.provider.clone().or_else(|| cfg.zones.get(&d.zone).and_then(|e| e.provider.clone())).unwrap_or_default();
                if !only.is_empty() && prov != only {
                    continue;
                }
                let row = rows.entry(d.zone.clone()).or_insert_with(
                    || json!({"zone": d.zone, "provider": prov, "kind": cfg.providers.get(&prov).map(|x| x.kind.clone()).unwrap_or_default(), "role": "", "source": "desired-state file"}),
                );
                row["desired"] = json!(p.display().to_string());
                row["records_desired"] = json!(d.records.iter().map(|r| r.values.as_ref().map(|v| v.len()).unwrap_or(1)).sum::<usize>());
            }
        }
    }
    for (z, row) in rows.iter_mut() {
        let prod = zone_ctx(&cfg, &env.paths, Some(z), None, "").map(|c| c.production).unwrap_or(true);
        row["production"] = json!(prod);
        if row.get("desired").is_none() {
            row["desired"] = json!("");
        }
    }
    let list: Vec<Value> = rows.into_values().collect();
    let text = table(
        &["ZONE", "PROVIDER", "KIND", "PRODUCTION", "DESIRED STATE", "SOURCE"],
        &list
            .iter()
            .map(|r| {
                vec![
                    s(r, "zone"),
                    s(r, "provider"),
                    s(r, "kind"),
                    if r["production"] == true { "yes".into() } else { "no".into() },
                    if s(r, "desired").is_empty() { "-".into() } else { format!("{} record(s)", r["records_desired"]) },
                    s(r, "source"),
                ]
            })
            .collect::<Vec<_>>(),
    );
    out(output, &json!({"zones": list, "unreached": unreached}), &text);
    // a list with a part missing is not the list
    Ok(ExitCode::from(u8::from(!unreached.is_empty())))
}

fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        o => o.to_string(),
    }
}

pub fn list_records(env: &Env, zone_name: &str, rtype: &str, name: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let t = rtype_opt(rtype)?;
    let n = if name.is_empty() { None } else { Some(rel_name(&z.zone, name).map_err(|e| fail(3, 1026, &[("reason", &format!("--name {e}"))]))?) };
    let p = make_provider(&cfg, &z.provider, env.timeout)?;
    let all = records_of(p.as_ref(), &z.provider, &z.zone)?;
    let own = z.own();
    let managed = own.as_ref().map(Desired::sets);
    let rows: Vec<&Record> = all.iter().filter(|r| t.is_none_or(|t| r.rtype == t) && n.as_ref().is_none_or(|n| &r.name == n)).collect();
    let text = table(
        &["NAME", "TTL", "TYPE", "VALUE", "MANAGED"],
        &rows
            .iter()
            .map(|r| {
                vec![
                    r.name.clone(),
                    r.ttl.to_string(),
                    r.rtype.word().into(),
                    r.value.clone(),
                    managed.as_ref().map(|m| if m.contains(&(r.name.clone(), r.rtype)) { "yes" } else { "no" }).unwrap_or("-").into(),
                ]
            })
            .collect::<Vec<_>>(),
    );
    out(
        output,
        &json!({"zone": z.zone, "provider": z.provider, "production": z.production, "desired": z.file.as_ref().map(|f| f.display().to_string()), "records": rows.iter().map(|r| rec_json(r, &z.zone, managed.as_ref().map(|m| m.contains(&(r.name.clone(), r.rtype))))).collect::<Vec<_>>()}),
        &text,
    );
    Ok(ExitCode::SUCCESS)
}

pub fn list_providers(env: &Env, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let kinds: Vec<Value> = provider::KINDS.iter().map(|k| json!({"kind": k.kind, "state": k.state, "title": k.title, "how": k.how, "keys": k.keys})).collect();
    let configured: Vec<Value> = cfg
        .providers
        .iter()
        .map(|(n, e)| {
            let refs: BTreeMap<String, String> = e.options.iter().filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string()))).filter(|(k, _)| k.ends_with("_ref")).collect();
            let zones: Vec<&String> = cfg.zones.iter().filter(|(_, z)| z.provider.as_deref() == Some(n)).map(|(z, _)| z).collect();
            json!({"name": n, "kind": e.kind, "state": provider::kind(&e.kind).map(|k| k.state).unwrap_or(""), "secrets": refs, "zones": zones})
        })
        .collect();
    let mut text = table(&["KIND", "STATE", "TITLE"], &provider::KINDS.iter().map(|k| vec![k.kind.into(), k.state.into(), k.title.into()]).collect::<Vec<_>>());
    text.push_str("\n\n");
    text.push_str(&table(
        &["PROVIDER", "KIND", "STATE", "ZONES", "SECRETS (by reference)"],
        &configured
            .iter()
            .map(|c| {
                vec![
                    s(c, "name"),
                    s(c, "kind"),
                    s(c, "state"),
                    c["zones"].as_array().map(|z| z.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
                    c["secrets"].as_object().map(|m| m.iter().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or(""))).collect::<Vec<_>>().join(" ")).unwrap_or_default(),
                ]
            })
            .collect::<Vec<_>>(),
    ));
    if configured.is_empty() {
        text.push_str(&format!("\n(no provider configured — {})", env.paths.config.display()));
    }
    out(output, &json!({"kinds": kinds, "providers": configured, "config": env.paths.config.display().to_string()}), &text);
    Ok(ExitCode::SUCCESS)
}

pub fn list_audit(env: &Env, zone: &str, limit: u64, output: Output) -> Result<ExitCode, Fail> {
    let f = &env.paths.audit;
    let chain = audit::verify(f).map_err(|e| fail(3, 1026, &[("reason", &format!("{}: {e}", f.display()))]))?;
    let mut lines = audit::lines(f).map_err(|e| fail(3, 1026, &[("reason", &format!("{}: {e}", f.display()))]))?;
    lines.reverse();
    let total = lines.len();
    let rows: Vec<Value> = lines.into_iter().filter(|l| zone.is_empty() || l["zone"] == zone).take(if limit == 0 { usize::MAX } else { limit as usize }).collect();
    let text = table(
        &["AT", "BY", "ZONE", "ACTION", "RECORD", "DIGEST", "APPROVAL", "OUTCOME"],
        &rows
            .iter()
            .map(|l| {
                vec![
                    s(l, "at"),
                    s(l, "by"),
                    s(l, "zone"),
                    s(l, "action"),
                    format!("{} {} {} {}", s(l, "name"), s(l, "ttl"), s(l, "type"), s(l, "value")),
                    s(l, "digest"),
                    s(l, "approval"),
                    s(l, "outcome"),
                ]
            })
            .collect::<Vec<_>>(),
    );
    let whole = chain.is_ok();
    out(output, &json!({"audit": f.display().to_string(), "lines": total, "chain": if whole { "whole" } else { "broken" }, "broken_at": chain.err(), "entries": rows}), &text);
    match chain {
        Ok(n) => {
            say(1027, &[("file", &f.display().to_string()), ("count", &n.to_string())]);
            Ok(ExitCode::SUCCESS)
        }
        Err(line) => Err(fail(3, 1022, &[("file", &f.display().to_string()), ("line", &line.to_string())])),
    }
}

pub fn show_record(env: &Env, zone_name: &str, name: &str, rtype: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let t = rtype_opt(rtype)?;
    let n = rel_name(&z.zone, name).map_err(|e| fail(3, 1026, &[("reason", &format!("--name {e}"))]))?;
    let p = make_provider(&cfg, &z.provider, env.timeout)?;
    let have: Vec<Record> = records_of(p.as_ref(), &z.provider, &z.zone)?.into_iter().filter(|r| r.name == n && t.is_none_or(|t| r.rtype == t)).collect();
    let own = z.own();
    let want: Vec<Record> = own.as_ref().map(|d| d.records.iter().filter(|r| r.name == n && t.is_none_or(|t| r.rtype == t)).cloned().collect()).unwrap_or_default();
    if have.is_empty() && want.is_empty() {
        return Err(fail(3, 1020, &[("name", &n), ("type", rtype), ("zone", &z.zone)]));
    }
    let mut text = format!("{} ({}, provider {})\n", fqdn(&z.zone, &n), z.zone, z.provider);
    text.push_str(&table(&["TTL", "TYPE", "VALUE", "AT THE PROVIDER", "IN THE FILE"], &{
        let mut keys: Vec<(RType, String)> = have.iter().chain(want.iter()).map(|r| (r.rtype, r.value.clone())).collect();
        keys.sort();
        keys.dedup();
        keys.iter()
            .map(|(t, v)| {
                let h = have.iter().find(|r| r.rtype == *t && &r.value == v);
                let w = want.iter().find(|r| r.rtype == *t && &r.value == v);
                vec![
                    h.or(w).map(|r| r.ttl.to_string()).unwrap_or_default(),
                    t.word().into(),
                    v.clone(),
                    h.map(|r| format!("yes (ttl {})", r.ttl)).unwrap_or_else(|| "no".into()),
                    match (&own, w) {
                        (None, _) => "-".into(),
                        (Some(_), Some(r)) => format!("yes (ttl {})", r.ttl),
                        (Some(_), None) => "no".into(),
                    },
                ]
            })
            .collect::<Vec<_>>()
    }));
    out(
        output,
        &json!({"zone": z.zone, "name": n, "fqdn": fqdn(&z.zone, &n), "provider": z.provider, "records": have.iter().map(|r| rec_json(r, &z.zone, None)).collect::<Vec<_>>(), "desired": want.iter().map(|r| rec_json(r, &z.zone, None)).collect::<Vec<_>>()}),
        &text,
    );
    Ok(ExitCode::SUCCESS)
}

// ── plan and apply ───────────────────────────────────────────────────

fn plan_json(z: &ZoneCtx, p: &Plan) -> Value {
    json!({
        "zone": p.zone,
        "provider": z.provider,
        "production": z.production,
        "file": z.file.as_ref().map(|f| f.display().to_string()),
        "digest": p.digest,
        "unchanged": p.unchanged,
        "left": p.left,
        "conflicts": p.conflicts,
        "changes": p.changes.iter().map(|c| json!({"op": c.op.word(), "line": c.line(), "name": c.record.name, "type": c.record.rtype.word(), "value": c.record.value, "ttl": c.ttl.unwrap_or(c.record.ttl), "old_ttl": c.ttl.map(|_| c.record.ttl), "id": c.record.id})).collect::<Vec<_>>(),
    })
}

fn plan_text(p: &Plan) -> String {
    if p.changes.is_empty() {
        return format!("nothing to change in {} ({} record(s) as the file says, {} left as they are)", p.zone, p.unchanged, p.left);
    }
    let mut t = table(
        &["OP", "NAME", "TYPE", "VALUE", "TTL"],
        &p.changes
            .iter()
            .map(|c| {
                vec![
                    c.op.word().into(),
                    c.record.name.clone(),
                    c.record.rtype.word().into(),
                    c.record.value.clone(),
                    match c.ttl {
                        Some(n) => format!("{} → {n}", c.record.ttl),
                        None => c.record.ttl.to_string(),
                    },
                ]
            })
            .collect::<Vec<_>>(),
    );
    t.push_str(&format!("\n{} change(s), {} unchanged, {} left — digest {}", p.changes.len(), p.unchanged, p.left, p.digest));
    t
}

/// The plan of a zone with a desired-state file.
fn zone_plan(env: &Env, cfg: &Config, zone_name: &str, file: &str, provider: &str) -> Result<(ZoneCtx, Box<dyn Provider>, Plan), Fail> {
    let z = zone(env, cfg, zone_name, file, provider)?;
    let Some(d) = z.own() else {
        return Err(fail(3, 1025, &[("zone", &z.zone), ("file", &env.paths.zone_file(&z.zone).display().to_string())]));
    };
    not_emptied(&z, &d, &z.provider)?;
    let p = make_provider(cfg, &z.provider, env.timeout)?;
    for r in &d.records {
        p.check_ttl(r.ttl).map_err(|e| fail(3, 1002, &[("zone", &z.zone), ("reason", &format!("{}: {e}", r.line()))]))?;
    }
    let actual = records_of(p.as_ref(), &z.provider, &z.zone)?;
    let pl = plan::beside(plan::plan(&d, &actual), &p.left_out());
    Ok((z, p, pl))
}

/// `prune` with no record for this provider would remove all it holds.
fn not_emptied(z: &ZoneCtx, d: &Desired, provider: &str) -> Result<(), Fail> {
    if d.prune && d.records.is_empty() {
        return Err(fail(3, 1002, &[("zone", &z.zone), ("reason", &format!("prune: true, and the file has no record for {provider}: every record there would be removed"))]));
    }
    Ok(())
}

/// One target's plan (a zone with mirrors or views).
pub struct TargetPlan {
    pub target: Target,
    pub provider: Box<dyn Provider>,
    pub plan: Plan,
}

/// THE PLANS of a zone with several targets: each provider against its
/// view of the desired state; the digest over all (empty: nothing to change).
fn zone_plans(env: &Env, cfg: &Config, z: &ZoneCtx) -> Result<(Vec<TargetPlan>, String), Fail> {
    let Some(d) = z.desired.clone() else {
        return Err(fail(3, 1025, &[("zone", &z.zone), ("file", &env.paths.zone_file(&z.zone).display().to_string())]));
    };
    let mut plans = Vec::new();
    for t in &z.targets {
        let p = make_provider(cfg, &t.provider, env.timeout)?;
        let dv = d.for_view(&t.view);
        not_emptied(z, &dv, &t.provider)?;
        for r in &dv.records {
            p.check_ttl(r.ttl).map_err(|e| fail(3, 1002, &[("zone", &z.zone), ("reason", &format!("{} at {}: {e}", r.line(), t.provider))]))?;
        }
        let actual = records_of(p.as_ref(), &t.provider, &z.zone)?;
        let plan = plan::beside(plan::plan(&dv, &actual), &p.left_out());
        plans.push(TargetPlan { target: t.clone(), provider: p, plan });
    }
    let parts: Vec<(String, String)> = plans.iter().map(|t| (format!("{} {}", t.target.provider, t.target.view), t.plan.digest.clone())).collect();
    Ok((plans, plan::digest_of_targets(&z.zone, &parts)))
}

fn plans_json(z: &ZoneCtx, plans: &[TargetPlan], digest: &str) -> Value {
    json!({
        "zone": z.zone,
        "production": z.production,
        "file": z.file.as_ref().map(|f| f.display().to_string()),
        "digest": digest,
        "changes": plans.iter().map(|t| t.plan.changes.len()).sum::<usize>(),
        "conflicts": plans.iter().flat_map(|t| t.plan.conflicts.iter().map(move |c| format!("{}: {c}", t.target.provider))).collect::<Vec<_>>(),
        "targets": plans.iter().map(|t| { let mut v = plan_json(&ZoneCtx { provider: t.target.provider.clone(), ..z.clone() }, &t.plan); v["view"] = json!(t.target.view); v["role"] = json!(t.target.role); v }).collect::<Vec<_>>(),
    })
}

fn plans_text(plans: &[TargetPlan], digest: &str) -> String {
    let mut t: Vec<String> = plans.iter().map(|p| format!("── {} ({}, view {})\n{}", p.target.provider, p.target.role, p.target.view, plan_text(&p.plan))).collect();
    t.push(format!("{} target(s), {} change(s) in all — digest {}", plans.len(), plans.iter().map(|p| p.plan.changes.len()).sum::<usize>(), if digest.is_empty() { "-" } else { digest }));
    t.join("\n\n")
}

fn say_plans(z: &ZoneCtx, plans: &[TargetPlan], digest: &str) {
    for t in plans {
        let p = &t.plan;
        say(
            1004,
            &[
                ("zone", &format!("{} at {} (view {})", p.zone, t.target.provider, t.target.view)),
                ("changes", &p.changes.len().to_string()),
                ("unchanged", &p.unchanged.to_string()),
                ("left", &p.left.to_string()),
                ("digest", if p.digest.is_empty() { "-" } else { &p.digest }),
            ],
        );
        for c in &p.conflicts {
            say(1005, &[("zone", &format!("{} at {}", p.zone, t.target.provider)), ("conflict", c)]);
        }
    }
    say(1034, &[("zone", &z.zone), ("targets", &plans.len().to_string()), ("changes", &plans.iter().map(|t| t.plan.changes.len()).sum::<usize>().to_string()), ("digest", if digest.is_empty() { "-" } else { digest })]);
}

fn plan_zone_targets(env: &Env, cfg: &Config, z: &ZoneCtx, output: Output) -> Result<ExitCode, Fail> {
    let (plans, digest) = zone_plans(env, cfg, z)?;
    say_plans(z, &plans, &digest);
    out(output, &plans_json(z, &plans, &digest), &plans_text(&plans, &digest));
    Ok(ExitCode::SUCCESS)
}

fn apply_zone_targets(env: &Env, cfg: &Config, z: &ZoneCtx, dry_run: bool, approval: &str, output: Output) -> Result<ExitCode, Fail> {
    let _held = if dry_run { None } else { Some(hold(env, &z.zone)?) };
    let (plans, digest) = zone_plans(env, cfg, z)?;
    say_plans(z, &plans, &digest);
    let mut v = plans_json(z, &plans, &digest);
    v["dry_run"] = json!(dry_run);
    let total: usize = plans.iter().map(|t| t.plan.changes.len()).sum();
    let text = plans_text(&plans, &digest);
    if total == 0 {
        say(1021, &[("zone", &z.zone), ("unchanged", &plans.iter().map(|t| t.plan.unchanged).sum::<usize>().to_string())]);
        out(output, &v, &text);
        return Ok(ExitCode::SUCCESS);
    }
    let conflicts: usize = plans.iter().map(|t| t.plan.conflicts.len()).sum();
    if conflicts > 0 {
        out(output, &v, &text);
        return Err(fail(3, 1026, &[("reason", &format!("apply zone {}: the plans have {conflicts} conflict(s) — nothing made at any provider", z.zone))]));
    }
    if dry_run {
        let mut eyes = if z.production {
            format!("four eyes: aoex usrm authorize --family dnsm --verb apply-zone --param changes={digest} --four-eyes true, then --changes-approval <id>")
        } else {
            "not a production zone: no second person".into()
        };
        if env.zone_rights {
            eyes = format!("{eyes}; the right: change on {}", zone_object(&z.zone));
        }
        let at = plans.iter().filter(|t| !t.plan.changes.is_empty()).map(|t| format!("{} at {}", t.plan.changes.len(), t.target.provider)).collect::<Vec<_>>().join(", ");
        command_spec::dry_run::say("dnsm", "apply zone", 8120, &[("command", "aoex dnsm apply zone"), ("summary", &format!("{total} change(s) for {} ({at}), digest {digest}; {eyes}", z.zone))]);
        out(output, &v, &text);
        return Ok(ExitCode::SUCCESS);
    }
    let right = zone_right(env, z)?;
    say(1029, &[("via", &right)]);
    let via = four_eyes(env, z, "apply-zone", &digest, approval)?;
    say(1007, &[("via", &via)]);
    let mut made_all = 0;
    let mut failed = None;
    for t in &plans {
        if t.plan.changes.is_empty() {
            continue;
        }
        let (made, f) = make(env, z, &t.target.provider, t.provider.as_ref(), &t.plan.changes, &digest, approval);
        made_all += made;
        say(1010, &[("command", "apply zone"), ("zone", &z.zone), ("applied", &made.to_string()), ("total", &t.plan.changes.len().to_string()), ("provider", &t.target.provider), ("digest", &digest)]);
        if f.is_some() {
            failed = f;
            break;
        }
    }
    v["applied"] = json!(made_all);
    v["four_eyes"] = json!(via);
    if let Some(e) = &failed {
        v["failed"] = json!(e);
        out(output, &v, &text);
        return Ok(ExitCode::from(1));
    }
    let mut whole = true;
    let mut left = 0;
    for t in plans.iter().filter(|t| !t.plan.changes.is_empty()) {
        let Some(d) = z.desired.as_ref().map(|d| d.for_view(&t.target.view)) else { continue };
        match left_after(z, &d, t.provider.as_ref(), &t.target.provider) {
            Some(n) => left += n,
            None => whole = false,
        }
    }
    v["left_after"] = json!(left);
    out(output, &v, &text);
    Ok(ExitCode::from(u8::from(!whole || left > 0)))
}

pub fn plan_zone(env: &Env, zone_name: &str, file: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let zc = zone(env, &cfg, zone_name, file, provider)?;
    if zc.multi() {
        return plan_zone_targets(env, &cfg, &zc, output);
    }
    let (z, _, p) = zone_plan(env, &cfg, zone_name, file, provider)?;
    say(
        1004,
        &[
            ("zone", &p.zone),
            ("changes", &p.changes.len().to_string()),
            ("unchanged", &p.unchanged.to_string()),
            ("left", &p.left.to_string()),
            ("digest", if p.digest.is_empty() { "-" } else { &p.digest }),
        ],
    );
    for c in &p.conflicts {
        say(1005, &[("zone", &p.zone), ("conflict", c)]);
    }
    out(output, &plan_json(&z, &p), &plan_text(&p));
    Ok(ExitCode::SUCCESS)
}

/// FOUR EYES for the changes `digest` of a production zone: `aoex usrm
/// authorize --family dnsm --verb <verb> --param changes=<digest>
/// --permission change --grade change --plan-digest <digest> --four-eyes true
/// [--approval ID]` (as the Ceph desired state asks it) — the account
/// plane's guard decides, the grade and the plan's digest named; the
/// approval binds the digest through the parameter. Refused: why, and how
/// to ask.
/// THE GRADE of a zone's changes, as the account plane is told it: a
/// change (records added, changed or removed — the zone stays, a plan can
/// be applied back).
const GRADE: &str = "change";

fn four_eyes(env: &Env, z: &ZoneCtx, verb: &str, digest: &str, approval: &str) -> Result<String, Fail> {
    if !z.production {
        return Ok("not a production zone (production: false) — no second person asked".into());
    }
    let mut args: Vec<String> = env.aoex.split_whitespace().map(String::from).collect();
    let prog = args.remove(0);
    args.extend(["usrm", "authorize", "--family", "dnsm", "--verb", verb, "--param", &format!("changes={digest}"), "--permission", "change", "--grade", GRADE, "--plan-digest", digest, "--four-eyes", "true", "--output", "json"].map(String::from));
    if !approval.is_empty() {
        args.extend(["--approval".to_string(), approval.to_string()]);
    }
    let (stdout, all, rc) = match std::process::Command::new(&prog).args(&args).stdin(std::process::Stdio::null()).output() {
        Ok(o) => {
            let so = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let se = String::from_utf8_lossy(&o.stderr).trim().to_string();
            (so.clone(), format!("{so} {se}").trim().to_string(), o.status.code().unwrap_or(-1))
        }
        Err(e) => (String::new(), format!("{prog}: {e}"), 127),
    };
    let ans: Value = serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(stdout.lines().last().unwrap_or(""))).unwrap_or(Value::Null);
    if rc != 0 || ans["allowed"] != true {
        let why = ans["reason"].as_str().map(String::from).unwrap_or_else(|| if all.is_empty() { format!("no answer from aoex usrm authorize (exit {rc})") } else { all.clone() });
        say(1023, &[("for", &format!("aoex dnsm {verb} --changes {digest}")), ("reason", &format!("the DNS zone {}", z.zone))]);
        return Err(fail(3, 1006, &[("digest", digest), ("zone", &z.zone), ("reason", &why)]));
    }
    if ans["via"] == "open-estate" {
        say(1024, &[]);
        return Ok("open estate".into());
    }
    let via = ans["via"].as_str().unwrap_or("allowed").to_string();
    Ok(if approval.is_empty() { via } else { format!("{via} (approval {approval}, used)") })
}

/// THE ZONE'S OBJECT in the rights table: a grant or a deny on
/// `ao:dnsm:zone:<zone>` (or `ao:dnsm:zone:*.example.net`, `ao:dnsm`)
/// decides who may change the zone, beside the right on the command.
pub fn zone_object(zone: &str) -> String {
    format!("ao:dnsm:zone:{zone}")
}

/// THE RIGHT ON THE ZONE: `aoex usrm check access --account <the caller>
/// --permission change --on ao:dnsm:zone:<zone>` — the account plane's
/// compiled rights table decides (an open estate allows). Refused: why.
/// Asked for every change, production or not, unless dnsm.zones.rights is
/// off.
fn zone_right(env: &Env, z: &ZoneCtx) -> Result<String, Fail> {
    if !env.zone_rights {
        return Ok("zone rights off (dnsm.zones.rights)".into());
    }
    let account = audit::account();
    let object = zone_object(&z.zone);
    let mut args: Vec<String> = env.aoex.split_whitespace().map(String::from).collect();
    let prog = args.remove(0);
    args.extend(["usrm", "check", "access", "--account", &account, "--permission", "change", "--on", &object, "--output", "json"].map(String::from));
    let (stdout, all, rc) = match std::process::Command::new(&prog).args(&args).stdin(std::process::Stdio::null()).output() {
        Ok(o) => {
            let so = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let se = String::from_utf8_lossy(&o.stderr).trim().to_string();
            (so.clone(), format!("{so} {se}").trim().to_string(), o.status.code().unwrap_or(-1))
        }
        Err(e) => (String::new(), format!("{prog}: {e}"), 127),
    };
    let ans: Value = serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(stdout.lines().last().unwrap_or(""))).unwrap_or(Value::Null);
    if rc != 0 || ans["allowed"] != true {
        let why = ans["why"].as_str().or(ans["reason"].as_str()).map(String::from).unwrap_or_else(|| if all.is_empty() { format!("no answer from aoex usrm check access (exit {rc})") } else { all.clone() });
        return Err(fail(3, 1028, &[("account", &account), ("zone", &z.zone), ("object", &object), ("reason", &why)]));
    }
    Ok(ans["why"].as_str().map(|w| format!("{account} may change {object} — {w}")).unwrap_or_else(|| format!("{account} may change {object}")))
}

/// MAKES the changes one by one, each an audit line; stops at the first
/// that fails. Returns how many were made and the first failure.
fn make(env: &Env, z: &ZoneCtx, provider: &str, p: &dyn Provider, changes: &[Change], digest: &str, approval: &str) -> (usize, Option<String>) {
    let mut made = 0;
    // a change is made only when it can be kept
    if let Err(e) = audit::writable(&env.paths.audit) {
        let e = format!("the audit {} cannot be written: {e} — nothing made", env.paths.audit.display());
        say(1026, &[("reason", &e)]);
        return (0, Some(e));
    }
    for c in changes {
        let r = match c.op {
            Op::Add => p.add(&z.zone, &c.record).map(|_| ()),
            Op::Remove => p.remove(&z.zone, &c.record),
            Op::SetTtl => p.set_ttl(&z.zone, &c.record, c.ttl.unwrap_or(c.record.ttl)),
        };
        let (outcome, err) = match &r {
            Ok(()) => ("applied", String::new()),
            Err(e) => ("failed", e.clone()),
        };
        if let Err(e) = audit::append(&env.paths.audit, &audit::change_line(&z.zone, provider, c, digest, approval, outcome, &err)) {
            let e = format!("{} ({outcome}) is not in the audit {}: {e} — nothing more is changed", c.line(), env.paths.audit.display());
            say(1026, &[("reason", &e)]);
            return (made + usize::from(r.is_ok()), Some(e));
        }
        match r {
            Ok(()) => {
                made += 1;
                say(1008, &[("line", &c.line())]);
            }
            Err(e) => {
                say(1009, &[("line", &c.line()), ("reason", &e)]);
                return (made, Some(e));
            }
        }
    }
    (made, None)
}

pub fn apply_zone(env: &Env, zone_name: &str, file: &str, provider: &str, dry_run: bool, approval: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let zc = zone(env, &cfg, zone_name, file, provider)?;
    if zc.multi() {
        return apply_zone_targets(env, &cfg, &zc, dry_run, approval, output);
    }
    let _held = if dry_run { None } else { Some(hold(env, &zc.zone)?) };
    let (z, p, pl) = zone_plan(env, &cfg, zone_name, file, provider)?;
    say(
        1004,
        &[
            ("zone", &pl.zone),
            ("changes", &pl.changes.len().to_string()),
            ("unchanged", &pl.unchanged.to_string()),
            ("left", &pl.left.to_string()),
            ("digest", if pl.digest.is_empty() { "-" } else { &pl.digest }),
        ],
    );
    for c in &pl.conflicts {
        say(1005, &[("zone", &pl.zone), ("conflict", c)]);
    }
    let mut v = plan_json(&z, &pl);
    v["dry_run"] = json!(dry_run);
    if pl.changes.is_empty() {
        say(1021, &[("zone", &pl.zone), ("unchanged", &pl.unchanged.to_string())]);
        out(output, &v, &plan_text(&pl));
        return Ok(ExitCode::SUCCESS);
    }
    if !pl.conflicts.is_empty() {
        out(output, &v, &plan_text(&pl));
        return Err(fail(3, 1026, &[("reason", &format!("apply zone {}: the plan has {} conflict(s) — nothing made", pl.zone, pl.conflicts.len()))]));
    }
    if dry_run {
        let eyes = if z.production {
            format!("four eyes: aoex usrm authorize --family dnsm --verb apply-zone --param changes={} --four-eyes true, then --changes-approval <id>", pl.digest)
        } else {
            "not a production zone: no second person".into()
        };
        let eyes = if env.zone_rights { format!("{eyes}; the right: change on {}", zone_object(&pl.zone)) } else { eyes };
        command_spec::dry_run::say(
            "dnsm",
            "apply zone",
            8120,
            &[("command", "aoex dnsm apply zone"), ("summary", &format!("{} change(s) at {} for {}, digest {}; {eyes}", pl.changes.len(), z.provider, pl.zone, pl.digest))],
        );
        out(output, &v, &plan_text(&pl));
        return Ok(ExitCode::SUCCESS);
    }
    let right = zone_right(env, &z)?;
    say(1029, &[("via", &right)]);
    let via = four_eyes(env, &z, "apply-zone", &pl.digest, approval)?;
    say(1007, &[("via", &via)]);
    let (made, failed) = make(env, &z, &z.provider, p.as_ref(), &pl.changes, &pl.digest, approval);
    say(1010, &[("command", "apply zone"), ("zone", &pl.zone), ("applied", &made.to_string()), ("total", &pl.changes.len().to_string()), ("provider", &z.provider), ("digest", &pl.digest)]);
    v["applied"] = json!(made);
    v["four_eyes"] = json!(via);
    if let Some(e) = &failed {
        v["failed"] = json!(e);
        out(output, &v, &plan_text(&pl));
        return Ok(ExitCode::from(1));
    }
    let left = match z.own() {
        Some(d) => left_after(&z, &d, p.as_ref(), &z.provider),
        None => Some(0),
    };
    v["left_after"] = json!(left);
    out(output, &v, &plan_text(&pl));
    // a zone that still differs, or that nobody could read again, is not one that holds its desired state
    Ok(ExitCode::from(u8::from(left != Some(0))))
}

/// PLANNED AGAIN after the changes: how many are still open at `provider`; `None`: it could not be read.
fn left_after(z: &ZoneCtx, d: &Desired, p: &dyn Provider, provider: &str) -> Option<usize> {
    match p.list_records(&z.zone) {
        Ok(after) => {
            let again = plan::plan(d, &after);
            if !again.changes.is_empty() {
                say(1011, &[("zone", &z.zone), ("left", &again.changes.len().to_string()), ("lines", &again.changes.iter().map(Change::line).collect::<Vec<_>>().join("; "))]);
            }
            Some(again.changes.len())
        }
        Err(e) => {
            say(1036, &[("zone", &z.zone), ("provider", provider), ("reason", &e)]);
            None
        }
    }
}

/// The one change of add / remove / set ttl.
pub enum OneChange {
    Add { value: String, ttl: u32 },
    Remove { value: String },
    SetTtl { ttl: u32 },
}

#[allow(clippy::too_many_arguments)]
pub fn one_change(env: &Env, what: OneChange, zone_name: &str, name: &str, rtype: &str, provider: &str, dry_run: bool, approval: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let bad = |e: String| fail(3, 1026, &[("reason", &e)]);
    if z.multi() {
        return Err(bad(format!(
            "the zone {} is held by {} providers ({}) — one record changed at one of them would leave the others behind: change the zone's desired-state file and apply zone, or name the one provider (--provider)",
            z.zone,
            z.targets.len(),
            z.targets.iter().map(|t| t.provider.as_str()).collect::<Vec<_>>().join(", ")
        )));
    }
    let t = RType::parse(rtype).map_err(|e| bad(format!("--type {e}")))?;
    let n = rel_name(&z.zone, name).map_err(|e| bad(format!("--name {e}")))?;
    let p = make_provider(&cfg, &z.provider, env.timeout)?;
    let _held = if dry_run { None } else { Some(hold(env, &z.zone)?) };
    let have = records_of(p.as_ref(), &z.provider, &z.zone)?;
    let set: Vec<&Record> = have.iter().filter(|r| r.name == n && r.rtype == t).collect();
    let (verb, command, changes) = match &what {
        OneChange::Add { value, ttl } => {
            let r = Record::new(&z.zone, &n, t, value, *ttl).map_err(bad)?;
            p.check_ttl(*ttl).map_err(bad)?;
            let mut after: Vec<Record> = have.iter().filter(|x| x.key() != r.key()).cloned().collect();
            after.push(r.clone());
            after.sort();
            check_sets(&z.zone, &after).map_err(|e| bad(format!("create record: {e}")))?;
            let c = if set.iter().any(|x| x.value == r.value) { Vec::new() } else { vec![Change { op: Op::Add, record: r, ttl: None }] };
            ("create-record", "create record", c)
        }
        OneChange::Remove { value } => {
            let v = if value.is_empty() { None } else { Some(dnsm_core::model::canon_value(&z.zone, t, value).map_err(bad)?) };
            if v.is_none() && n == "@" && t == RType::Ns {
                return Err(bad(format!("delete record: the name servers of {} itself — the zone would be served by nobody; name the one to remove (--value)", z.zone)));
            }
            let c: Vec<Change> = set.iter().filter(|x| v.as_ref().is_none_or(|v| &x.value == v)).map(|x| Change { op: Op::Remove, record: (*x).clone(), ttl: None }).collect();
            ("delete-record", "delete record", c)
        }
        OneChange::SetTtl { ttl } => {
            dnsm_core::model::check_ttl(*ttl).map_err(bad)?;
            p.check_ttl(*ttl).map_err(bad)?;
            if set.is_empty() {
                return Err(fail(3, 1020, &[("name", &n), ("type", t.word()), ("zone", &z.zone)]));
            }
            let c: Vec<Change> = set.iter().filter(|x| x.ttl != *ttl).map(|x| Change { op: Op::SetTtl, record: (*x).clone(), ttl: Some(*ttl) }).collect();
            ("set-ttl", "set ttl", c)
        }
    };
    if let Some(l) = p.left_out().iter().find(|l| l.name == n && l.rtype == t.word()) {
        return Err(bad(format!("{command}: {} already holds {n} {t} in a form dnsm does not change ({})", z.provider, l.why)));
    }
    let digest = plan::digest(&z.zone, &changes);
    let pl = Plan { zone: z.zone.clone(), unchanged: set.len().saturating_sub(changes.len()), left: 0, conflicts: Vec::new(), digest: digest.clone(), changes };
    let mut v = plan_json(&z, &pl);
    v["dry_run"] = json!(dry_run);
    // the desired-state file: a change it does not hold is undone by the next apply
    if let Some(d) = &z.own() {
        if d.sets().contains(&(n.clone(), t)) {
            v["desired_note"] = json!(format!("the zone's desired-state file manages {n} {t} — the next apply makes it the file's again; change the file to keep this"));
            say(1026, &[("reason", v["desired_note"].as_str().unwrap_or(""))]);
        }
    }
    if pl.changes.is_empty() {
        say(1021, &[("zone", &z.zone), ("unchanged", &set.len().to_string())]);
        out(output, &v, &plan_text(&pl));
        return Ok(ExitCode::SUCCESS);
    }
    if dry_run {
        command_spec::dry_run::say(
            "dnsm",
            command,
            8120,
            &[
                ("command", &format!("aoex dnsm {command}")),
                (
                    "summary",
                    &format!(
                        "{} at {} for {}, digest {digest}{}{}",
                        pl.changes.iter().map(Change::line).collect::<Vec<_>>().join("; "),
                        z.provider,
                        z.zone,
                        if z.production { format!("; four eyes: --verb {verb} --param changes={digest}") } else { String::new() },
                        if env.zone_rights { format!("; the right: change on {}", zone_object(&z.zone)) } else { String::new() }
                    ),
                ),
            ],
        );
        out(output, &v, &plan_text(&pl));
        return Ok(ExitCode::SUCCESS);
    }
    let right = zone_right(env, &z)?;
    say(1029, &[("via", &right)]);
    let via = four_eyes(env, &z, verb, &digest, approval)?;
    say(1007, &[("via", &via)]);
    let (made, failed) = make(env, &z, &z.provider, p.as_ref(), &pl.changes, &digest, approval);
    say(1010, &[("command", command), ("zone", &z.zone), ("applied", &made.to_string()), ("total", &pl.changes.len().to_string()), ("provider", &z.provider), ("digest", &digest)]);
    v["applied"] = json!(made);
    v["four_eyes"] = json!(via);
    out(output, &v, &plan_text(&pl));
    Ok(if failed.is_some() { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

// ── check ────────────────────────────────────────────────────────────

fn answers_json(a: &[check::Answer]) -> Vec<Value> {
    a.iter().map(|x| json!({"server": x.server, "values": x.values, "status": x.status, "matches": x.matches})).collect()
}

fn shown(v: &[String]) -> String {
    if v.is_empty() {
        "nothing".into()
    } else {
        v.join(" | ")
    }
}

#[allow(clippy::too_many_arguments)]
pub fn check_record(env: &Env, zone_name: &str, name: &str, rtype: &str, value: &str, wait_for: u64, nameservers: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let bad = |e: String| fail(3, 1026, &[("reason", &e)]);
    let t = RType::parse(rtype).map_err(|e| bad(format!("--type {e}")))?;
    let n = rel_name(&z.zone, name).map_err(|e| bad(format!("--name {e}")))?;
    let (expected, from): (Vec<String>, &str) = if !value.is_empty() {
        (vec![dnsm_core::model::canon_value(&z.zone, t, value).map_err(bad)?], "--value")
    } else if let Some(d) = z.own().filter(|d| d.sets().contains(&(n.clone(), t))) {
        (d.records.iter().filter(|r| r.name == n && r.rtype == t).map(|r| r.value.clone()).collect(), "the desired-state file")
    } else {
        let p = make_provider(&cfg, &z.provider, env.timeout)?;
        (records_of(p.as_ref(), &z.provider, &z.zone)?.into_iter().filter(|r| r.name == n && r.rtype == t).map(|r| r.value).collect(), "the provider")
    };
    let timeout = Duration::from_secs(env.timeout.min(10));
    let servers = check::servers(&z.zone, nameservers, timeout).map_err(|e| fail(3, 1002, &[("zone", &z.zone), ("reason", &e)]))?;
    let (answers, all, took) = check::wait(&servers, &z.zone, &n, t, &expected, Duration::from_secs(wait_for), timeout);
    let fq = fqdn(&z.zone, &n);
    report_answers(&fq, t, &expected, &answers, all);
    let v = json!({"zone": z.zone, "fqdn": fq, "type": t.word(), "expected": expected, "expected_from": from, "all_match": all, "waited_s": took.as_secs(), "answers": answers_json(&answers)});
    let text = table(
        &["SERVER", "STATUS", "ANSWERS", "MATCH"],
        &answers.iter().map(|a| vec![a.server.clone(), a.status.clone(), shown(&a.values), if a.matches { "yes".into() } else { "NO".into() }]).collect::<Vec<_>>(),
    );
    out(output, &v, &text);
    if all {
        Ok(ExitCode::SUCCESS)
    } else {
        say(1014, &[("failed", &answers.iter().filter(|a| !a.matches).count().to_string()), ("count", &answers.len().to_string()), ("waited", &took.as_secs().to_string())]);
        Ok(ExitCode::from(1))
    }
}

fn report_answers(fq: &str, t: RType, expected: &[String], answers: &[check::Answer], all: bool) {
    if all {
        say(1012, &[("fqdn", fq), ("type", t.word()), ("count", &answers.len().to_string()), ("expected", &shown(expected))]);
    } else {
        for a in answers.iter().filter(|a| !a.matches) {
            say(1013, &[("fqdn", fq), ("type", t.word()), ("server", &a.server), ("values", &shown(&a.values)), ("status", &a.status), ("expected", &shown(expected))]);
        }
    }
}

pub fn check_zone(env: &Env, zone_name: &str, file: &str, wait_for: u64, nameservers: &str, output: Output) -> Result<ExitCode, Fail> {
    // no provider is spoken to: the file alone says what should be there
    let path = if file.is_empty() {
        dnsm_core::model::check_zone(zone_name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
        env.paths.zone_file(zone_name)
    } else {
        PathBuf::from(file)
    };
    if !path.exists() {
        return Err(if file.is_empty() { fail(3, 1025, &[("zone", zone_name), ("file", &path.display().to_string())]) } else { fail(3, 1015, &[("file", file), ("reason", "no such file")]) });
    }
    let d = DesiredFile::read(&path).and_then(|f| f.check()).map_err(|e| fail(3, 1015, &[("file", &path.display().to_string()), ("reason", &e)]))?;
    if !zone_name.is_empty() && d.zone != zone_name {
        return Err(fail(3, 1002, &[("zone", zone_name), ("reason", &format!("the file {} is the zone {}", path.display(), d.zone))]));
    }
    let zone = d.zone.clone();
    // the name servers of the zone answer the primary's view: another view's records are not to be found there
    let view = Config::load(&env.paths.config).ok().and_then(|c| c.zones.get(&zone).and_then(|e| e.view.clone())).unwrap_or_else(|| dnsm_core::config::DEFAULT_VIEW.to_string());
    let others: Vec<String> = d.views().into_iter().filter(|v| *v != view).collect();
    let d = d.for_view(&view);
    let timeout = Duration::from_secs(env.timeout.min(10));
    let servers = check::servers(&zone, nameservers, timeout).map_err(|e| fail(3, 1002, &[("zone", &zone), ("reason", &e)]))?;
    let mut sets: BTreeMap<(String, RType), Vec<String>> = BTreeMap::new();
    for r in &d.records {
        sets.entry((r.name.clone(), r.rtype)).or_default().push(r.value.clone());
    }
    let start = std::time::Instant::now();
    let mut results = Vec::new();
    let (mut bad, mut count) = (0, 0);
    for ((n, t), want) in &sets {
        if !t.on_wire() {
            // ALIAS: no name server holds it; its answer is the target's addresses
            results.push(json!({"name": n, "fqdn": fqdn(&zone, n), "type": t.word(), "expected": want, "all_match": true, "answers": [], "note": "a provider's type, not asked of the name servers"}));
            continue;
        }
        let left = Duration::from_secs(wait_for).saturating_sub(start.elapsed());
        let (answers, all, _) = check::wait(&servers, &zone, n, *t, want, left, timeout);
        let fq = fqdn(&zone, n);
        report_answers(&fq, *t, want, &answers, all);
        count += answers.len();
        bad += answers.iter().filter(|a| !a.matches).count();
        results.push(json!({"name": n, "fqdn": fq, "type": t.word(), "expected": want, "all_match": all, "answers": answers_json(&answers)}));
    }
    let text = table(
        &["NAME", "TYPE", "EXPECTED", "SERVERS MATCHING"],
        &results
            .iter()
            .map(|r| {
                vec![
                    s(r, "name"),
                    s(r, "type"),
                    r["expected"].as_array().map(|v| v.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" | ")).unwrap_or_default(),
                    format!("{}/{}", r["answers"].as_array().map(|a| a.iter().filter(|x| x["matches"] == true).count()).unwrap_or(0), servers.len()),
                ]
            })
            .collect::<Vec<_>>(),
    );
    out(output, &json!({"zone": zone, "servers": servers.iter().map(|(n, _)| n).collect::<Vec<_>>(), "all_match": bad == 0, "views_not_asked": others, "waited_s": start.elapsed().as_secs(), "sets": results}), &text);
    if !others.is_empty() {
        say(1026, &[("reason", &format!("check zone {zone}: the view {view} was checked, not {}: their name servers are others (check record --nameservers)", others.join(", ")))]);
    }
    if bad == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        say(1014, &[("failed", &bad.to_string()), ("count", &count.to_string()), ("waited", &start.elapsed().as_secs().to_string())]);
        Ok(ExitCode::from(1))
    }
}

// ── dnssec ───────────────────────────────────────────────────────────

pub fn check_dnssec(env: &Env, zone: &str, nameservers: &str, parent_nameservers: &str, output: Output) -> Result<ExitCode, Fail> {
    use dnsm_core::dnssec;
    dnsm_core::model::check_zone(zone).map_err(|e| fail(3, 1002, &[("zone", zone), ("reason", &e)]))?;
    let timeout = Duration::from_secs(env.timeout.min(10));
    let servers = check::servers(zone, nameservers, timeout).map_err(|e| fail(3, 1002, &[("zone", zone), ("reason", &e)]))?;
    let parent = match dnssec::parent_of(zone) {
        Some(p) => check::servers(p, parent_nameservers, timeout),
        None => Err(format!("{zone} has no parent zone")),
    };
    let r = dnssec::check(zone, &servers, parent, timeout);
    let mut text = format!("{} — {}: {}\n", r.zone, r.state, r.says);
    text.push_str(&table(
        &["KEY", "ROLE", "ALGORITHM", "FLAGS", "DS (SHA-256)"],
        &r.keys.iter().map(|k| vec![k.tag.to_string(), k.role.into(), k.algorithm.to_string(), k.flags.to_string(), k.ds.clone()]).collect::<Vec<_>>(),
    ));
    text.push_str("\n\n");
    text.push_str(&table(
        &["SERVER", "STATUS", "KEYS", "SIGNS"],
        &r.servers.iter().map(|s| vec![s.server.clone(), s.status.clone(), s.keys.iter().map(u16::to_string).collect::<Vec<_>>().join(","), if s.signs { "yes".into() } else { "no".into() }]).collect::<Vec<_>>(),
    ));
    text.push_str(&format!("\n\nparent DS ({}): {}", r.parent, if r.parent_ds.is_empty() { "none".to_string() } else { r.parent_ds.iter().map(|d| format!("{}{}", d.ds, d.matches.map(|t| format!(" (key {t})")).unwrap_or_else(|| " (no key)".into()))).collect::<Vec<_>>().join(" | ") }));
    out(output, &serde_json::to_value(&r).unwrap_or(Value::Null), &text);
    say(1033, &[("zone", &r.zone), ("state", r.state), ("says", &r.says)]);
    Ok(if matches!(r.state, "secure" | "unsigned") { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// The zone at one provider, and what that provider says of its signing.
fn signing_of(env: &Env, zone_name: &str, provider: &str) -> Result<(ZoneCtx, Box<dyn Provider>, dnsm_core::provider::Signing), Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    if z.multi() {
        let names = z.targets.iter().map(|t| t.provider.as_str()).collect::<Vec<_>>().join(", ");
        return Err(fail(3, 1026, &[("reason", &format!("the zone {} is held by several providers ({names}), each signs with its own keys: name one (--provider)", z.zone))]));
    }
    let p = make_provider(&cfg, &z.provider, env.timeout)?;
    let s = p.signing(&z.zone).map_err(|e| fail(3, 1003, &[("provider", &z.provider), ("reason", &e)]))?;
    Ok((z, p, s))
}

fn signing_text(zone: &str, provider: &str, s: &dnsm_core::provider::Signing) -> String {
    let ds = if s.ds.is_empty() { format!("not named by the provider (aoex dnsm check dnssec --zone {zone})") } else { s.ds.join("\n  ") };
    format!("{zone} at {provider}: {} ({})\nDS for the parent: {}", if s.enabled { "signed" } else { "not signed" }, s.state, if s.enabled { ds } else { "none".into() })
}

pub fn show_signing(env: &Env, zone_name: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let (z, _, s) = signing_of(env, zone_name, provider)?;
    out(output, &json!({"zone": z.zone, "provider": z.provider, "enabled": s.enabled, "state": s.state, "ds": s.ds}), &signing_text(&z.zone, &z.provider, &s));
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
pub fn set_signing(env: &Env, zone_name: &str, on: bool, parent_nameservers: &str, provider: &str, dry_run: bool, approval: &str, output: Output) -> Result<ExitCode, Fail> {
    use dnsm_core::dnssec;
    let bad = |e: String| fail(3, 1026, &[("reason", &e)]);
    dnsm_core::model::check_zone(zone_name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    // held before it is read: nothing is decided on what another command is just changing
    let _held = if dry_run { None } else { Some(hold(env, zone_name)?) };
    let (z, p, now) = signing_of(env, zone_name, provider)?;
    let changes = if now.enabled == on { 0 } else { 1 };
    let line = format!("signing {} -> {}", if now.enabled { "on" } else { "off" }, if on { "on" } else { "off" });
    let mut v = json!({"zone": z.zone, "provider": z.provider, "enabled": on, "was": {"enabled": now.enabled, "state": now.state}, "changes": changes, "dry_run": dry_run});
    if changes == 0 {
        say(1021, &[("zone", &z.zone), ("unchanged", "1")]);
        out(output, &v, &signing_text(&z.zone, &z.provider, &now));
        return Ok(ExitCode::SUCCESS);
    }
    if !on {
        // the parent's DS says "this zone is signed": without signatures every validating resolver refuses the zone
        let timeout = Duration::from_secs(env.timeout.min(10));
        let ds = dnssec::parent_of(&z.zone).ok_or_else(|| format!("{} has no parent zone", z.zone)).and_then(|par| check::servers(par, parent_nameservers, timeout)).and_then(|s| dnssec::ask_ds(&s, &z.zone, timeout));
        match ds {
            Ok(ds) if ds.is_empty() => {}
            Ok(ds) => return Err(bad(format!("set signing: the parent of {} still holds {} DS record(s) ({}): remove them there and wait for their time to live, then end the signing", z.zone, ds.len(), ds.join(" | ")))),
            Err(e) => return Err(bad(format!("set signing: whether the parent of {} still holds a DS record could not be read ({e}): the signing stays on; name the parent's servers (--parent-nameservers)", z.zone))),
        }
    }
    let digest = plan::digest_of_lines(&z.zone, std::iter::once(line.clone()));
    v["digest"] = json!(digest);
    let after = if on { format!("then put the DS record at the parent: aoex dnsm check dnssec --zone {}", z.zone) } else { "the provider deletes the zone's signing keys".to_string() };
    let text = format!("{} at {}: {line}\n{after}", z.zone, z.provider);
    if dry_run {
        let eyes = if z.production { format!("; four eyes: --verb set-signing --param changes={digest}") } else { String::new() };
        let right = if env.zone_rights { format!("; the right: change on {}", zone_object(&z.zone)) } else { String::new() };
        command_spec::dry_run::say("dnsm", "set signing", 8120, &[("command", "aoex dnsm set signing"), ("summary", &format!("{line} at {} for {}, digest {digest}{eyes}{right}", z.provider, z.zone))]);
        out(output, &v, &text);
        return Ok(ExitCode::SUCCESS);
    }
    let right = zone_right(env, &z)?;
    say(1029, &[("via", &right)]);
    let via = four_eyes(env, &z, "set-signing", &digest, approval)?;
    say(1007, &[("via", &via)]);
    let lost = |e: std::io::Error| format!("the audit {}: {e}", env.paths.audit.display());
    audit::writable(&env.paths.audit).map_err(|e| bad(format!("{} — nothing made", lost(e))))?;
    let made = p.set_signing(&z.zone, on);
    let err = made.as_ref().err().cloned().unwrap_or_default();
    let kept = audit::append(&env.paths.audit, &audit::signing_line(&z.zone, &z.provider, on, &digest, approval, &err)).map_err(lost);
    if let Err(e) = &kept {
        say(1026, &[("reason", &format!("{line} is made or tried and not in the audit: {e}"))]);
    }
    match &made {
        Ok(()) => say(1008, &[("line", &line)]),
        Err(e) => say(1009, &[("line", &line), ("reason", e)]),
    }
    v["applied"] = json!(usize::from(made.is_ok()));
    v["four_eyes"] = json!(via);
    out(output, &v, &text);
    Ok(if made.is_ok() && kept.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

// ── routing policies ─────────────────────────────────────────────────

fn steering_of(env: &Env, zone_name: &str, provider: &str) -> Result<(ZoneCtx, Box<dyn Provider>, Vec<dnsm_core::provider::Steer>), Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let p = make_provider(&cfg, &z.provider, env.timeout)?;
    let s = p.steering(&z.zone).map_err(|e| fail(3, 1003, &[("provider", &z.provider), ("reason", &e)]))?;
    Ok((z, p, s))
}

/// The share of the clients that get a weighted set, among the sets of its name.
pub fn share(all: &[dnsm_core::provider::Steer], of: &dnsm_core::provider::Steer) -> Option<u32> {
    let group: Vec<u32> = all.iter().filter(|s| (&s.name, &s.rtype) == (&of.name, &of.rtype)).filter_map(|s| s.weight).collect();
    let sum: u32 = group.iter().sum();
    // all at 0: every one gets the same share
    of.weight.map(|w| if sum == 0 { 100 / group.len() as u32 } else { (w * 100 + sum / 2) / sum })
}

fn steering_table(rows: &[dnsm_core::provider::Steer]) -> String {
    table(
        &["NAME", "TYPE", "SET", "POLICY", "PLACE", "WEIGHT", "SHARE", "HEALTH CHECK", "ANSWERS"],
        &rows
            .iter()
            .map(|s| {
                let or = |x: &str| if x.is_empty() { "-".to_string() } else { x.to_string() };
                vec![s.name.clone(), s.rtype.clone(), s.id.clone(), s.policy.clone(), or(&s.place), s.weight.map_or("-".into(), |w| w.to_string()), share(rows, s).map_or("-".into(), |p| format!("{p} %")), or(&s.health_check), s.answers.join(", ")]
            })
            .collect::<Vec<_>>(),
    )
}

pub fn list_steering(env: &Env, zone_name: &str, name: &str, provider: &str, output: Output) -> Result<ExitCode, Fail> {
    let (z, _, mut rows) = steering_of(env, zone_name, provider)?;
    if !name.is_empty() {
        let n = dnsm_core::model::rel_name(&z.zone, name).map_err(|e| fail(3, 1002, &[("zone", &z.zone), ("reason", &e)]))?;
        rows.retain(|s| s.name == n);
    }
    let v: Vec<Value> = rows
        .iter()
        .map(|s| {
            let mut v = serde_json::to_value(s).unwrap_or_default();
            v["share_percent"] = json!(share(&rows, s));
            v
        })
        .collect();
    out(output, &json!({"zone": z.zone, "provider": z.provider, "sets": v}), &steering_table(&rows));
    Ok(ExitCode::SUCCESS)
}

/// The set a weight is asked for, and why it cannot have it.
pub fn weight_asked<'s>(all: &'s [dnsm_core::provider::Steer], name: &str, rtype: &str, id: &str, weight: u32) -> Result<&'s dnsm_core::provider::Steer, String> {
    let of = all.iter().find(|s| s.name == name && s.rtype.eq_ignore_ascii_case(rtype) && s.id == id).ok_or_else(|| format!("no set {id} of {name} {rtype} (list steering)"))?;
    if of.weight.is_none() {
        return Err(format!("the set {id} of {name} {rtype} has no weight, its policy is {}", of.policy));
    }
    let others = all.iter().filter(|s| (&s.name, &s.rtype) == (&of.name, &of.rtype) && s.id != of.id).any(|s| s.weight.is_some_and(|w| w > 0));
    if weight == 0 && !others {
        return Err(format!("{id} is the last set of {name} {rtype} with a weight: when all are 0, every one of them answers again: give another set a weight first"));
    }
    Ok(of)
}

#[allow(clippy::too_many_arguments)]
pub fn set_weight(env: &Env, zone_name: &str, name: &str, rtype: &str, id: &str, weight: u32, provider: &str, dry_run: bool, approval: &str, output: Output) -> Result<ExitCode, Fail> {
    let bad = |e: String| fail(3, 1026, &[("reason", &e)]);
    let n = dnsm_core::model::rel_name(zone_name, name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    dnsm_core::model::check_zone(zone_name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    let _held = if dry_run { None } else { Some(hold(env, zone_name)?) };
    let (z, p, all) = steering_of(env, zone_name, provider)?;
    let of = weight_asked(&all, &n, rtype, id, weight).map_err(|e| bad(format!("set weight: {e}")))?;
    let was = of.weight.unwrap_or_default();
    let line = format!("set-weight {} {} {} {was} -> {weight}", of.name, of.rtype, of.id);
    let mut v = json!({"zone": z.zone, "provider": z.provider, "name": of.name, "type": of.rtype, "set": of.id, "was": was, "weight": weight, "changes": usize::from(was != weight), "dry_run": dry_run});
    if was == weight {
        say(1021, &[("zone", &z.zone), ("unchanged", "1")]);
        out(output, &v, &steering_table(&all));
        return Ok(ExitCode::SUCCESS);
    }
    // the whole group as it was goes into the digest: an approval holds for this distribution only
    let group = all.iter().filter(|s| (&s.name, &s.rtype) == (&of.name, &of.rtype)).map(|s| format!("{} {}", s.id, s.weight.unwrap_or_default()));
    let digest = plan::digest_of_lines(&z.zone, std::iter::once(line.clone()).chain(group));
    v["digest"] = json!(digest);
    let mut after = all.clone();
    after.iter_mut().filter(|s| *s == of).for_each(|s| s.weight = Some(weight));
    after.retain(|s| (&s.name, &s.rtype) == (&of.name, &of.rtype));
    let text = steering_table(&after);
    if dry_run {
        let eyes = if z.production { format!("; four eyes: --verb set-weight --param changes={digest}") } else { String::new() };
        let right = if env.zone_rights { format!("; the right: change on {}", zone_object(&z.zone)) } else { String::new() };
        command_spec::dry_run::say("dnsm", "set weight", 8120, &[("command", "aoex dnsm set weight"), ("summary", &format!("{line} at {} for {}, digest {digest}{eyes}{right}", z.provider, z.zone))]);
        out(output, &v, &text);
        return Ok(ExitCode::SUCCESS);
    }
    let right = zone_right(env, &z)?;
    say(1029, &[("via", &right)]);
    let via = four_eyes(env, &z, "set-weight", &digest, approval)?;
    say(1007, &[("via", &via)]);
    let lost = |e: std::io::Error| format!("the audit {}: {e}", env.paths.audit.display());
    audit::writable(&env.paths.audit).map_err(|e| bad(format!("{} — nothing made", lost(e))))?;
    let made = p.set_weight(&z.zone, of, weight);
    let err = made.as_ref().err().cloned().unwrap_or_default();
    let kept = audit::append(&env.paths.audit, &audit::weight_line(&z.zone, &z.provider, of, weight, &digest, approval, &err)).map_err(lost);
    if let Err(e) = &kept {
        say(1026, &[("reason", &format!("{line} is made or tried and not in the audit: {e}"))]);
    }
    match &made {
        Ok(()) => say(1008, &[("line", &line)]),
        Err(e) => say(1009, &[("line", &line), ("reason", e)]),
    }
    v["applied"] = json!(usize::from(made.is_ok()));
    v["four_eyes"] = json!(via);
    out(output, &v, &text);
    Ok(if made.is_ok() && kept.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

// ── drift ────────────────────────────────────────────────────────────

/// THE NOTICE of a zone that drifted, or of its drift's end.
pub fn drift_notice(zone: &str, provider: &str, changes: usize, conflicts: usize, digest: &str, lines: &[String]) -> fndn_prim::call::ntfr::Notice {
    use fndn_prim::call::ntfr::Notice;
    let key = format!("dnsm.zone.drift:{zone}");
    if changes == 0 && conflicts == 0 {
        return Notice::new("dnsm.zone.drift.resolved", "info", format!("dnsm: {zone} holds its desired state again"))
            .text(format!("the provider {provider} holds what the zone's desired-state file says"))
            .label("zone", zone)
            .field("provider", provider)
            .dedup(key)
            .context();
    }
    Notice::new("dnsm.zone.drift", "warning", format!("dnsm: {zone} drifted from its desired state — {changes} change(s), {conflicts} conflict(s)"))
        .text(format!("the provider {provider} differs from the desired-state file (digest {digest}):\n{}\nreview: aoex dnsm plan zone --zone {zone}; make it so: aoex dnsm apply zone --zone {zone} --dry-run false", lines.join("\n")))
        .label("zone", zone)
        .field("provider", provider)
        .field("digest", digest)
        .field("command", "check drift")
        .dedup(key)
        .context()
}

/// What check drift found of one zone (all its targets).
struct Drift {
    changes: Vec<(String, Change)>,
    conflicts: Vec<String>,
    digest: String,
}

pub fn check_drift(env: &Env, only: &str, notify: bool, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let mut zones: Vec<String> = Vec::new();
    let mut bad_files: Vec<(String, String)> = Vec::new();
    if !only.is_empty() {
        dnsm_core::model::check_zone(only).map_err(|e| fail(3, 1002, &[("zone", only), ("reason", &e)]))?;
        zones.push(only.to_string());
    } else if let Ok(rd) = std::fs::read_dir(&env.paths.zones) {
        for f in rd.flatten() {
            let p = f.path();
            if p.extension().and_then(|x| x.to_str()) == Some("yaml") {
                match DesiredFile::read(&p) {
                    Ok(d) => zones.push(d.zone),
                    Err(e) => bad_files.push((p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), e)),
                }
            }
        }
    }
    zones.sort();
    zones.dedup();
    let state_file = env.paths.audit.with_file_name("drift.json");
    let before: BTreeMap<String, Value> = std::fs::read_to_string(&state_file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let mut after = before.clone();
    let (mut rows, mut drifted, mut unread) = (Vec::new(), 0usize, 0usize);
    for (z, e) in &bad_files {
        say(1015, &[("file", &env.paths.zone_file(z).display().to_string()), ("reason", e)]);
        unread += 1;
        rows.push(json!({"zone": z, "provider": "", "drift": false, "error": e, "changes": 0, "conflicts": 0, "digest": "", "notified": ""}));
    }
    for z in &zones {
        let planned = zone(env, &cfg, z, "", "").and_then(|ctx| {
            let (plans, digest) = zone_plans(env, &cfg, &ctx)?;
            let mut changes = Vec::new();
            let mut conflicts = Vec::new();
            let drifted: Vec<String> = plans.iter().filter(|t| !t.plan.changes.is_empty() || !t.plan.conflicts.is_empty()).map(|t| t.target.provider.clone()).collect();
            for t in plans {
                let pre = if ctx.multi() { format!("{}: ", t.target.provider) } else { String::new() };
                changes.extend(t.plan.changes.into_iter().map(|c| (pre.clone(), c)));
                conflicts.extend(t.plan.conflicts.into_iter().map(|c| format!("{pre}{c}")));
            }
            let at = if ctx.multi() && !drifted.is_empty() { drifted.join(", ") } else { ctx.provider.clone() };
            Ok((ctx, changes, conflicts, digest, at))
        });
        match planned {
            Ok((ctx, changes, conflicts, digest, at)) => {
                let p = Drift { changes, conflicts, digest };
                let lines: Vec<String> = p.changes.iter().map(|(pre, c)| format!("{pre}{}", c.line())).chain(p.conflicts.iter().map(|c| format!("conflict: {c}"))).collect();
                let drift = !p.changes.is_empty() || !p.conflicts.is_empty();
                let was = before.get(z).is_some_and(|v| v["drift"] == true);
                let mut told = String::new();
                if notify && (drift || was) {
                    let n = drift_notice(z, &at, p.changes.len(), p.conflicts.len(), &p.digest, &lines);
                    let sent = fndn_prim::call::ntfr::send(&n);
                    for l in sent.lines(&n, fndn_prim::call::ntfr::Style { prefix: "DNSM1031I notify", ..Default::default() }) {
                        eprintln!("{l}");
                    }
                    told = n.event.clone();
                }
                if drift {
                    drifted += 1;
                    say(1030, &[("zone", z), ("provider", &at), ("changes", &p.changes.len().to_string()), ("conflicts", &p.conflicts.len().to_string()), ("digest", &p.digest)]);
                }
                if drift {
                    after.insert(z.clone(), json!({"drift": true, "digest": p.digest, "at": audit::now_rfc3339()}));
                } else {
                    after.remove(z);
                }
                rows.push(json!({"zone": z, "provider": ctx.provider, "drift": drift, "changes": p.changes.len(), "conflicts": p.conflicts.len(), "digest": p.digest, "lines": lines, "notified": told}));
            }
            Err(Fail(_, m)) => {
                eprintln!("{m}");
                unread += 1;
                rows.push(json!({"zone": z, "provider": "", "drift": false, "error": m, "changes": 0, "conflicts": 0, "digest": "", "notified": ""}));
            }
        }
    }
    if notify {
        if let Some(dir) = state_file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = fndn_prim::durable::atomic_write(&state_file, serde_json::to_string_pretty(&after).unwrap_or_default().as_bytes(), 0o600) {
            say(1026, &[("reason", &format!("{}: {e} — a drift told now is told again", state_file.display()))]);
        }
    }
    let text = table(
        &["ZONE", "PROVIDER", "DRIFT", "CHANGES", "DIGEST", "NOTIFIED"],
        &rows
            .iter()
            .map(|r| {
                vec![
                    s(r, "zone"),
                    s(r, "provider"),
                    if r.get("error").is_some() { "not read".into() } else if r["drift"] == true { "yes".into() } else { "no".into() },
                    s(r, "changes"),
                    if s(r, "digest").is_empty() { "-".into() } else { s(r, "digest") },
                    if s(r, "notified").is_empty() { "-".into() } else { s(r, "notified") },
                ]
            })
            .collect::<Vec<_>>(),
    );
    out(output, &json!({"zones": rows, "drifted": drifted, "unread": unread}), &text);
    say(1032, &[("count", &(zones.len() + bad_files.len()).to_string()), ("drifted", &drifted.to_string()), ("unread", &unread.to_string())]);
    Ok(if drifted == 0 && unread == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

// ── import and export ────────────────────────────────────────────────

/// Which cluster's entries, and whether an answer without any object counts.
pub struct Cluster<'a> {
    pub name: &'a str,
    pub allow_empty: bool,
}

/// THE NAMES OF A CLUSTER into the zone's desired state: into a file of their own beside it. Nothing is sent to the
/// provider: plan zone and apply zone do, with their rights and their second person.
fn import_cluster(env: &Env, zone_name: &str, file: &str, cluster: Cluster, dry_run: bool, output: Output) -> Result<ExitCode, Fail> {
    use dnsm_core::{desired, kube};
    let bad = |f: &str, e: String| fail(3, 1015, &[("file", f), ("reason", &e)]);
    dnsm_core::config::check_name("cluster", cluster.name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    let _held = if dry_run { None } else { Some(hold(env, zone_name)?) };
    let own = env.paths.zone_file(zone_name);
    let own_s = own.display().to_string();
    if !own.exists() {
        return Err(bad(&own_s, format!("no such file — the cluster's names are entries beside it: aoex dnsm import zone --zone {zone_name} writes it from the provider")));
    }
    let text = match file {
        "" => return Err(bad("(empty)", "--from kubernetes reads the cluster's objects as JSON: name the file with --file, - = standard input".into())),
        "-" => std::io::read_to_string(std::io::stdin()),
        f => std::fs::read_to_string(f),
    }
    .map_err(|e| bad(file, e.to_string()))?;
    let found = kube::read(zone_name, &text).map_err(|e| bad(file, e))?;
    let target = desired::cluster_dir(&own, zone_name).join(format!("{}.yaml", cluster.name));
    let target_s = target.display().to_string();
    let before = if target.exists() { desired::cluster_file(&target, zone_name).map_err(|e| bad(&target_s, e))? } else { Default::default() };
    if found.objects == 0 && !before.records.is_empty() && !cluster.allow_empty {
        return Err(bad(file, format!("no Ingress, Route, HTTPRoute or load balancer Service in it, and {} entries of the cluster {} would go — --allow-empty true when that is so", before.records.len(), cluster.name)));
    }
    let next = kube::next(zone_name, &before, &found);
    // the zone as it reads with these entries: a rule they break is found before they are written
    let mut whole = DesiredFile::read_alone(&own).map_err(|e| bad(&own_s, e))?;
    let left = kube::beside(&mut whole.records, &mut whole.gone, vec![next.clone()]);
    whole.check().map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    for (name, why) in &found.refused {
        say(1038, &[("zone", zone_name), ("name", name), ("reason", why)]);
    }
    for (name, object) in &found.waiting {
        say(1039, &[("zone", zone_name), ("name", name), ("object", object)]);
    }
    for l in &left {
        say(1038, &[("zone", zone_name), ("name", l), ("reason", "the zone's own file names it: that entry stays")]);
    }
    let yaml = format!("# names of the cluster {} in {zone_name} — written by aoex dnsm import zone --from kubernetes, the next import writes it again\n{}", cluster.name, serde_yaml::to_string(&next).unwrap_or_default());
    let v = json!({"zone": zone_name, "from": "kubernetes", "cluster": cluster.name, "file": target_s, "records": next.records.len(), "gone": next.gone.len(), "waiting": found.waiting.len(), "refused": found.refused.len() + left.len(), "dry_run": dry_run});
    if dry_run {
        command_spec::dry_run::say("dnsm", "import zone", 8120, &[("command", "aoex dnsm import zone"), ("summary", &format!("{} record set(s) of the cluster {} would be written to {target_s}", next.records.len(), cluster.name))]);
        match output {
            Output::Text => print!("{yaml}"),
            o => out(o, &json!({"result": v, "desired": serde_json::to_value(&next).unwrap_or(Value::Null)}), ""),
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir).map_err(|e| bad(&dir.display().to_string(), e.to_string()))?;
    }
    fndn_prim::durable::atomic_write(&target, yaml.as_bytes(), 0o644).map_err(|e| bad(&target_s, e.to_string()))?;
    say(1037, &[("zone", zone_name), ("count", &next.records.len().to_string()), ("cluster", cluster.name), ("gone", &next.gone.len().to_string()), ("file", &target_s)]);
    out(output, &v, "");
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
pub fn import_zone(env: &Env, zone_name: &str, from: ImportFrom, file: &str, provider: &str, cluster: Cluster, dry_run: bool, output: Output) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    dnsm_core::model::check_zone(zone_name).map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &e)]))?;
    if from == ImportFrom::File && file.is_empty() {
        return Err(fail(3, 1015, &[("file", "(empty)"), ("reason", "--from file reads a zone file: name it with --file")]));
    }
    if from == ImportFrom::Kubernetes {
        return import_cluster(env, zone_name, file, cluster, dry_run, output);
    }
    let target = env.paths.zone_file(zone_name);
    if target.exists() && !dry_run {
        return Err(fail(3, 1017, &[("file", &target.display().to_string())]));
    }
    let (records, skipped, source, prov) = match from {
        ImportFrom::Kubernetes => unreachable!("its own way above"),
        ImportFrom::File => {
            let text = std::fs::read_to_string(file).map_err(|e| fail(3, 1015, &[("file", file), ("reason", &e.to_string())]))?;
            let r = zonefile::read(zone_name, &text).map_err(|e| fail(3, 1015, &[("file", file), ("reason", &e)]))?;
            let prov = zone_ctx(&cfg, &env.paths, Some(zone_name), None, provider).map(|z| z.provider).ok();
            (r.records, r.skipped, format!("the zone file {file}"), prov)
        }
        ImportFrom::Provider => {
            let z = zone(env, &cfg, zone_name, "", provider)?;
            let p = make_provider(&cfg, &z.provider, env.timeout)?;
            (records_of(p.as_ref(), &z.provider, &z.zone)?, Vec::new(), format!("the provider {}", z.provider), Some(z.provider))
        }
    };
    if !skipped.is_empty() {
        let mut types = skipped.clone();
        types.sort();
        types.dedup();
        say(1019, &[("count", &skipped.len().to_string()), ("types", &types.join(", "))]);
    }
    // the provider written into the file only where dnsm.yaml does not name it for the zone;
    // production stays where it is said (dnsm.yaml), else the default (true)
    let named = cfg.zones.get(zone_name).and_then(|e| e.provider.as_deref());
    let f = DesiredFile::of_records(zone_name, prov.as_deref().filter(|p| named != Some(*p)), None, &records);
    let text = format!("# the desired state of {zone_name} — imported from {source} by aoex dnsm import zone; edit it, then `aoex dnsm plan zone --zone {zone_name}`\n{}", f.to_yaml());
    f.check().map_err(|e| fail(3, 1002, &[("zone", zone_name), ("reason", &format!("the imported records break the zone's rules: {e}"))]))?;
    let v = json!({"zone": zone_name, "from": source, "file": target.display().to_string(), "records": records.len(), "skipped": skipped, "dry_run": dry_run});
    if dry_run {
        command_spec::dry_run::say(
            "dnsm",
            "import zone",
            8120,
            &[("command", "aoex dnsm import zone"), ("summary", &format!("{} record(s) from {source} would be written to {}", records.len(), target.display()))],
        );
        match output {
            Output::Text => print!("{text}"),
            o => out(o, &json!({"result": v, "desired": serde_yaml::from_str::<Value>(&f.to_yaml()).unwrap_or(Value::Null)}), ""),
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir).map_err(|e| fail(3, 1015, &[("file", &dir.display().to_string()), ("reason", &e.to_string())]))?;
    }
    fndn_prim::durable::atomic_write(&target, text.as_bytes(), 0o644).map_err(|e| fail(3, 1015, &[("file", &target.display().to_string()), ("reason", &e.to_string())]))?;
    say(1016, &[("zone", zone_name), ("count", &records.len().to_string()), ("from", &source), ("file", &target.display().to_string())]);
    out(output, &v, "");
    Ok(ExitCode::SUCCESS)
}

pub fn export_zone(env: &Env, zone_name: &str, from: ExportFrom, format: ExportFormat, file: &str, provider: &str) -> Result<ExitCode, Fail> {
    let cfg = config(env)?;
    let z = zone(env, &cfg, zone_name, "", provider)?;
    let records = match from {
        ExportFrom::Desired => z.own().map(|d| d.records).ok_or_else(|| fail(3, 1025, &[("zone", &z.zone), ("file", &env.paths.zone_file(&z.zone).display().to_string())]))?,
        ExportFrom::Provider => {
            let p = make_provider(&cfg, &z.provider, env.timeout)?;
            records_of(p.as_ref(), &z.provider, &z.zone)?
        }
    };
    let text = match format {
        ExportFormat::Bind => zonefile::write(&z.zone, &records),
        ExportFormat::Yaml => DesiredFile::of_records(&z.zone, Some(&z.provider), Some(z.production), &records).to_yaml(),
    };
    let fmt = match format {
        ExportFormat::Bind => "bind",
        ExportFormat::Yaml => "yaml",
    };
    if file.is_empty() {
        print!("{text}");
    } else {
        std::fs::write(file, &text).map_err(|e| fail(3, 1015, &[("file", file), ("reason", &e.to_string())]))?;
        say(1018, &[("zone", &z.zone), ("count", &records.len().to_string()), ("format", fmt), ("file", file)]);
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: list audit
    #[test]
    fn the_catalog_has_every_message_the_commands_emit() {
        for n in 1001..=1036 {
            assert!(!msg(n, &[]).contains("(no text)"), "DNSM{n}");
        }
        for n in [8001, 8002, 8003, 8004, 8120, 8121, 8122] {
            assert!(!msg(n, &[]).contains("(no text)"), "DNSM{n}");
        }
        assert!(msg(1020, &[("name", "wiki"), ("type", "A"), ("zone", "z.net")]).starts_with("DNSM1020E no record wiki A in z.net"));
    }

    // tests: list zones
    #[test]
    fn a_table_lines_up() {
        assert_eq!(table(&["A", "BB"], &[vec!["xyz".into(), "1".into()], vec!["ä".into(), "".into()]]), "A    BB\nxyz  1\nä");
    }

    // tests: check drift
    #[test]
    fn a_drifted_zone_is_one_warning_per_zone_and_its_end_a_resolve() {
        let n = drift_notice("example.net", "cloudns", 2, 0, "0123456789ab", &["add www 300 A 192.0.2.1".into()]);
        assert_eq!((n.event.as_str(), n.severity.as_str(), n.dedup.as_deref()), ("dnsm.zone.drift", "warning", Some("dnsm.zone.drift:example.net")));
        assert!(n.text.contains("add www 300 A 192.0.2.1") && n.labels.contains(&("zone".into(), "example.net".into())), "{n:?}");
        let r = drift_notice("example.net", "cloudns", 0, 0, "", &[]);
        assert_eq!((r.event.as_str(), r.dedup.as_deref()), ("dnsm.zone.drift.resolved", Some("dnsm.zone.drift:example.net")));
        assert!(n.args().windows(2).any(|w| w[0] == "--event" && w[1] == "dnsm.zone.drift"), "{:?}", n.args());
    }

    // tests: plan zone
    #[test]
    fn a_plan_says_nothing_to_change_or_its_changes_and_digest() {
        let d: Desired = serde_yaml::from_str::<DesiredFile>("zone: example.net\nttl: 300\nrecords:\n  - { name: www, type: A, value: 192.0.2.1 }\n").unwrap().check().unwrap();
        let p = plan::plan(&d, &[]);
        let t = plan_text(&p);
        assert!(t.contains("add  www   A     192.0.2.1  300") && t.contains(&format!("digest {}", p.digest)), "{t}");
        let none = plan::plan(&d, &d.records);
        assert!(plan_text(&none).starts_with("nothing to change in example.net"));
    }

    // tests: set weight
    // tests: list steering
    #[test]
    fn the_last_weight_stays_and_the_shares_are_told() {
        let s = |id: &str, w: Option<u32>| dnsm_core::provider::Steer { name: "www".into(), rtype: "A".into(), id: id.into(), policy: if w.is_some() { "weighted" } else { "failover" }.into(), place: String::new(), weight: w, health_check: String::new(), answers: vec![] };
        let all = [s("fra", Some(30)), s("ber", Some(10)), s("old", Some(0))];
        assert_eq!(all.iter().map(|x| share(&all, x).unwrap()).collect::<Vec<_>>(), [75, 25, 0]);
        assert!(weight_asked(&all, "www", "a", "fra", 0).is_ok());
        assert!(weight_asked(&all, "www", "A", "none", 5).is_err());
        let one = [s("fra", Some(30)), s("ber", Some(0))];
        assert!(weight_asked(&one, "www", "A", "fra", 0).unwrap_err().contains("every one of them answers again"));
        assert!(weight_asked(&[s("fra", None)], "www", "A", "fra", 5).unwrap_err().contains("failover"));
    }
}
