//! CLOUDFLARE: a zone's records through Cloudflare's API v4
//! (`https://api.cloudflare.com/client/v4`, JSON), one record at a time:
//!
//! - `GET /zones` (`name`, `page`, `per_page`) — the zones the API token
//!   reaches; a zone is found by its name unless the entry names its
//!   `zone_id` (then that one, its name checked);
//! - `GET /zones/<id>/dns_records` (`page`, `per_page`) — the records, page
//!   by page; MX with its `priority`, SRV and CAA as their `data`;
//! - `POST /zones/<id>/dns_records` — a record added (`proxied: false` for
//!   A, AAAA and CNAME: dnsm never turns Cloudflare's proxy on);
//! - `PATCH /zones/<id>/dns_records/<record>` — its time to live (a proxied
//!   record's is Cloudflare's own: refused, the proxy never touched);
//! - `DELETE /zones/<id>/dns_records/<record>`.
//!
//! THE LOGIN is an API token (`api_token_ref`, sent as a bearer token) —
//! by reference, never in a URL or a message. A time to live of 1 is
//! Cloudflare's "automatic". The rate limit (1 200 requests in 5 minutes
//! per user) is waited out and asked again.

use std::collections::HashMap;
use std::sync::Mutex;

use dnsm_core::model::{canon_value, RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider, Signing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::http::{check_url, enc, status_meaning, Http, Reply, Req};
use crate::sets::{fqdn_dot, name_of, txt_quote, txt_unquote};

fn default_api() -> String {
    "https://api.cloudflare.com/client/v4".into()
}
fn default_retries() -> u32 {
    3
}

/// A Cloudflare provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// The reference to the API token (Zone:Read and DNS:Edit on the zones).
    pub api_token_ref: String,
    /// The one zone this entry speaks to (its 32-character id); without it a
    /// zone is found by its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// The API's address (https; plain http only on the loopback, for a
    /// stand-in).
    #[serde(default = "default_api")]
    pub api: String,
    /// How often a rate-limited call is asked again.
    #[serde(default = "default_retries")]
    pub retries: u32,
}

impl CloudflareConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<CloudflareConfig, String> {
        let c: CloudflareConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("cloudflare: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// A reference, an https API, a zone id of its form.
    pub fn validate(&self) -> Result<(), String> {
        dnsm_core::secret::check("cloudflare api_token_ref", &self.api_token_ref)?;
        if let Some(id) = &self.zone_id {
            check_id("zone_id", id)?;
        }
        if self.retries > 10 {
            return Err("cloudflare retries: 0 to 10".into());
        }
        check_url("cloudflare api", &self.api)
    }
}

fn check_id(what: &str, id: &str) -> Result<(), String> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("cloudflare {what}: Cloudflare's id of 32 hexadecimal characters"))
    }
}

/// What Cloudflare's answer means for the estate.
pub fn meaning(status: u16, codes: &[i64]) -> Option<String> {
    let login = "the API token the entry names (api_token_ref) — a token revoked, expired, or used from an address outside its IP filter is refused";
    if status == 401 || codes.iter().any(|c| [9109, 9103, 9106, 6003, 6111, 10001].contains(c)) {
        Some(format!("the login was refused — check {login}"))
    } else if status == 403 || codes.contains(&10000) {
        Some("the API token has no rights to this zone — it needs Zone:Read and DNS:Edit for it".into())
    } else if status == 429 || codes.contains(&971) || codes.contains(&10429) {
        Some("Cloudflare's rate limit was reached (1 200 requests in 5 minutes per user)".into())
    } else if codes.iter().any(|c| [81057, 81058].contains(c)) {
        Some("an identical record is there already".into())
    } else if codes.contains(&81053) {
        Some("a CNAME cannot stand beside other records of its name".into())
    } else {
        status_meaning(status, login, "it needs Zone:Read and DNS:Edit for it")
    }
}

fn limited(r: &Reply) -> bool {
    r.status == 429
}

/// The provider of one configuration entry.
pub struct Cloudflare {
    api: String,
    pub(crate) http: Http,
    token: Zeroizing<String>,
    zone_id: Option<String>,
    zone_ids: Mutex<HashMap<String, String>>,
    left: Leaves,
}

/// The canonical record of one of Cloudflare's; `Ok(None)` for a type dnsm
/// does not manage (HTTPS, SVCB, LOC, …).
pub fn record_of(zone: &str, r: &Value) -> Result<Option<Record>, String> {
    let Ok(t) = RType::parse(r["type"].as_str().unwrap_or("")) else { return Ok(None) };
    if !crate::TYPES.contains(&t) {
        return Ok(None);
    }
    let rname = r["name"].as_str().unwrap_or("");
    let name = name_of(zone, rname)?;
    let content = r["content"].as_str().unwrap_or("");
    let d = &r["data"];
    let n = |v: &Value| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)).unwrap_or_default();
    let value = match t {
        RType::Mx => format!("{} {}", n(&r["priority"]), content),
        RType::Srv if d.is_object() => format!("{} {} {} {}", n(&d["priority"]), n(&d["weight"]), n(&d["port"]), d["target"].as_str().unwrap_or(".")),
        RType::Srv => format!("{} {content}", n(&r["priority"])),
        RType::Caa if d.is_object() => format!("{} {} \"{}\"", n(&d["flags"]), d["tag"].as_str().unwrap_or(""), d["value"].as_str().unwrap_or("")),
        RType::Txt => txt_unquote(content),
        _ => content.to_string(),
    };
    let what = |e: String| format!("cloudflare record {} ({rname} {t}): {e}", r["id"].as_str().unwrap_or("?"));
    let value = canon_value(zone, t, &value).map_err(what)?;
    let ttl = r["ttl"].as_u64().filter(|t| *t >= 1 && *t <= u32::MAX as u64).ok_or_else(|| what("a ttl that is no number".into()))? as u32;
    Ok(Some(Record { name, rtype: t, value, ttl, id: r["id"].as_str().map(String::from) }))
}

/// The body that adds `r` (never proxied).
pub fn body_of(zone: &str, r: &Record) -> Value {
    let p: Vec<&str> = r.value.split(' ').collect();
    let mut b = json!({"type": r.rtype.word(), "name": dnsm_core::model::fqdn(zone, &r.name), "ttl": r.ttl, "comment": "aoex dnsm"});
    let num = |s: &str| s.parse::<u64>().unwrap_or(0);
    match (r.rtype, p.as_slice()) {
        (RType::Mx, [pr, h]) => {
            b["priority"] = json!(num(pr));
            b["content"] = json!(h);
        }
        (RType::Srv, [pr, w, port, h]) => b["data"] = json!({"priority": num(pr), "weight": num(w), "port": num(port), "target": h}),
        (RType::Caa, _) => {
            let mut it = r.value.splitn(3, ' ');
            let (f, tag, v) = (it.next().unwrap_or("0"), it.next().unwrap_or(""), it.next().unwrap_or("").trim_matches('"'));
            b["data"] = json!({"flags": num(f), "tag": tag, "value": v});
        }
        (RType::Txt, _) => b["content"] = json!(txt_quote(&r.value)),
        (RType::A | RType::Aaaa | RType::Cname, _) => {
            b["content"] = json!(r.value);
            b["proxied"] = json!(false);
        }
        _ => b["content"] = json!(r.value),
    }
    b
}

impl Cloudflare {
    /// The provider, its API token read from its reference now.
    pub fn new(cfg: &CloudflareConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let token = dnsm_core::secret::read("cloudflare api_token_ref", &cfg.api_token_ref, "a Cloudflare API token")?;
        if token.is_empty() || token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("cloudflare api_token_ref {}: an API token is one word of printable characters", cfg.api_token_ref));
        }
        let http = Http::new("cloudflare", timeout_secs, cfg.retries)?;
        http.hide(&token);
        Ok(Cloudflare { api: cfg.api.trim_end_matches('/').to_string(), http, token, zone_id: cfg.zone_id.clone(), zone_ids: Mutex::default(), left: Leaves::default() })
    }

    /// One call; its `result` (and `result_info`), or the refusal.
    fn call(&self, what: &str, method: &'static str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}{path}", self.api);
        let make = || -> Result<Req, String> {
            let r = Req::new(method, url.clone()).header("authorization", &format!("Bearer {}", self.token.as_str()));
            Ok(match body {
                Some(b) => r.json(b),
                None => r,
            })
        };
        let rep = self.http.call(what, &make, &limited)?;
        let v = rep.json();
        if !rep.ok() || v["success"] == json!(false) {
            let errs = v["errors"].as_array().cloned().unwrap_or_default();
            let codes: Vec<i64> = errs.iter().filter_map(|e| e["code"].as_i64()).collect();
            let words = errs.iter().map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("; ");
            return Err(self.http.refused(what, &rep, &words, meaning(rep.status, &codes)));
        }
        if v.is_null() {
            return Err(self.http.refused(what, &rep, "an answer that is not JSON", None));
        }
        Ok(v)
    }

    /// Every page of `path` (a list).
    fn pages(&self, what: &str, path: &str, per_page: u32) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let sep = if path.contains('?') { '&' } else { '?' };
        for page in 1..=1000u32 {
            let v = self.call(what, "GET", &format!("{path}{sep}page={page}&per_page={per_page}"), None)?;
            let rows = v["result"].as_array().cloned().unwrap_or_default();
            let n = rows.len();
            out.extend(rows);
            let total = v["result_info"]["total_pages"].as_u64().unwrap_or(1);
            if page as u64 >= total || n == 0 {
                break;
            }
        }
        Ok(out)
    }

    fn zone_id(&self, zone: &str) -> Result<String, String> {
        if let Some(id) = self.zone_ids.lock().unwrap_or_else(|e| e.into_inner()).get(zone) {
            return Ok(id.clone());
        }
        let id = match &self.zone_id {
            Some(id) => {
                let v = self.call("zone", "GET", &format!("/zones/{id}"), None)?;
                let name = v["result"]["name"].as_str().unwrap_or("").to_ascii_lowercase();
                if name != zone {
                    return Err(format!("cloudflare: the zone {id} (zone_id) is {name}, not {zone}"));
                }
                id.clone()
            }
            None => {
                let rows = self.call("zones", "GET", &format!("/zones?name={}", enc(zone)), None)?;
                let found: Vec<String> = rows["result"].as_array().into_iter().flatten().filter(|z| z["name"].as_str().map(|n| n.eq_ignore_ascii_case(zone)).unwrap_or(false)).filter_map(|z| z["id"].as_str().map(String::from)).collect();
                match found.as_slice() {
                    [id] => {
                        check_id("zone id", id)?;
                        id.clone()
                    }
                    [] => return Err(format!("cloudflare: no zone {zone} this API token reaches")),
                    many => return Err(format!("cloudflare: {} zones are named {zone} — name the one meant in zone_id", many.len())),
                }
            }
        };
        self.zone_ids.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), id.clone());
        Ok(id)
    }

    /// The record's id: its own, else found by its value.
    fn id_of(&self, zone: &str, r: &Record) -> Result<Option<String>, String> {
        if let Some(id) = &r.id {
            check_id("record id", id)?;
            return Ok(Some(id.clone()));
        }
        Ok(self.list_records(zone)?.into_iter().find(|x| x.key() == r.key()).and_then(|x| x.id))
    }
}

fn zone_info(z: &Value) -> ZoneInfo {
    let kind = match z["type"].as_str().unwrap_or("full") {
        "full" => "primary",
        "secondary" => "secondary",
        other => other,
    };
    ZoneInfo { name: z["name"].as_str().unwrap_or("").to_ascii_lowercase(), kind: kind.to_string(), records: None }
}

impl Provider for Cloudflare {
    fn kind(&self) -> &'static str {
        "cloudflare"
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        if let Some(id) = &self.zone_id {
            let v = self.call("zone", "GET", &format!("/zones/{id}"), None)?;
            return Ok(vec![zone_info(&v["result"])]);
        }
        let mut z: Vec<ZoneInfo> = self.pages("zones", "/zones", 50)?.iter().map(zone_info).collect();
        z.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(z)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let id = self.zone_id(zone)?;
        let mut out = Vec::new();
        self.left.begin();
        for r in self.pages("dns_records", &format!("/zones/{id}/dns_records"), 100)? {
            match record_of(zone, &r) {
                Ok(rec) => out.extend(rec),
                Err(e) => self.left.push(zone, r["name"].as_str().unwrap_or(""), r["type"].as_str().unwrap_or(""), &e),
            }
        }
        out.sort();
        Ok(out)
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        crate::writes("cloudflare", record.rtype)?;
        self.check_ttl(record.ttl)?;
        let id = self.zone_id(zone)?;
        let v = self.call("create dns_record", "POST", &format!("/zones/{id}/dns_records"), Some(&body_of(zone, record)))?;
        Ok(v["result"]["id"].as_str().map(String::from))
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        crate::writes("cloudflare", record.rtype)?;
        let Some(rid) = self.id_of(zone, record)? else { return Ok(()) };
        let id = self.zone_id(zone)?;
        self.call("delete dns_record", "DELETE", &format!("/zones/{id}/dns_records/{rid}"), None).map(|_| ())
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        crate::writes("cloudflare", record.rtype)?;
        self.check_ttl(ttl)?;
        let rid = self.id_of(zone, record)?.ok_or_else(|| format!("cloudflare edit dns_record: no record {} in {zone}", record.line()))?;
        let id = self.zone_id(zone)?;
        let v = self.call("edit dns_record", "PATCH", &format!("/zones/{id}/dns_records/{rid}"), Some(&json!({"ttl": ttl})))?;
        if v["result"]["proxied"] == json!(true) && v["result"]["ttl"].as_u64() != Some(ttl as u64) {
            return Err(format!("cloudflare edit dns_record: {} is proxied by Cloudflare — its time to live is Cloudflare's own (automatic); dnsm never touches the proxy", fqdn_dot(zone, &record.name)));
        }
        Ok(())
    }

    fn signing(&self, zone: &str) -> Result<Signing, String> {
        let id = self.zone_id(zone)?;
        let v = self.call("dnssec", "GET", &format!("/zones/{id}/dnssec"), None)?;
        let r = &v["result"];
        let state = r["status"].as_str().ok_or_else(|| format!("cloudflare dnssec {zone}: an answer without its status"))?;
        // `pending`: signed already, the parent's DS is waited for
        Ok(Signing { enabled: matches!(state, "active" | "pending"), state: state.to_string(), ds: r["ds"].as_str().filter(|d| !d.is_empty()).map(|d| vec![d.to_string()]).unwrap_or_default() })
    }

    fn set_signing(&self, zone: &str, on: bool) -> Result<(), String> {
        let id = self.zone_id(zone)?;
        self.call("dnssec", "PATCH", &format!("/zones/{id}/dnssec"), Some(&json!({"status": if on { "active" } else { "disabled" }}))).map(|_| ())
    }

    fn check_ttl(&self, ttl: u32) -> Result<(), String> {
        if ttl == 1 || (30..=86_400).contains(&ttl) {
            Ok(())
        } else {
            Err(format!("ttl {ttl}: Cloudflare takes 1 (automatic) or 60 to 86400 seconds (30 for an Enterprise zone)"))
        }
    }
}
