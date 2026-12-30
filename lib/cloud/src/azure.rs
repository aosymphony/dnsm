//! AZURE DNS: a zone's record sets through Azure Resource Manager
//! (`https://management.azure.com/subscriptions/<s>/resourceGroups/<g>/providers/Microsoft.Network/dnsZones/…`,
//! api-version 2018-05-01, JSON):
//!
//! - `GET dnsZones` — the zones of the resource group (`nextLink` followed
//!   only on the API's own origin);
//! - `GET dnsZones/<zone>/recordsets` — every record set; SOA and alias
//!   sets (a `targetResource`) are left out and never touched;
//! - `GET | PUT | DELETE dnsZones/<zone>/<TYPE>/<name>` — one set: read,
//!   written whole (`ARecords`, `AAAARecords`, `CNAMERecord`, `TXTRecords`,
//!   `MXRecords`, `caaRecords`, `SRVRecords`, `NSRecords`, `PTRRecords`),
//!   or deleted.
//!
//! THE LOGIN is an app registration's client credentials: `client_id_ref`
//! and `client_secret_ref` by reference, the `tenant_id`, exchanged at
//! Entra ID (`login`, default `https://login.microsoftonline.com`) for a
//! bearer token of the scope `https://management.azure.com/.default`. The
//! app needs the role "DNS Zone Contributor" on the zone or its resource
//! group. Azure DNS publishes a change on all its name servers within
//! seconds and says nothing about it: `zone_updated` cannot say.

use dnsm_core::model::{canon_value, rel_name, RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider, Signing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::http::{check_url, enc, form, same_origin, status_meaning, Http, Reply, Req};
use crate::sets::{self, Set, SetStore};

fn default_login() -> String {
    "https://login.microsoftonline.com".into()
}
fn default_api() -> String {
    "https://management.azure.com".into()
}
fn default_retries() -> u32 {
    3
}

/// The api-version spoken.
pub const API_VERSION: &str = "2018-05-01";
/// The first version of the API with the signing of a zone (`dnssecConfigs`).
pub const DNSSEC_API_VERSION: &str = "2023-07-01-preview";
/// The scope asked for (Azure Resource Manager).
pub const SCOPE: &str = "https://management.azure.com/.default";

/// An Azure DNS provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureConfig {
    /// The Entra ID tenant (its id or its domain).
    pub tenant_id: String,
    /// The subscription of the zones.
    pub subscription_id: String,
    /// The resource group of the zones.
    pub resource_group: String,
    /// The reference to the app registration's client id.
    pub client_id_ref: String,
    /// The reference to its client secret.
    pub client_secret_ref: String,
    /// Entra ID's address (https; plain http only on the loopback).
    #[serde(default = "default_login")]
    pub login: String,
    /// Azure Resource Manager's address (https; plain http only on the
    /// loopback).
    #[serde(default = "default_api")]
    pub api: String,
    /// How often a rate-limited call is asked again.
    #[serde(default = "default_retries")]
    pub retries: u32,
}

impl AzureConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<AzureConfig, String> {
        let c: AzureConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("azure: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// References only, https endpoints, ids of their form.
    pub fn validate(&self) -> Result<(), String> {
        dnsm_core::secret::check("azure client_id_ref", &self.client_id_ref)?;
        dnsm_core::secret::check("azure client_secret_ref", &self.client_secret_ref)?;
        let word = |s: &str, extra: &[u8], max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b));
        if !word(&self.tenant_id, b"-.", 128) {
            return Err("azure tenant_id: the tenant's id (a GUID) or its domain".into());
        }
        if !(self.subscription_id.len() == 36 && word(&self.subscription_id, b"-", 36)) {
            return Err("azure subscription_id: the subscription's id (a GUID)".into());
        }
        if !word(&self.resource_group, b"-._()", 90) || self.resource_group.ends_with('.') {
            return Err("azure resource_group: a resource group's name (letters, digits, - _ . ( ), up to 90)".into());
        }
        if self.retries > 10 {
            return Err("azure retries: 0 to 10".into());
        }
        check_url("azure login", &self.login)?;
        check_url("azure api", &self.api)
    }
}

/// What Azure's error code means for the estate.
pub fn meaning(status: u16, code: &str) -> Option<String> {
    let login = "the app registration's client id and secret the entry names (client_id_ref, client_secret_ref) and the tenant_id — a client secret expires";
    match code {
        "invalid_client" | "unauthorized_client" | "invalid_grant" | "AuthenticationFailed" | "InvalidAuthenticationToken" | "ExpiredAuthenticationToken" | "InvalidAuthenticationTokenTenant" => Some(format!("the login was refused — check {login}")),
        "invalid_request" if status == 400 => Some(format!("Entra ID refused the login — check {login}")),
        "AuthorizationFailed" | "LinkedAuthorizationFailed" => Some("the app has no rights to this zone — give it the role DNS Zone Contributor on the zone or its resource group".into()),
        "ResourceGroupNotFound" | "SubscriptionNotFound" | "InvalidSubscriptionId" => Some("the subscription or the resource group is not there — check subscription_id and resource_group".into()),
        "ParentResourceNotFound" | "ResourceNotFound" => Some("Azure DNS knows no such zone in the resource group".into()),
        "TooManyRequests" | "SubscriptionRequestsThrottled" => Some("Azure Resource Manager's rate limit was reached".into()),
        "PreconditionFailed" => Some("the record set changed meanwhile — plan again".into()),
        _ => status_meaning(status, login, "give it the role DNS Zone Contributor on the zone or its resource group"),
    }
}

fn limited(r: &Reply) -> bool {
    r.status == 429
}

/// The provider of one configuration entry.
pub struct Azure {
    api: String,
    zones_url: String,
    token_url: String,
    pub(crate) http: Http,
    client_id: Zeroizing<String>,
    client_secret: Zeroizing<String>,
    token: Mutex<Option<Zeroizing<String>>>,
    left: Leaves,
}

/// The JSON field of a type's records.
fn field(t: RType) -> Option<&'static str> {
    Some(match t.word() {
        "A" => "ARecords",
        "AAAA" => "AAAARecords",
        "CNAME" => "CNAMERecord",
        "TXT" => "TXTRecords",
        "MX" => "MXRecords",
        "CAA" => "caaRecords",
        "SRV" => "SRVRecords",
        "NS" => "NSRecords",
        "PTR" => "PTRRecords",
        _ => return None,
    })
}

fn num(v: &Value) -> String {
    v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)).unwrap_or_default()
}

/// A set that follows an Azure resource.
fn is_alias(rs: &Value) -> bool {
    rs["properties"]["targetResource"]["id"].as_str().is_some_and(|s| !s.is_empty())
}

/// The canonical set of one of Azure's record sets; `Ok(None)` for one dnsm
/// does not manage (SOA, an alias set, a type it does not know).
pub fn set_of(zone: &str, rs: &Value) -> Result<Option<Set>, String> {
    let ty = rs["type"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("");
    let Ok(t) = RType::parse(ty) else { return Ok(None) };
    if !crate::TYPES.contains(&t) {
        return Ok(None);
    }
    let Some(f) = field(t) else { return Ok(None) };
    let p = &rs["properties"];
    if is_alias(rs) {
        return Ok(None);
    }
    let rname = rs["name"].as_str().unwrap_or("@");
    let name = rel_name(zone, rname)?;
    let say = |e: String| format!("azure recordsets: {rname} {t}: {e}");
    let ttl = p["TTL"].as_u64().filter(|t| *t >= 1 && *t <= u32::MAX as u64).ok_or_else(|| say("a TTL that is no number".into()))? as u32;
    let raw: Vec<String> = match t.word() {
        "CNAME" => p[f]["cname"].as_str().map(|c| vec![c.to_string()]).unwrap_or_default(),
        _ => p[f]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| match t.word() {
                "A" => r["ipv4Address"].as_str().unwrap_or("").to_string(),
                "AAAA" => r["ipv6Address"].as_str().unwrap_or("").to_string(),
                "TXT" => r["value"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).collect::<String>(),
                "MX" => format!("{} {}", num(&r["preference"]), r["exchange"].as_str().unwrap_or(".")),
                "CAA" => format!("{} {} \"{}\"", num(&r["flags"]), r["tag"].as_str().unwrap_or(""), r["value"].as_str().unwrap_or("")),
                "SRV" => format!("{} {} {} {}", num(&r["priority"]), num(&r["weight"]), num(&r["port"]), r["target"].as_str().unwrap_or(".")),
                "NS" => r["nsdname"].as_str().unwrap_or("").to_string(),
                "PTR" => r["ptrdname"].as_str().unwrap_or("").to_string(),
                _ => String::new(),
            })
            .collect(),
    };
    let mut values = Vec::new();
    for v in raw {
        values.push(canon_value(zone, t, &v).map_err(say)?);
    }
    Ok(Some(Set { name, rtype: t, ttl, values, seen: rs["etag"].as_str().unwrap_or_default().to_string() }))
}

/// The `properties` of a set as Azure takes them.
pub fn properties_of(s: &Set) -> Value {
    let Some(f) = field(s.rtype) else { return json!({"TTL": s.ttl}) };
    let n = |x: &str| x.parse::<u64>().unwrap_or(0);
    let recs: Vec<Value> = s
        .values
        .iter()
        .map(|v| {
            let p: Vec<&str> = v.split(' ').collect();
            match (s.rtype.word(), p.as_slice()) {
                ("A", _) => json!({"ipv4Address": v}),
                ("AAAA", _) => json!({"ipv6Address": v}),
                ("TXT", _) => {
                    let mut parts = Vec::new();
                    let mut cur = String::new();
                    for c in v.chars() {
                        if cur.len() + c.len_utf8() > 255 {
                            parts.push(std::mem::take(&mut cur));
                        }
                        cur.push(c);
                    }
                    parts.push(cur);
                    json!({"value": parts})
                }
                ("MX", [pr, h]) => json!({"preference": n(pr), "exchange": h}),
                ("SRV", [pr, w, port, h]) => json!({"priority": n(pr), "weight": n(w), "port": n(port), "target": h}),
                ("CAA", _) => {
                    let mut it = v.splitn(3, ' ');
                    let (fl, tag, val) = (it.next().unwrap_or("0"), it.next().unwrap_or(""), it.next().unwrap_or("").trim_matches('"'));
                    json!({"flags": n(fl), "tag": tag, "value": val})
                }
                ("NS", _) => json!({"nsdname": v}),
                ("PTR", _) => json!({"ptrdname": v}),
                _ => json!({}),
            }
        })
        .collect();
    let mut p = json!({"TTL": s.ttl});
    if s.rtype == RType::Cname {
        p[f] = json!({"cname": s.values.first().cloned().unwrap_or_default()});
    } else {
        p[f] = Value::Array(recs);
    }
    p
}

impl Azure {
    /// The provider, its client credentials read from their references now.
    pub fn new(cfg: &AzureConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let client_id = dnsm_core::secret::read("azure client_id_ref", &cfg.client_id_ref, "an Azure app registration")?;
        if client_id.is_empty() || client_id.len() > 64 || !client_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!("azure client_id_ref {}: a client id is a GUID", cfg.client_id_ref));
        }
        let client_secret = dnsm_core::secret::read("azure client_secret_ref", &cfg.client_secret_ref, "an Azure app registration")?;
        let http = Http::new("azure", timeout_secs, cfg.retries)?;
        // the client id is held by reference too: Entra ID repeats it in its refusals
        http.hide(&client_id);
        http.hide(&client_secret);
        let api = cfg.api.trim_end_matches('/').to_string();
        Ok(Azure {
            zones_url: format!("{api}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/dnsZones", cfg.subscription_id, enc(&cfg.resource_group)),
            token_url: format!("{}/{}/oauth2/v2.0/token", cfg.login.trim_end_matches('/'), cfg.tenant_id),
            api,
            http,
            client_id,
            client_secret,
            token: Mutex::new(None),
            left: Leaves::default(),
        })
    }

    /// The bearer token, asked of Entra ID once.
    fn bearer(&self) -> Result<Zeroizing<String>, String> {
        if let Some(t) = self.token.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Ok(t.clone());
        }
        let body = Zeroizing::new(form(&[("grant_type", "client_credentials"), ("client_id", self.client_id.as_str()), ("client_secret", self.client_secret.as_str()), ("scope", SCOPE)]));
        let make = || -> Result<Req, String> {
            let mut r = Req::new("POST", self.token_url.clone()).header("content-type", "application/x-www-form-urlencoded");
            r.body = body.to_vec();
            Ok(r)
        };
        let rep = self.http.call("token", &make, &limited)?;
        let v = rep.json();
        let Some(t) = v["access_token"].as_str().filter(|_| rep.ok()).map(|t| Zeroizing::new(t.to_string())) else {
            let err = v["error"].as_str().unwrap_or("");
            let desc = v["error_description"].as_str().unwrap_or("");
            // Entra ID's description: its first line (AADSTS… and what it means)
            let words = format!("{err}: {}", desc.lines().next().unwrap_or(""));
            return Err(self.http.refused("token", &rep, &words, meaning(rep.status, err)));
        };
        self.http.hide(&t);
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = Some(t.clone());
        Ok(t)
    }

    /// One call; the answer whatever its status (the caller says what a
    /// refusal is), a transport failure as an error.
    fn send(&self, what: &str, method: &'static str, url: &str, body: Option<&Value>) -> Result<Reply, String> {
        self.send_if(what, method, url, body, None)
    }

    /// [`Azure::send`] under a condition (`If-Match`, `If-None-Match`): 412 when it does not hold.
    fn send_if(&self, what: &str, method: &'static str, url: &str, body: Option<&Value>, only: Option<(&str, &str)>) -> Result<Reply, String> {
        let t = self.bearer()?;
        let make = || -> Result<Req, String> {
            let mut r = Req::new(method, url.to_string()).header("authorization", &format!("Bearer {}", t.as_str()));
            if let Some((k, v)) = only {
                r = r.header(k, v);
            }
            Ok(match body {
                Some(b) => r.json(b),
                None => r,
            })
        };
        self.http.call(what, &make, &limited)
    }

    fn refusal(&self, what: &str, rep: &Reply) -> String {
        let v = rep.json();
        let code = v["error"]["code"].as_str().unwrap_or("");
        let words = format!("{code}: {}", v["error"]["message"].as_str().unwrap_or(""));
        self.http.refused(what, rep, words.trim_start_matches(": "), meaning(rep.status, code))
    }

    fn call(&self, what: &str, method: &'static str, url: &str, body: Option<&Value>) -> Result<Value, String> {
        let rep = self.send(what, method, url, body)?;
        if !rep.ok() {
            return Err(self.refusal(what, &rep));
        }
        Ok(rep.json())
    }

    /// Every page of a list (`value`, `nextLink` on the API's origin only).
    fn pages(&self, what: &str, url: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut next = url.to_string();
        for _ in 0..10_000 {
            let v = self.call(what, "GET", &next, None)?;
            out.extend(v["value"].as_array().cloned().unwrap_or_default());
            match v["nextLink"].as_str() {
                Some(l) if !l.is_empty() => {
                    if !same_origin(&self.api, l) {
                        return Err(format!("azure {what}: a next page on another origin than the api — not followed (the token is never sent elsewhere)"));
                    }
                    next = l.to_string();
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// The zone's one DNSSEC configuration (there = signed).
    fn dnssec_url(&self, zone: &str) -> String {
        format!("{}/{}/dnssecConfigs/default?api-version={DNSSEC_API_VERSION}", self.zones_url, enc(zone))
    }

    fn set_url(&self, zone: &str, name: &str, t: RType) -> String {
        format!("{}/{}/{}/{}?api-version={API_VERSION}", self.zones_url, enc(zone), t.word(), enc(name))
    }
}

impl SetStore for Azure {
    fn get_set(&self, zone: &str, name: &str, t: RType) -> Result<Option<Set>, String> {
        let rep = self.send("recordset", "GET", &self.set_url(zone, name, t), None)?;
        if rep.status == 404 && !rep.body.contains("ParentResourceNotFound") && !rep.body.contains("ResourceGroupNotFound") {
            return Ok(None);
        }
        if !rep.ok() {
            return Err(self.refusal("recordset", &rep));
        }
        let rs = rep.json();
        if is_alias(&rs) {
            return Err(format!("azure recordset {name} {t}: an alias, dnsm does not change it"));
        }
        set_of(zone, &rs).map_err(|e| format!("azure {e}"))?.map(Some).ok_or_else(|| format!("azure recordset {name} {t}: an answer that is no record set"))
    }

    fn put_set(&self, zone: &str, old: Option<&Set>, new: Option<&Set>) -> Result<(), String> {
        // the etag of the set as read: somebody's change since then is a 412, not overwritten
        let only = match old {
            Some(o) if !o.seen.is_empty() => Some(("if-match", o.seen.as_str())),
            Some(_) => None,
            None => Some(("if-none-match", "*")),
        };
        let (what, rep) = match (old, new) {
            (_, Some(n)) => ("put recordset", self.send_if("put recordset", "PUT", &self.set_url(zone, &n.name, n.rtype), Some(&json!({"properties": properties_of(n)})), only)?),
            (Some(o), None) => ("delete recordset", self.send_if("delete recordset", "DELETE", &self.set_url(zone, &o.name, o.rtype), None, only)?),
            (None, None) => return Ok(()),
        };
        if rep.ok() {
            Ok(())
        } else {
            Err(self.refusal(what, &rep))
        }
    }
}

impl Provider for Azure {
    fn kind(&self) -> &'static str {
        "azure"
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        let mut z: Vec<ZoneInfo> = self
            .pages("dnsZones", &format!("{}?api-version={API_VERSION}", self.zones_url))?
            .iter()
            .map(|z| ZoneInfo {
                name: z["name"].as_str().unwrap_or("").to_ascii_lowercase(),
                kind: if z["properties"]["zoneType"].as_str() == Some("Private") { "private".into() } else { "primary".into() },
                records: z["properties"]["numberOfRecordSets"].as_u64(),
            })
            .collect();
        z.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(z)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let mut sets = Vec::new();
        self.left.begin();
        for rs in self.pages("recordsets", &format!("{}/{}/recordsets?api-version={API_VERSION}&%24top=100", self.zones_url, enc(zone)))? {
            let ty = rs["type"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("");
            match set_of(zone, &rs) {
                Ok(Some(s)) => sets.push(s),
                Ok(None) if is_alias(&rs) => self.left.push(zone, rs["name"].as_str().unwrap_or("@"), ty, "an alias"),
                Ok(None) => {}
                Err(e) => self.left.push(zone, rs["name"].as_str().unwrap_or("@"), ty, &e),
            }
        }
        Ok(sets::records_of(sets))
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        crate::writes("azure", record.rtype)?;
        sets::add(self, zone, record)
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        crate::writes("azure", record.rtype)?;
        sets::remove(self, zone, record)
    }

    fn signing(&self, zone: &str) -> Result<Signing, String> {
        let rep = self.send("dnssecConfigs", "GET", &self.dnssec_url(zone), None)?;
        if rep.status == 404 && !rep.body.contains("ParentResourceNotFound") && !rep.body.contains("ResourceGroupNotFound") {
            return Ok(Signing { enabled: false, state: "off".into(), ds: Vec::new() });
        }
        if !rep.ok() {
            return Err(self.refusal("dnssecConfigs", &rep));
        }
        let v = rep.json();
        let state = v["properties"]["provisioningState"].as_str().unwrap_or("Succeeded").to_string();
        let mut ds = Vec::new();
        for k in v["properties"]["signingKeys"].as_array().into_iter().flatten() {
            for d in k["delegationSignerInfo"].as_array().into_iter().flatten() {
                ds.extend(d["record"].as_str().filter(|r| !r.is_empty()).map(String::from));
            }
        }
        ds.sort();
        Ok(Signing { enabled: !matches!(state.as_str(), "Failed" | "Canceled" | "Deleting"), state, ds })
    }

    fn set_signing(&self, zone: &str, on: bool) -> Result<(), String> {
        let url = self.dnssec_url(zone);
        if on {
            self.call("put dnssecConfigs", "PUT", &url, Some(&json!({}))).map(|_| ())
        } else {
            self.call("delete dnssecConfigs", "DELETE", &url, None).map(|_| ())
        }
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        crate::writes("azure", record.rtype)?;
        sets::set_ttl(self, zone, record, ttl).map_err(|e| if e.starts_with("no record") { format!("azure put recordset: {e}") } else { e })
    }
}
