//! THE INFOBLOX PROVIDER: a zone's records read and written through the
//! WAPI of an Infoblox NIOS grid (`<api>/wapi/<wapi_version>/…`, the
//! appliance's REST interface):
//!
//! - `GET zone_auth?view=<view>` — the authoritative zones of the view
//!   (forward zones; reverse zones named by a network are left out);
//! - `GET record:a | record:aaaa | record:cname | record:txt | record:mx |
//!   record:caa | record:srv | record:ns | record:ptr` with `zone=<zone>` and
//!   `view=<view>` — a zone's records, paged (`_paging`, `_max_results`,
//!   `_page_id`); a record's `_ref` is its id. A WAPI version without
//!   `record:caa` reads no CAA (its refusal "Unknown object type" is taken
//!   as none);
//! - `POST record:<type>` — a record added with its own `ttl` and
//!   `use_ttl: true`;
//! - `PUT <_ref>` with `ttl` and `use_ttl: true` — a time to live;
//! - `DELETE <_ref>` — a record removed.
//!
//! A record that inherits its time to live (`use_ttl: false`) reads with the
//! zone's default (`soa_default_ttl` of zone_auth).
//!
//! THE LOGIN is HTTP basic authentication of every call, the user and the
//! password named by reference (`username_ref`, `password_ref`), never part
//! of a URL, a message or a log line. https with the system's roots and, for
//! the appliance's own CA, `ca_file` (PEM); plain http only on the loopback.
//!
//! WHAT THE WAPI REFUSES is said in its words (`Error`, `code`, `text`) with
//! what it means for the estate: the login (401), the admin group's
//! permissions (403, `Client.Ibap.Auth`), a record that is there already or
//! conflicts (`Client.Ibap.Data.Conflict`), an object or view unknown.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dnsm_core::model::{canon_value, rel_name, RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

fn default_wapi_version() -> String {
    "v2.12".into()
}
fn default_view() -> String {
    "default".into()
}

/// An Infoblox provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfobloxConfig {
    /// The grid master's address, without `/wapi` (https; plain http only
    /// on the loopback).
    pub api: String,
    /// The WAPI version (`v2.12`).
    #[serde(default = "default_wapi_version")]
    pub wapi_version: String,
    /// The DNS view the zones lie in.
    #[serde(default = "default_view")]
    pub view: String,
    /// The reference to the WAPI user's name.
    pub username_ref: String,
    /// The reference to its password.
    pub password_ref: String,
    /// The appliance's CA (PEM), beside the system's roots.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_file: String,
}

/// https, or http on the loopback only: a login never crosses a network in
/// the clear.
fn check_api(api: &str) -> Result<(), String> {
    let loopback = ["http://127.0.0.1:", "http://[::1]:", "http://localhost:"].iter().any(|p| api.starts_with(p));
    if (api.starts_with("https://") && api.len() > 8 || loopback) && !api.contains(char::is_whitespace) && !api.contains(['?', '#', '@']) {
        Ok(())
    } else {
        // the value is not repeated: a login may stand in it
        Err("infoblox api: an https:// URL without a login, query or fragment in it (http only on the loopback)".into())
    }
}

impl InfobloxConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<InfobloxConfig, String> {
        let c: InfobloxConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("infoblox: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// An https API, a WAPI version, a view, references only.
    pub fn validate(&self) -> Result<(), String> {
        check_api(&self.api)?;
        let v = self.wapi_version.strip_prefix('v').unwrap_or("");
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return Err(format!("infoblox wapi_version `{}`: v and the version (v2.12)", self.wapi_version));
        }
        if self.view.is_empty() || self.view.len() > 64 || self.view.contains(['/', '?', '&', '#', '\n']) {
            return Err(format!("infoblox view `{}`: the DNS view's name (default)", self.view));
        }
        dnsm_core::secret::check("infoblox username_ref", &self.username_ref)?;
        dnsm_core::secret::check("infoblox password_ref", &self.password_ref)?;
        if !self.ca_file.is_empty() && !std::path::Path::new(&self.ca_file).is_absolute() {
            return Err(format!("infoblox ca_file `{}`: an absolute path to the appliance's CA (PEM)", self.ca_file));
        }
        Ok(())
    }
}

/// An HTTP agent: TLS on the AO provider (fndn-tls), the system's roots and
/// the appliance's CA, no redirect followed, every request bounded.
fn agent(timeout_secs: u64, ca_file: &str) -> Result<ureq::Agent, String> {
    fndn_tls::trust::named()?;
    let mut roots: Vec<ureq::tls::Certificate<'static>> =
        rustls_native_certs::load_native_certs().unwrap_or_default().iter().map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()).collect();
    if !ca_file.is_empty() {
        use rustls_pki_types::pem::PemObject;
        let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_file_iter(ca_file)
            .map_err(|e| format!("infoblox ca_file {ca_file}: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("infoblox ca_file {ca_file}: {e}"))?;
        if certs.is_empty() {
            return Err(format!("infoblox ca_file {ca_file}: no certificate in it (PEM)"));
        }
        roots.extend(certs.iter().map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()));
    }
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(fndn_tls::provider())
        .root_certs(ureq::tls::RootCerts::Specific(std::sync::Arc::new(roots)))
        .build();
    Ok(ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(timeout_secs))).user_agent("ao-dnsm").http_status_as_error(false).max_redirects(0).tls_config(tls).build().new_agent())
}

/// What the WAPI's refusal (its status and words) means for the estate.
pub fn meaning(status: u16, words: &str) -> Option<&'static str> {
    let w = words.to_ascii_lowercase();
    if status == 401 {
        Some("the login is not one the grid knows — check the user and the password the provider's entry names (username_ref, password_ref)")
    } else if status == 403 || w.contains("client.ibap.auth") || w.contains("permission") {
        Some("the WAPI user may not do this — its admin group needs API access and read/write permission on the zone")
    } else if w.contains("data.conflict") || w.contains("already exists") {
        Some("the grid holds this record already, or one its name does not take beside it")
    } else if w.contains("unknown object type") {
        Some("this WAPI version does not know the object — check wapi_version")
    } else if w.contains("view") && (w.contains("not found") || w.contains("cannot find")) {
        Some("the grid has no DNS view of this name — check view")
    } else if status == 404 || w.contains("data.notfound") || w.contains("not found") {
        Some("the grid has no such object (the record was removed meanwhile, or the zone is not in the view)")
    } else {
        None
    }
}

/// The WAPI object of a type and its value fields; `None` for a type the
/// provider does not write.
pub fn object_of(t: RType) -> Option<(&'static str, &'static [&'static str])> {
    Some(match t {
        RType::A => ("record:a", &["ipv4addr"]),
        RType::Aaaa => ("record:aaaa", &["ipv6addr"]),
        RType::Cname => ("record:cname", &["canonical"]),
        RType::Txt => ("record:txt", &["text"]),
        RType::Mx => ("record:mx", &["preference", "mail_exchanger"]),
        RType::Caa => ("record:caa", &["ca_flag", "ca_tag", "ca_value"]),
        RType::Srv => ("record:srv", &["priority", "weight", "port", "target"]),
        RType::Ns => ("record:ns", &["nameserver"]),
        RType::Ptr => ("record:ptr", &["ptrdname"]),
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

/// A field of a WAPI object as text (strings or numbers).
fn field(r: &Value, k: &str) -> String {
    match &r[k] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// THE CANONICAL RECORD of one WAPI object of type `t`; `zone_ttl` when it
/// inherits its time to live.
pub fn record_of(zone: &str, t: RType, r: &Value, zone_ttl: u32) -> Result<Record, String> {
    let (_, fields) = object_of(t).ok_or_else(|| format!("infoblox: {t} is not read"))?;
    let name = field(r, "name");
    let value = match t {
        RType::Caa => format!("{} {} \"{}\"", field(r, "ca_flag"), field(r, "ca_tag"), field(r, "ca_value")),
        _ => fields.iter().map(|f| field(r, f)).collect::<Vec<_>>().join(" "),
    };
    let what = |e: String| format!("infoblox {} ({name} {t}): {e}", field(r, "_ref"));
    let rel = rel_name(zone, if name.is_empty() { "@" } else { &name }).map_err(what)?;
    let value = canon_value(zone, t, &value).map_err(what)?;
    let ttl = if r["use_ttl"].as_bool().unwrap_or(r["ttl"].is_number()) { r["ttl"].as_u64().map(|n| n as u32).unwrap_or(zone_ttl) } else { zone_ttl };
    let id = r["_ref"].as_str().map(String::from);
    Ok(Record { name: rel, rtype: t, value, ttl, id })
}

/// The WAPI body of `record` (name, view, value fields, ttl).
pub fn body_of(zone: &str, view: &str, record: &Record) -> Result<Value, String> {
    let (_, fields) = object_of(record.rtype).ok_or_else(|| format!("infoblox: {} records are not written", record.rtype))?;
    let mut b = Map::new();
    b.insert("name".into(), json!(record.fqdn(zone)));
    b.insert("view".into(), json!(view));
    b.insert("ttl".into(), json!(record.ttl));
    b.insert("use_ttl".into(), json!(true));
    let num = |s: &str| s.parse::<u64>().map(Value::from).unwrap_or_else(|_| json!(s));
    match record.rtype {
        RType::Caa => {
            let mut it = record.value.splitn(3, ' ');
            let (f, tag, v) = (it.next().unwrap_or("0"), it.next().unwrap_or(""), it.next().unwrap_or("").trim_matches('"'));
            b.insert("ca_flag".into(), num(f));
            b.insert("ca_tag".into(), json!(tag));
            b.insert("ca_value".into(), json!(v));
        }
        RType::Txt => {
            b.insert("text".into(), json!(record.value));
        }
        _ => {
            let parts: Vec<&str> = record.value.split(' ').collect();
            if parts.len() != fields.len() {
                return Err(format!("infoblox: the value of {} has not the fields {}", record.line(), fields.join(", ")));
            }
            for (f, p) in fields.iter().zip(parts) {
                let numeric = matches!(*f, "preference" | "priority" | "weight" | "port");
                b.insert((*f).into(), if numeric { num(p) } else { json!(p) });
            }
        }
    }
    Ok(Value::Object(b))
}

/// The longest answer read (a large zone in one page).
const BODY: u64 = 256 * 1024 * 1024;

/// The provider of one configuration entry.
pub struct Infoblox {
    base: String,
    view: String,
    auth: Zeroizing<String>,
    agent: ureq::Agent,
    left: Leaves,
}

/// Every type the provider reads, in the order lists show them.
fn types() -> Vec<RType> {
    dnsm_core::model::TYPES.iter().copied().filter(|t| object_of(*t).is_some()).collect()
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~:".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Infoblox {
    /// The provider, its login read from its references now.
    pub fn new(cfg: &InfobloxConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let user = dnsm_core::secret::read("infoblox username_ref", &cfg.username_ref, "an Infoblox WAPI login")?;
        if user.is_empty() || user.contains([':', '\n', '\r']) {
            return Err(format!("infoblox username_ref {}: a WAPI user's name, one line without `:`", cfg.username_ref));
        }
        let password = dnsm_core::secret::read("infoblox password_ref", &cfg.password_ref, "an Infoblox WAPI login")?;
        let pair = Zeroizing::new(format!("{}:{}", user.as_str(), password.as_str()));
        let auth = Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes())));
        let api = cfg.api.trim_end_matches('/');
        Ok(Infoblox { base: format!("{api}/wapi/{}", cfg.wapi_version), view: cfg.view.clone(), auth, agent: agent(timeout_secs, &cfg.ca_file)?, left: Leaves::default() })
    }

    /// One call; a failure names the call, the WAPI's words and their
    /// meaning — never the login.
    fn call(&self, method: &str, what: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}/{path}", self.base);
        let said = |why: &dyn std::fmt::Display| format!("infoblox {what}: {why}");
        let auth = self.auth.as_str();
        let sent = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("Authorization", auth).header("Accept", "application/json").call(),
            ("DELETE", _) => self.agent.delete(&url).header("Authorization", auth).header("Accept", "application/json").call(),
            ("POST", Some(b)) => self.agent.post(&url).header("Authorization", auth).send_json(b),
            ("PUT", Some(b)) => self.agent.put(&url).header("Authorization", auth).send_json(b),
            _ => return Err(said(&format!("no call {method}"))),
        };
        let mut rsp = sent.map_err(|e| {
            let m = e.to_string();
            if m.contains("onnect") {
                said(&format!("{m} — the grid master does not answer at this address"))
            } else {
                said(&m)
            }
        })?;
        let status = rsp.status().as_u16();
        let text = rsp.body_mut().with_config().limit(BODY).read_to_string().map_err(|e| said(&format!("the answer ended early: {e}")))?;
        if !(200..300).contains(&status) {
            let words = match serde_json::from_str::<Value>(&text) {
                Ok(v) if v.is_object() => {
                    let t = v["text"].as_str().or(v["Error"].as_str()).unwrap_or_default();
                    let code = v["code"].as_str().map(|c| format!(" ({c})")).unwrap_or_default();
                    format!("{t}{code}")
                }
                _ => {
                    // an HTML page for 401: its title only
                    let t = text.split("<title>").nth(1).and_then(|x| x.split("</title>").next()).unwrap_or(&text);
                    let t = t.trim();
                    t.strip_prefix(&format!("{status} ")).unwrap_or(t).chars().take(200).collect()
                }
            };
            let words = if words.is_empty() { format!("HTTP {status}") } else { format!("HTTP {status} {words}") };
            return Err(said(&match meaning(status, &words) {
                Some(m) => format!("{words} — {m}"),
                None => words,
            }));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| said(&format!("HTTP {status}, an answer that is not JSON")))
    }

    /// Every object of a GET, page by page.
    fn get_all(&self, what: &str, path: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut page: Option<String> = None;
        for _ in 0..1000 {
            let p = match &page {
                Some(id) => format!("{path}&_page_id={}", enc(id)),
                None => format!("{path}&_paging=1&_return_as_object=1&_max_results=1000"),
            };
            let v = self.call("GET", what, &p, None)?;
            match &v {
                Value::Array(a) => {
                    out.extend(a.iter().cloned());
                    return Ok(out);
                }
                Value::Object(_) => {
                    out.extend(v["result"].as_array().into_iter().flatten().cloned());
                    if !v["result"].is_array() {
                        return Err(format!("infoblox {what}: an answer without a result"));
                    }
                    match v["next_page_id"].as_str() {
                        Some(id) if !id.is_empty() => page = Some(id.to_string()),
                        _ => return Ok(out),
                    }
                }
                _ => return Err(format!("infoblox {what}: an empty answer")),
            }
        }
        Err(format!("infoblox {what}: more than 1000 pages"))
    }

    /// The zone's default time to live (for records that inherit it).
    fn zone_ttl(&self, zone: &str) -> Result<u32, String> {
        let z = self.get_all(&format!("zone {zone}"), &format!("zone_auth?fqdn={}&view={}&_return_fields=fqdn,soa_default_ttl", enc(zone), enc(&self.view)))?;
        let z = z.first().ok_or_else(|| format!("infoblox zone {zone}: not an authoritative zone of the view {} — {}", self.view, meaning(404, "not found").unwrap_or_default()))?;
        Ok(z["soa_default_ttl"].as_u64().map(|n| n as u32).unwrap_or(28800))
    }

    /// The record's `_ref`: its own, else found again by its value.
    fn ref_of(&self, zone: &str, r: &Record) -> Result<Option<String>, String> {
        if let Some(id) = &r.id {
            if id.starts_with("record:") {
                return Ok(Some(id.clone()));
            }
        }
        Ok(self.records_of_type(zone, r.rtype, 0)?.into_iter().find(|x| x.key() == r.key()).and_then(|x| x.id))
    }

    fn records_of_type(&self, zone: &str, t: RType, zone_ttl: u32) -> Result<Vec<Record>, String> {
        let Some((object, fields)) = object_of(t) else { return Ok(Vec::new()) };
        // a name server record has no switch to disable it
        let disable = if t == RType::Ns { "" } else { ",disable" };
        let path = format!("{object}?zone={}&view={}&_return_fields=name,ttl,use_ttl,{}{disable}", enc(zone), enc(&self.view), fields.join(","));
        let rows = match self.get_all(&format!("{object} of {zone}"), &path) {
            Ok(r) => r,
            // a WAPI version without the object (record:caa before 2.10): none of the type
            Err(e) if e.contains("nknown object type") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for r in &rows {
            // the grid does not answer it: shown as a record, a check would pass on an address nobody gets
            if r["disable"] == true {
                self.left.push(zone, &field(r, "name"), t.word(), "it is disabled in the grid");
                continue;
            }
            match record_of(zone, t, r, zone_ttl) {
                Ok(rec) => out.push(rec),
                Err(e) => self.left.push(zone, &field(r, "name"), t.word(), &e),
            }
        }
        Ok(out)
    }

    /// THE HOST RECORDS of the zone: each holds a name with its addresses, beside the A and AAAA records. dnsm does not
    /// change them; not said, the same address would be added a second time.
    fn host_records(&self, zone: &str) -> Result<(), String> {
        let path = format!("record:host?zone={}&view={}&_return_fields=name,configure_for_dns,ipv4addrs,ipv6addrs", enc(zone), enc(&self.view));
        let rows = match self.get_all(&format!("record:host of {zone}"), &path) {
            Err(e) if e.contains("nknown object type") => return Ok(()),
            r => r?,
        };
        for r in rows.iter().filter(|r| r["configure_for_dns"] != false) {
            for (k, t) in [("ipv4addrs", RType::A), ("ipv6addrs", RType::Aaaa)] {
                if r[k].as_array().is_some_and(|a| !a.is_empty()) {
                    self.left.push(zone, &field(r, "name"), t.word(), "it is in a host record of the grid");
                }
            }
        }
        Ok(())
    }
}

impl Provider for Infoblox {
    fn kind(&self) -> &'static str {
        "infoblox"
    }

    fn no_signing(&self) -> String {
        "infoblox: the signing of a zone is not built (the WAPI function dnssec_operation of zone_auth)".into()
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        let rows = self.get_all("zone_auth", &format!("zone_auth?view={}&_return_fields=fqdn,zone_format,view", enc(&self.view)))?;
        let mut out: Vec<ZoneInfo> = rows
            .iter()
            .filter(|z| z["zone_format"].as_str().unwrap_or("FORWARD") == "FORWARD")
            .map(|z| ZoneInfo { name: field(z, "fqdn").trim_end_matches('.').to_ascii_lowercase(), kind: "primary".into(), records: None })
            .filter(|z| !z.name.is_empty() && !z.name.contains('/'))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let zone_ttl = self.zone_ttl(zone)?;
        self.left.begin();
        let mut out = Vec::new();
        for t in types() {
            out.extend(self.records_of_type(zone, t, zone_ttl)?);
        }
        self.host_records(zone)?;
        out.sort();
        out.dedup_by(|a, b| a.key() == b.key());
        Ok(out)
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        let (object, _) = object_of(record.rtype).ok_or_else(|| format!("infoblox: {} records are not written", record.rtype))?;
        let body = body_of(zone, &self.view, record)?;
        let v = self.call("POST", &format!("add {} {} in {zone}", record.name, record.rtype), object, Some(&body))?;
        Ok(v.as_str().map(String::from))
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        let Some(r) = self.ref_of(zone, record)? else { return Ok(()) };
        self.call("DELETE", &format!("remove {} {} in {zone}", record.name, record.rtype), &r, None).map(|_| ())
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        let r = self.ref_of(zone, record)?.ok_or_else(|| format!("infoblox set-ttl: no record {} in {zone}", record.line()))?;
        self.call("PUT", &format!("set-ttl {} {} in {zone}", record.name, record.rtype), &r, Some(&json!({"ttl": ttl, "use_ttl": true}))).map(|_| ())
    }
}

#[cfg(test)]
mod tests;
