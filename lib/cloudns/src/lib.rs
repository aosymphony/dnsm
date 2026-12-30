//! THE CLOUDNS PROVIDER: a zone's records read and written through
//! ClouDNS's HTTP API (`https://api.cloudns.net`, documented at
//! <https://www.cloudns.net/wiki/article/41/>). Taken over from cert's
//! dns-01 driver (which wrote TXT records only) and widened to every type
//! dnsm manages:
//!
//! - `dns/list-zones.json` — the zones the login reaches (`page`,
//!   `rows-per-page`; a sub-user sees the zones delegated to it);
//! - `dns/records.json` — a zone's records, an object by id (an empty list
//!   when there is none);
//! - `dns/add-record.json` — `domain-name`, `record-type`, `host` (empty for
//!   the zone itself), `record`, `ttl`, and the type's own fields: MX
//!   `priority`; SRV `priority`, `weight`, `port`; CAA `caa_flag`,
//!   `caa_type`, `caa_value`;
//! - `dns/mod-record.json` — the same with `record-id` (a changed time to
//!   live: the record sent again whole);
//! - `dns/delete-record.json` — `domain-name`, `record-id`;
//! - `dns/is-updated.json` — whether the zone is published on all of
//!   ClouDNS's name servers.
//!
//! THE LOGIN is a POST form field of every call, never part of a URL, a
//! message or a log line: the API user's `auth-id`, or an API sub-user by
//! its number (`sub-auth-id`) or its NAME (`sub-auth-user`, the estate's
//! login), and its `auth-password` — both named by reference.
//!
//! WHAT CLOUDNS REFUSES is said in its words with what it means for the
//! estate (the login, the sub-user's IP whitelist, the zone's delegation,
//! the rate limit). THE RATE LIMIT (20 requests a second, 600 a minute,
//! 36 000 an hour per address) is kept by pacing every call of this process
//! (`min_interval_ms`, default 250: at most 4 a second); an answer that says
//! the limit was reached is asked again after a pause, `retries` times.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use dnsm_core::model::{canon_value, rel_name, RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

fn default_api() -> String {
    "https://api.cloudns.net".into()
}
fn default_min_interval_ms() -> u64 {
    250
}
fn default_retries() -> u32 {
    3
}

/// THE TYPES this provider reads and writes: the nine of every provider and
/// ClouDNS's ALIAS (apex flattening). TLSA, SSHFP, NAPTR, DS, SVCB and
/// HTTPS records at ClouDNS are left out of every list and never touched —
/// their form fields are not verified against the live API yet.
pub const TYPES: [RType; 10] = [RType::A, RType::Aaaa, RType::Cname, RType::Txt, RType::Mx, RType::Caa, RType::Srv, RType::Ns, RType::Ptr, RType::Alias];

/// The time-to-live values ClouDNS takes.
pub const TTLS: [u32; 13] = [60, 300, 900, 1800, 3600, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000];

/// A ClouDNS provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudnsConfig {
    /// The reference to the API user's id (`auth-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_id_ref: Option<String>,
    /// The reference to an API sub-user's id (`sub-auth-id`, a number).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_auth_id_ref: Option<String>,
    /// The reference to an API sub-user's name (`sub-auth-user`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_auth_user_ref: Option<String>,
    /// The reference to that login's password (`auth-password`).
    pub auth_password_ref: String,
    /// The API's address (https; plain http only on the loopback, for the
    /// tests' stand-in).
    #[serde(default = "default_api")]
    pub api: String,
    /// The least pause between two calls of this process, milliseconds.
    #[serde(default = "default_min_interval_ms")]
    pub min_interval_ms: u64,
    /// How often a call refused for the rate limit is asked again (after
    /// 2 s, 4 s, 8 s …).
    #[serde(default = "default_retries")]
    pub retries: u32,
}

/// https, or http on the loopback only: a login never crosses a network in
/// the clear.
fn check_api(api: &str) -> Result<(), String> {
    let loopback = ["http://127.0.0.1:", "http://[::1]:", "http://localhost:"].iter().any(|p| api.starts_with(p));
    if (api.starts_with("https://") && api.len() > 8 || loopback) && !api.contains(char::is_whitespace) && !api.contains(['?', '#', '@']) {
        Ok(())
    } else {
        // the value is not repeated: a login may stand in it
        Err("cloudns api: an https:// URL without a login, query or fragment in it (http only on the loopback)".into())
    }
}

impl CloudnsConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<CloudnsConfig, String> {
        let c: CloudnsConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("cloudns: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// One login id, references only, an https API, a pace within the limit.
    pub fn validate(&self) -> Result<(), String> {
        let ids = [("auth_id_ref", &self.auth_id_ref), ("sub_auth_id_ref", &self.sub_auth_id_ref), ("sub_auth_user_ref", &self.sub_auth_user_ref)];
        if ids.iter().filter(|(_, r)| r.is_some()).count() != 1 {
            return Err("cloudns: exactly one of auth_id_ref (the API user), sub_auth_id_ref (an API sub-user by its number) or sub_auth_user_ref (an API sub-user by its name)".into());
        }
        for (k, r) in ids {
            if let Some(r) = r {
                dnsm_core::secret::check(&format!("cloudns {k}"), r)?;
            }
        }
        dnsm_core::secret::check("cloudns auth_password_ref", &self.auth_password_ref)?;
        if !(50..=60_000).contains(&self.min_interval_ms) {
            return Err("cloudns min_interval_ms: 50 to 60000 (ClouDNS allows 20 calls a second per address)".into());
        }
        if self.retries > 10 {
            return Err("cloudns retries: 0 to 10".into());
        }
        check_api(&self.api)
    }
}

/// An HTTP agent: TLS on the AO provider (fndn-tls), the system's roots, no
/// redirect followed, every request bounded.
fn agent(timeout_secs: u64) -> Result<ureq::Agent, String> {
    fndn_tls::trust::named()?;
    let roots: Vec<ureq::tls::Certificate<'static>> = rustls_native_certs::load_native_certs().unwrap_or_default().iter().map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()).collect();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(fndn_tls::provider())
        .root_certs(ureq::tls::RootCerts::Specific(std::sync::Arc::new(roots)))
        .build();
    Ok(ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(timeout_secs))).user_agent("ao-dnsm").http_status_as_error(false).max_redirects(0).tls_config(tls).build().new_agent())
}

/// The provider of one configuration entry.
pub struct Cloudns {
    left: Leaves,
    api: String,
    /// `auth-id`, `sub-auth-id` or `sub-auth-user`.
    id_param: &'static str,
    id: Zeroizing<String>,
    password: Zeroizing<String>,
    agent: ureq::Agent,
    min_interval: Duration,
    retries: u32,
    retry_pause: Duration,
}

/// When this process called ClouDNS last: every provider of the process
/// keeps one pace (the limit is per address).
static LAST_CALL: Mutex<Option<Instant>> = Mutex::new(None);

fn pace(min: Duration) {
    let mut last = LAST_CALL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = *last {
        let since = t.elapsed();
        if since < min {
            std::thread::sleep(min - since);
        }
    }
    *last = Some(Instant::now());
}

/// What ClouDNS's refusal means for the estate, after its own words.
pub fn meaning(words: &str) -> Option<&'static str> {
    let w = words.to_ascii_lowercase();
    let ip = w.contains(" ip") || w.starts_with("ip") || w.contains("address");
    if w.contains("invalid authentication") {
        Some("the login is not one ClouDNS knows — check the API user's or sub-user's id or name and the password the provider's entry names (auth_id_ref, sub_auth_id_ref or sub_auth_user_ref; auth_password_ref)")
    } else if ip && ["not allowed", "whitelist", "white list", "denied", "not authorized", "forbidden", "restricted", "not permitted"].iter().any(|k| w.contains(k)) {
        Some("this host's address is not on the API sub-user's IP whitelist at ClouDNS — the call must come from an address the DNS provider whitelisted")
    } else if w.contains("permission") {
        Some("the API sub-user may not change this zone — the zone must be delegated to it, with write access")
    } else if is_rate_limit(&w) {
        Some("ClouDNS's rate limit was reached (20 calls a second, 600 a minute, 36 000 an hour per address)")
    } else {
        None
    }
}

fn is_rate_limit(lower: &str) -> bool {
    lower.contains("rate limit") || lower.contains("too many") || lower.contains("limit exceeded") || lower.contains("limit reached")
}

/// A field of a ClouDNS record as text (they come as strings or numbers).
fn field(r: &Value, k: &str) -> String {
    match &r[k] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// THE CANONICAL RECORD of one of ClouDNS's; `Ok(None)` for a type dnsm
/// does not manage (web redirects, SSHFP, …).
pub fn record_of(zone: &str, id: &str, r: &Value) -> Result<Option<Record>, String> {
    let Ok(t) = RType::parse(&field(r, "type")) else { return Ok(None) };
    if !TYPES.contains(&t) {
        return Ok(None);
    }
    let host = field(r, "host");
    let name = rel_name(zone, if host.is_empty() { "@" } else { &host })?;
    let value = match t {
        // an empty host is the root: the null MX `0 .` (RFC 7505) as ClouDNS answers it, an SRV saying "no service"
        RType::Mx => format!("{} {}", field(r, "priority"), root_if_empty(field(r, "record"))),
        RType::Srv => format!("{} {} {} {}", field(r, "priority"), field(r, "weight"), field(r, "port"), root_if_empty(field(r, "record"))),
        RType::Caa => format!("{} {} \"{}\"", field(r, "caa_flag"), field(r, "caa_type"), field(r, "caa_value")),
        _ => field(r, "record"),
    };
    let what = |e: String| format!("cloudns record {id} ({} {t}): {e}", if host.is_empty() { "@" } else { &host });
    let value = canon_value(zone, t, &value).map_err(what)?;
    let ttl = field(r, "ttl").parse::<u32>().map_err(|_| what("a ttl that is no number".into()))?;
    let id = {
        let f = field(r, "id");
        if f.is_empty() {
            id.to_string()
        } else {
            f
        }
    };
    Ok(Some(Record { name, rtype: t, value, ttl, id: Some(id) }))
}

fn root_if_empty(h: String) -> String {
    if h.is_empty() || h == "." {
        ".".into()
    } else {
        h
    }
}

fn empty_if_root(h: &str) -> String {
    if h == "." {
        String::new()
    } else {
        h.to_string()
    }
}

/// The form fields of a record's value (`record` and the type's own).
pub fn value_fields(r: &Record) -> Vec<(&'static str, String)> {
    let p: Vec<&str> = r.value.split(' ').collect();
    match (r.rtype, p.as_slice()) {
        (RType::Mx, [pr, h]) => vec![("priority", pr.to_string()), ("record", empty_if_root(h))],
        (RType::Srv, [pr, w, port, h]) => vec![("priority", pr.to_string()), ("weight", w.to_string()), ("port", port.to_string()), ("record", empty_if_root(h))],
        (RType::Caa, _) => {
            let mut it = r.value.splitn(3, ' ');
            let (f, tag, v) = (it.next().unwrap_or("0"), it.next().unwrap_or(""), it.next().unwrap_or("").trim_matches('"'));
            vec![("caa_flag", f.to_string()), ("caa_type", tag.to_string()), ("caa_value", v.to_string())]
        }
        _ => vec![("record", r.value.clone())],
    }
}

/// The host field of a record (`""` for the zone itself).
fn host_of(r: &Record) -> String {
    if r.name == "@" {
        String::new()
    } else {
        r.name.clone()
    }
}

impl Cloudns {
    /// The provider, its login read from its references now.
    pub fn new(cfg: &CloudnsConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let (id_param, key, id_ref) = match (&cfg.auth_id_ref, &cfg.sub_auth_id_ref, &cfg.sub_auth_user_ref) {
            (Some(r), _, _) => ("auth-id", "auth_id_ref", r),
            (_, Some(r), _) => ("sub-auth-id", "sub_auth_id_ref", r),
            (_, _, Some(r)) => ("sub-auth-user", "sub_auth_user_ref", r),
            _ => return Err("cloudns: no login id".into()),
        };
        let id = dnsm_core::secret::read(&format!("cloudns {key}"), id_ref, "a ClouDNS login")?;
        if id_param == "sub-auth-user" {
            if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b)) {
                return Err(format!("cloudns {key} {id_ref}: a ClouDNS sub-auth-user is one name of letters, digits and -_.@"));
            }
        } else if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("cloudns {key} {id_ref}: a ClouDNS {id_param} is a number"));
        }
        let password = dnsm_core::secret::read("cloudns auth_password_ref", &cfg.auth_password_ref, "a ClouDNS login")?;
        Ok(Cloudns {
            api: cfg.api.trim_end_matches('/').to_string(),
            id_param,
            id,
            password,
            agent: agent(timeout_secs)?,
            left: Leaves::default(),
            min_interval: Duration::from_millis(cfg.min_interval_ms),
            retries: cfg.retries,
            retry_pause: Duration::from_secs(2),
        })
    }

    /// One API call, paced, asked again on the rate limit; a failure names
    /// the method, ClouDNS's words and their meaning — never the form.
    fn call(&self, method: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let mut pause = self.retry_pause;
        let mut attempt = 0;
        loop {
            match self.call_once(method, params) {
                Err((true, _)) if attempt < self.retries => {
                    attempt += 1;
                    std::thread::sleep(pause);
                    pause *= 2;
                }
                Err((limited, why)) => {
                    let tries = if limited && attempt > 0 { format!(" (asked {} times)", attempt + 1) } else { String::new() };
                    return Err(format!("{why}{tries}"));
                }
                Ok(v) => return Ok(v),
            }
        }
    }

    fn call_once(&self, method: &str, params: &[(&str, &str)]) -> Result<Value, (bool, String)> {
        let url = format!("{}/{method}.json", self.api);
        let said = |why: &dyn std::fmt::Display| format!("cloudns {}: {why}", method.trim_start_matches("dns/"));
        let mut form: Vec<(&str, &str)> = vec![(self.id_param, self.id.as_str()), ("auth-password", self.password.as_str())];
        form.extend(params);
        pace(self.min_interval);
        let mut rsp = match self.agent.post(&url).send_form(form) {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(429)) => return Err((true, said(&format!("HTTP 429 — {}", meaning("rate limit").unwrap_or_default())))),
            Err(e) => return Err((false, said(&e))),
        };
        let status = rsp.status().as_u16();
        let body = rsp.body_mut().read_to_string().map_err(|e| (false, said(&e)))?;
        if status == 429 {
            return Err((true, said(&format!("HTTP 429 — {}", meaning("rate limit").unwrap_or_default()))));
        }
        let v: Value = serde_json::from_str(&body).map_err(|_| (false, said(&format!("HTTP {status}, an answer that is not JSON"))))?;
        if v["status"] == "Failed" || !(200..300).contains(&status) {
            let words = v["statusDescription"].as_str().map(String::from).unwrap_or_else(|| format!("HTTP {status}"));
            let limited = is_rate_limit(&words.to_ascii_lowercase());
            return Err((
                limited,
                said(&match meaning(&words) {
                    Some(m) => format!("{words} — {m}"),
                    None => words,
                }),
            ));
        }
        Ok(v)
    }

    /// Whether ClouDNS says the zone is published on all its name servers.
    pub fn is_updated(&self, zone: &str) -> Result<Option<bool>, String> {
        let v = self.call("dns/is-updated", &[("domain-name", zone)])?;
        Ok(match &v {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s.eq_ignore_ascii_case("true") || s == "1" => Some(true),
            Value::String(s) if s.eq_ignore_ascii_case("false") || s == "0" => Some(false),
            Value::Number(n) => n.as_u64().map(|n| n == 1),
            _ => None,
        })
    }

    /// The record's id: its own, else found again by its value.
    fn id_of(&self, zone: &str, r: &Record) -> Result<Option<String>, String> {
        if let Some(id) = &r.id {
            return Ok(Some(id.clone()));
        }
        Ok(self.list_records(zone)?.into_iter().find(|x| x.key() == r.key()).and_then(|x| x.id))
    }
}

impl Provider for Cloudns {
    fn kind(&self) -> &'static str {
        "cloudns"
    }

    fn no_signing(&self) -> String {
        "cloudns: the signing of a zone is not built (activate-dnssec of the HTTP API)".into()
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        let mut out = Vec::new();
        for page in 1..=100 {
            let p = page.to_string();
            let v = self.call("dns/list-zones", &[("page", &p), ("rows-per-page", "100")])?;
            let rows = v.as_array().cloned().unwrap_or_default();
            for z in &rows {
                let kind = match field(z, "type").as_str() {
                    "master" => "primary".to_string(),
                    "slave" => "secondary".to_string(),
                    other => other.to_string(),
                };
                out.push(ZoneInfo { name: field(z, "name").to_ascii_lowercase(), kind, records: None });
            }
            if rows.len() < 100 {
                break;
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let v = self.call("dns/records", &[("domain-name", zone)])?;
        let mut out = Vec::new();
        self.left.begin();
        for (id, r) in v.as_object().into_iter().flatten() {
            match record_of(zone, id, r) {
                Ok(rec) => out.extend(rec),
                Err(e) => self.left.push(zone, &field(r, "host"), &field(r, "type"), &e),
            }
        }
        out.sort();
        Ok(out)
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        if !TYPES.contains(&record.rtype) {
            return Err(format!("cloudns: {} records are not written by this provider ({} only)", record.rtype, TYPES.iter().map(|t| t.word()).collect::<Vec<_>>().join(", ")));
        }
        self.check_ttl(record.ttl)?;
        let ttl = record.ttl.to_string();
        let host = host_of(record);
        let fields = value_fields(record);
        let mut params: Vec<(&str, &str)> = vec![("domain-name", zone), ("record-type", record.rtype.word()), ("host", &host), ("ttl", &ttl)];
        params.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
        let v = self.call("dns/add-record", &params)?;
        if v["status"] != "Success" {
            return Err(format!("cloudns add-record: an answer without a status ({})", v["statusDescription"].as_str().unwrap_or("no description")));
        }
        Ok(v["data"]["id"].as_u64().map(|n| n.to_string()).or_else(|| v["data"]["id"].as_str().map(String::from)))
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        let Some(id) = self.id_of(zone, record)? else { return Ok(()) };
        self.call("dns/delete-record", &[("domain-name", zone), ("record-id", &id)]).map(|_| ())
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        self.check_ttl(ttl)?;
        let id = self.id_of(zone, record)?.ok_or_else(|| format!("cloudns mod-record: no record {} in {zone}", record.line()))?;
        let ttl = ttl.to_string();
        let host = host_of(record);
        let fields = value_fields(record);
        let mut params: Vec<(&str, &str)> = vec![("domain-name", zone), ("record-id", &id), ("host", &host), ("ttl", &ttl)];
        params.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
        self.call("dns/mod-record", &params).map(|_| ())
    }

    fn zone_updated(&self, zone: &str) -> Option<Result<bool, String>> {
        match self.is_updated(zone) {
            Ok(Some(b)) => Some(Ok(b)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn check_ttl(&self, ttl: u32) -> Result<(), String> {
        if TTLS.contains(&ttl) {
            Ok(())
        } else {
            Err(format!("ttl {ttl}: ClouDNS takes {}", TTLS.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(", ")))
        }
    }
}

#[cfg(test)]
mod tests;
