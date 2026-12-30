//! THE POWERDNS PROVIDER: a zone's records read and written through the
//! PowerDNS Authoritative Server's HTTP API (`api=yes`, `webserver=yes`;
//! documented at <https://doc.powerdns.com/authoritative/http-api/>):
//!
//! - `GET /api/v1/servers/<server_id>/zones` — the zones of the server
//!   (`kind` Native or Primary: records written here; Secondary: a copy);
//! - `GET …/zones/<zone>.` — the zone with its record sets (`rrsets`: name,
//!   type, ttl, records of `content` in presentation format — hosts with
//!   their final dot, TXT quoted);
//! - `PATCH …/zones/<zone>.` with `rrsets` of `changetype` `REPLACE` (the
//!   whole set after the change: an add, a removal of one of several values,
//!   a time to live) or `DELETE` (the set's last value removed). A set holds
//!   one time to live: a record added with another ttl gives it the set.
//!   Disabled records of a set are kept as they are.
//!
//! THE API KEY is the `X-API-Key` header of every call, named by reference
//! (`api_key_ref`), never part of a URL, a message or a log line. The API is
//! https, or plain http on the loopback only (PowerDNS's own webserver
//! speaks http: put it behind a TLS proxy or reach it on the host itself).
//!
//! WHAT POWERDNS REFUSES is said in its words (`{"error": …}`, or the
//! status) with what it means for the estate: the key (401), the address
//! not in `webserver-allow-from` (403), the zone or server id unknown (404),
//! a record set the server does not take (422: a CNAME beside other data,
//! content it cannot parse).
//!
//! PUBLISHED: PowerDNS serves a change from its backend at once; whether its
//! secondaries have it, the API does not say — `zone_updated` is `None`, and
//! `aoex dnsm check zone` asks the name servers themselves.

use std::time::Duration;

use dnsm_core::model::{RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider, Signing};
use dnsm_core::zonefile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn default_server_id() -> String {
    "localhost".into()
}

/// A PowerDNS provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerdnsConfig {
    /// The API's address, without `/api/v1` (https; plain http only on the
    /// loopback).
    pub api: String,
    /// The server's id in the API (`localhost` for the server itself).
    #[serde(default = "default_server_id")]
    pub server_id: String,
    /// The reference to the API key (`api-key` of the server).
    pub api_key_ref: String,
}

/// https, or http on the loopback only: a key never crosses a network in
/// the clear.
pub fn check_api(kind: &str, api: &str) -> Result<(), String> {
    let loopback = ["http://127.0.0.1:", "http://[::1]:", "http://localhost:"].iter().any(|p| api.starts_with(p));
    if (api.starts_with("https://") && api.len() > 8 || loopback) && !api.contains(char::is_whitespace) && !api.contains(['?', '#', '@']) {
        Ok(())
    } else {
        // the value is not repeated: a login may stand in it
        Err(format!("{kind} api: an https:// URL without a login, query or fragment in it (http only on the loopback)"))
    }
}

impl PowerdnsConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<PowerdnsConfig, String> {
        let c: PowerdnsConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("powerdns: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// An https API, a server id of one word, the key by reference.
    pub fn validate(&self) -> Result<(), String> {
        check_api("powerdns", &self.api)?;
        if self.server_id.is_empty() || self.server_id.len() > 64 || !self.server_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return Err(format!("powerdns server_id `{}`: the server's id in the API, one word (localhost)", self.server_id));
        }
        dnsm_core::secret::check("powerdns api_key_ref", &self.api_key_ref)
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

/// What PowerDNS's refusal (its status and words) means for the estate.
pub fn meaning(status: u16, words: &str) -> Option<&'static str> {
    let w = words.to_ascii_lowercase();
    match status {
        401 => Some("the API key is not the server's — check the key the provider's entry names (api_key_ref) against the server's api-key"),
        403 => Some("this host's address is not in the server's webserver-allow-from"),
        404 if w.contains("could not find") || w.contains("not found") => Some("the zone is not on this server, or server_id is not the server's id in the API (localhost)"),
        422 if w.contains("conflicts with pre-existing") => Some("the server does not take this record set beside the others of its name (a CNAME stands alone)"),
        422 => Some("the server does not take this record set as it is"),
        _ => None,
    }
}

/// THE CANONICAL RECORD of one record of a set (`name` absolute with its
/// final dot, `content` in presentation format); `Ok(None)` for a type dnsm
/// does not manage (SOA, DNSKEY, …). Read by the zone-file reader, so every
/// type dnsm-core knows reads the same from a file and from PowerDNS.
pub fn record_of(zone: &str, name: &str, rtype: &str, ttl: u32, content: &str) -> Result<Option<Record>, String> {
    if RType::parse(rtype).is_err() {
        return Ok(None);
    }
    let abs = if name.ends_with('.') { name.to_string() } else { format!("{name}.") };
    let line = format!("$ORIGIN {zone}.\n{abs} {ttl} IN {rtype} {content}\n");
    let read = zonefile::read(zone, &line).map_err(|e| format!("powerdns {name} {rtype} `{content}`: {}", e.trim_start_matches("line 2: ")))?;
    Ok(read.records.into_iter().next())
}

/// The presentation-format content of `record` (hosts with their final dot,
/// TXT quoted in strings of 255) — the zone-file writer's own value.
pub fn content_of(zone: &str, record: &Record) -> Result<String, String> {
    let text = zonefile::write(zone, std::slice::from_ref(record));
    let line = text.lines().last().unwrap_or_default();
    let (_, rest) = line.split_once(" IN ").ok_or_else(|| format!("powerdns: no presentation form of {}", record.line()))?;
    let rest = rest.trim_start();
    let value = rest.strip_prefix(record.rtype.word()).ok_or_else(|| format!("powerdns: no presentation form of {}", record.line()))?;
    Ok(value.trim().to_string())
}

/// One record set as the server holds it.
#[derive(Debug, Clone)]
struct Set {
    ttl: u32,
    /// (content, disabled)
    records: Vec<(String, bool)>,
}

/// `name` in a query of a URL: a `*`, a `+` or an `&` of a name is itself.
fn escaped(name: &str) -> String {
    name.bytes().fold(String::new(), |out, b| match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out + &char::from(b).to_string(),
        _ => out + &format!("%{b:02X}"),
    })
}

/// The longest answer read (the API gives a zone in one piece).
const BODY: u64 = 256 * 1024 * 1024;

/// The provider of one configuration entry.
pub struct Powerdns {
    zones_url: String,
    key: Zeroizing<String>,
    agent: ureq::Agent,
    left: Leaves,
}

impl Powerdns {
    /// The provider, its key read from its reference now.
    pub fn new(cfg: &PowerdnsConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let key = dnsm_core::secret::read("powerdns api_key_ref", &cfg.api_key_ref, "a PowerDNS API key")?;
        if key.is_empty() || key.contains(['\r', '\n']) {
            return Err(format!("powerdns api_key_ref {}: an API key is one line of text", cfg.api_key_ref));
        }
        let api = cfg.api.trim_end_matches('/').trim_end_matches("/api/v1");
        Ok(Powerdns { zones_url: format!("{api}/api/v1/servers/{}/zones", cfg.server_id), key, agent: agent(timeout_secs)?, left: Leaves::default() })
    }

    /// One call; a failure names the call, PowerDNS's words and their
    /// meaning — never the key.
    fn call(&self, method: &str, what: &str, url: &str, body: Option<&Value>) -> Result<Option<Value>, String> {
        let said = |why: &dyn std::fmt::Display| format!("powerdns {what}: {why}");
        let key = self.key.as_str();
        let sent = match (method, body) {
            ("GET", _) => self.agent.get(url).header("X-API-Key", key).header("Accept", "application/json").call(),
            ("PATCH", Some(b)) => self.agent.patch(url).header("X-API-Key", key).send_json(b),
            ("POST", Some(b)) => self.agent.post(url).header("X-API-Key", key).send_json(b),
            ("PUT", None) => self.agent.put(url).header("X-API-Key", key).send_empty(),
            ("DELETE", None) => self.agent.delete(url).header("X-API-Key", key).call(),
            _ => return Err(said(&format!("no call {method}"))),
        };
        let mut rsp = sent.map_err(|e| {
            let m = e.to_string();
            if m.contains("onnect") {
                said(&format!("{m} — the API does not answer at this address (webserver=yes, api=yes, webserver-address and webserver-port of the server)"))
            } else {
                said(&m)
            }
        })?;
        let status = rsp.status().as_u16();
        let text = rsp.body_mut().with_config().limit(BODY).read_to_string().map_err(|e| said(&format!("the answer ended early: {e}")))?;
        if !(200..300).contains(&status) {
            let words = serde_json::from_str::<Value>(&text).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or_else(|| text.trim().chars().take(200).collect());
            let words = if words.is_empty() { format!("HTTP {status}") } else { format!("HTTP {status} {words}") };
            return Err(said(&match meaning(status, &words) {
                Some(m) => format!("{words} — {m}"),
                None => words,
            }));
        }
        if text.trim().is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&text).map(Some).map_err(|_| said(&format!("HTTP {status}, an answer that is not JSON")))
    }

    fn zone_url(&self, zone: &str) -> String {
        format!("{}/{zone}.", self.zones_url)
    }

    /// The zone's record sets by (absolute name, type); `only` one name and type: the server
    /// sends no more than that (a server that does not know the question sends the whole zone).
    fn sets(&self, zone: &str, only: Option<(&str, &str)>) -> Result<Vec<(String, String, Set)>, String> {
        let url = match only {
            Some((name, rtype)) => format!("{}?rrset_name={}&rrset_type={rtype}", self.zone_url(zone), escaped(name)),
            None => self.zone_url(zone),
        };
        let v = self.call("GET", &format!("zone {zone}"), &url, None)?.unwrap_or_default();
        // no list is not an empty one: a zone has at least its SOA
        let sets = v["rrsets"].as_array().ok_or_else(|| format!("powerdns zone {zone}: an answer without record sets"))?;
        let mut out = Vec::new();
        for s in sets {
            let name = s["name"].as_str().unwrap_or_default().to_ascii_lowercase();
            let rtype = s["type"].as_str().unwrap_or_default().to_ascii_uppercase();
            let ttl = s["ttl"].as_u64().unwrap_or(0) as u32;
            let records = s["records"].as_array().into_iter().flatten().map(|r| (r["content"].as_str().unwrap_or_default().to_string(), r["disabled"].as_bool().unwrap_or(false))).collect();
            out.push((name, rtype, Set { ttl, records }));
        }
        Ok(out)
    }

    fn keys_url(&self, zone: &str) -> String {
        format!("{}/cryptokeys", self.zone_url(zone))
    }

    fn keys(&self, zone: &str) -> Result<Vec<Value>, String> {
        let v = self.call("GET", &format!("the signing keys of {zone}"), &self.keys_url(zone), None)?.unwrap_or_default();
        v.as_array().cloned().ok_or_else(|| format!("powerdns {zone}: an answer without its signing keys"))
    }

    /// The set of `record`'s name and type, empty when there is none.
    fn set_of(&self, zone: &str, record: &Record) -> Result<Set, String> {
        let name = format!("{}.", record.fqdn(zone));
        Ok(self.sets(zone, Some((&name, record.rtype.word())))?.into_iter().find(|(n, t, _)| *n == name && t == record.rtype.word()).map(|(_, _, s)| s).unwrap_or(Set { ttl: record.ttl, records: Vec::new() }))
    }

    /// Whether `content` of the server is `record`'s value.
    fn same(zone: &str, record: &Record, content: &str) -> bool {
        record_of(zone, &format!("{}.", record.fqdn(zone)), record.rtype.word(), record.ttl, content).ok().flatten().is_some_and(|r| r.value == record.value)
    }

    /// Sends the set of `record`'s name and type as it is to be: REPLACE, or
    /// DELETE when it holds nothing.
    fn send(&self, zone: &str, what: &str, record: &Record, set: &Set) -> Result<(), String> {
        let name = format!("{}.", record.fqdn(zone));
        let rrset = if set.records.is_empty() {
            json!({"name": name, "type": record.rtype.word(), "changetype": "DELETE"})
        } else {
            let records: Vec<Value> = set.records.iter().map(|(c, d)| json!({"content": c, "disabled": d})).collect();
            json!({"name": name, "type": record.rtype.word(), "ttl": set.ttl, "changetype": "REPLACE", "records": records})
        };
        self.call("PATCH", &format!("{what} {} {} in {zone}", record.name, record.rtype), &self.zone_url(zone), Some(&json!({"rrsets": [rrset]}))).map(|_| ())
    }
}

impl Provider for Powerdns {
    fn kind(&self) -> &'static str {
        "powerdns"
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        let v = self.call("GET", "zones", &self.zones_url, None)?.unwrap_or_default();
        let mut out: Vec<ZoneInfo> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|z| {
                let kind = match z["kind"].as_str().unwrap_or_default().to_ascii_lowercase().as_str() {
                    "native" | "master" | "primary" => "primary".to_string(),
                    "slave" | "secondary" => "secondary".to_string(),
                    other => other.to_string(),
                };
                ZoneInfo { name: z["name"].as_str().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase(), kind, records: None }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let mut out = Vec::new();
        self.left.begin();
        for (name, rtype, set) in self.sets(zone, None)? {
            for (content, disabled) in &set.records {
                if *disabled {
                    continue;
                }
                match record_of(zone, &name, &rtype, set.ttl, content) {
                    Ok(r) => out.extend(r),
                    Err(e) => self.left.push(zone, &name, &rtype, &e),
                }
            }
        }
        out.sort();
        out.dedup_by(|a, b| a.key() == b.key());
        Ok(out)
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        let mut set = self.set_of(zone, record)?;
        if !set.records.iter().any(|(c, _)| Self::same(zone, record, c)) {
            set.records.push((content_of(zone, record)?, false));
        }
        set.ttl = record.ttl;
        self.send(zone, "add", record, &set)?;
        Ok(None)
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        let mut set = self.set_of(zone, record)?;
        let before = set.records.len();
        set.records.retain(|(c, _)| !Self::same(zone, record, c));
        if set.records.len() == before {
            return Ok(());
        }
        self.send(zone, "remove", record, &set)
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        let mut set = self.set_of(zone, record)?;
        if !set.records.iter().any(|(c, _)| Self::same(zone, record, c)) {
            return Err(format!("powerdns set-ttl: no record {} in {zone}", record.line()));
        }
        set.ttl = ttl;
        self.send(zone, "set-ttl", record, &set)
    }

    // https://doc.powerdns.com/authoritative/http-api/cryptokey.html: the keys of a zone; a zone with an active
    // key is signed by the server as it answers
    fn signing(&self, zone: &str) -> Result<Signing, String> {
        let keys = self.keys(zone)?;
        let active: Vec<&Value> = keys.iter().filter(|k| k["active"] == true).collect();
        let mut ds: Vec<String> = active.iter().flat_map(|k| k["ds"].as_array().into_iter().flatten()).filter_map(|d| d.as_str().map(String::from)).collect();
        ds.sort();
        Ok(Signing { enabled: !active.is_empty(), state: format!("{} key(s), {} active", keys.len(), active.len()), ds })
    }

    fn set_signing(&self, zone: &str, on: bool) -> Result<(), String> {
        let url = self.keys_url(zone);
        if on {
            self.call("POST", &format!("make a signing key for {zone}"), &url, Some(&json!({"keytype": "csk", "active": true})))?;
        } else {
            for k in self.keys(zone)? {
                let id = k["id"].as_u64().ok_or_else(|| format!("powerdns {zone}: a key without its number"))?;
                self.call("DELETE", &format!("delete the signing key {id} of {zone}"), &format!("{url}/{id}"), None)?;
            }
        }
        // the order of the names a signed zone needs (NSEC); an own server setting may do it by itself
        self.call("PUT", &format!("rectify {zone}"), &format!("{}/rectify", self.zone_url(zone)), None).map(|_| ())
    }
}

#[cfg(test)]
mod tests;
