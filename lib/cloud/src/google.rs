//! GOOGLE CLOUD DNS: a managed zone's resource record sets through the
//! Cloud DNS API v1 (`https://dns.googleapis.com/dns/v1/projects/<project>/…`,
//! JSON):
//!
//! - `GET managedZones` (`dnsName`, `pageToken`) — the zones of the project;
//!   a zone is found by its DNS name unless the entry names its
//!   `managed_zone` (then that one, its name checked);
//! - `GET managedZones/<zone>/rrsets` (`name`, `type`, `pageToken`) — the
//!   record sets, page by page; sets of a routing policy (no `rrdatas`) are
//!   left out and never touched;
//! - `POST managedZones/<zone>/changes` — one change: the set as it is among
//!   the `deletions`, the set as it shall be among the `additions`;
//! - `GET managedZones/<zone>/changes/<id>` — `done` when the change is on
//!   all of Cloud DNS's name servers: the zone's published answer for the
//!   last change this process made.
//!
//! THE LOGIN is a service account's key (`credentials_ref`: its JSON key
//! file, by reference): a JWT signed RS256 (aws-lc-rs) is exchanged at the
//! key's `token_uri` (or the entry's) for a bearer token of the scope
//! `ndev.clouddns.readwrite` — or a bearer token minted elsewhere
//! (`access_token_ref`). Neither is ever in a URL or a message.

use std::collections::HashMap;
use std::sync::Mutex;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use base64::Engine;
use dnsm_core::model::{RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider, Signing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::http::{check_url, enc, form, status_meaning, Http, Reply, Req};
use crate::sets::{self, fqdn_dot, from_presentation, name_of, to_presentation, Set, SetStore};

fn default_api() -> String {
    "https://dns.googleapis.com/dns/v1".into()
}
fn default_retries() -> u32 {
    3
}

/// The token URI of a key that names none.
pub const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// The scope asked for.
pub const SCOPE: &str = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";

/// A Google Cloud DNS provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleConfig {
    /// The project of the managed zones.
    pub project: String,
    /// The reference to a service account's JSON key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_ref: Option<String>,
    /// The reference to a bearer token minted elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_ref: Option<String>,
    /// The one managed zone this entry speaks to (its name, not its DNS
    /// name); without it a zone is found by its DNS name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_zone: Option<String>,
    /// Where the JWT is exchanged (default: the key's own `token_uri`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_uri: Option<String>,
    /// The API's address (https; plain http only on the loopback, for a
    /// stand-in).
    #[serde(default = "default_api")]
    pub api: String,
    /// How often a rate-limited call is asked again.
    #[serde(default = "default_retries")]
    pub retries: u32,
}

impl GoogleConfig {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<GoogleConfig, String> {
        let c: GoogleConfig = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("google: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// One login by reference, https endpoints, names of their form.
    pub fn validate(&self) -> Result<(), String> {
        match (&self.credentials_ref, &self.access_token_ref) {
            (Some(r), None) => dnsm_core::secret::check("google credentials_ref", r)?,
            (None, Some(r)) => dnsm_core::secret::check("google access_token_ref", r)?,
            _ => return Err("google: exactly one of credentials_ref (a service account's JSON key) or access_token_ref (a bearer token minted elsewhere)".into()),
        }
        if self.project.is_empty() || self.project.len() > 64 || !self.project.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b)) {
            return Err("google project: a project's id (lower-case letters, digits, -)".into());
        }
        if let Some(z) = &self.managed_zone {
            if z.is_empty() || z.len() > 63 || !z.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(format!("google managed_zone `{z}`: a managed zone's name (lower-case letters, digits, -)"));
            }
        }
        if let Some(u) = &self.token_uri {
            check_url("google token_uri", u)?;
        }
        if self.retries > 10 {
            return Err("google retries: 0 to 10".into());
        }
        check_url("google api", &self.api)
    }
}

/// What Google's answer means for the estate (`reason` of its error, or the
/// token endpoint's `error`).
pub fn meaning(status: u16, reason: &str) -> Option<String> {
    let login = "the service account's key the entry names (credentials_ref) — a key deleted or disabled, or this host's clock — or the token (access_token_ref), which may have expired";
    match reason {
        "invalid_grant" | "invalid_client" | "unauthorized_client" | "authError" | "UNAUTHENTICATED" => Some(format!("the login was refused — check {login}")),
        "forbidden" | "PERMISSION_DENIED" | "insufficientPermissions" | "accessNotConfigured" => {
            Some("the service account has no rights to this managed zone — it needs the role DNS Administrator (roles/dns.admin) on the project, and the Cloud DNS API must be enabled there".into())
        }
        "rateLimitExceeded" | "userRateLimitExceeded" | "RESOURCE_EXHAUSTED" | "quotaExceeded" => Some("Cloud DNS's rate limit was reached".into()),
        "alreadyExists" | "conditionNotMet" | "ABORTED" | "FAILED_PRECONDITION" => Some("the record set changed meanwhile — plan again".into()),
        _ => status_meaning(status, login, "it needs the role DNS Administrator (roles/dns.admin) on the project"),
    }
}

fn limited(r: &Reply) -> bool {
    r.status == 429 || r.status == 403 && (r.body.contains("rateLimitExceeded") || r.body.contains("userRateLimitExceeded"))
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The login: a key that signs, or a token given.
enum Login {
    Key { email: String, kid: String, key: RsaKeyPair, token_uri: String },
    Token,
}

/// The provider of one configuration entry.
pub struct Google {
    base: String,
    pub(crate) http: Http,
    login: Login,
    token: Mutex<Option<Zeroizing<String>>>,
    managed_zone: Option<String>,
    zones: Mutex<HashMap<String, String>>,
    changes: Mutex<HashMap<String, String>>,
    left: Leaves,
}

/// The DER of a PEM private key (PKCS #8).
fn pem_der(pem: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
    base64::engine::general_purpose::STANDARD.decode(body.trim()).map(Zeroizing::new).map_err(|_| "its private_key is no PEM".to_string())
}

impl Google {
    /// The provider, its login read from its reference now.
    pub fn new(cfg: &GoogleConfig, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let http = Http::new("google", timeout_secs, cfg.retries)?;
        let mut token = None;
        let login = match (&cfg.credentials_ref, &cfg.access_token_ref) {
            (Some(r), _) => {
                let text = dnsm_core::secret::read("google credentials_ref", r, "a Google service account's key")?;
                let say = |e: &str| format!("google credentials_ref {r}: {e}");
                let j: Value = serde_json::from_str(&text).map_err(|_| say("a service account's JSON key, but this is no JSON"))?;
                if j["type"].as_str() != Some("service_account") {
                    return Err(say("a service account's JSON key (\"type\": \"service_account\")"));
                }
                let pem = Zeroizing::new(j["private_key"].as_str().unwrap_or("").to_string());
                let der = pem_der(&pem).map_err(|e| say(&e))?;
                let key = RsaKeyPair::from_pkcs8(&der).map_err(|_| say("its private_key is no RSA key in PKCS #8"))?;
                let email = j["client_email"].as_str().filter(|e| e.contains('@')).ok_or_else(|| say("no client_email"))?.to_string();
                let token_uri = cfg.token_uri.clone().or_else(|| j["token_uri"].as_str().map(String::from)).unwrap_or_else(|| TOKEN_URI.into());
                check_url("google token_uri", &token_uri)?;
                Login::Key { email, kid: j["private_key_id"].as_str().unwrap_or("").to_string(), key, token_uri }
            }
            (None, Some(r)) => {
                let t = dnsm_core::secret::read("google access_token_ref", r, "a Google access token")?;
                if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(format!("google access_token_ref {r}: a bearer token is one word of printable characters"));
                }
                http.hide(&t);
                token = Some(t);
                Login::Token
            }
            _ => return Err("google: no login".into()),
        };
        Ok(Google {
            base: format!("{}/projects/{}", cfg.api.trim_end_matches('/'), cfg.project),
            http,
            login,
            token: Mutex::new(token),
            managed_zone: cfg.managed_zone.clone(),
            zones: Mutex::default(),
            changes: Mutex::default(),
            left: Leaves::default(),
        })
    }

    /// The JWT asking for a token (header, claims, RS256 signature).
    fn assertion(&self, now: u64) -> Result<String, String> {
        let Login::Key { email, kid, key, token_uri } = &self.login else { return Err("google: no key to sign with".into()) };
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": kid});
        let claims = json!({"iss": email, "scope": SCOPE, "aud": token_uri, "iat": now, "exp": now + 3600});
        let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig).map_err(|_| "google: the JWT could not be signed".to_string())?;
        Ok(format!("{input}.{}", b64(&sig)))
    }

    /// The bearer token: given, or asked for once with the key.
    fn bearer(&self) -> Result<Zeroizing<String>, String> {
        if let Some(t) = self.token.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Ok(t.clone());
        }
        let Login::Key { token_uri, .. } = &self.login else { return Err("google: no token".into()) };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let jwt = Zeroizing::new(self.assertion(now)?);
        self.http.hide(&jwt);
        let body = form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", jwt.as_str())]);
        let make = || -> Result<Req, String> {
            let mut r = Req::new("POST", token_uri.clone()).header("content-type", "application/x-www-form-urlencoded");
            r.body = body.clone();
            Ok(r)
        };
        let rep = self.http.call("token", &make, &limited)?;
        let v = rep.json();
        let t = v["access_token"].as_str().filter(|_| rep.ok()).map(|t| Zeroizing::new(t.to_string()));
        let Some(t) = t else {
            let err = v["error"].as_str().unwrap_or("");
            let words = format!("{err} {}", v["error_description"].as_str().unwrap_or(""));
            return Err(self.http.refused("token", &rep, &words, meaning(if rep.status == 400 { 401 } else { rep.status }, err)));
        };
        self.http.hide(&t);
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = Some(t.clone());
        Ok(t)
    }

    /// One call to the API; its JSON, or the refusal.
    fn call(&self, what: &str, method: &'static str, url: &str, body: Option<&Value>) -> Result<Value, String> {
        let t = self.bearer()?;
        let make = || -> Result<Req, String> {
            let r = Req::new(method, url.to_string()).header("authorization", &format!("Bearer {}", t.as_str()));
            Ok(match body {
                Some(b) => r.json(b),
                None => r,
            })
        };
        let rep = self.http.call(what, &make, &limited)?;
        let v = rep.json();
        if !rep.ok() {
            let e = &v["error"];
            let reason = e["errors"][0]["reason"].as_str().or_else(|| e["status"].as_str()).unwrap_or("");
            let words = format!("{reason}: {}", e["message"].as_str().unwrap_or(""));
            return Err(self.http.refused(what, &rep, words.trim_start_matches(": "), meaning(rep.status, reason)));
        }
        if v.is_null() {
            return Err(self.http.refused(what, &rep, "an answer that is not JSON", None));
        }
        Ok(v)
    }

    /// Every page of `url` (`key` the list's name).
    fn pages(&self, what: &str, url: &str, key: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let sep = if url.contains('?') { '&' } else { '?' };
        let mut tok = String::new();
        for _ in 0..10_000 {
            let u = if tok.is_empty() { url.to_string() } else { format!("{url}{sep}pageToken={}", enc(&tok)) };
            let v = self.call(what, "GET", &u, None)?;
            out.extend(v[key].as_array().cloned().unwrap_or_default());
            tok = v["nextPageToken"].as_str().unwrap_or("").to_string();
            if tok.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    fn managed_zone(&self, zone: &str) -> Result<String, String> {
        if let Some(z) = self.zones.lock().unwrap_or_else(|e| e.into_inner()).get(zone) {
            return Ok(z.clone());
        }
        let mz = match &self.managed_zone {
            Some(mz) => {
                let v = self.call("managedZones.get", "GET", &format!("{}/managedZones/{mz}", self.base), None)?;
                let dns = v["dnsName"].as_str().unwrap_or("").to_ascii_lowercase();
                if dns.trim_end_matches('.') != zone {
                    return Err(format!("google: the managed zone {mz} (managed_zone) is {}, not {zone}", dns.trim_end_matches('.')));
                }
                mz.clone()
            }
            None => {
                let rows = self.pages("managedZones.list", &format!("{}/managedZones?dnsName={}", self.base, enc(&format!("{zone}."))), "managedZones")?;
                let found: Vec<String> = rows.iter().filter(|z| z["dnsName"].as_str().map(|d| d.trim_end_matches('.').eq_ignore_ascii_case(zone)).unwrap_or(false)).filter_map(|z| z["name"].as_str().map(String::from)).collect();
                match found.as_slice() {
                    [mz] => mz.clone(),
                    [] => return Err(format!("google: no managed zone {zone} in the project")),
                    many => return Err(format!("google: {} managed zones are named {zone} (a public and a private one?) — name the one meant in managed_zone", many.len())),
                }
            }
        };
        self.zones.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), mz.clone());
        Ok(mz)
    }

    fn set_of(zone: &str, s: &Value) -> Result<Option<Set>, String> {
        let Ok(t) = RType::parse(s["type"].as_str().unwrap_or("")) else { return Ok(None) };
        if !crate::TYPES.contains(&t) {
            return Ok(None);
        }
        let Some(datas) = s["rrdatas"].as_array() else { return Ok(None) };
        if !s["routingPolicy"].is_null() {
            return Ok(None);
        }
        let name = name_of(zone, s["name"].as_str().unwrap_or("")).map_err(|e| format!("google rrsets: {e}"))?;
        let ttl = s["ttl"].as_u64().filter(|t| *t >= 1 && *t <= u32::MAX as u64).ok_or_else(|| format!("google rrsets: {name} {t}: a ttl that is no number"))? as u32;
        let mut values = Vec::new();
        for d in datas {
            values.push(from_presentation(zone, t, d.as_str().unwrap_or("")).map_err(|e| format!("google rrsets: {name} {t}: {e}"))?);
        }
        Ok(Some(Set { name, rtype: t, ttl, values, seen: String::new() }))
    }

    fn rrset(zone: &str, s: &Set) -> Value {
        json!({"kind": "dns#resourceRecordSet", "name": fqdn_dot(zone, &s.name), "type": s.rtype.word(), "ttl": s.ttl, "rrdatas": s.values.iter().map(|v| to_presentation(s.rtype, v)).collect::<Vec<_>>()})
    }
}

impl SetStore for Google {
    fn get_set(&self, zone: &str, name: &str, t: RType) -> Result<Option<Set>, String> {
        let mz = self.managed_zone(zone)?;
        let url = format!("{}/managedZones/{mz}/rrsets?name={}&type={}", self.base, enc(&fqdn_dot(zone, name)), t.word());
        for s in self.pages("rrsets.list", &url, "rrsets")? {
            match Google::set_of(zone, &s)? {
                Some(set) if set.name == name && set.rtype == t => return Ok(Some(set)),
                None if s["type"].as_str() == Some(t.word()) => return Err(format!("google rrsets.list: {name} {t}: a routing policy, dnsm does not change it")),
                _ => {}
            }
        }
        Ok(None)
    }

    fn put_set(&self, zone: &str, old: Option<&Set>, new: Option<&Set>) -> Result<(), String> {
        let mz = self.managed_zone(zone)?;
        let change = json!({"kind": "dns#change", "deletions": old.map(|o| vec![Google::rrset(zone, o)]).unwrap_or_default(), "additions": new.map(|n| vec![Google::rrset(zone, n)]).unwrap_or_default()});
        let v = self.call("changes.create", "POST", &format!("{}/managedZones/{mz}/changes", self.base), Some(&change))?;
        if let Some(id) = v["id"].as_str() {
            self.changes.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), id.to_string());
        }
        Ok(())
    }
}

fn zone_info(z: &Value) -> ZoneInfo {
    let private = z["visibility"].as_str() == Some("private");
    ZoneInfo { name: z["dnsName"].as_str().unwrap_or("").to_ascii_lowercase().trim_end_matches('.').to_string(), kind: if private { "private".into() } else { "primary".into() }, records: None }
}

impl Provider for Google {
    fn kind(&self) -> &'static str {
        "google"
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        if let Some(mz) = &self.managed_zone {
            let v = self.call("managedZones.get", "GET", &format!("{}/managedZones/{mz}", self.base), None)?;
            return Ok(vec![zone_info(&v)]);
        }
        let mut z: Vec<ZoneInfo> = self.pages("managedZones.list", &format!("{}/managedZones", self.base), "managedZones")?.iter().map(zone_info).collect();
        z.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(z)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let mz = self.managed_zone(zone)?;
        let mut sets = Vec::new();
        self.left.begin();
        for s in self.pages("rrsets.list", &format!("{}/managedZones/{mz}/rrsets?maxResults=1000", self.base), "rrsets")? {
            let (n, t) = (s["name"].as_str().unwrap_or(""), s["type"].as_str().unwrap_or(""));
            match Google::set_of(zone, &s) {
                Ok(Some(set)) => sets.push(set),
                Ok(None) if RType::parse(t).is_ok_and(|t| crate::TYPES.contains(&t)) => self.left.push(zone, n, t, "a routing policy"),
                Ok(None) => {}
                Err(e) => self.left.push(zone, n, t, &e),
            }
        }
        Ok(sets::records_of(sets))
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        crate::writes("google", record.rtype)?;
        sets::add(self, zone, record)
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        crate::writes("google", record.rtype)?;
        sets::remove(self, zone, record)
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        crate::writes("google", record.rtype)?;
        sets::set_ttl(self, zone, record, ttl).map_err(|e| if e.starts_with("no record") { format!("google changes.create: {e}") } else { e })
    }

    fn signing(&self, zone: &str) -> Result<Signing, String> {
        let mz = self.managed_zone(zone)?;
        let v = self.call("managedZones.get", "GET", &format!("{}/managedZones/{mz}", self.base), None)?;
        // a zone never signed has no dnssecConfig
        let state = v["dnssecConfig"]["state"].as_str().unwrap_or("off").to_string();
        Ok(Signing { enabled: state != "off", state, ds: Vec::new() })
    }

    fn set_signing(&self, zone: &str, on: bool) -> Result<(), String> {
        let mz = self.managed_zone(zone)?;
        self.call("managedZones.patch", "PATCH", &format!("{}/managedZones/{mz}", self.base), Some(&json!({"dnssecConfig": {"state": if on { "on" } else { "off" }}}))).map(|_| ())
    }

    fn zone_updated(&self, zone: &str) -> Option<Result<bool, String>> {
        let id = self.changes.lock().unwrap_or_else(|e| e.into_inner()).get(zone).cloned()?;
        let mz = match self.managed_zone(zone) {
            Ok(m) => m,
            Err(e) => return Some(Err(e)),
        };
        Some(self.call("changes.get", "GET", &format!("{}/managedZones/{mz}/changes/{}", self.base, enc(&id)), None).map(|v| v["status"].as_str() == Some("done")))
    }
}
