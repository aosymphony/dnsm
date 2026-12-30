//! AMAZON ROUTE 53: a hosted zone's record sets through the Route 53 API
//! (`https://route53.amazonaws.com/2013-04-01/…`, XML), every request signed
//! AWS Signature Version 4 ([`fndn_prim::sigv4`], service `route53`, region
//! `us-east-1` — Route 53 is global):
//!
//! - `GET /hostedzone` (`marker`, `maxitems`) — the zones the access key
//!   reaches; a zone is found by its name unless the entry names its
//!   `hosted_zone_id` (then that one, its name checked);
//! - `GET /hostedzone/<id>/rrset` (`name`, `type`, `identifier`,
//!   `maxitems`) — the record sets, page by page; alias sets and sets of a
//!   routing policy (weighted, latency, failover, … — a `SetIdentifier`)
//!   are left out and never touched;
//! - `POST /hostedzone/<id>/rrset/` — a change batch of one change: UPSERT
//!   of the whole set, or DELETE of the set as it is (its last value
//!   removed);
//! - `GET /change/<id>` — `INSYNC` when the change is on all of Route 53's
//!   name servers: the zone's published answer for the last change this
//!   process made.
//!
//! THE LOGIN is an access key (`access_key_id_ref`, `secret_access_key_ref`,
//! a `session_token_ref` for temporary credentials) — by reference, read
//! when the provider is made, never in a URL or a message. Throttling (5
//! requests a second per account; `Throttling`, `PriorRequestNotComplete`)
//! is waited out and asked again.

use std::collections::HashMap;
use std::sync::Mutex;

use dnsm_core::model::{RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider, Steer};
use fndn_prim::sigv4::{canonical_query, sign_headers, uri_encode_path, AmzDate, Credentials, Params, Payload};
use serde::{Deserialize, Serialize};

use crate::http::{authority, check_url, status_meaning, Http, Reply, Req};
use crate::sets::{self, fqdn_dot, from_presentation, name_of, to_presentation, Set, SetStore};
use crate::xml::{self, El};

fn default_api() -> String {
    "https://route53.amazonaws.com".into()
}
fn default_region() -> String {
    "us-east-1".into()
}
fn default_retries() -> u32 {
    3
}

const V: &str = "/2013-04-01";
const NS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";

/// A Route 53 provider's configuration entry (its keys beside `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route53Config {
    /// The reference to the access key's id.
    pub access_key_id_ref: String,
    /// The reference to the access key's secret.
    pub secret_access_key_ref: String,
    /// The reference to a session token (temporary credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token_ref: Option<String>,
    /// The one hosted zone this entry speaks to (`Z…`); without it a zone is
    /// found by its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_zone_id: Option<String>,
    /// The signing region (Route 53 is global: `us-east-1`).
    #[serde(default = "default_region")]
    pub region: String,
    /// The API's address (https; plain http only on the loopback, for a
    /// stand-in).
    #[serde(default = "default_api")]
    pub api: String,
    /// How often a throttled call is asked again.
    #[serde(default = "default_retries")]
    pub retries: u32,
}

impl Route53Config {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<Route53Config, String> {
        let c: Route53Config = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("route53: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// References only, an https API, a hosted zone id of its form.
    pub fn validate(&self) -> Result<(), String> {
        dnsm_core::secret::check("route53 access_key_id_ref", &self.access_key_id_ref)?;
        dnsm_core::secret::check("route53 secret_access_key_ref", &self.secret_access_key_ref)?;
        if let Some(r) = &self.session_token_ref {
            dnsm_core::secret::check("route53 session_token_ref", r)?;
        }
        if let Some(id) = &self.hosted_zone_id {
            zone_id_form(id)?;
        }
        if self.region.is_empty() || self.region.len() > 32 || !self.region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("route53 region: an AWS region's name (us-east-1)".into());
        }
        if self.retries > 10 {
            return Err("route53 retries: 0 to 10".into());
        }
        check_url("route53 api", &self.api)
    }
}

/// A hosted zone's id (`Z…`, `/hostedzone/` taken off).
fn zone_id_form(id: &str) -> Result<String, String> {
    let id = id.trim().trim_start_matches("/hostedzone/");
    if !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        Ok(id.to_string())
    } else {
        Err("route53 hosted_zone_id: a hosted zone's id (Z1D633PJN98FT9)".to_string())
    }
}

/// What Route 53's error code means for the estate.
pub fn meaning(status: u16, code: &str) -> Option<String> {
    match code {
        "InvalidClientTokenId" | "SignatureDoesNotMatch" | "IncompleteSignature" | "MissingAuthenticationToken" | "ExpiredToken" | "UnrecognizedClientException" | "InvalidSignatureException" | "AuthFailure" => Some(
            "the login was refused — check the access key the entry names (access_key_id_ref, secret_access_key_ref, session_token_ref for temporary credentials) and this host's clock (a signature holds 5 minutes)".into(),
        ),
        "AccessDenied" | "AccessDeniedException" => Some("the access key has no rights to this hosted zone — its IAM policy must allow route53:ListHostedZones, ListResourceRecordSets, ChangeResourceRecordSets and GetChange on it".into()),
        "Throttling" | "ThrottlingException" | "PriorRequestNotComplete" | "RequestLimitExceeded" => Some("Route 53's rate limit was reached (5 requests a second per account; a change batch is applied before the next is taken)".into()),
        "NoSuchHostedZone" => Some("Route 53 knows no hosted zone of that id — check hosted_zone_id".into()),
        "InvalidChangeBatch" => Some("Route 53 refused the change (its words say why) — nothing of it was made".into()),
        _ => status_meaning(status, "the access key the entry names (access_key_id_ref, secret_access_key_ref)", "its IAM policy must allow the Route 53 calls on it"),
    }
}

fn limited(r: &Reply) -> bool {
    r.status == 429 || (r.status == 400 || r.status == 503) && ["<Code>Throttling", "<Code>PriorRequestNotComplete", "<Code>RequestLimitExceeded"].iter().any(|c| r.body.contains(c))
}

/// The provider of one configuration entry.
pub struct Route53 {
    api: String,
    region: String,
    creds: Credentials,
    pub(crate) http: Http,
    hosted_zone_id: Option<String>,
    zone_ids: Mutex<HashMap<String, String>>,
    /// The last change this process made per zone (for zone_updated).
    changes: Mutex<HashMap<String, String>>,
    left: Leaves,
}

impl Drop for Route53 {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.creds.secret_key.zeroize();
        if let Some(t) = self.creds.session_token.as_mut() {
            t.zeroize();
        }
    }
}

impl Route53 {
    /// The provider, its access key read from its references now.
    pub fn new(cfg: &Route53Config, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let id = dnsm_core::secret::read("route53 access_key_id_ref", &cfg.access_key_id_ref, "a Route 53 access key")?;
        if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("route53 access_key_id_ref {}: an access key id is letters and digits (AKIA…)", cfg.access_key_id_ref));
        }
        let secret = dnsm_core::secret::read("route53 secret_access_key_ref", &cfg.secret_access_key_ref, "a Route 53 access key")?;
        let token = match &cfg.session_token_ref {
            Some(r) => Some(dnsm_core::secret::read("route53 session_token_ref", r, "a Route 53 access key")?),
            None => None,
        };
        let http = Http::new("route53", timeout_secs, cfg.retries)?;
        http.hide(&secret);
        if let Some(t) = &token {
            http.hide(t);
        }
        let creds = Credentials::new(id.as_str(), secret.as_str()).with_session_token(token.as_ref().map(|t| t.to_string()));
        Ok(Route53 {
            api: cfg.api.trim_end_matches('/').to_string(),
            region: cfg.region.clone(),
            creds,
            http,
            hosted_zone_id: cfg.hosted_zone_id.as_deref().map(zone_id_form).transpose()?,
            zone_ids: Mutex::default(),
            changes: Mutex::default(),
            left: Leaves::default(),
        })
    }

    /// One signed request.
    fn req(&self, method: &'static str, path: &str, query: &[(&str, &str)], body: &[u8]) -> Req {
        let q = canonical_query(query);
        let url = format!("{}{path}{}{q}", self.api, if q.is_empty() { "" } else { "?" });
        let mut signed: Vec<(String, String)> = vec![("host".into(), authority(&self.api).to_string())];
        if !body.is_empty() {
            signed.push(("content-type".into(), "application/xml".into()));
        }
        let time = AmzDate::now();
        let p = Params::new(&self.creds, &self.region, "route53", &time);
        let s = sign_headers(&p, method, &uri_encode_path(path), &q, &signed, &Payload::of(body));
        let mut r = Req::new(method, url);
        r.headers = signed.into_iter().skip(1).chain(s.headers).collect();
        r.body = body.to_vec();
        r
    }

    /// One call; its XML, or the refusal in Route 53's words and meaning.
    fn call(&self, what: &str, method: &'static str, path: &str, query: &[(&str, &str)], body: &[u8]) -> Result<El, String> {
        let rep = self.http.call(what, &|| Ok(self.req(method, path, query, body)), &limited)?;
        if !rep.ok() {
            let doc = xml::parse(&rep.body).ok();
            let code = doc.as_ref().and_then(|d| d.find("Code")).map(|e| e.text.clone()).unwrap_or_default();
            let mut words: Vec<String> = doc.as_ref().and_then(|d| d.find("Message")).map(|e| e.text.clone()).into_iter().collect();
            if let Some(m) = doc.as_ref().and_then(|d| d.find("Messages")) {
                words = m.all("Message").map(|e| e.text.clone()).collect();
            }
            let code = if code.is_empty() && doc.as_ref().is_some_and(|d| d.name == "InvalidChangeBatch") { "InvalidChangeBatch".to_string() } else { code };
            let said = if code.is_empty() { words.join("; ") } else { format!("{code}: {}", words.join("; ")) };
            return Err(self.http.refused(what, &rep, &said, meaning(rep.status, &code)));
        }
        xml::parse(&rep.body).map_err(|e| self.http.refused(what, &rep, &e, None))
    }

    /// The hosted zone's id of `zone`.
    fn zone_id(&self, zone: &str) -> Result<String, String> {
        if let Some(id) = self.zone_ids.lock().unwrap_or_else(|e| e.into_inner()).get(zone) {
            return Ok(id.clone());
        }
        let id = match &self.hosted_zone_id {
            Some(id) => {
                let d = self.call("GetHostedZone", "GET", &format!("{V}/hostedzone/{id}"), &[], &[])?;
                let name = d.find("HostedZone").map(|z| z.text_of("Name")).unwrap_or_default().to_ascii_lowercase();
                if name.trim_end_matches('.') != zone {
                    return Err(format!("route53: the hosted zone {id} (hosted_zone_id) is {}, not {zone}", name.trim_end_matches('.')));
                }
                id.clone()
            }
            None => {
                let found: Vec<(String, ZoneInfo)> = self.hosted_zones()?.into_iter().filter(|(_, z)| z.name == zone).collect();
                match found.as_slice() {
                    [(id, _)] => id.clone(),
                    [] => return Err(format!("route53: no hosted zone {zone} this access key reaches")),
                    many => return Err(format!("route53: {} hosted zones are named {zone} (a public and a private one?) — name the one meant in hosted_zone_id", many.len())),
                }
            }
        };
        self.zone_ids.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), id.clone());
        Ok(id)
    }

    /// Every hosted zone the key reaches: (id, zone).
    fn hosted_zones(&self) -> Result<Vec<(String, ZoneInfo)>, String> {
        let mut out = Vec::new();
        let mut marker = String::new();
        for _ in 0..1000 {
            let mut q = vec![("maxitems", "100")];
            if !marker.is_empty() {
                q.push(("marker", marker.as_str()));
            }
            let d = self.call("ListHostedZones", "GET", &format!("{V}/hostedzone"), &q, &[])?;
            for z in d.child("HostedZones").into_iter().flat_map(|h| h.all("HostedZone")) {
                let private = z.child("Config").map(|c| c.text_of("PrivateZone") == "true").unwrap_or(false);
                let id = z.text_of("Id").trim_start_matches("/hostedzone/").to_string();
                let name = z.text_of("Name").to_ascii_lowercase().trim_end_matches('.').to_string();
                out.push((id, ZoneInfo { name, kind: if private { "private".into() } else { "primary".into() }, records: z.text_of("ResourceRecordSetCount").parse().ok() }));
            }
            if d.text_of("IsTruncated") != "true" {
                break;
            }
            marker = d.text_of("NextMarker");
            if marker.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    /// The change of a set as one batch, made whole or not at all: the set goes exactly as it was read (another TTL or
    /// value: Route 53 refuses) and comes new (something there already, an alias too: Route 53 refuses).
    fn batch(old: Option<&Set>, new: Option<&Set>, zone: &str) -> String {
        let change = |action: &str, s: &Set, values: &str| {
            format!(
                "<Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords>{values}</ResourceRecords></ResourceRecordSet></Change>",
                xml::escape(&fqdn_dot(zone, &s.name)),
                s.rtype.word(),
                s.ttl
            )
        };
        let of = |s: &Set| s.values.iter().map(|v| record_xml(&to_presentation(s.rtype, v))).collect::<String>();
        let changes: String = old.map(|o| change("DELETE", o, &o.seen)).into_iter().chain(new.map(|n| change("CREATE", n, &of(n)))).collect();
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest xmlns=\"{NS}\"><ChangeBatch><Comment>aoex dnsm</Comment><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>")
    }

    /// Every record set of a routing policy, with Route 53's own element.
    fn steered(&self, zone: &str, id: &str) -> Result<Vec<(Steer, El)>, String> {
        let path = format!("{V}/hostedzone/{id}/rrset");
        let mut out = Vec::new();
        let mut next: Option<(String, String, String)> = None;
        for _ in 0..10_000 {
            let mut q: Vec<(&str, &str)> = vec![("maxitems", "300")];
            if let Some((n, t, i)) = &next {
                q.extend([("name", n.as_str()), ("type", t.as_str())]);
                if !i.is_empty() {
                    q.push(("identifier", i.as_str()));
                }
            }
            let d = self.call("ListResourceRecordSets", "GET", &path, &q, &[])?;
            for s in d.child("ResourceRecordSets").into_iter().flat_map(|r| r.all("ResourceRecordSet")) {
                if s.child("SetIdentifier").is_some() {
                    out.push((steer_of(zone, s), s.clone()));
                }
            }
            if d.text_of("IsTruncated") != "true" {
                return Ok(out);
            }
            let then = (d.text_of("NextRecordName"), d.text_of("NextRecordType"), d.text_of("NextRecordIdentifier"));
            if then.0.is_empty() || next.as_ref() == Some(&then) {
                return Err("route53 ListResourceRecordSets: the list says there is more and not where: it is not whole".into());
            }
            next = Some(then);
        }
        Err("route53 ListResourceRecordSets: the list does not end".into())
    }

    /// The simple record sets of a zone dnsm manages, from (`name`, `type`)
    /// on; at most `max` (0: all).
    fn sets_from(&self, zone: &str, id: &str, start: Option<(&str, RType)>, max: usize) -> Result<Vec<Set>, String> {
        let path = format!("{V}/hostedzone/{id}/rrset");
        let mut out = Vec::new();
        let mut next: Option<(String, String, String)> = start.map(|(n, t)| (n.to_string(), t.word().to_string(), String::new()));
        for _ in 0..10_000 {
            let mut q: Vec<(&str, &str)> = vec![("maxitems", if max > 0 { "10" } else { "300" })];
            if let Some((n, t, i)) = &next {
                q.push(("name", n.as_str()));
                q.push(("type", t.as_str()));
                if !i.is_empty() {
                    q.push(("identifier", i.as_str()));
                }
            }
            let d = self.call("ListResourceRecordSets", "GET", &path, &q, &[])?;
            for s in d.child("ResourceRecordSets").into_iter().flat_map(|r| r.all("ResourceRecordSet")) {
                let Ok(t) = RType::parse(&s.text_of("Type")) else { continue };
                if !crate::TYPES.contains(&t) {
                    continue;
                }
                let raw = unescaped(&s.text_of("Name"));
                if s.child("AliasTarget").is_some() {
                    self.left.push(zone, &raw, t.word(), "an alias");
                    continue;
                }
                if s.child("SetIdentifier").is_some() {
                    self.left.push(zone, &raw, t.word(), "a routing policy");
                    continue;
                }
                match set_of(zone, t, s) {
                    Ok(set) => out.push(set),
                    Err(e) => self.left.push(zone, &raw, t.word(), &e),
                }
            }
            if max > 0 || d.text_of("IsTruncated") != "true" {
                break;
            }
            next = Some((d.text_of("NextRecordName"), d.text_of("NextRecordType"), d.text_of("NextRecordIdentifier")));
        }
        Ok(out)
    }
}

fn record_xml(value: &str) -> String {
    format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", xml::escape(value))
}

/// One record set of a routing policy.
fn steer_of(zone: &str, s: &El) -> Steer {
    let raw = unescaped(&s.text_of("Name")).to_ascii_lowercase();
    let raw = raw.trim_end_matches('.');
    let geo = |e: &El| e.kids.iter().map(|k| k.text.clone()).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    let (policy, place) = if s.child("Weight").is_some() {
        ("weighted", String::new())
    } else if s.child("Failover").is_some() {
        ("failover", s.text_of("Failover"))
    } else if s.child("Region").is_some() {
        ("latency", s.text_of("Region"))
    } else if let Some(g) = s.child("GeoLocation") {
        ("geo", geo(g))
    } else if let Some(g) = s.child("GeoProximityLocation") {
        ("geo-proximity", geo(g))
    } else if let Some(g) = s.child("CidrRoutingConfig") {
        ("network", geo(g))
    } else if s.child("MultiValueAnswer").is_some() {
        ("multi-value", String::new())
    } else {
        ("another", String::new())
    };
    let answers = match s.child("AliasTarget") {
        Some(a) => vec![format!("alias {}", a.text_of("DNSName").trim_end_matches('.'))],
        None => s.child("ResourceRecords").into_iter().flat_map(|r| r.all("ResourceRecord")).map(|v| v.text_of("Value")).collect(),
    };
    Steer {
        name: if raw == zone { "@".into() } else { raw.strip_suffix(&format!(".{zone}")).unwrap_or(raw).to_string() },
        rtype: s.text_of("Type"),
        id: s.text_of("SetIdentifier"),
        policy: policy.into(),
        place,
        weight: s.text_of("Weight").parse().ok(),
        health_check: s.text_of("HealthCheckId"),
        answers,
    }
}

/// `\\052` = `*` in a name of Route 53, for a person.
fn unescaped(n: &str) -> String {
    n.replace("\\052", "*")
}

/// The canonical set of one simple record set.
fn set_of(zone: &str, t: RType, s: &El) -> Result<Set, String> {
    let name = name_of(zone, &s.text_of("Name"))?;
    let ttl = s.text_of("TTL").parse::<u32>().map_err(|_| "a TTL that is no number".to_string())?;
    let (mut values, mut seen) = (Vec::new(), String::new());
    for v in s.child("ResourceRecords").into_iter().flat_map(|r| r.all("ResourceRecord")) {
        let v = v.text_of("Value");
        values.push(from_presentation(zone, t, &v)?);
        seen.push_str(&record_xml(&v));
    }
    Ok(Set { name, rtype: t, ttl, values, seen })
}

impl SetStore for Route53 {
    fn get_set(&self, zone: &str, name: &str, t: RType) -> Result<Option<Set>, String> {
        let id = self.zone_id(zone)?;
        let n = fqdn_dot(zone, name);
        self.left.begin();
        let found = self.sets_from(zone, &id, Some((&n, t)), 10)?.into_iter().find(|s| s.name == name && s.rtype == t);
        crate::not_left(&self.left, "route53", name, t)?;
        Ok(found)
    }

    fn put_set(&self, zone: &str, old: Option<&Set>, new: Option<&Set>) -> Result<(), String> {
        let id = self.zone_id(zone)?;
        if old.is_none() && new.is_none() {
            return Ok(());
        }
        let body = Route53::batch(old, new, zone);
        let d = self.call("ChangeResourceRecordSets", "POST", &format!("{V}/hostedzone/{id}/rrset/"), &[], body.as_bytes())?;
        let change = d.find("ChangeInfo").map(|c| c.text_of("Id")).unwrap_or_default();
        let change = change.trim_start_matches("/change/").to_string();
        if !change.is_empty() {
            self.changes.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), change);
        }
        Ok(())
    }
}

impl Provider for Route53 {
    fn kind(&self) -> &'static str {
        "route53"
    }

    fn steering(&self, zone: &str) -> Result<Vec<Steer>, String> {
        let id = self.zone_id(zone)?;
        Ok(self.steered(zone, &id)?.into_iter().map(|(s, _)| s).collect())
    }

    /// The set goes exactly as it is and comes with the new weight, in one batch: when somebody changed it meanwhile,
    /// Route 53 refuses both.
    fn set_weight(&self, zone: &str, of: &Steer, weight: u32) -> Result<(), String> {
        if weight > 255 {
            return Err(format!("route53: a weight is 0 to 255, not {weight}"));
        }
        let id = self.zone_id(zone)?;
        let (_, old) = self.steered(zone, &id)?.into_iter().find(|(s, _)| s == of).ok_or_else(|| format!("route53: the set {} of {} {} is another one now: read it again", of.id, of.name, of.rtype))?;
        let mut new = old.clone();
        match new.kids.iter_mut().find(|k| k.name == "Weight") {
            Some(w) => w.text = weight.to_string(),
            None => return Err(format!("route53: the set {} of {} {} has no weight ({})", of.id, of.name, of.rtype, of.policy)),
        }
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest xmlns=\"{NS}\"><ChangeBatch><Comment>aoex dnsm</Comment><Changes><Change><Action>DELETE</Action>{}</Change><Change><Action>CREATE</Action>{}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            old.write(),
            new.write()
        );
        let d = self.call("ChangeResourceRecordSets", "POST", &format!("{V}/hostedzone/{id}/rrset/"), &[], body.as_bytes())?;
        let change = d.find("ChangeInfo").map(|c| c.text_of("Id")).unwrap_or_default().trim_start_matches("/change/").to_string();
        if !change.is_empty() {
            self.changes.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.to_string(), change);
        }
        Ok(())
    }

    fn no_signing(&self) -> String {
        "route53: signing needs a key of the account's own in AWS KMS, dnsm makes none: create the key-signing key and enable the signing at Amazon, then check dnssec".into()
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        if let Some(id) = &self.hosted_zone_id {
            let d = self.call("GetHostedZone", "GET", &format!("{V}/hostedzone/{id}"), &[], &[])?;
            let z = d.find("HostedZone").cloned().unwrap_or_default();
            let name = z.text_of("Name").to_ascii_lowercase().trim_end_matches('.').to_string();
            return Ok(vec![ZoneInfo { name, kind: "primary".into(), records: z.text_of("ResourceRecordSetCount").parse().ok() }]);
        }
        let mut z: Vec<ZoneInfo> = self.hosted_zones()?.into_iter().map(|(_, z)| z).collect();
        z.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(z)
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let id = self.zone_id(zone)?;
        self.left.begin();
        Ok(sets::records_of(self.sets_from(zone, &id, None, 0)?))
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        crate::writes("route53", record.rtype)?;
        sets::add(self, zone, record)
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        crate::writes("route53", record.rtype)?;
        sets::remove(self, zone, record)
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        crate::writes("route53", record.rtype)?;
        sets::set_ttl(self, zone, record, ttl).map_err(|e| if e.starts_with("no record") { format!("route53 ChangeResourceRecordSets: {e}") } else { e })
    }

    fn zone_updated(&self, zone: &str) -> Option<Result<bool, String>> {
        let change = self.changes.lock().unwrap_or_else(|e| e.into_inner()).get(zone).cloned()?;
        Some(self.call("GetChange", "GET", &format!("{V}/change/{change}"), &[], &[]).map(|d| d.find("ChangeInfo").map(|c| c.text_of("Status") == "INSYNC").unwrap_or(false)))
    }
}

