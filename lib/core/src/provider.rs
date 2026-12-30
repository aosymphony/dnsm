//! THE PROVIDER SEAM: what a DNS provider does for dnsm — list its zones,
//! list a zone's records, add one, remove one, change one's time to live —
//! and the catalogue of the kinds dnsm knows, built or designed.
//!
//! A provider is made from its configuration entry by the provider crate of
//! its kind (`dnsm-cloudns`, `dnsm-rfc2136`, `dnsm-powerdns`,
//! `dnsm-infoblox`, `dnsm-cloud`); a secret it needs is read when
//! it is made, never kept beyond the command, never written anywhere.

use serde::Serialize;

use crate::model::{Record, ZoneInfo};

/// A record set of the provider that dnsm does not change and does not show: an alias, a routing policy, a value it
/// cannot read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    /// Relative to the zone (`@` = the zone).
    pub name: String,
    pub rtype: String,
    pub why: String,
}

/// What the last `list_records` of a provider left out.
#[derive(Default)]
pub struct Leaves(std::sync::Mutex<Vec<LeftOut>>);

impl Leaves {
    /// A new list begins.
    pub fn begin(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    /// `name` as the provider writes it (absolute or relative).
    pub fn push(&self, zone: &str, name: &str, rtype: &str, why: &str) {
        let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let n = if n.is_empty() || n == zone { "@".to_string() } else { n.strip_suffix(&format!(".{zone}")).map(str::to_string).unwrap_or(n) };
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(LeftOut { name: n, rtype: rtype.to_ascii_uppercase(), why: why.to_string() });
    }
    pub fn all(&self) -> Vec<LeftOut> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Whether the provider signs a zone (DNSSEC), as it says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signing {
    pub enabled: bool,
    /// The provider's own word (`active`, `pending`, `on`, …).
    pub state: String,
    /// The DS records it names for the parent; empty when it names none (`check dnssec` works them out).
    pub ds: Vec<String>,
}

/// One record set of a routing policy: which of several answers a client gets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Steer {
    /// Relative to the zone (`@` = the zone).
    pub name: String,
    pub rtype: String,
    /// What tells it from the other sets of its name.
    pub id: String,
    /// `weighted`, `failover`, `latency`, `geo`, … .
    pub policy: String,
    /// The policy's own word (`PRIMARY`, a region, a country).
    pub place: String,
    pub weight: Option<u32>,
    /// The health check that takes it out of the answers; empty = none.
    pub health_check: String,
    pub answers: Vec<String>,
}

/// What a DNS provider does.
pub trait Provider: Send + Sync {
    /// The kind's word (`cloudns`, `rfc2136`).
    fn kind(&self) -> &'static str;
    /// The zones this login reaches.
    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String>;
    /// The records of `zone` dnsm manages (SOA and other types left out),
    /// canonical, with the provider's ids where it has them.
    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String>;
    /// The record sets the last `list_records` left out: there, not dnsm's to change.
    fn left_out(&self) -> Vec<LeftOut> {
        Vec::new()
    }
    /// Adds `record` to what its name holds; the provider's id when it says one.
    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String>;
    /// Removes exactly `record` (a record as `list_records` gave it).
    fn remove(&self, zone: &str, record: &Record) -> Result<(), String>;
    /// Gives `record` the time to live `ttl`.
    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String>;
    /// Whether the provider says the zone is published on all its name
    /// servers; `None` when it cannot say.
    fn zone_updated(&self, _zone: &str) -> Option<Result<bool, String>> {
        None
    }
    /// The zone's record sets of a routing policy.
    fn steering(&self, _zone: &str) -> Result<Vec<Steer>, String> {
        Err(format!("{}: routing policies are not read through this provider", self.kind()))
    }
    /// Gives one weighted set, exactly as `steering` gave it, another weight.
    fn set_weight(&self, _zone: &str, _of: &Steer, _weight: u32) -> Result<(), String> {
        Err(format!("{}: weights are not changed through this provider", self.kind()))
    }
    /// Whether the provider signs the zone.
    fn signing(&self, _zone: &str) -> Result<Signing, String> {
        Err(self.no_signing())
    }
    /// Switches the signing of the zone on or off, with keys the provider makes and keeps.
    fn set_signing(&self, _zone: &str, _on: bool) -> Result<(), String> {
        Err(self.no_signing())
    }
    /// Why signing is not switched through this provider.
    fn no_signing(&self) -> String {
        format!("{}: DNSSEC signing is not switched through this provider", self.kind())
    }
    /// A time to live the provider takes (ClouDNS takes a list of values).
    fn check_ttl(&self, _ttl: u32) -> Result<(), String> {
        Ok(())
    }
}

/// One kind of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Kind {
    pub kind: &'static str,
    /// `live` (built, used against the real service), `built` (built,
    /// tested against a real server in a container), `design` (not built:
    /// a configuration of it is refused when spoken to).
    pub state: &'static str,
    pub title: &'static str,
    /// How it reads and writes, in one line.
    pub how: &'static str,
    /// The keys of its configuration entry (the secrets by reference).
    pub keys: &'static str,
}

/// THE KINDS dnsm knows.
pub const KINDS: &[Kind] = &[
    Kind {
        kind: "cloudns",
        state: "live",
        title: "ClouDNS",
        how: "its HTTP API (api.cloudns.net): list-zones, records, add-record, mod-record, delete-record, is-updated; the API user or an API sub-user by number or by name; 4 calls a second at most",
        keys: "auth_id_ref | sub_auth_id_ref | sub_auth_user_ref, auth_password_ref, api, min_interval_ms, retries",
    },
    Kind {
        kind: "rfc2136",
        state: "built",
        title: "RFC 2136 dynamic update (BIND, Knot, PowerDNS, Windows DNS)",
        how: "records read by a TSIG-signed zone transfer (AXFR), written by a TSIG-signed dynamic update to the zone's primary",
        keys: "server, key_name, algorithm (hmac-sha256 | hmac-sha384 | hmac-sha512), secret_ref, transfer_server",
    },
    Kind {
        kind: "powerdns",
        state: "built",
        title: "PowerDNS Authoritative HTTP API",
        how: "GET /api/v1/servers/<server_id>/zones[/<zone>.] for the zones and their record sets, PATCH with changetype REPLACE (the whole set after the change) | DELETE per set; X-API-Key by reference; tested against pdns-auth 5.0 in a container",
        keys: "api, server_id (localhost), api_key_ref",
    },
    Kind {
        kind: "route53",
        state: "built",
        title: "Amazon Route 53",
        how: "ListHostedZones, ListResourceRecordSets, ChangeResourceRecordSets (UPSERT | DELETE of the whole set) signed SigV4 (fndn_prim::sigv4), GetChange INSYNC as the zone's published answer; alias and routing-policy sets left alone",
        keys: "access_key_id_ref, secret_access_key_ref, session_token_ref, hosted_zone_id, region, api, retries",
    },
    Kind {
        kind: "azure",
        state: "built",
        title: "Azure DNS",
        how: "Azure Resource Manager (api-version 2018-05-01): dnsZones, recordsets, one record set read, PUT whole or DELETE; a bearer token from Entra ID by client credentials; alias sets left alone",
        keys: "tenant_id, subscription_id, resource_group, client_id_ref, client_secret_ref, login, api, retries",
    },
    Kind {
        kind: "google",
        state: "built",
        title: "Google Cloud DNS",
        how: "Cloud DNS API v1: managedZones, rrsets, changes (deletions + additions per set), changes.get done as the zone's published answer; a service account's key signs an RS256 JWT for the token, or a token by reference; routing-policy sets left alone",
        keys: "project, credentials_ref | access_token_ref, managed_zone, token_uri, api, retries",
    },
    Kind {
        kind: "cloudflare",
        state: "built",
        title: "Cloudflare",
        how: "API v4: zones, dns_records list, create, edit (ttl), delete — one record at a time; an API token as bearer; the proxy never turned on or touched",
        keys: "api_token_ref, zone_id, api, retries",
    },
    Kind {
        kind: "infoblox",
        state: "built",
        title: "Infoblox NIOS (WAPI)",
        how: "WAPI GET zone_auth and record:a | record:aaaa | record:cname | record:txt | record:mx | record:caa | record:srv | record:ns | record:ptr per zone and view (paged), POST to add, PUT ttl with use_ttl, DELETE by _ref; basic auth by reference over https (the appliance's CA in ca_file); tested against a WAPI stand-in, not yet against an appliance",
        keys: "api, wapi_version (v2.12), view (default), username_ref, password_ref, ca_file",
    },
    Kind {
        kind: "bind",
        state: "built",
        title: "BIND 9 (by rfc2136)",
        how: "the rfc2136 provider with BIND's update-policy and allow-transfer for the key — `kind: rfc2136`; listed so a reader looking for BIND finds it",
        keys: "as rfc2136",
    },
];

/// The catalogue's entry of `kind`.
pub fn kind(kind: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.kind == kind)
}

/// A provider that does not exist yet: every call says so.
pub struct Designed(pub &'static Kind);

impl Designed {
    fn no(&self) -> String {
        format!("the provider kind {} ({}) is a design, not built yet — its plan: {}", self.0.kind, self.0.title, self.0.how)
    }
}

impl Provider for Designed {
    fn kind(&self) -> &'static str {
        self.0.kind
    }
    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        Err(self.no())
    }
    fn list_records(&self, _zone: &str) -> Result<Vec<Record>, String> {
        Err(self.no())
    }
    fn add(&self, _zone: &str, _record: &Record) -> Result<Option<String>, String> {
        Err(self.no())
    }
    fn remove(&self, _zone: &str, _record: &Record) -> Result<(), String> {
        Err(self.no())
    }
    fn set_ttl(&self, _zone: &str, _record: &Record, _ttl: u32) -> Result<(), String> {
        Err(self.no())
    }
}

/// A provider held in memory — the tests' and the dry run's stand-in.
#[derive(Default)]
pub struct Memory {
    pub zones: std::sync::Mutex<std::collections::BTreeMap<String, Vec<Record>>>,
}

impl Memory {
    pub fn with(zone: &str, records: Vec<Record>) -> Memory {
        let m = Memory::default();
        m.zones.lock().unwrap_or_else(|e| e.into_inner()).insert(zone.into(), records);
        m
    }
    fn zone<T>(&self, zone: &str, f: impl FnOnce(&mut Vec<Record>) -> Result<T, String>) -> Result<T, String> {
        let mut z = self.zones.lock().map_err(|e| e.to_string())?;
        f(z.get_mut(zone).ok_or_else(|| format!("no zone {zone}"))?)
    }
}

impl Provider for Memory {
    fn kind(&self) -> &'static str {
        "memory"
    }
    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        let z = self.zones.lock().map_err(|e| e.to_string())?;
        Ok(z.iter().map(|(n, r)| ZoneInfo { name: n.clone(), kind: "primary".into(), records: Some(r.len() as u64) }).collect())
    }
    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        self.zone(zone, |r| Ok(r.clone()))
    }
    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        self.zone(zone, |r| {
            let id = format!("m{}", r.len() + 1);
            r.push(Record { id: Some(id.clone()), ..record.clone() });
            Ok(Some(id))
        })
    }
    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        self.zone(zone, |r| {
            r.retain(|x| x.key() != record.key());
            Ok(())
        })
    }
    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        self.zone(zone, |r| {
            for x in r.iter_mut().filter(|x| x.key() == record.key()) {
                x.ttl = ttl;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: list providers
    #[test]
    fn the_catalogue_names_built_and_designed_kinds() {
        assert_eq!(kind("cloudns").unwrap().state, "live");
        for k in ["rfc2136", "powerdns", "infoblox", "route53", "azure", "google", "cloudflare"] {
            assert_eq!(kind(k).unwrap().state, "built", "{k}");
        }
        // a kind that is only designed answers every call with what it will be
        static PLANNED: Kind = Kind { kind: "planned", state: "design", title: "", how: "", keys: "" };
        let e = Designed(&PLANNED).list_zones().unwrap_err();
        assert!(e.contains("is a design, not built yet"), "{e}");
        assert!(kind("nsd").is_none());
    }
}
