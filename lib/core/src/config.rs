//! THE CONFIGURATION: which DNS providers the estate speaks to and which
//! zones it manages — `$AO_HOME/config/dnsm/dnsm.yaml` (another file:
//! `AO_DNSM_CONFIG_FILE`, setting dnsm.config.file):
//!
//! ```yaml
//! providers:
//!   cloudns:                       # the provider's name, as zones name it
//!     kind: cloudns                # cloudns | rfc2136 | powerdns | infoblox | route53 | azure | google | cloudflare (built)
//!     sub_auth_user_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-sub-auth-user'
//!     auth_password_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-auth-password'
//!   lab-bind:
//!     kind: rfc2136
//!     server: 10.0.0.53
//!     key_name: ao-dnsm
//!     secret_ref: 'safe://bao/kv/ao/dnsm/lab-bind#tsig'
//! zones:
//!   aomation.net: { provider: cloudns, production: true }
//!   lab.example.net: { provider: lab-bind, production: false }
//!   example.org:                   # ONE ZONE ON SEVERAL PROVIDERS, SPLIT HORIZON
//!     provider: cloudns            # the primary: serves the zone's view (`view:`, default `default`)
//!     mirrors: [route53]           # hold the same records as the primary (a second provider, a secondary)
//!     view: external
//!     views: { internal: lab-bind }  # a view's provider holds the common records and the view's own
//! ```
//!
//! A zone with mirrors or views has several TARGETS: plan and apply make
//! each provider hold its view of the desired state, one plan per target,
//! the changes' digest over all of them (four eyes approve them together).
//!
//! A provider's other keys are its kind's own (each provider crate reads
//! them, unknown keys refused). A secret is NAMED by a reference — `env:`,
//! `file:` (mode 0600), `safe://`, `vault:`, `credential:` — and read when
//! the provider is spoken to; a value written into the file is refused.
//!
//! The zone's desired state lives beside it: `zones/<zone>.yaml`. A zone
//! may name its provider and its production flag in either place; where
//! both name one they must agree. A zone is PRODUCTION unless it says
//! `production: false` — the safe default: its changes need four eyes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::desired::{Desired, DesiredFile};
use crate::model::check_zone;

/// One provider: its kind and its kind's own keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderEntry {
    pub kind: String,
    #[serde(flatten)]
    pub options: serde_yaml::Mapping,
}

/// A zone the configuration names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub production: Option<bool>,
    /// Providers holding the same records as the primary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
    /// The view the primary and its mirrors serve (default `default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    /// Other views: the view's name → its provider.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub views: BTreeMap<String, String>,
}

/// The view the primary serves when the zone names none.
pub const DEFAULT_VIEW: &str = "default";

/// One provider a zone's records are written to, and the view it serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub provider: String,
    pub view: String,
    /// `primary`, `mirror` or `view`.
    pub role: &'static str,
}

/// The file.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderEntry>,
    #[serde(default)]
    pub zones: BTreeMap<String, ZoneEntry>,
}

/// A provider's or zone's name: letters, digits, `-`, `_`, `.`, at most 63.
pub fn check_name(what: &str, n: &str) -> Result<(), String> {
    if !n.is_empty() && n.len() <= 63 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !n.starts_with('.') {
        Ok(())
    } else {
        Err(format!("{what} `{n}`: letters, digits, - _ and . (at most 63)"))
    }
}

/// Where the family's files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `dnsm.yaml`.
    pub config: PathBuf,
    /// The desired-state files, one per zone.
    pub zones: PathBuf,
    /// The audit file (`$AO_DATA/dnsm/audit.jsonl`).
    pub audit: PathBuf,
}

impl Paths {
    /// The paths of an estate: `config` empty = `$AO_HOME/config/dnsm/dnsm.yaml`.
    pub fn new(home: &Path, data: &Path, config: &str) -> Paths {
        let dir = home.join("config").join("dnsm");
        let config = if config.trim().is_empty() { dir.join("dnsm.yaml") } else { PathBuf::from(config.trim()) };
        let zones = config.parent().map(|p| p.join("zones")).unwrap_or_else(|| dir.join("zones"));
        Paths { config, zones, audit: data.join("dnsm").join("audit.jsonl") }
    }

    /// The desired-state file of `zone`.
    pub fn zone_file(&self, zone: &str) -> PathBuf {
        self.zones.join(format!("{zone}.yaml"))
    }
}

impl Config {
    /// Reads the configuration; none = an empty one (no provider yet).
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let c: Config = serde_yaml::from_str(&text).map_err(|e| format!("{}: not dnsm's configuration — {e}", path.display()))?;
        c.check().map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(c)
    }

    /// Names and kinds hold; every zone names a provider that is there.
    pub fn check(&self) -> Result<(), String> {
        for (n, p) in &self.providers {
            check_name("provider", n)?;
            if crate::provider::kind(&p.kind).is_none() {
                return Err(format!("provider {n}: kind `{}` — one of {}", p.kind, crate::provider::KINDS.iter().map(|k| k.kind).collect::<Vec<_>>().join(", ")));
            }
        }
        for (z, e) in &self.zones {
            check_zone(z)?;
            let named = e.provider.iter().chain(e.mirrors.iter()).chain(e.views.values());
            let mut seen = std::collections::BTreeSet::new();
            for p in named {
                if !self.providers.contains_key(p) {
                    return Err(format!("zone {z}: provider `{p}` is not among the providers ({})", self.providers.keys().cloned().collect::<Vec<_>>().join(", ")));
                }
                if !seen.insert(p) {
                    return Err(format!("zone {z}: the provider {p} is named twice (primary, mirrors, views) — a provider holds one view of a zone"));
                }
            }
            if (!e.mirrors.is_empty() || !e.views.is_empty()) && e.provider.is_none() {
                return Err(format!("zone {z}: mirrors and views need the zone's primary provider (provider:)"));
            }
            let own = e.view.as_deref().unwrap_or(DEFAULT_VIEW);
            for v in e.view.iter().chain(e.views.keys()) {
                check_name("view", v).map_err(|x| format!("zone {z}: {x}"))?;
            }
            if e.views.contains_key(own) {
                return Err(format!("zone {z}: the view {own} is the primary's — name another in views:"));
            }
        }
        Ok(())
    }

    /// The provider entry of `name`.
    pub fn provider(&self, name: &str) -> Result<&ProviderEntry, String> {
        self.providers.get(name).ok_or_else(|| {
            if self.providers.is_empty() {
                format!("no provider `{name}` — the configuration names no provider yet (providers: in dnsm.yaml)")
            } else {
                format!("no provider `{name}` — one of {}", self.providers.keys().cloned().collect::<Vec<_>>().join(", "))
            }
        })
    }
}

/// A zone as the commands see it: its provider, whether it is production,
/// its desired state if there is a file.
#[derive(Debug, Clone)]
pub struct ZoneCtx {
    pub zone: String,
    pub provider: String,
    pub production: bool,
    pub desired: Option<Desired>,
    /// The file the desired state was read from.
    pub file: Option<PathBuf>,
    /// The providers its records are written to: the primary first, then
    /// its mirrors, then the views' (one, `provider`, when --provider
    /// names it or the zone has neither mirrors nor views).
    pub targets: Vec<Target>,
}

impl ZoneCtx {
    /// Several targets (mirrors or views)?
    pub fn multi(&self) -> bool {
        self.targets.len() > 1
    }

    /// THE DESIRED STATE OF THE ZONE'S OWN PROVIDER: the common records and those of its view. A record of another
    /// view is never compared with it, sent to it or asked of its name servers.
    pub fn own(&self) -> Option<Desired> {
        self.desired.as_ref().map(|d| d.for_view(self.targets.first().map(|t| t.view.as_str()).unwrap_or(DEFAULT_VIEW)))
    }
}

/// RESOLVES a zone: from `file` (a desired-state file given), else the
/// zone's file in the store when there is one; the provider and the
/// production flag from the file and the configuration (they must agree),
/// `provider_flag` winning when given.
pub fn zone_ctx(cfg: &Config, paths: &Paths, zone: Option<&str>, file: Option<&Path>, provider_flag: &str) -> Result<ZoneCtx, String> {
    let (desired, file) = match (file, zone) {
        (Some(f), _) => (Some(DesiredFile::read(f)?.check()?), Some(f.to_path_buf())),
        (None, Some(z)) => {
            check_zone(z)?;
            let f = paths.zone_file(z);
            if f.exists() {
                (Some(DesiredFile::read(&f)?.check()?), Some(f))
            } else {
                (None, None)
            }
        }
        (None, None) => return Err("a zone (--zone) or a desired-state file (--file)".into()),
    };
    let zone = match (&desired, zone) {
        (Some(d), Some(z)) if !z.is_empty() && d.zone != z => {
            return Err(format!("--zone {z}: the file {} is the zone {}", file.as_ref().map(|f| f.display().to_string()).unwrap_or_default(), d.zone))
        }
        (Some(d), _) => d.zone.clone(),
        (None, Some(z)) => z.to_string(),
        (None, None) => unreachable!(),
    };
    let entry = cfg.zones.get(&zone);
    let from_file = desired.as_ref().and_then(|d| d.provider.clone());
    let from_cfg = entry.and_then(|e| e.provider.clone());
    let provider = if !provider_flag.is_empty() {
        provider_flag.to_string()
    } else {
        match (from_file, from_cfg) {
            (Some(a), Some(b)) if a != b => return Err(format!("zone {zone}: its file names the provider {a}, dnsm.yaml names {b} — they must agree")),
            (Some(a), _) | (None, Some(a)) => a,
            (None, None) if cfg.providers.len() == 1 => cfg.providers.keys().next().cloned().unwrap_or_default(),
            (None, None) => return Err(format!("zone {zone}: no provider — name one (--provider, the zone's file or zones: in dnsm.yaml)")),
        }
    };
    cfg.provider(&provider)?;
    let production = match (desired.as_ref().and_then(|d| d.production), entry.and_then(|e| e.production)) {
        (Some(a), Some(b)) if a != b => return Err(format!("zone {zone}: its file says production {a}, dnsm.yaml says {b} — they must agree")),
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => true,
    };
    let primary_view = entry.and_then(|e| e.view.clone()).unwrap_or_else(|| DEFAULT_VIEW.to_string());
    // the zone's own targets: its primary (dnsm.yaml's, else the one found), mirrors, views
    let primary = entry.and_then(|e| e.provider.clone()).filter(|_| !provider_flag.is_empty()).unwrap_or_else(|| provider.clone());
    let mut targets = vec![Target { provider: primary, view: primary_view.clone(), role: "primary" }];
    if let Some(e) = entry {
        targets.extend(e.mirrors.iter().map(|m| Target { provider: m.clone(), view: primary_view.clone(), role: "mirror" }));
        targets.extend(e.views.iter().map(|(v, p)| Target { provider: p.clone(), view: v.clone(), role: "view" }));
    }
    // a view no provider serves: its records would be nowhere, and nobody would know
    if let Some(v) = desired.iter().flat_map(|d| d.views()).find(|v| !targets.iter().any(|t| &t.view == v)) {
        return Err(format!("zone {zone}: records of the view {v}, and no provider serves it — name one in dnsm.yaml (views: {{ {v}: <provider> }}, or view: {v} for the primary)"));
    }
    if !provider_flag.is_empty() {
        // --provider: that one target, serving its view
        let one = targets.iter().find(|t| t.provider == provider).cloned().unwrap_or(Target { provider: provider.clone(), view: primary_view, role: "primary" });
        targets = vec![one];
    }
    Ok(ZoneCtx { zone, provider, production, desired, file, targets })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "providers:\n  cloudns: { kind: cloudns, sub_auth_user_ref: 'env:U', auth_password_ref: 'env:P' }\n  lab: { kind: rfc2136, server: '127.0.0.1:5353', key_name: k, secret_ref: 'env:T' }\nzones:\n  aomation.net: { provider: cloudns }\n  lab.example.net: { provider: lab, production: false }\n";

    #[test]
    fn the_configuration_names_providers_and_zones() {
        let c: Config = serde_yaml::from_str(CFG).unwrap();
        c.check().unwrap();
        assert_eq!(c.providers["lab"].kind, "rfc2136");
        assert_eq!(c.providers["lab"].options.get("server").and_then(|v| v.as_str()), Some("127.0.0.1:5353"));
        for (what, y) in [
            ("an unknown kind", CFG.replace("kind: rfc2136", "kind: nsd")),
            ("a zone with an unknown provider", CFG.replace("provider: lab,", "provider: nolab,")),
            ("a zone with its dot", CFG.replace("lab.example.net:", "lab.example.net.:")),
            ("an unknown key", format!("{CFG}extra: 1\n")),
        ] {
            assert!(serde_yaml::from_str::<Config>(&y).map_err(|e| e.to_string()).and_then(|c| c.check()).is_err(), "{what}");
        }
    }

    // tests: list zones
    // tests: show record
    // tests: list records
    #[test]
    fn a_zone_resolves_its_provider_and_is_production_unless_it_says_not() {
        let d = tempfile::tempdir().unwrap();
        let c: Config = serde_yaml::from_str(CFG).unwrap();
        let p = Paths::new(d.path(), d.path(), "");
        assert_eq!(p.config, d.path().join("config/dnsm/dnsm.yaml"));
        let z = zone_ctx(&c, &p, Some("aomation.net"), None, "").unwrap();
        assert_eq!((z.provider.as_str(), z.production, z.desired.is_none()), ("cloudns", true, true));
        let z = zone_ctx(&c, &p, Some("lab.example.net"), None, "").unwrap();
        assert_eq!((z.provider.as_str(), z.production), ("lab", false));
        // the file in the store is read; a disagreement is refused
        std::fs::create_dir_all(&p.zones).unwrap();
        std::fs::write(p.zone_file("aomation.net"), "zone: aomation.net\nprovider: lab\n").unwrap();
        assert!(zone_ctx(&c, &p, Some("aomation.net"), None, "").unwrap_err().contains("must agree"));
        std::fs::write(p.zone_file("aomation.net"), "zone: aomation.net\nrecords:\n  - { name: wiki, type: CNAME, value: ao01.aomation.net }\n").unwrap();
        let z = zone_ctx(&c, &p, Some("aomation.net"), None, "").unwrap();
        assert_eq!((z.provider.as_str(), z.desired.unwrap().records.len()), ("cloudns", 1));
        // a zone nobody names, two providers: refused; --provider wins
        assert!(zone_ctx(&c, &p, Some("other.net"), None, "").unwrap_err().contains("no provider"));
        assert_eq!(zone_ctx(&c, &p, Some("other.net"), None, "lab").unwrap().provider, "lab");
        assert!(zone_ctx(&c, &p, Some("other.net"), None, "nope").is_err());
        assert!(zone_ctx(&c, &p, None, None, "").is_err());
    }

    // tests: plan zone
    // tests: apply zone
    #[test]
    fn a_zone_on_several_providers_has_a_target_each_with_its_view() {
        let y = "providers:\n  a: { kind: cloudns, auth_id_ref: 'env:A', auth_password_ref: 'env:P' }\n  b: { kind: cloudns, auth_id_ref: 'env:B', auth_password_ref: 'env:P' }\n  c: { kind: rfc2136, server: '127.0.0.1:53', key_name: k, secret_ref: 'env:T' }\nzones:\n  example.org: { provider: a, mirrors: [b], view: external, views: { internal: c } }\n";
        let c: Config = serde_yaml::from_str(y).unwrap();
        c.check().unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = Paths::new(d.path(), d.path(), "");
        let z = zone_ctx(&c, &p, Some("example.org"), None, "").unwrap();
        assert_eq!(z.targets.iter().map(|t| (t.provider.as_str(), t.view.as_str(), t.role)).collect::<Vec<_>>(), [("a", "external", "primary"), ("b", "external", "mirror"), ("c", "internal", "view")]);
        assert!(z.multi());
        let one = zone_ctx(&c, &p, Some("example.org"), None, "c").unwrap();
        assert_eq!(one.targets.iter().map(|t| (t.provider.as_str(), t.view.as_str())).collect::<Vec<_>>(), [("c", "internal")]);
        for (what, bad) in [
            ("a provider twice", y.replace("mirrors: [b]", "mirrors: [b, c]")),
            ("an unknown mirror", y.replace("mirrors: [b]", "mirrors: [x]")),
            ("the primary's view again", y.replace("views: { internal: c }", "views: { external: c }")),
            ("mirrors without a primary", y.replace("provider: a, ", "")),
        ] {
            assert!(serde_yaml::from_str::<Config>(&bad).map_err(|e| e.to_string()).and_then(|c| c.check()).is_err(), "{what}");
        }
    }

    // tests: plan zone
    // tests: check record
    #[test]
    fn a_zone_with_one_provider_holds_its_own_view_only() {
        let c: Config = serde_yaml::from_str(&CFG.replace("aomation.net: { provider: cloudns }", "aomation.net: { provider: cloudns, view: external, views: { internal: lab } }")).unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = Paths::new(d.path(), d.path(), "");
        std::fs::create_dir_all(&p.zones).unwrap();
        let file = "zone: aomation.net\nrecords:\n  - { name: www, type: A, value: 192.0.2.1 }\n  - { name: app, type: A, value: 198.51.100.7, view: external }\n  - { name: app, type: A, value: 10.0.0.7, view: internal }\n";
        std::fs::write(p.zone_file("aomation.net"), file).unwrap();
        let values = |z: ZoneCtx| z.own().unwrap().records.into_iter().map(|r| r.value).collect::<Vec<_>>();
        assert_eq!(values(zone_ctx(&c, &p, Some("aomation.net"), None, "").unwrap()), ["198.51.100.7", "192.0.2.1"]);
        assert_eq!(values(zone_ctx(&c, &p, Some("aomation.net"), None, "lab").unwrap()), ["10.0.0.7", "192.0.2.1"]);
        // one provider, no views in dnsm.yaml: the file's views are served by nobody
        let c: Config = serde_yaml::from_str(CFG).unwrap();
        assert!(zone_ctx(&c, &p, Some("aomation.net"), None, "").unwrap_err().contains("no provider serves it"));
    }
}
