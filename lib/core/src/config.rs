//! THE CONFIGURATION: which DNS providers the estate speaks to and which
//! zones it manages — `$AO_HOME/config/dnsm/dnsm.yaml` (another file:
//! `AO_DNSM_CONFIG_FILE`, setting dnsm.config.file):
//!
//! ```yaml
//! providers:
//!   cloudns:                       # the provider's name, as zones name it
//!     kind: cloudns                # cloudns | rfc2136 (built); powerdns | route53 | infoblox (designs)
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
//! ```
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
            if let Some(p) = &e.provider {
                if !self.providers.contains_key(p) {
                    return Err(format!("zone {z}: provider `{p}` is not among the providers ({})", self.providers.keys().cloned().collect::<Vec<_>>().join(", ")));
                }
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
    Ok(ZoneCtx { zone, provider, production, desired, file })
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
}
