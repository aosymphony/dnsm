//! THE DESIRED STATE of a zone: one file says which records the zone must
//! hold (`$AO_HOME/config/dnsm/zones/<zone>.yaml`, the estate doctrine — the
//! file is the truth, the provider is made to match it):
//!
//! ```yaml
//! zone: aomation.net
//! provider: cloudns          # a provider of dnsm.yaml
//! production: true           # apply needs a second person's approval (the default)
//! ttl: 3600                  # the time to live of a record that names none
//! prune: false               # true: records of a set the file does not name are removed too
//! keep: ["_acme-challenge*"] # names prune never removes (the default: cert's dns-01 records)
//! records:
//!   - { name: wiki, type: CNAME, value: ao01.aomation.net, ttl: 300 }
//!   - { name: "@", type: MX, values: ["10 mx1.example.net", "20 mx2.example.net"] }
//! ```
//!
//! A RECORD SET (one name, one type) the file names is MANAGED: its values
//! are made exactly the file's — a value the provider has beyond them is
//! removed. A set the file does not name is LEFT as it is, unless `prune`
//! is true (and its name is not kept, and it is not the zone's own NS set).
//! What the file says is checked before anything is planned: a CNAME stands
//! alone at its name and never at the zone itself, the values of one set
//! share one time to live.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{check_ttl, check_zone, RType, Record};

fn default_ttl() -> u32 {
    3600
}

/// The names `prune` never removes by default: cert's dns-01 records.
pub fn default_keep() -> Vec<String> {
    vec!["_acme-challenge*".into()]
}

/// A record as the file writes it: one `value` or several `values`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Why the record is there (kept in the file, never sent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The file as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredFile {
    pub zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub production: Option<bool>,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub prune: bool,
    #[serde(default = "default_keep")]
    pub keep: Vec<String>,
    #[serde(default)]
    pub records: Vec<FileRecord>,
}

/// The desired state, checked: canonical records, sorted, no duplicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Desired {
    pub zone: String,
    pub provider: Option<String>,
    pub production: Option<bool>,
    pub prune: bool,
    pub keep: Vec<String>,
    pub records: Vec<Record>,
}

/// `*` matches any run of characters (none too); everything else itself.
pub fn glob(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut rest = name;
    for (i, p) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(p) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(p);
        } else if let Some(at) = rest.find(p) {
            rest = &rest[at + p.len()..];
        } else {
            return false;
        }
    }
    true
}

impl DesiredFile {
    /// Reads a file (YAML).
    pub fn read(path: &Path) -> Result<DesiredFile, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_yaml::from_str(&text).map_err(|e| format!("{}: not a desired-state file of a zone — {e}", path.display()))
    }

    /// CHECKS the file and makes its records canonical.
    pub fn check(&self) -> Result<Desired, String> {
        check_zone(&self.zone)?;
        check_ttl(self.ttl).map_err(|e| format!("the zone's default {e}"))?;
        if let Some(p) = &self.provider {
            crate::config::check_name("provider", p)?;
        }
        let mut seen = BTreeSet::new();
        let mut records = Vec::new();
        for (i, r) in self.records.iter().enumerate() {
            let at = |e: String| format!("records[{i}] ({} {}): {e}", r.name, r.rtype);
            let t = RType::parse(&r.rtype).map_err(at)?;
            let values: Vec<String> = match (&r.value, &r.values) {
                (Some(v), None) => vec![v.clone()],
                (None, Some(vs)) if !vs.is_empty() => vs.clone(),
                _ => return Err(at("exactly one of value (one) or values (several)".into())),
            };
            let ttl = r.ttl.unwrap_or(self.ttl);
            for v in values {
                let rec = Record::new(&self.zone, &r.name, t, &v, ttl).map_err(at)?;
                if !seen.insert(rec.key()) {
                    return Err(at(format!("the value {} is named twice", rec.value)));
                }
                records.push(rec);
            }
        }
        records.sort();
        check_sets(&self.zone, &records)?;
        for k in &self.keep {
            if k.is_empty() || k.contains(char::is_whitespace) {
                return Err(format!("keep `{k}`: a name or a pattern with *"));
            }
        }
        Ok(Desired { zone: self.zone.clone(), provider: self.provider.clone(), production: self.production, prune: self.prune, keep: self.keep.clone(), records })
    }

    /// The file of a zone's records as they are (`import zone`): one entry
    /// per record set.
    pub fn of_records(zone: &str, provider: Option<&str>, production: Option<bool>, records: &[Record]) -> DesiredFile {
        let mut sets: BTreeMap<(String, RType), (u32, Vec<String>)> = BTreeMap::new();
        for r in records {
            let e = sets.entry((r.name.clone(), r.rtype)).or_insert((r.ttl, Vec::new()));
            e.0 = e.0.min(r.ttl);
            e.1.push(r.value.clone());
        }
        let ttl = most_common_ttl(records).unwrap_or_else(default_ttl);
        let records = sets
            .into_iter()
            .map(|((name, t), (rttl, mut vs))| {
                vs.sort();
                let (value, values) = if vs.len() == 1 { (vs.pop(), None) } else { (None, Some(vs)) };
                FileRecord { name, rtype: t.word().into(), value, values, ttl: (rttl != ttl).then_some(rttl), note: None }
            })
            .collect();
        DesiredFile { zone: zone.into(), provider: provider.map(String::from), production, ttl, prune: false, keep: default_keep(), records }
    }

    /// The file as YAML.
    pub fn to_yaml(&self) -> String {
        serde_yaml::to_string(self).unwrap_or_default()
    }
}

fn most_common_ttl(records: &[Record]) -> Option<u32> {
    let mut n: BTreeMap<u32, usize> = BTreeMap::new();
    for r in records {
        *n.entry(r.ttl).or_default() += 1;
    }
    n.into_iter().max_by_key(|(t, c)| (*c, std::cmp::Reverse(*t))).map(|(t, _)| t)
}

/// THE RULES OF RECORD SETS a zone's records keep: a CNAME alone at its
/// name, one value, never at the zone itself; one time to live per set.
pub fn check_sets(zone: &str, records: &[Record]) -> Result<(), String> {
    let mut by_name: BTreeMap<&str, Vec<&Record>> = BTreeMap::new();
    for r in records {
        by_name.entry(r.name.as_str()).or_default().push(r);
    }
    for (name, rs) in &by_name {
        let cnames = rs.iter().filter(|r| r.rtype == RType::Cname).count();
        if cnames > 0 && *name == "@" {
            return Err(format!("a CNAME at the zone {zone} itself — the zone's name holds its SOA and NS records, a CNAME stands alone"));
        }
        if cnames > 1 {
            return Err(format!("{name}: two CNAME values — a name has one canonical name"));
        }
        if cnames == 1 && rs.len() > 1 {
            return Err(format!(
                "{name}: a CNAME and other records at one name — a CNAME stands alone ({})",
                rs.iter().filter(|r| r.rtype != RType::Cname).map(|r| r.rtype.word()).collect::<Vec<_>>().join(", ")
            ));
        }
        let mut ttl: BTreeMap<RType, u32> = BTreeMap::new();
        for r in rs {
            if let Some(t) = ttl.insert(r.rtype, r.ttl) {
                if t != r.ttl {
                    return Err(format!("{name} {}: the values of one set share one ttl ({t} and {})", r.rtype, r.ttl));
                }
            }
        }
    }
    Ok(())
}

impl Desired {
    /// Is `name` one prune never removes?
    pub fn kept(&self, name: &str) -> bool {
        self.keep.iter().any(|k| glob(k, name))
    }

    /// The record sets the file names.
    pub fn sets(&self) -> BTreeSet<(String, RType)> {
        self.records.iter().map(|r| (r.name.clone(), r.rtype)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const FILE: &str = "zone: example.net\nprovider: lab\nproduction: false\nttl: 300\nrecords:\n  - { name: wiki, type: CNAME, value: ao01.example.net. }\n  - { name: www, type: A, values: [192.0.2.2, 192.0.2.1] }\n  - { name: '@', type: MX, value: '10 mx.example.net', ttl: 3600 }\n  - { name: '@', type: TXT, value: '\"v=spf1 -all\"' }\n";

    // tests: plan zone
    // tests: show record
    #[test]
    fn a_file_reads_into_canonical_sorted_records() {
        let f: DesiredFile = serde_yaml::from_str(FILE).unwrap();
        let d = f.check().unwrap();
        assert_eq!((d.zone.as_str(), d.provider.as_deref(), d.production, d.prune), ("example.net", Some("lab"), Some(false), false));
        assert_eq!(
            d.records.iter().map(Record::line).collect::<Vec<_>>(),
            ["@ 300 TXT v=spf1 -all", "@ 3600 MX 10 mx.example.net", "wiki 300 CNAME ao01.example.net", "www 300 A 192.0.2.1", "www 300 A 192.0.2.2"]
        );
        assert!(d.kept("_acme-challenge") && d.kept("_acme-challenge.ao") && !d.kept("www"));
        assert_eq!(d.sets().len(), 4);
    }

    #[test]
    fn what_a_file_may_not_say_is_refused_before_any_plan() {
        for (what, extra) in [
            ("a CNAME beside an A", "  - { name: wiki, type: A, value: 192.0.2.9 }\n"),
            ("two CNAMEs", "  - { name: wiki, type: CNAME, value: ao02.example.net }\n"),
            ("a CNAME at the zone", "  - { name: '@', type: CNAME, value: x.example.org }\n"),
            ("two ttls in one set", "  - { name: www, type: A, value: 192.0.2.3, ttl: 60 }\n"),
            ("a value twice", "  - { name: www, type: A, value: 192.0.2.1 }\n"),
            ("value and values", "  - { name: x, type: A, value: 192.0.2.1, values: [192.0.2.2] }\n"),
            ("an unknown type", "  - { name: x, type: SOA, value: x }\n"),
            ("a bad address", "  - { name: x, type: A, value: 192.0.2 }\n"),
            ("an unknown field", "  - { name: x, type: A, value: 192.0.2.1, weight: 3 }\n"),
        ] {
            let r = serde_yaml::from_str::<DesiredFile>(&format!("{FILE}{extra}")).map_err(|e| e.to_string()).and_then(|f| f.check());
            assert!(r.is_err(), "{what} must be refused");
        }
        assert!(serde_yaml::from_str::<DesiredFile>("zone: Example.net\n").unwrap().check().is_err());
        assert!(serde_yaml::from_str::<DesiredFile>("zone: example.net\nprovider: 'a b'\n").unwrap().check().is_err());
    }

    // tests: import zone
    // tests: export zone
    #[test]
    fn records_as_they_are_make_a_file_that_reads_back_the_same() {
        let d = serde_yaml::from_str::<DesiredFile>(FILE).unwrap().check().unwrap();
        let f = DesiredFile::of_records("example.net", Some("lab"), Some(false), &d.records);
        assert_eq!(f.ttl, 300);
        let back = serde_yaml::from_str::<DesiredFile>(&f.to_yaml()).unwrap().check().unwrap();
        assert_eq!(back.records, d.records);
    }

    #[test]
    fn a_pattern_matches_with_stars() {
        assert!(glob("_acme-challenge*", "_acme-challenge.wiki") && glob("*.lab", "x.lab") && glob("a*b*c", "aXbYc") && glob("x", "x"));
        assert!(!glob("_acme-challenge*", "www") && !glob("*.lab", "lab") && !glob("a*b*c", "aXcYb"));
    }
}
