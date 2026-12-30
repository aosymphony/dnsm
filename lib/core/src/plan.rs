//! THE PLAN: what must change at the provider for the zone to hold what the
//! desired state says — every change one line, in the order apply makes
//! them, and a DIGEST of exactly those changes (12 hex digits of SHA-256).
//! A second person's approval names the digest: an approval of other changes
//! does not fit (four eyes, as the Ceph desired state).
//!
//! Per record set the file names: a value the provider lacks is ADDED, a
//! value the file does not name is REMOVED, a value whose time to live
//! differs gets the file's (SET-TTL). THE ORDER keeps every name answered
//! and every server's checks satisfied while the changes go in one by one:
//! (1) a CNAME that goes, and the other records of a name that becomes a
//! CNAME, first — a CNAME stands alone, its name must be free for the new one
//! (a server may take the update and leave the CNAME out); (2) the addresses added (A, AAAA) — an MX, SRV or CNAME added
//! next may point at them (BIND refuses an MX to an in-zone name without an
//! address); (3) every other addition; (4) the times to live; (5) the
//! removals of the other records; (6) the addresses removed, last — nothing
//! points at them any more. Within a phase, the sets in name order. With `prune` the
//! sets the file does not name are removed too, but never a kept name nor
//! the zone's own NS set. A value named under `gone` is removed where nothing else names its set. A change that would put a CNAME beside other
//! records (or records beside a CNAME the provider keeps) is a CONFLICT: the
//! plan says it, apply refuses it.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::desired::Desired;
use crate::model::{RType, Record};
use crate::provider::LeftOut;

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Op {
    Add,
    SetTtl,
    Remove,
}

impl Op {
    pub fn word(self) -> &'static str {
        match self {
            Op::Add => "add",
            Op::SetTtl => "set-ttl",
            Op::Remove => "remove",
        }
    }
}

/// One change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub op: Op,
    /// The record: for add the record to add; for remove and set-ttl the
    /// provider's record (with its id).
    pub record: Record,
    /// set-ttl: the new time to live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

impl Change {
    /// `add www 300 A 192.0.2.1`, `set-ttl www A 192.0.2.1 3600 → 300`.
    pub fn line(&self) -> String {
        let r = &self.record;
        match self.op {
            Op::SetTtl => format!("set-ttl {} {} {} {} → {}", r.name, r.rtype, r.value, r.ttl, self.ttl.unwrap_or(r.ttl)),
            op => format!("{} {}", op.word(), r.line()),
        }
    }
}

/// The plan of one zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub zone: String,
    pub changes: Vec<Change>,
    /// Records the provider holds as the file says.
    pub unchanged: usize,
    /// Records of sets the file does not name, left as they are.
    pub left: usize,
    /// Changes the zone's rules forbid (apply refuses the plan).
    pub conflicts: Vec<String>,
    /// The digest of the changes (empty when there is none).
    pub digest: String,
}

/// The digest of `changes` in `zone`: 12 hex digits of SHA-256 over the
/// zone and the change lines.
pub fn digest(zone: &str, changes: &[Change]) -> String {
    digest_of_lines(zone, changes.iter().map(Change::line))
}

/// The digest of a change said in `lines`; empty when there is none.
pub fn digest_of_lines(zone: &str, lines: impl Iterator<Item = String>) -> String {
    let mut lines = lines.peekable();
    if lines.peek().is_none() {
        return String::new();
    }
    let mut h = Sha256::new();
    h.update(zone.as_bytes());
    for l in lines {
        h.update(b"\n");
        h.update(l.as_bytes());
    }
    h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// THE DIGEST OF SEVERAL TARGETS' PLANS (a zone with mirrors or views):
/// one approval covers exactly these changes at exactly these providers.
/// `parts`: each target's name and its plan's digest; empty when no plan
/// changes anything.
pub fn digest_of_targets(zone: &str, parts: &[(String, String)]) -> String {
    if parts.len() == 1 {
        return parts[0].1.clone();
    }
    if parts.iter().all(|(_, d)| d.is_empty()) {
        return String::new();
    }
    let mut h = Sha256::new();
    h.update(zone.as_bytes());
    for (t, d) in parts {
        h.update(format!("\n{t} {d}").as_bytes());
    }
    h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// PLANS `desired` against what the provider holds (`actual`).
pub fn plan(desired: &Desired, actual: &[Record]) -> Plan {
    let zone = desired.zone.clone();
    let managed = desired.sets();
    let mut want: BTreeMap<(String, RType), Vec<&Record>> = BTreeMap::new();
    for r in &desired.records {
        want.entry((r.name.clone(), r.rtype)).or_default().push(r);
    }
    let mut have: BTreeMap<(String, RType), Vec<&Record>> = BTreeMap::new();
    for r in actual {
        have.entry((r.name.clone(), r.rtype)).or_default().push(r);
    }
    let (mut changes, mut unchanged, mut left) = (Vec::new(), 0, 0);
    let sets: BTreeSet<(String, RType)> = want.keys().chain(have.keys()).cloned().collect();
    for set in sets {
        let w = want.get(&set).cloned().unwrap_or_default();
        let h = have.get(&set).cloned().unwrap_or_default();
        if !managed.contains(&set) {
            let protected = desired.kept(&set.0) || (set.0 == "@" && set.1 == RType::Ns);
            if desired.prune && !protected {
                changes.extend(h.iter().map(|r| Change { op: Op::Remove, record: (*r).clone(), ttl: None }));
            } else {
                // of a set nobody names: only the very values that were said to go
                let (go, stay): (Vec<&&Record>, Vec<&&Record>) = h.iter().partition(|r| desired.gone.iter().any(|g| g.key() == r.key()));
                changes.extend(go.into_iter().map(|r| Change { op: Op::Remove, record: (*r).clone(), ttl: None }));
                left += stay.len();
            }
            continue;
        }
        let mut adds = Vec::new();
        let mut removes = Vec::new();
        for r in &w {
            match h.iter().find(|x| x.value == r.value) {
                None => adds.push(Change { op: Op::Add, record: (*r).clone(), ttl: None }),
                Some(x) if x.ttl != r.ttl => changes.push(Change { op: Op::SetTtl, record: (*x).clone(), ttl: Some(r.ttl) }),
                Some(_) => unchanged += 1,
            }
        }
        for x in &h {
            if !w.iter().any(|r| r.value == x.value) {
                removes.push(Change { op: Op::Remove, record: (*x).clone(), ttl: None });
            }
        }
        changes.extend(removes);
        changes.extend(adds);
    }
    // the phases (stable: within one, the sets in name order)
    let address = |t: RType| matches!(t, RType::A | RType::Aaaa);
    let new_cnames: BTreeSet<String> = changes.iter().filter(|c| c.op == Op::Add && c.record.rtype == RType::Cname).map(|c| c.record.name.clone()).collect();
    changes.sort_by_key(|c| match (c.op, c.record.rtype) {
        (Op::Remove, RType::Cname) => 1,
        (Op::Remove, _) if new_cnames.contains(&c.record.name) => 1,
        (Op::Add, t) if address(t) => 2,
        (Op::Add, _) => 3,
        (Op::SetTtl, _) => 4,
        (Op::Remove, t) if !address(t) => 5,
        (Op::Remove, _) => 6,
    });
    let conflicts = conflicts(actual, &changes);
    let digest = digest(&zone, &changes);
    Plan { zone, changes, unchanged, left, conflicts, digest }
}

/// THE PLAN beside what the provider holds and dnsm does not read (`left`): a change of such a set, a CNAME beside one
/// and a record beside such a CNAME are conflicts.
pub fn beside(mut p: Plan, left: &[LeftOut]) -> Plan {
    for l in left {
        let hit = p.changes.iter().any(|c| c.record.name == l.name && (c.record.rtype.word() == l.rtype || c.op == Op::Add && (c.record.rtype == RType::Cname || l.rtype == RType::Cname.word())));
        if hit {
            p.conflicts.push(format!("{} {}: the provider holds a set there dnsm does not change ({})", l.name, l.rtype, l.why));
        }
    }
    p
}

/// What the zone would hold after `changes`, held to the CNAME rule.
fn conflicts(actual: &[Record], changes: &[Change]) -> Vec<String> {
    let mut after: BTreeSet<(String, RType, String)> = actual.iter().map(Record::key).collect();
    for c in changes {
        match c.op {
            Op::Add => {
                after.insert(c.record.key());
            }
            Op::Remove => {
                after.remove(&c.record.key());
            }
            Op::SetTtl => {}
        }
    }
    let mut by_name: BTreeMap<&str, BTreeSet<RType>> = BTreeMap::new();
    for (n, t, _) in &after {
        by_name.entry(n.as_str()).or_default().insert(*t);
    }
    let touched: BTreeSet<&str> = changes.iter().filter(|c| c.op == Op::Add).map(|c| c.record.name.as_str()).collect();
    by_name
        .into_iter()
        .filter(|(n, ts)| touched.contains(n) && ts.contains(&RType::Cname) && ts.len() > 1)
        .map(|(n, ts)| {
            format!(
                "{n}: a CNAME beside {} after the plan — a CNAME stands alone; name the other records in the file (they are removed) or remove the CNAME",
                ts.iter().filter(|t| **t != RType::Cname).map(|t| t.word()).collect::<Vec<_>>().join(", ")
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::DesiredFile;

    fn desired(extra: &str) -> Desired {
        serde_yaml::from_str::<DesiredFile>(&format!("zone: example.net\nttl: 300\n{extra}")).unwrap().check().unwrap()
    }
    fn rec(name: &str, t: RType, v: &str, ttl: u32, id: &str) -> Record {
        let mut r = Record::new("example.net", name, t, v, ttl).unwrap();
        r.id = Some(id.into());
        r
    }

    // tests: plan zone
    // tests: apply zone
    #[test]
    fn a_managed_set_is_made_exactly_the_files() {
        let d = desired(
            "records:\n  - { name: www, type: A, values: [192.0.2.1, 192.0.2.3] }\n  - { name: wiki, type: CNAME, value: ao02.example.net }\n  - { name: '@', type: TXT, value: hello, ttl: 60 }\n",
        );
        let actual = vec![
            rec("www", RType::A, "192.0.2.1", 300, "1"),
            rec("www", RType::A, "192.0.2.2", 300, "2"),
            rec("wiki", RType::Cname, "ao01.example.net", 300, "3"),
            rec("@", RType::Txt, "hello", 3600, "4"),
            rec("other", RType::A, "192.0.2.9", 300, "5"),
            rec("@", RType::Ns, "pns31.cloudns.net", 3600, "6"),
        ];
        let p = plan(&d, &actual);
        assert_eq!(
            p.changes.iter().map(Change::line).collect::<Vec<_>>(),
            ["remove wiki 300 CNAME ao01.example.net", "add www 300 A 192.0.2.3", "add wiki 300 CNAME ao02.example.net", "set-ttl @ TXT hello 3600 → 60", "remove www 300 A 192.0.2.2"]
        );
        assert_eq!((p.unchanged, p.left, p.conflicts.len()), (1, 2, 0));
        assert_eq!(p.digest.len(), 12);
        assert_eq!(p.changes[0].record.id.as_deref(), Some("3"), "a removal carries the provider's id");
        // the same plan, the same digest; another plan, another digest
        assert_eq!(plan(&d, &actual).digest, p.digest);
        assert_ne!(plan(&d, &actual[1..]).digest, p.digest);
        // nothing to do: no change, no digest
        let same = plan(
            &d,
            &[
                rec("www", RType::A, "192.0.2.1", 300, "1"),
                rec("www", RType::A, "192.0.2.3", 300, "2"),
                rec("wiki", RType::Cname, "ao02.example.net", 300, "3"),
                rec("@", RType::Txt, "hello", 60, "4"),
            ],
        );
        assert!(same.changes.is_empty() && same.digest.is_empty() && same.unchanged == 4);
    }

    #[test]
    fn prune_removes_the_unnamed_sets_but_never_a_kept_name_or_the_zones_ns() {
        let d = desired("prune: true\nrecords:\n  - { name: www, type: A, value: 192.0.2.1 }\n");
        let actual = vec![
            rec("www", RType::A, "192.0.2.1", 300, "1"),
            rec("old", RType::A, "192.0.2.8", 300, "2"),
            rec("_acme-challenge.ao", RType::Txt, "tok", 60, "3"),
            rec("@", RType::Ns, "pns31.cloudns.net", 3600, "4"),
            rec("sub", RType::Ns, "ns.other.net", 3600, "5"),
        ];
        let p = plan(&d, &actual);
        assert_eq!(p.changes.iter().map(Change::line).collect::<Vec<_>>(), ["remove sub 3600 NS ns.other.net", "remove old 300 A 192.0.2.8"]);
        assert_eq!(p.left, 2);
    }

    // tests: apply zone
    // tests: create record
    #[test]
    fn a_cname_beside_records_the_provider_keeps_is_a_conflict() {
        let d = desired("records:\n  - { name: x, type: CNAME, value: ao01.example.net }\n");
        let p = plan(&d, &[rec("x", RType::A, "192.0.2.1", 300, "1")]);
        assert_eq!(p.conflicts.len(), 1);
        assert!(p.conflicts[0].starts_with("x: a CNAME beside A after the plan"), "{}", p.conflicts[0]);
        // with prune the A goes and nothing conflicts
        let d = desired("prune: true\nrecords:\n  - { name: x, type: CNAME, value: ao01.example.net }\n");
        assert!(plan(&d, &[rec("x", RType::A, "192.0.2.1", 300, "1")]).conflicts.is_empty());
    }

    // tests: apply zone
    #[test]
    fn a_name_that_becomes_a_cname_is_freed_first() {
        let d = desired("prune: true\nrecords:\n  - { name: x, type: CNAME, value: ao01.example.net }\n");
        let p = plan(&d, &[rec("x", RType::A, "192.0.2.1", 300, "1"), rec("x", RType::Txt, "t", 300, "2"), rec("y", RType::A, "192.0.2.2", 300, "3")]);
        assert_eq!(p.changes.iter().map(Change::line).collect::<Vec<_>>(), ["remove x 300 A 192.0.2.1", "remove x 300 TXT t", "add x 300 CNAME ao01.example.net", "remove y 300 A 192.0.2.2"]);
    }

    // tests: plan zone
    #[test]
    fn a_set_the_provider_holds_and_dnsm_does_not_read_is_a_conflict() {
        let left = |n: &str, t: &str| vec![LeftOut { name: n.into(), rtype: t.into(), why: "an alias".into() }];
        let d = desired("records:\n  - { name: x, type: A, value: 192.0.2.1 }\n");
        assert!(beside(plan(&d, &[]), &left("x", "A")).conflicts[0].contains("x A: the provider holds"));
        assert!(!beside(plan(&d, &[]), &left("x", "CNAME")).conflicts.is_empty());
        assert!(beside(plan(&d, &[]), &left("x", "TXT")).conflicts.is_empty());
        assert!(beside(plan(&d, &[]), &left("y", "A")).conflicts.is_empty());
        let d = desired("records:\n  - { name: x, type: CNAME, value: ao01.example.net }\n");
        assert!(!beside(plan(&d, &[]), &left("x", "TXT")).conflicts.is_empty());
    }

    // tests: plan zone
    #[test]
    fn a_value_that_is_gone_goes_and_what_stands_beside_it_stays() {
        let d = desired("records:\n  - { name: www, type: A, value: 192.0.2.1 }\ngone:\n  - { name: shop, type: A, value: 192.0.2.10 }\n  - { name: www, type: A, value: 192.0.2.1 }\n");
        let r = |n: &str, v: &str| Record::new("example.net", n, RType::A, v, 300).unwrap();
        let mut held = d.records.clone();
        held.extend([r("shop", "192.0.2.10"), r("shop", "192.0.2.99")]);
        let p = plan(&d, &held);
        assert_eq!(p.changes.iter().map(Change::line).collect::<Vec<_>>(), ["remove shop 300 A 192.0.2.10"], "a set the file names is the file's");
        assert_eq!(p.left, 1);
    }
}
