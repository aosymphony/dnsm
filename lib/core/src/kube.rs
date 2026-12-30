//! RECORDS FROM THE OBJECTS OF A KUBERNETES OR OKD CLUSTER (`import zone
//! --from kubernetes`): the names its Ingresses, Routes, Gateways and load
//! balancer Services answer to, as entries of the zone's desired state.
//!
//! The input is what the cluster's API answers, as JSON: a list, one object,
//! or several of them one after the other. dnsm signs in to no cluster. What
//! is read of an object:
//!
//! - Ingress: the hosts of its rules → the addresses of its load balancer;
//! - Route (OKD): `spec.host` → the canonical name of the router that admitted it;
//! - HTTPRoute, GRPCRoute, TLSRoute: `spec.hostnames` → the addresses of the Gateway they name (it
//!   must be in the input);
//! - Service of the type LoadBalancer: only with the annotation `hostname`;
//! - the annotations `external-dns.alpha.kubernetes.io/{hostname,target,ttl}`
//!   as their own documentation says, on each of them.
//!
//! The entries go into a file of their own (`zones/from-kubernetes/<zone>/<cluster>.yaml`),
//! so that the text a person wrote is never rewritten. An entry whose object
//! is gone moves to `gone:` with its values: the next plan removes exactly
//! those from the provider and nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::desired::FileRecord;
use crate::model::{RType, Record};

const ANNOTATION: &str = "external-dns.alpha.kubernetes.io/";
/// The time to live of a name whose object says none.
const TTL: u32 = 300;

/// One cluster's part of a zone's desired state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterFile {
    pub zone: String,
    #[serde(default)]
    pub records: Vec<FileRecord>,
    /// Entries whose object is gone: the plan removes these values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone: Vec<FileRecord>,
}

/// What the objects say about one zone.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub records: Vec<FileRecord>,
    /// Names whose object has no address yet: `(name, object)`.
    pub waiting: Vec<(String, String)>,
    /// Names no record can be made for, with the reason.
    pub refused: Vec<(String, String)>,
    /// Objects of a kind that names hosts, in this zone or another.
    pub objects: usize,
}

fn t<'v>(v: &'v Value, p: &str) -> &'v str {
    v.pointer(p).and_then(Value::as_str).unwrap_or_default()
}
fn list<'v>(v: &'v Value, p: &str) -> &'v [Value] {
    v.pointer(p).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
}
fn note<'v>(v: &'v Value, k: &str) -> &'v str {
    v.pointer("/metadata/annotations").and_then(|a| a.get(format!("{ANNOTATION}{k}"))).and_then(Value::as_str).unwrap_or_default().trim()
}
fn words(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(',').map(|x| x.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|x| !x.is_empty())
}

/// `60` | `60s` | `5m` | `1h`.
fn ttl(s: &str) -> Option<u32> {
    let (n, unit) = s.split_at(s.trim_end_matches(char::is_alphabetic).len());
    let by = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };
    n.parse::<u32>().ok()?.checked_mul(by).filter(|n| *n > 0)
}

/// The objects of the text, each with its kind.
fn objects(text: &str) -> Result<Vec<(String, Value)>, String> {
    let mut out = Vec::new();
    for v in serde_json::Deserializer::from_str(text).into_iter::<Value>() {
        let v = v.map_err(|e| format!("not the cluster's answer as JSON — {e}"))?;
        let kind = t(&v, "/kind").to_string();
        match v.get("items").and_then(Value::as_array) {
            Some(items) => {
                if !t(&v, "/metadata/continue").is_empty() {
                    return Err(format!("{kind}: only the first page of the list — names of the pages after it would count as gone"));
                }
                let of = kind.strip_suffix("List").unwrap_or_default();
                for i in items {
                    let k = t(i, "/kind");
                    out.push((if k.is_empty() { of.to_string() } else { k.to_string() }, i.clone()));
                }
            }
            None if kind == "Status" => return Err(format!("the cluster refused the question: {}", t(&v, "/message"))),
            None if kind.is_empty() => return Err("an object without a kind".into()),
            None => out.push((kind, v)),
        }
    }
    Ok(out)
}

fn balancer(o: &Value) -> Vec<String> {
    list(o, "/status/loadBalancer/ingress").iter().flat_map(|i| [t(i, "/ip"), t(i, "/hostname")]).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// READS the objects: what `zone` gets from them.
pub fn read(zone: &str, text: &str) -> Result<Found, String> {
    let all = objects(text)?;
    let gateways: BTreeMap<(String, String), Vec<String>> = all
        .iter()
        .filter(|(k, _)| k == "Gateway")
        .map(|(_, o)| ((t(o, "/metadata/namespace").into(), t(o, "/metadata/name").into()), list(o, "/status/addresses").iter().map(|a| t(a, "/value").to_string()).filter(|a| !a.is_empty()).collect()))
        .collect();
    let mut found = Found::default();
    // name → type → (values, ttl, the objects)
    type Sets = BTreeMap<String, BTreeMap<RType, (BTreeSet<String>, u32, BTreeSet<String>)>>;
    let mut sets: Sets = BTreeMap::new();
    let mut waiting: BTreeMap<String, String> = BTreeMap::new();
    for (kind, o) in &all {
        let (mut hosts, mut targets): (Vec<String>, Vec<String>) = match kind.as_str() {
            "Ingress" => (list(o, "/spec/rules").iter().map(|r| t(r, "/host").to_string()).collect(), balancer(o)),
            "Service" if t(o, "/spec/type") == "LoadBalancer" => (vec![], balancer(o)),
            "Route" => {
                let host = t(o, "/spec/host");
                let admitted = |i: &&Value| list(i, "/conditions").iter().any(|c| t(c, "/type") == "Admitted" && t(c, "/status") == "True");
                (vec![host.into()], list(o, "/status/ingress").iter().filter(|i| t(i, "/host") == host).filter(admitted).map(|i| t(i, "/routerCanonicalHostname").to_string()).filter(|x| !x.is_empty()).collect())
            }
            "HTTPRoute" | "GRPCRoute" | "TLSRoute" => {
                let own = t(o, "/metadata/namespace");
                let of = |p: &Value| {
                    let ns = t(p, "/namespace");
                    gateways.get(&(if ns.is_empty() { own } else { ns }.to_string(), t(p, "/name").to_string())).cloned().unwrap_or_default()
                };
                (list(o, "/spec/hostnames").iter().filter_map(Value::as_str).map(str::to_string).collect(), list(o, "/spec/parentRefs").iter().flat_map(of).collect())
            }
            _ => continue,
        };
        found.objects += 1;
        // an object being deleted answers no more; one of another controller is not ours
        if o.pointer("/metadata/deletionTimestamp").is_some_and(|d| !d.is_null()) || !matches!(note(o, "controller"), "" | "dns-controller") {
            continue;
        }
        hosts.extend(words(note(o, "hostname")));
        if !note(o, "target").is_empty() {
            targets = words(note(o, "target")).collect();
        }
        let object = format!("{kind} {}/{}", t(o, "/metadata/namespace"), t(o, "/metadata/name"));
        let hosts: BTreeSet<String> = hosts.iter().flat_map(|h| words(h).collect::<Vec<_>>()).filter(|h| h == zone || h.ends_with(&format!(".{zone}"))).collect();
        for host in hosts {
            let name = if host == zone { "@".to_string() } else { host[..host.len() - zone.len() - 1].to_string() };
            let time = match note(o, "ttl") {
                "" => TTL,
                x => match ttl(x) {
                    Some(n) => n,
                    None => {
                        found.refused.push((name, format!("{object}: the time to live {x:?} is none")));
                        continue;
                    }
                },
            };
            if targets.is_empty() {
                waiting.insert(name, object.clone());
                continue;
            }
            for v in &targets {
                let kind = match v.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => RType::A,
                    Ok(IpAddr::V6(_)) => RType::Aaaa,
                    Err(_) => RType::Cname,
                };
                match Record::new(zone, &host, kind, v, time) {
                    Ok(r) => {
                        let e = sets.entry(name.clone()).or_default().entry(kind).or_insert((BTreeSet::new(), time, BTreeSet::new()));
                        e.0.insert(r.value);
                        e.1 = e.1.min(time);
                        e.2.insert(object.clone());
                    }
                    Err(e) => found.refused.push((name.clone(), format!("{object}: {e}"))),
                }
            }
        }
    }
    for (name, types) in sets {
        let from: BTreeSet<&String> = types.values().flat_map(|x| &x.2).collect();
        let from = from.into_iter().cloned().collect::<Vec<_>>().join(", ");
        let alone = types.get(&RType::Cname).map(|c| c.0.len());
        let why = match alone {
            Some(_) if name == "@" => Some("the zone itself cannot be another name for one (a CNAME): give the object the annotation target with an address"),
            Some(n) if n > 1 => Some("two objects lead it to two different names"),
            Some(_) if types.len() > 1 => Some("one object leads it to an address, another to a name"),
            _ => None,
        };
        if let Some(why) = why {
            found.refused.push((name, format!("{from}: {why}")));
            continue;
        }
        for (kind, (values, ttl, by)) in types {
            let mut values: Vec<String> = values.into_iter().collect();
            let (value, values) = if values.len() == 1 { (values.pop(), None) } else { (None, Some(values)) };
            found.records.push(FileRecord { name: name.clone(), rtype: kind.word().into(), value, values, ttl: Some(ttl), note: Some(by.into_iter().collect::<Vec<_>>().join(", ")), view: None });
        }
    }
    let has: BTreeSet<&String> = found.records.iter().map(|r| &r.name).collect();
    found.waiting = waiting.into_iter().filter(|(n, _)| !has.contains(n)).collect();
    found.refused.sort();
    found.refused.dedup();
    Ok(found)
}

/// THE CLUSTER'S FILE after `found`: a name that waits for its address, or that no record can be made for, keeps the
/// entry it had; an entry whose object is gone moves to `gone`.
pub fn next(zone: &str, before: &ClusterFile, found: &Found) -> ClusterFile {
    let held: BTreeSet<&String> = found.waiting.iter().chain(&found.refused).map(|(n, _)| n).collect();
    let now: BTreeSet<&String> = found.records.iter().map(|r| &r.name).collect();
    let mut records = found.records.clone();
    records.extend(before.records.iter().filter(|r| held.contains(&r.name) && !now.contains(&r.name)).cloned());
    records.sort_by(|a, b| (&a.name, &a.rtype).cmp(&(&b.name, &b.rtype)));
    let is = |r: &FileRecord| records.iter().any(|x| x.name == r.name && x.rtype == r.rtype);
    let mut gone: Vec<FileRecord> = Vec::new();
    for r in before.gone.iter().chain(&before.records).filter(|r| !is(r)) {
        if !gone.iter().any(|g| (&g.name, &g.rtype, &g.value, &g.values) == (&r.name, &r.rtype, &r.value, &r.values)) {
            gone.push(r.clone());
        }
    }
    ClusterFile { zone: zone.into(), records, gone }
}

/// THE CLUSTERS' ENTRIES beside those of the zone's file: a name the file has an entry for stays the file's, and among
/// the clusters the first one keeps it. The entries left out, as `name TYPE`.
pub fn beside(file: &mut Vec<FileRecord>, gone: &mut Vec<FileRecord>, clusters: Vec<ClusterFile>) -> Vec<String> {
    let mut left = Vec::new();
    for c in clusters {
        let taken: BTreeSet<(String, bool)> = file.iter().map(|r| (r.name.to_ascii_lowercase(), r.rtype.eq_ignore_ascii_case("CNAME"))).collect();
        let sets: BTreeSet<(String, String)> = file.iter().map(|r| (r.name.to_ascii_lowercase(), r.rtype.to_ascii_uppercase())).collect();
        for r in c.records {
            let cname = r.rtype == "CNAME";
            let hit = sets.contains(&(r.name.clone(), r.rtype.clone())) || taken.contains(&(r.name.clone(), true)) || cname && taken.contains(&(r.name.clone(), false));
            if hit {
                left.push(format!("{} {}", r.name, r.rtype));
            } else {
                file.push(r);
            }
        }
        gone.extend(c.gone);
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"{"kind":"List","metadata":{"resourceVersion":""},"items":[
     {"kind":"Ingress","metadata":{"namespace":"shop","name":"web","annotations":{"external-dns.alpha.kubernetes.io/ttl":"1m"}},"spec":{"rules":[{"host":"shop.example.net"},{"host":"shop.example.org"}]},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.10"},{"ip":"2001:db8::10"}]}}},
     {"kind":"Route","metadata":{"namespace":"ops","name":"console"},"spec":{"host":"console.example.net"},"status":{"ingress":[{"host":"console.example.net","routerCanonicalHostname":"router.apps.example.net","conditions":[{"type":"Admitted","status":"True"}]}]}},
     {"kind":"Route","metadata":{"namespace":"ops","name":"refused"},"spec":{"host":"refused.example.net"},"status":{"ingress":[{"host":"refused.example.net","routerCanonicalHostname":"router.apps.example.net","conditions":[{"type":"Admitted","status":"False"}]}]}},
     {"kind":"Service","metadata":{"namespace":"mq","name":"broker","annotations":{"external-dns.alpha.kubernetes.io/hostname":"mq.example.net"}},"spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{}}},
     {"kind":"Service","metadata":{"namespace":"mq","name":"plain"},"spec":{"type":"ClusterIP"}},
     {"kind":"Gateway","metadata":{"namespace":"net","name":"edge"},"status":{"addresses":[{"type":"IPAddress","value":"192.0.2.30"}]}},
     {"kind":"HTTPRoute","metadata":{"namespace":"api","name":"api"},"spec":{"hostnames":["api.example.net"],"parentRefs":[{"namespace":"net","name":"edge"}]}}
    ]}"#;

    fn lines(r: &[FileRecord]) -> Vec<String> {
        r.iter().map(|r| format!("{} {} {} {}", r.name, r.ttl.unwrap_or_default(), r.rtype, r.value.clone().unwrap_or_else(|| r.values.clone().unwrap_or_default().join("+")))).collect()
    }

    // tests: import zone
    #[test]
    fn the_names_of_a_cluster_become_entries_of_the_zone() {
        let f = read("example.net", LIST).unwrap();
        assert_eq!(lines(&f.records), ["api 300 A 192.0.2.30", "console 300 CNAME router.apps.example.net", "shop 60 A 192.0.2.10", "shop 60 AAAA 2001:db8::10"]);
        assert_eq!(f.waiting, [("mq".to_string(), "Service mq/broker".to_string()), ("refused".into(), "Route ops/refused".into())]);
        assert_eq!((f.objects, f.refused.len()), (5, 0));
        // a list of one kind names the kind once
        let one = r#"{"kind":"IngressList","items":[{"metadata":{"namespace":"a","name":"b"},"spec":{"rules":[{"host":"x.example.net"}]},"status":{"loadBalancer":{"ingress":[{"hostname":"lb.example.com"}]}}}]}"#;
        assert_eq!(lines(&read("example.net", one).unwrap().records), ["x 300 CNAME lb.example.com"]);
    }

    // tests: import zone
    #[test]
    fn half_an_answer_is_no_list_of_names() {
        assert!(read("example.net", r#"{"kind":"IngressList","metadata":{"continue":"abc"},"items":[]}"#).unwrap_err().contains("first page"));
        assert!(read("example.net", r#"{"kind":"Status","message":"forbidden"}"#).unwrap_err().contains("forbidden"));
        assert!(read("example.net", &LIST[..200]).is_err());
    }

    // tests: import zone
    #[test]
    fn a_name_two_objects_lead_elsewhere_gets_no_record() {
        let i = |n: &str, host: &str, to: &str| format!(r#"{{"kind":"Ingress","metadata":{{"namespace":"a","name":"{n}","annotations":{{"external-dns.alpha.kubernetes.io/target":"{to}"}}}},"spec":{{"rules":[{{"host":"{host}"}}]}}}}"#);
        let f = read("example.net", &[i("1", "x.example.net", "a.example.com"), i("2", "x.example.net", "192.0.2.1"), i("3", "example.net", "b.example.com"), i("4", "ok.example.net", "192.0.2.4")].join("\n")).unwrap();
        assert_eq!(lines(&f.records), ["ok 300 A 192.0.2.4"]);
        assert_eq!(f.refused.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["@", "x"]);
    }

    // tests: import zone
    #[test]
    fn an_entry_goes_only_when_its_object_is_gone() {
        let r = |n: &str, v: &str| FileRecord { name: n.into(), rtype: "A".into(), value: Some(v.into()), values: None, ttl: Some(300), note: None, view: None };
        let before = ClusterFile { zone: "example.net".into(), records: vec![r("mq", "192.0.2.7"), r("old", "192.0.2.8"), r("shop", "192.0.2.9")], gone: vec![r("api", "192.0.2.1"), r("older", "192.0.2.2")] };
        let after = next("example.net", &before, &read("example.net", LIST).unwrap());
        assert!(lines(&after.records).contains(&"mq 300 A 192.0.2.7".to_string()), "the broker waits for its address and keeps the entry");
        assert_eq!(lines(&after.gone), ["older 300 A 192.0.2.2", "old 300 A 192.0.2.8"], "api came back");
    }

    // tests: plan zone
    #[test]
    fn what_a_person_wrote_stays_a_persons() {
        let r = |n: &str, t: &str, v: &str| FileRecord { name: n.into(), rtype: t.into(), value: Some(v.into()), values: None, ttl: None, note: None, view: None };
        let mut file = vec![r("www", "A", "192.0.2.1"), r("wiki", "CNAME", "a.example.net")];
        let c = |v: Vec<FileRecord>| ClusterFile { zone: "example.net".into(), records: v, gone: vec![] };
        let left = beside(&mut file, &mut Vec::new(), vec![c(vec![r("www", "A", "192.0.2.5"), r("wiki", "A", "192.0.2.6"), r("new", "A", "192.0.2.7")]), c(vec![r("new", "A", "192.0.2.8"), r("www", "AAAA", "2001:db8::1")])]);
        assert_eq!(left, ["www A", "wiki A", "new A"]);
        assert_eq!(file.len(), 4);
    }
}
