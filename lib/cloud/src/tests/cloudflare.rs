//! Cloudflare against a fake API with the answer shapes of the API v4
//! reference (zones, dns_records list | create | edit | delete, errors).

use super::*;
use crate::cloudflare::*;
use dnsm_core::model::{RType, Record};
use dnsm_core::provider::Provider;
use std::time::Duration;

const TOKEN: &str = "cf-Y29uZmlkZW50aWFsLXRva2Vu";
const ZID: &str = "023e105f4ecef8ad9ca31a8372d0c353";

fn zones(names: &[(&str, &str)], page: u32, pages: u32) -> String {
    let r: Vec<String> = names.iter().map(|(id, n)| format!(r#"{{"id":"{id}","name":"{n}","status":"active","type":"full"}}"#)).collect();
    format!(r#"{{"success":true,"errors":[],"messages":[],"result":[{}],"result_info":{{"page":{page},"per_page":50,"total_pages":{pages},"count":{},"total_count":9}}}}"#, r.join(","), r.len())
}

fn records(rows: &[&str], page: u32, pages: u32) -> String {
    format!(r#"{{"success":true,"errors":[],"messages":[],"result":[{}],"result_info":{{"page":{page},"per_page":100,"total_pages":{pages}}}}}"#, rows.join(","))
}

fn result(r: &str) -> String {
    format!(r#"{{"success":true,"errors":[],"messages":[],"result":{r}}}"#)
}

fn failed(code: i64, msg: &str) -> String {
    format!(r#"{{"success":false,"errors":[{{"code":{code},"message":"{msg}"}}],"messages":[],"result":null}}"#)
}

fn provider(dir: &std::path::Path, url: &str, extra: &str) -> Cloudflare {
    let y = format!("api_token_ref: '{}'\napi: {url}\n{extra}", secret(dir, "tok", TOKEN));
    let mut p = Cloudflare::new(&CloudflareConfig::from_options(&yaml(&y)).unwrap(), 10).unwrap();
    p.http.retry_pause = Duration::from_millis(50);
    p
}

fn the_zone() -> String {
    zones(&[(ZID, "example.net")], 1, 1)
}

// tests: list zones
#[test]
fn the_zones_are_listed_page_by_page_with_the_token_as_bearer() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(ok(&[&zones(&[(ZID, "example.net")], 1, 2), &zones(&[("9a7806061c88ada191ed06f989cc3dac", "lab.example.org")], 2, 2)]));
    let z = provider(d.path(), &url, "").list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str())).collect::<Vec<_>>(), [("example.net", "primary"), ("lab.example.org", "primary")]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "GET /zones?page=1&per_page=50 HTTP/1.1");
    assert_eq!(s[1].line, "GET /zones?page=2&per_page=50 HTTP/1.1");
    assert_eq!(s[0].header("authorization"), Some(format!("Bearer {TOKEN}").as_str()));
}

// tests: list records
#[test]
fn every_managed_type_reads_into_its_canonical_record() {
    let d = tempfile::tempdir().unwrap();
    let p1 = records(
        &[
            r#"{"id":"e1000000000000000000000000000001","type":"A","name":"example.net","content":"192.0.2.10","ttl":300,"proxied":false}"#,
            r#"{"id":"e1000000000000000000000000000002","type":"CNAME","name":"www.example.net","content":"example.net","ttl":1,"proxied":true}"#,
            r#"{"id":"e1000000000000000000000000000003","type":"MX","name":"example.net","content":"mx.example.net","priority":10,"ttl":3600}"#,
            r#"{"id":"e1000000000000000000000000000004","type":"TXT","name":"example.net","content":"\"v=spf1 -all\"","ttl":3600}"#,
        ],
        1,
        2,
    );
    let p2 = records(
        &[
            r#"{"id":"e1000000000000000000000000000005","type":"SRV","name":"_sip._tcp.example.net","content":"5 5060 sip.example.net","priority":10,"data":{"priority":10,"weight":5,"port":5060,"target":"sip.example.net"},"ttl":300}"#,
            r#"{"id":"e1000000000000000000000000000006","type":"CAA","name":"example.net","content":"0 issue \"letsencrypt.org\"","data":{"flags":0,"tag":"issue","value":"letsencrypt.org"},"ttl":300}"#,
            r#"{"id":"e1000000000000000000000000000007","type":"HTTPS","name":"example.net","content":"1 . alpn=h3","ttl":300}"#,
            r#"{"id":"e1000000000000000000000000000008","type":"TXT","name":"plain.example.net","content":"unquoted text","ttl":120}"#,
        ],
        2,
        2,
    );
    let (url, seen) = api(ok(&[&the_zone(), &p1, &p2]));
    let r = provider(d.path(), &url, "").list_records("example.net").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        ["@ 300 A 192.0.2.10", "@ 3600 TXT v=spf1 -all", "@ 3600 MX 10 mx.example.net", "@ 300 CAA 0 issue \"letsencrypt.org\"", "_sip._tcp 300 SRV 10 5 5060 sip.example.net", "plain 120 TXT unquoted text", "www 1 CNAME example.net"]
    );
    assert_eq!(r[0].id.as_deref(), Some("e1000000000000000000000000000001"));
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "GET /zones?name=example.net HTTP/1.1");
    assert_eq!(s[1].line, format!("GET /zones/{ZID}/dns_records?page=1&per_page=100 HTTP/1.1"));
    assert_eq!(s[2].line, format!("GET /zones/{ZID}/dns_records?page=2&per_page=100 HTTP/1.1"));
}

// tests: create record
#[test]
fn a_record_is_created_with_its_types_own_fields_never_proxied() {
    let d = tempfile::tempdir().unwrap();
    let made = result(r#"{"id":"372e67954025e0ba6aaa6d586b9e0b59","type":"A","name":"www.example.net","content":"192.0.2.7","ttl":300,"proxied":false}"#);
    let (url, seen) = api(ok(&[&the_zone(), &made, &made, &made, &made, &made]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    for (name, t, v) in [("www", RType::A, "192.0.2.7"), ("@", RType::Mx, "20 mx2.example.net"), ("_sip._tcp", RType::Srv, "10 5 5061 sip.example.net"), ("@", RType::Caa, "0 issuewild \";\""), ("_dmarc", RType::Txt, "v=DMARC1; p=reject")] {
        assert_eq!(p.add(z, &Record::new(z, name, t, v, 300).unwrap()).unwrap().as_deref(), Some("372e67954025e0ba6aaa6d586b9e0b59"));
    }
    let s = seen.lock().unwrap();
    assert_eq!(s[1].line, format!("POST /zones/{ZID}/dns_records HTTP/1.1"));
    let body = |i: usize| serde_json::from_str::<serde_json::Value>(&s[i].body).unwrap();
    assert_eq!(body(1), serde_json::json!({"type": "A", "name": "www.example.net", "ttl": 300, "content": "192.0.2.7", "proxied": false, "comment": "aoex dnsm"}));
    assert_eq!((body(2)["priority"].clone(), body(2)["content"].clone()), (serde_json::json!(20), serde_json::json!("mx2.example.net")));
    assert_eq!(body(3)["data"], serde_json::json!({"priority": 10, "weight": 5, "port": 5061, "target": "sip.example.net"}));
    assert_eq!(body(4)["data"], serde_json::json!({"flags": 0, "tag": "issuewild", "value": ";"}));
    assert_eq!((body(5)["content"].clone(), body(5).get("proxied").is_none()), (serde_json::json!("\"v=DMARC1; p=reject\""), true));
}

// tests: delete record
// tests: set ttl
#[test]
fn a_record_is_removed_and_its_ttl_set_by_its_id_or_found_by_its_value() {
    let d = tempfile::tempdir().unwrap();
    let list = records(&[r#"{"id":"e1000000000000000000000000000001","type":"A","name":"www.example.net","content":"192.0.2.7","ttl":300}"#], 1, 1);
    let edited = result(r#"{"id":"e1000000000000000000000000000001","ttl":60,"proxied":false}"#);
    let gone = result(r#"{"id":"e1000000000000000000000000000001"}"#);
    let (url, seen) = api(ok(&[&the_zone(), &list, &edited, &gone, &list, &gone]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    let mut r = Record::new(z, "www", RType::A, "192.0.2.7", 300).unwrap();
    p.set_ttl(z, &r, 60).unwrap();
    r.id = Some("e1000000000000000000000000000001".into());
    p.remove(z, &r).unwrap();
    r.id = None;
    p.remove(z, &r).unwrap();
    let s = seen.lock().unwrap();
    assert_eq!(s[2].line, format!("PATCH /zones/{ZID}/dns_records/e1000000000000000000000000000001 HTTP/1.1"));
    assert_eq!(s[2].body, r#"{"ttl":60}"#);
    assert_eq!(s[3].line, format!("DELETE /zones/{ZID}/dns_records/e1000000000000000000000000000001 HTTP/1.1"));
    assert_eq!(s[5].line, s[3].line);
    // a ttl Cloudflare does not take: refused before any call
    assert!(p.set_ttl(z, &r, 10).unwrap_err().contains("Cloudflare takes 1 (automatic) or 60 to 86400"));
    assert_eq!(s.len(), 6);
}

// tests: set ttl
#[test]
fn a_proxied_records_ttl_is_cloudflares_own() {
    let d = tempfile::tempdir().unwrap();
    let edited = result(r#"{"id":"e1000000000000000000000000000002","ttl":1,"proxied":true}"#);
    let (url, _) = api(ok(&[&the_zone(), &edited]));
    let p = provider(d.path(), &url, "");
    let mut r = Record::new("example.net", "www", RType::Cname, "example.net", 1).unwrap();
    r.id = Some("e1000000000000000000000000000002".into());
    let e = p.set_ttl("example.net", &r, 300).unwrap_err();
    assert!(e.contains("is proxied by Cloudflare") && e.contains("never touches the proxy"), "{e}");
}

// tests: apply zone
#[test]
fn each_refusal_says_what_it_means_and_never_the_token() {
    let d = tempfile::tempdir().unwrap();
    for (status, body, words, means) in [
        (400, failed(9109, "Invalid access token"), "9109 Invalid access token", "the login was refused"),
        (403, failed(10000, "Authentication error"), "10000 Authentication error", "no rights to this zone"),
        (400, failed(81057, "Record already exists."), "81057", "an identical record is there already"),
        (401, format!(r#"{{"success":false,"errors":[{{"code":10001,"message":"bad token {TOKEN}"}}]}}"#), "10001", "the login was refused"),
    ] {
        let (url, _) = api(vec![(status, body)]);
        let e = provider(d.path(), &url, "").list_records("example.net").unwrap_err();
        assert!(e.starts_with("cloudflare zones: HTTP ") && e.contains(words) && e.contains(means), "{e}");
        assert!(!e.contains(TOKEN), "{e}");
    }
    let (url, _) = api(ok(&[&zones(&[], 1, 1)]));
    assert!(provider(d.path(), &url, "").list_records("example.net").unwrap_err().contains("no zone example.net this API token reaches"));
    let (url, seen) = api(vec![(429, failed(971, "Please wait and consider throttling your request speed")), (200, the_zone())]);
    assert_eq!(provider(d.path(), &url, "").list_zones().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap().len(), 2);
    let (url, _) = api(vec![(429, failed(971, "Please wait")); 4]);
    let e = provider(d.path(), &url, "").list_zones().unwrap_err();
    assert!(e.contains("Cloudflare's rate limit was reached") && e.ends_with("(asked 4 times)"), "{e}");
}

// tests: list providers
#[test]
fn a_pinned_zone_is_checked_and_the_entry_holds_a_reference_only() {
    let d = tempfile::tempdir().unwrap();
    let got = result(&format!(r#"{{"id":"{ZID}","name":"example.net","type":"full"}}"#));
    let (url, seen) = api(ok(&[&got, &got]));
    let p = provider(d.path(), &url, &format!("zone_id: {ZID}\n"));
    assert_eq!(p.list_zones().unwrap()[0].name, "example.net");
    assert!(p.list_records("example.org").unwrap_err().contains(&format!("the zone {ZID} (zone_id) is example.net, not example.org")));
    assert_eq!(seen.lock().unwrap()[0].line, format!("GET /zones/{ZID} HTTP/1.1"));
    let ok = "api_token_ref: 'env:CF_TOKEN'\n";
    assert_eq!(CloudflareConfig::from_options(&yaml(ok)).unwrap().api, "https://api.cloudflare.com/client/v4");
    for (what, y) in [
        ("a token written in", "api_token_ref: hunter2\n".to_string()),
        ("plain http off the loopback", format!("{ok}api: http://api.cloudflare.com/client/v4\n")),
        ("a zone id of another form", format!("{ok}zone_id: hunter2\n")),
        ("an unknown key", format!("{ok}api_token: hunter2\n")),
    ] {
        let r = CloudflareConfig::from_options(&yaml(&y));
        assert!(r.is_err(), "{what} must be refused");
        assert!(!r.unwrap_err().contains("hunter2"), "{what}: the refusal repeats the value");
    }
}

// tests: set signing, show signing
#[test]
fn the_signing_of_a_zone_is_read_and_switched() {
    let dir = tempfile::tempdir().unwrap();
    let ds = "example.net. 3600 IN DS 16953 13 2 248D";
    let (url, seen) = api(ok(&[&the_zone(), &result(&format!(r#"{{"status":"pending","ds":"{ds}"}}"#)), &result(r#"{"status":"active"}"#), &result(r#"{"status":"disabled","ds":null}"#), &result("{}")]));
    let p = provider(dir.path(), &url, "");
    let s = p.signing("example.net").unwrap();
    assert!(s.enabled, "pending is signed already: the parent's DS is waited for");
    assert_eq!(s.ds, [ds]);
    p.set_signing("example.net", true).unwrap();
    assert!(!p.signing("example.net").unwrap().enabled);
    assert!(p.signing("example.net").is_err(), "an answer without a status is not 'not signed'");
    let s = seen.lock().unwrap();
    assert!(s[2].line.starts_with(&format!("PATCH /zones/{ZID}/dnssec ")) && s[2].body.contains("active"), "{s:?}");
}
