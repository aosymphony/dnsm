//! Azure DNS against a fake Entra ID and Resource Manager with the answer
//! shapes of their references (token, dnsZones, recordsets, one record set
//! GET | PUT | DELETE, the error answers).

use super::*;
use crate::azure::*;
use dnsm_core::model::{RType, Record};
use dnsm_core::provider::Provider;
use serde_json::{json, Value};
use std::time::Duration;

const SECRET: &str = "Qx8Q~EXAMPLE.client~secret";
const TOKEN: &str = "eyJ0eXAiOiJKV1QiEXAMPLE.access.token";
const SUB: &str = "00000000-1111-2222-3333-444444444444";
const BASE: &str = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/rg-dns/providers/Microsoft.Network/dnsZones";

fn token() -> String {
    json!({"token_type": "Bearer", "expires_in": 3599, "access_token": TOKEN}).to_string()
}

fn provider(dir: &std::path::Path, url: &str) -> Azure {
    let y = format!(
        "tenant_id: contoso.onmicrosoft.com\nsubscription_id: {SUB}\nresource_group: rg-dns\nclient_id_ref: '{}'\nclient_secret_ref: '{}'\nlogin: {url}\napi: {url}\n",
        secret(dir, "cid", "11111111-2222-3333-4444-555555555555"),
        secret(dir, "cs", SECRET)
    );
    let mut p = Azure::new(&AzureConfig::from_options(&yaml(&y)).unwrap(), 10).unwrap();
    p.http.retry_pause = Duration::from_millis(50);
    p
}

fn rs(name: &str, t: &str, props: Value) -> Value {
    json!({"id": format!("{BASE}/example.net/{t}/{name}"), "name": name, "type": format!("Microsoft.Network/dnszones/{t}"), "etag": "e1", "properties": props})
}

// tests: list zones
#[test]
fn client_credentials_buy_the_token_and_the_zones_are_listed() {
    let d = tempfile::tempdir().unwrap();
    let page1 = json!({"value": [{"name": "example.net", "properties": {"zoneType": "Public", "numberOfRecordSets": 9}}], "nextLink": format!("{{URL}}{BASE}?api-version=2018-05-01&%24skiptoken=abc")}).to_string();
    let page2 = json!({"value": [{"name": "internal.example.org", "properties": {"zoneType": "Private", "numberOfRecordSets": 3}}]}).to_string();
    let (url, seen) = api(ok(&[&token(), &page1, &page2]));
    let z = provider(d.path(), &url).list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str(), z.records)).collect::<Vec<_>>(), [("example.net", "primary", Some(9)), ("internal.example.org", "private", Some(3))]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "POST /contoso.onmicrosoft.com/oauth2/v2.0/token HTTP/1.1");
    assert!(s[0].body.starts_with("grant_type=client_credentials&client_id=11111111-2222-3333-4444-555555555555&client_secret=") && s[0].body.ends_with("&scope=https%3A%2F%2Fmanagement.azure.com%2F.default"), "{}", s[0].body);
    assert_eq!(s[1].line, format!("GET {BASE}?api-version=2018-05-01 HTTP/1.1"));
    assert_eq!(s[1].header("authorization"), Some(format!("Bearer {TOKEN}").as_str()));
    assert_eq!(s[2].line, format!("GET {BASE}?api-version=2018-05-01&%24skiptoken=abc HTTP/1.1"));
}

// tests: list records
#[test]
fn every_managed_type_reads_into_its_canonical_record_soa_and_alias_left_out() {
    let d = tempfile::tempdir().unwrap();
    let sets = json!({"value": [
        rs("@", "SOA", json!({"TTL": 3600, "SOARecord": {"host": "ns1-01.azure-dns.com."}})),
        rs("@", "NS", json!({"TTL": 172800, "NSRecords": [{"nsdname": "ns1-01.azure-dns.com."}, {"nsdname": "ns2-01.azure-dns.net."}]})),
        rs("@", "A", json!({"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.10"}]})),
        rs("@", "MX", json!({"TTL": 3600, "MXRecords": [{"preference": 10, "exchange": "mx.example.net"}]})),
        rs("@", "TXT", json!({"TTL": 3600, "TXTRecords": [{"value": ["v=spf1 -all"]}, {"value": ["part one ", "part two"]}]})),
        rs("@", "CAA", json!({"TTL": 300, "caaRecords": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]})),
        rs("wiki", "CNAME", json!({"TTL": 300, "CNAMERecord": {"cname": "ao01.example.net"}})),
        rs("ao01", "AAAA", json!({"TTL": 300, "AAAARecords": [{"ipv6Address": "2001:db8::1"}]})),
        rs("_sip._tcp", "SRV", json!({"TTL": 300, "SRVRecords": [{"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.net"}]})),
        rs("lb", "A", json!({"TTL": 60, "targetResource": {"id": "/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/publicIPAddresses/ip1"}})),
        rs("10", "PTR", json!({"TTL": 300, "PTRRecords": [{"ptrdname": "host.example.net"}]}))
    ]})
    .to_string();
    let (url, seen) = api(ok(&[&token(), &sets]));
    let r = provider(d.path(), &url).list_records("example.net").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        [
            "10 300 PTR host.example.net",
            "@ 300 A 192.0.2.10",
            "@ 3600 TXT part one part two",
            "@ 3600 TXT v=spf1 -all",
            "@ 3600 MX 10 mx.example.net",
            "@ 300 CAA 0 issue \"letsencrypt.org\"",
            "@ 172800 NS ns1-01.azure-dns.com",
            "@ 172800 NS ns2-01.azure-dns.net",
            "_sip._tcp 300 SRV 10 5 5060 sip.example.net",
            "ao01 300 AAAA 2001:db8::1",
            "wiki 300 CNAME ao01.example.net",
        ]
    );
    assert_eq!(seen.lock().unwrap()[1].line, format!("GET {BASE}/example.net/recordsets?api-version=2018-05-01&%24top=100 HTTP/1.1"));
}

// tests: create record
// tests: delete record
// tests: set ttl
#[test]
fn a_set_is_read_then_put_whole_or_deleted() {
    let d = tempfile::tempdir().unwrap();
    let one = rs("www", "A", json!({"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.1"}]})).to_string();
    let not_found = json!({"error": {"code": "NotFound", "message": "The resource record 'www' does not exist in resource group 'rg-dns' of subscription '…'."}}).to_string();
    let (url, seen) = api(vec![(200, token()), (404, not_found), (201, one.clone()), (200, one.clone()), (200, one.clone()), (200, one.clone()), (200, String::new()), (200, one.clone()), (200, one.clone())]);
    let p = provider(d.path(), &url);
    let z = "example.net";
    let r = |n: &str, t: RType, v: &str| Record::new(z, n, t, v, 300).unwrap();
    p.add(z, &r("www", RType::A, "192.0.2.1")).unwrap();
    p.add(z, &r("www", RType::A, "192.0.2.2")).unwrap();
    p.remove(z, &r("www", RType::A, "192.0.2.1")).unwrap();
    p.set_ttl(z, &r("www", RType::A, "192.0.2.1"), 60).unwrap();
    let s = seen.lock().unwrap();
    let url_www = format!("{BASE}/example.net/A/www?api-version=2018-05-01");
    assert_eq!(s[1].line, format!("GET {url_www} HTTP/1.1"));
    assert_eq!(s[2].line, format!("PUT {url_www} HTTP/1.1"));
    let body = |i: usize| serde_json::from_str::<Value>(&s[i].body).unwrap();
    assert_eq!(body(2), json!({"properties": {"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.1"}]}}));
    assert_eq!(body(4), json!({"properties": {"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.1"}, {"ipv4Address": "192.0.2.2"}]}}));
    assert_eq!(s[6].line, format!("DELETE {url_www} HTTP/1.1"));
    // a new set only where there is none, a change only of the set as it was read
    assert_eq!((s[2].header("if-none-match"), s[2].header("if-match")), (Some("*"), None));
    for i in [4, 6, 8] {
        assert_eq!((s[i].header("if-match"), s[i].header("if-none-match")), (Some("e1"), None), "{i}");
    }
    assert_eq!(body(8), json!({"properties": {"TTL": 60, "ARecords": [{"ipv4Address": "192.0.2.1"}]}}));
    assert!(p.zone_updated(z).is_none(), "Azure DNS says nothing of its name servers");
}

#[test]
fn each_type_is_put_in_its_own_shape() {
    use crate::sets::Set;
    let set = |t: RType, ttl: u32, v: &[&str]| Set { name: "x".into(), rtype: t, ttl, values: v.iter().map(|s| s.to_string()).collect(), seen: String::new() };
    for (s, want) in [
        (set(RType::Cname, 300, &["ao01.example.net"]), json!({"TTL": 300, "CNAMERecord": {"cname": "ao01.example.net"}})),
        (set(RType::Mx, 60, &["10 mx.example.net", "0 ."]), json!({"TTL": 60, "MXRecords": [{"preference": 10, "exchange": "mx.example.net"}, {"preference": 0, "exchange": "."}]})),
        (set(RType::Srv, 60, &["10 5 5060 sip.example.net"]), json!({"TTL": 60, "SRVRecords": [{"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.net"}]})),
        (set(RType::Caa, 60, &["0 issue \"letsencrypt.org\""]), json!({"TTL": 60, "caaRecords": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]})),
        (set(RType::Ns, 60, &["ns1.example.net"]), json!({"TTL": 60, "NSRecords": [{"nsdname": "ns1.example.net"}]})),
        (set(RType::Ptr, 60, &["h.example.net"]), json!({"TTL": 60, "PTRRecords": [{"ptrdname": "h.example.net"}]})),
        (set(RType::Aaaa, 60, &["2001:db8::1"]), json!({"TTL": 60, "AAAARecords": [{"ipv6Address": "2001:db8::1"}]})),
    ] {
        assert_eq!(properties_of(&s), want, "{}", s.rtype);
    }
    let long = "a".repeat(300);
    let p = properties_of(&set(RType::Txt, 60, &[&long]));
    assert_eq!(p["TXTRecords"][0]["value"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().len()).collect::<Vec<_>>(), [255, 45]);
}

// tests: apply zone
#[test]
fn each_refusal_says_what_it_means_and_never_the_secret_or_the_token() {
    let d = tempfile::tempdir().unwrap();
    let arm = |code: &str, msg: &str| json!({"error": {"code": code, "message": msg}}).to_string();
    for ((status, body), words, means) in [
        ((401, arm("InvalidAuthenticationToken", &format!("The access token is invalid. {TOKEN}"))), "InvalidAuthenticationToken", "the login was refused"),
        ((403, arm("AuthorizationFailed", "The client '…' does not have authorization to perform action 'Microsoft.Network/dnsZones/recordsets/read'")), "AuthorizationFailed", "DNS Zone Contributor"),
        ((404, arm("ResourceGroupNotFound", "Resource group 'rg-dns' could not be found.")), "ResourceGroupNotFound", "check subscription_id and resource_group"),
    ] {
        let (url, _) = api(vec![(200, token()), (status, body)]);
        let e = provider(d.path(), &url).list_records("example.net").unwrap_err();
        assert!(e.starts_with("azure recordsets: HTTP ") && e.contains(words) && e.contains(means), "{e}");
        assert!(!e.contains(TOKEN) && !e.contains(SECRET), "{e}");
    }
    // Entra ID refuses the client secret
    let aad = json!({"error": "invalid_client", "error_description": format!("AADSTS7000215: Invalid client secret provided for app '11111111-2222-3333-4444-555555555555' ({SECRET}).\r\nTrace ID: 1"), "error_codes": [7000215]}).to_string();
    let (url, _) = api(vec![(401, aad)]);
    let e = provider(d.path(), &url).list_zones().unwrap_err();
    assert!(e.starts_with("azure token: HTTP 401 invalid_client: AADSTS7000215") && e.contains("the login was refused") && e.contains("a client secret expires") && !e.contains(SECRET) && !e.contains("11111111-2222") && !e.contains("Trace ID"), "{e}");
    // a next page on another origin is not followed
    let (url, seen) = api(ok(&[&token(), &json!({"value": [], "nextLink": "https://evil.example.org/steal"}).to_string()]));
    let e = provider(d.path(), &url).list_zones().unwrap_err();
    assert!(e.contains("a next page on another origin than the api — not followed"), "{e}");
    assert_eq!(seen.lock().unwrap().len(), 2);
    // the rate limit: waited out, then said
    let limit = (429, arm("TooManyRequests", "Too many requests"));
    let (url, seen) = api(vec![(200, token()), limit.clone(), (200, json!({"value": []}).to_string())]);
    assert!(provider(d.path(), &url).list_zones().unwrap().is_empty());
    assert_eq!(seen.lock().unwrap().len(), 3);
    let (url, _) = api(std::iter::once((200, token())).chain(std::iter::repeat_n(limit, 4)).collect());
    let e = provider(d.path(), &url).list_zones().unwrap_err();
    assert!(e.contains("rate limit was reached") && e.ends_with("(asked 4 times)"), "{e}");
}

// tests: list providers
#[test]
fn the_entry_holds_references_and_ids_of_their_form() {
    let ok = format!("tenant_id: 72f988bf-86f1-41af-91ab-2d7cd011db47\nsubscription_id: {SUB}\nresource_group: rg-dns\nclient_id_ref: 'env:AZ_ID'\nclient_secret_ref: 'safe://bao/kv/ao/dnsm/azure#secret'\n");
    let c = AzureConfig::from_options(&yaml(&ok)).unwrap();
    assert_eq!((c.login.as_str(), c.api.as_str()), ("https://login.microsoftonline.com", "https://management.azure.com"));
    for (what, y) in [
        ("a secret written in", ok.replace("'safe://bao/kv/ao/dnsm/azure#secret'", "hunter2")),
        ("plain http off the loopback", format!("{ok}login: http://login.microsoftonline.com\n")),
        ("a subscription of another form", ok.replace(SUB, "hunter2")),
        ("a tenant of another form", ok.replace("72f988bf-86f1-41af-91ab-2d7cd011db47", "hunter2/x")),
        ("an unknown key", format!("{ok}client_secret: hunter2\n")),
    ] {
        let r = AzureConfig::from_options(&yaml(&y));
        assert!(r.is_err(), "{what} must be refused");
        assert!(!r.unwrap_err().contains("hunter2"), "{what}: the refusal repeats the value");
    }
}

// tests: apply zone
#[test]
fn an_alias_set_is_never_written_and_a_set_changed_meanwhile_is_not_overwritten() {
    let d = tempfile::tempdir().unwrap();
    let alias = rs("lb", "A", json!({"TTL": 60, "targetResource": {"id": "/subscriptions/x/ip1"}}));
    let odd = rs("odd", "A", json!({"TTL": 60, "ARecords": [{"ipv4Address": "not an address"}]}));
    let one = rs("www", "A", json!({"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.1"}]}));
    let changed = json!({"error": {"code": "PreconditionFailed", "message": "The condition '\"e1\"' in the If-Match header was not satisfied."}}).to_string();
    let list = json!({"value": [alias.clone(), odd, one.clone()]}).to_string();
    let (url, seen) = api(vec![(200, token()), (200, list), (200, alias.to_string()), (200, one.to_string()), (412, changed)]);
    let p = provider(d.path(), &url);
    let z = "example.net";
    // one odd set does not hide the others, and what is left out is said
    assert_eq!(p.list_records(z).unwrap().iter().map(Record::line).collect::<Vec<_>>(), ["www 300 A 192.0.2.1"]);
    let left: Vec<(String, String)> = p.left_out().into_iter().map(|l| (l.name, l.rtype)).collect();
    assert_eq!(left, [("lb".to_string(), "A".to_string()), ("odd".to_string(), "A".to_string())]);
    let e = p.add(z, &Record::new(z, "lb", RType::A, "192.0.2.5", 300).unwrap()).unwrap_err();
    assert!(e.contains("an alias"), "{e}");
    let e = p.add(z, &Record::new(z, "www", RType::A, "192.0.2.2", 300).unwrap()).unwrap_err();
    assert!(e.contains("changed meanwhile"), "{e}");
    assert_eq!(seen.lock().unwrap().iter().filter(|s| s.line.starts_with("PUT")).count(), 1);
}

// tests: set signing, show signing
#[test]
fn a_zone_is_signed_when_its_dnssec_configuration_is_there() {
    let d = tempfile::tempdir().unwrap();
    let conf = json!({"properties": {"provisioningState": "Succeeded", "signingKeys": [{"delegationSignerInfo": [{"record": "5 13 2 AB"}]}]}}).to_string();
    let (url, seen) = api(vec![(200, token()), (404, r#"{"error":{"code":"NotFound","message":"no"}}"#.into()), (201, "{}".into()), (200, conf), (200, String::new()), (404, r#"{"error":{"code":"ParentResourceNotFound","message":"no zone"}}"#.into())]);
    let p = provider(d.path(), &url);
    assert!(!p.signing("example.net").unwrap().enabled);
    p.set_signing("example.net", true).unwrap();
    let s = p.signing("example.net").unwrap();
    assert!(s.enabled);
    assert_eq!(s.ds, ["5 13 2 AB"]);
    p.set_signing("example.net", false).unwrap();
    assert!(p.signing("example.net").is_err(), "a zone that is not there is not an unsigned zone");
    let l: Vec<String> = seen.lock().unwrap().iter().map(|s| s.line.clone()).collect();
    assert!(l[2].starts_with(&format!("PUT {BASE}/example.net/dnssecConfigs/default?api-version=")), "{}", l[2]);
    assert!(l[4].starts_with("DELETE "), "{}", l[4]);
}
