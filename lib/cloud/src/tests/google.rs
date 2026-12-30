//! Google Cloud DNS against a fake API with the answer shapes of the API v1
//! reference (managedZones, rrsets, changes, the OAuth 2.0 token endpoint,
//! the error answers); the JWT checked against the key's public half.

use super::*;
use crate::google::*;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use base64::Engine;
use dnsm_core::model::{RType, Record};
use dnsm_core::provider::Provider;
use serde_json::{json, Value};
use std::time::Duration;

const TOKEN: &str = "ya29.c.EXAMPLE-access-token";

/// A service account's JSON key (a fresh RSA key), its token_uri on `url`.
fn key_file(dir: &std::path::Path, url: &str) -> (String, Vec<u8>) {
    let k = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let der = k.as_der().unwrap();
    let b = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n"));
    let j = json!({"type": "service_account", "project_id": "ao-lab", "private_key_id": "k1", "private_key": pem, "client_email": "dnsm@ao-lab.iam.gserviceaccount.com", "token_uri": format!("{url}/token")});
    (secret(dir, "sa.json", &j.to_string()), k.public_key().as_ref().to_vec())
}

fn provider(_dir: &std::path::Path, url: &str, login: &str, extra: &str) -> Google {
    let y = format!("project: ao-lab\napi: {url}/dns/v1\n{login}\n{extra}");
    let mut p = Google::new(&GoogleConfig::from_options(&yaml(&y)).unwrap(), 10).unwrap();
    p.http.retry_pause = Duration::from_millis(50);
    p
}

fn with_token(dir: &std::path::Path, url: &str) -> Google {
    provider(dir, url, &format!("access_token_ref: '{}'", secret(dir, "at", TOKEN)), "")
}

const ZONE: &str = r#"{"managedZones":[{"kind":"dns#managedZone","name":"example-net","dnsName":"example.net.","visibility":"public","id":"1"}]}"#;

fn rrsets(sets: Value, next: Option<&str>) -> String {
    let mut v = json!({"kind": "dns#resourceRecordSetsListResponse", "rrsets": sets});
    if let Some(n) = next {
        v["nextPageToken"] = json!(n);
    }
    v.to_string()
}

fn change(id: &str, status: &str) -> String {
    json!({"kind": "dns#change", "id": id, "status": status}).to_string()
}

// tests: list zones
// tests: list providers
#[test]
fn a_service_accounts_key_signs_the_jwt_that_buys_the_token() {
    let d = tempfile::tempdir().unwrap();
    let pages = [r#"{"managedZones":[{"name":"example-net","dnsName":"example.net.","visibility":"public"}],"nextPageToken":"p/2"}"#, r#"{"managedZones":[{"name":"internal","dnsName":"internal.example.org.","visibility":"private"}]}"#];
    let tok = json!({"access_token": TOKEN, "expires_in": 3599, "token_type": "Bearer"}).to_string();
    let (url, seen) = api(ok(&[&tok, pages[0], pages[1]]));
    let (cred, public) = key_file(d.path(), &url);
    let z = provider(d.path(), &url, &format!("credentials_ref: '{cred}'"), "").list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str())).collect::<Vec<_>>(), [("example.net", "primary"), ("internal.example.org", "private")]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "POST /token HTTP/1.1");
    let form: Vec<(&str, &str)> = s[0].body.split('&').filter_map(|p| p.split_once('=')).collect();
    assert_eq!(form[0], ("grant_type", "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    let jwt = form[1].1;
    let parts: Vec<&str> = jwt.split('.').collect();
    let dec = |p: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).unwrap();
    let head: Value = serde_json::from_slice(&dec(parts[0])).unwrap();
    let claims: Value = serde_json::from_slice(&dec(parts[1])).unwrap();
    assert_eq!(head, json!({"alg": "RS256", "typ": "JWT", "kid": "k1"}));
    assert_eq!((claims["iss"].as_str(), claims["scope"].as_str(), claims["aud"].as_str()), (Some("dnsm@ao-lab.iam.gserviceaccount.com"), Some(SCOPE), Some(format!("{url}/token").as_str())));
    assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 3600);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &dec(parts[2])).expect("the JWT's signature holds");
    assert_eq!(s[1].line, "GET /dns/v1/projects/ao-lab/managedZones HTTP/1.1");
    assert_eq!(s[1].header("authorization"), Some(format!("Bearer {TOKEN}").as_str()));
    assert_eq!(s[2].line, "GET /dns/v1/projects/ao-lab/managedZones?pageToken=p%2F2 HTTP/1.1");
}

// tests: list records
#[test]
fn the_record_sets_are_read_page_by_page_policy_sets_left_out() {
    let d = tempfile::tempdir().unwrap();
    let p1 = rrsets(
        json!([
            {"name": "example.net.", "type": "SOA", "ttl": 21600, "rrdatas": ["ns-cloud-a1.googledomains.com. cloud-dns-hostmaster.google.com. 1 21600 3600 259200 300"]},
            {"name": "example.net.", "type": "A", "ttl": 300, "rrdatas": ["192.0.2.10"]},
            {"name": "example.net.", "type": "TXT", "ttl": 300, "rrdatas": ["\"v=spf1 -all\""]},
            {"name": "geo.example.net.", "type": "A", "ttl": 60, "routingPolicy": {"geo": {"items": []}}}
        ]),
        Some("t2"),
    );
    let p2 = rrsets(json!([{"name": "*.apps.example.net.", "type": "CNAME", "ttl": 60, "rrdatas": ["ingress.example.net."]}, {"name": "example.net.", "type": "MX", "ttl": 3600, "rrdatas": ["10 mx.example.net.", "20 mx2.example.net."]}]), None);
    let (url, seen) = api(ok(&[ZONE, &p1, &p2]));
    let r = with_token(d.path(), &url).list_records("example.net").unwrap();
    assert_eq!(r.iter().map(Record::line).collect::<Vec<_>>(), ["*.apps 60 CNAME ingress.example.net", "@ 300 A 192.0.2.10", "@ 300 TXT v=spf1 -all", "@ 3600 MX 10 mx.example.net", "@ 3600 MX 20 mx2.example.net"]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "GET /dns/v1/projects/ao-lab/managedZones?dnsName=example.net. HTTP/1.1");
    assert_eq!(s[1].line, "GET /dns/v1/projects/ao-lab/managedZones/example-net/rrsets?maxResults=1000 HTTP/1.1");
    assert_eq!(s[2].line, "GET /dns/v1/projects/ao-lab/managedZones/example-net/rrsets?maxResults=1000&pageToken=t2 HTTP/1.1");
}

// tests: create record
// tests: delete record
// tests: set ttl
// tests: check record
#[test]
fn a_change_deletes_the_set_as_it_is_and_adds_it_as_it_shall_be() {
    let d = tempfile::tempdir().unwrap();
    let www1 = rrsets(json!([{"name": "www.example.net.", "type": "A", "ttl": 300, "rrdatas": ["192.0.2.1"]}]), None);
    let www2 = rrsets(json!([{"name": "www.example.net.", "type": "A", "ttl": 300, "rrdatas": ["192.0.2.1", "192.0.2.2"]}]), None);
    let none = rrsets(json!([]), None);
    let (url, seen) = api(ok(&[ZONE, &none, &change("1", "pending"), &www1, &change("2", "pending"), &www2, &change("3", "pending"), &www1, &change("4", "done"), &change("4", "done")]));
    let p = with_token(d.path(), &url);
    let z = "example.net";
    let r = |v: &str| Record::new(z, "www", RType::A, v, 300).unwrap();
    p.add(z, &r("192.0.2.1")).unwrap();
    p.add(z, &r("192.0.2.2")).unwrap();
    p.remove(z, &r("192.0.2.2")).unwrap();
    p.set_ttl(z, &r("192.0.2.1"), 60).unwrap();
    assert!(p.zone_updated(z).unwrap().unwrap());
    let s = seen.lock().unwrap();
    assert_eq!(s[1].line, "GET /dns/v1/projects/ao-lab/managedZones/example-net/rrsets?name=www.example.net.&type=A HTTP/1.1");
    assert_eq!(s[2].line, "POST /dns/v1/projects/ao-lab/managedZones/example-net/changes HTTP/1.1");
    let body = |i: usize| serde_json::from_str::<Value>(&s[i].body).unwrap();
    let set = |ttl: u32, v: &[&str]| json!([{"kind": "dns#resourceRecordSet", "name": "www.example.net.", "type": "A", "ttl": ttl, "rrdatas": v}]);
    assert_eq!((body(2)["deletions"].clone(), body(2)["additions"].clone()), (json!([]), set(300, &["192.0.2.1"])));
    assert_eq!((body(4)["deletions"].clone(), body(4)["additions"].clone()), (set(300, &["192.0.2.1"]), set(300, &["192.0.2.1", "192.0.2.2"])));
    assert_eq!((body(6)["deletions"].clone(), body(6)["additions"].clone()), (set(300, &["192.0.2.1", "192.0.2.2"]), set(300, &["192.0.2.1"])));
    assert_eq!((body(8)["deletions"].clone(), body(8)["additions"].clone()), (set(300, &["192.0.2.1"]), set(60, &["192.0.2.1"])));
    assert_eq!(s[9].line, "GET /dns/v1/projects/ao-lab/managedZones/example-net/changes/4 HTTP/1.1");
}

// tests: delete record
#[test]
fn the_last_value_removed_deletes_the_set_and_txt_goes_quoted() {
    let d = tempfile::tempdir().unwrap();
    let txt = rrsets(json!([{"name": "_dmarc.example.net.", "type": "TXT", "ttl": 300, "rrdatas": ["\"v=DMARC1; p=reject\""]}]), None);
    let (url, seen) = api(ok(&[ZONE, &txt, &change("5", "pending")]));
    let p = with_token(d.path(), &url);
    let z = "example.net";
    p.remove(z, &Record::new(z, "_dmarc", RType::Txt, "v=DMARC1; p=reject", 300).unwrap()).unwrap();
    let s = seen.lock().unwrap();
    let b: Value = serde_json::from_str(&s[2].body).unwrap();
    assert_eq!((b["deletions"][0]["rrdatas"].clone(), b["additions"].clone()), (json!(["\"v=DMARC1; p=reject\""]), json!([])));
}

// tests: apply zone
#[test]
fn each_refusal_says_what_it_means_and_never_the_token_or_the_key() {
    let d = tempfile::tempdir().unwrap();
    let err = |code: u16, reason: &str, msg: &str| (code, json!({"error": {"code": code, "message": msg, "errors": [{"reason": reason, "message": msg}]}}).to_string());
    for ((status, body), words, means) in [
        (err(401, "authError", &format!("Invalid Credentials {TOKEN}")), "authError: Invalid Credentials", "the login was refused"),
        (err(403, "forbidden", "Forbidden"), "forbidden: Forbidden", "roles/dns.admin"),
        (err(404, "notFound", "The 'parameters.managedZone' resource named 'x' does not exist."), "notFound", "no such zone"),
    ] {
        let (url, _) = api(vec![(status, body)]);
        let e = with_token(d.path(), &url).list_records("example.net").unwrap_err();
        assert!(e.starts_with("google managedZones.list: HTTP ") && e.contains(words) && e.contains(means), "{e}");
        assert!(!e.contains(TOKEN), "{e}");
    }
    // the key refused at the token endpoint: its meaning, never the JWT or the key
    let (url, seen) = api(vec![(400, json!({"error": "invalid_grant", "error_description": "Invalid JWT Signature."}).to_string())]);
    let (cred, _) = key_file(d.path(), &url);
    let e = provider(d.path(), &url, &format!("credentials_ref: '{cred}'"), "").list_zones().unwrap_err();
    assert!(e.starts_with("google token: HTTP 400 invalid_grant Invalid JWT Signature.") && e.contains("the login was refused"), "{e}");
    let jwt = seen.lock().unwrap()[0].body.split("assertion=").nth(1).unwrap().to_string();
    assert!(!e.contains(&jwt[..40]) && !e.contains("PRIVATE KEY"), "{e}");
    // the rate limit: waited out, then said
    let limit = err(429, "rateLimitExceeded", "Rate Limit Exceeded");
    let (url, seen) = api(vec![limit.clone(), (200, ZONE.into())]);
    assert_eq!(with_token(d.path(), &url).list_zones().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap().len(), 2);
    let (url, _) = api(vec![limit; 4]);
    let e = with_token(d.path(), &url).list_zones().unwrap_err();
    assert!(e.contains("Cloud DNS's rate limit was reached") && e.ends_with("(asked 4 times)"), "{e}");
}

// tests: list providers
#[test]
fn the_entry_holds_one_login_by_reference_and_https_endpoints() {
    let d = tempfile::tempdir().unwrap();
    let ok = "project: ao-lab\ncredentials_ref: 'safe://bao/kv/ao/dnsm/google#key'\n";
    let c = GoogleConfig::from_options(&yaml(ok)).unwrap();
    assert_eq!(c.api, "https://dns.googleapis.com/dns/v1");
    for (what, y) in [
        ("a key written in", "project: ao-lab\ncredentials_ref: hunter2\n".to_string()),
        ("two logins", format!("{ok}access_token_ref: 'env:T'\n")),
        ("no login", "project: ao-lab\n".to_string()),
        ("plain http off the loopback", format!("{ok}token_uri: http://oauth2.googleapis.com/token\n")),
        ("a managed zone of another form", format!("{ok}managed_zone: Hunter2!\n")),
        ("an unknown key", format!("{ok}private_key: hunter2\n")),
    ] {
        let r = GoogleConfig::from_options(&yaml(&y));
        assert!(r.is_err(), "{what} must be refused");
        assert!(!r.unwrap_err().contains("hunter2"), "{what}: the refusal repeats the value");
    }
    // a key whose token_uri is plain http off the loopback: refused before any call
    let (cred, _) = key_file(d.path(), "http://oauth2.example.org");
    let y = format!("project: ao-lab\ncredentials_ref: '{cred}'\n");
    assert!(Google::new(&GoogleConfig::from_options(&yaml(&y)).unwrap(), 5).err().unwrap().contains("google token_uri: an https:// URL"));
    let bad = secret(d.path(), "bad.json", r#"{"type":"authorized_user","refresh_token":"hunter2"}"#);
    let e = Google::new(&GoogleConfig::from_options(&yaml(&format!("project: ao-lab\ncredentials_ref: '{bad}'\n"))).unwrap(), 5).err().unwrap();
    assert!(e.contains("a service account's JSON key") && !e.contains("hunter2"), "{e}");
    // a pinned managed zone is checked
    let (url, _) = api(ok_one(r#"{"name":"example-net","dnsName":"example.net.","visibility":"public"}"#));
    let e = with_token_pinned(d.path(), &url).list_records("example.org").unwrap_err();
    assert!(e.contains("the managed zone example-net (managed_zone) is example.net, not example.org"), "{e}");
}

fn ok_one(b: &str) -> Vec<(u16, String)> {
    vec![(200, b.to_string())]
}

fn with_token_pinned(dir: &std::path::Path, url: &str) -> Google {
    provider(dir, url, &format!("access_token_ref: '{}'", secret(dir, "at2", TOKEN)), "managed_zone: example-net\n")
}

// tests: set signing, show signing
#[test]
fn the_signing_of_a_managed_zone_is_read_and_switched() {
    let d = tempfile::tempdir().unwrap();
    let one = |state: &str| format!(r#"{{"name":"example-net","dnsName":"example.net.","dnssecConfig":{{"state":"{state}"}}}}"#);
    let (url, seen) = api(ok(&[ZONE, r#"{"name":"example-net","dnsName":"example.net."}"#, r#"{"status":"pending"}"#, &one("on"), r#"{"status":"pending"}"#]));
    let p = with_token(d.path(), &url);
    assert!(!p.signing("example.net").unwrap().enabled, "a zone never signed has no setting");
    p.set_signing("example.net", true).unwrap();
    assert!(p.signing("example.net").unwrap().enabled);
    p.set_signing("example.net", false).unwrap();
    let s = seen.lock().unwrap();
    assert!(s[2].line.starts_with("PATCH ") && s[2].line.contains("/managedZones/example-net "), "{}", s[2].line);
    assert_eq!(serde_json::from_str::<Value>(&s[2].body).unwrap(), json!({"dnssecConfig": {"state": "on"}}));
    assert_eq!(serde_json::from_str::<Value>(&s[4].body).unwrap(), json!({"dnssecConfig": {"state": "off"}}));
}
