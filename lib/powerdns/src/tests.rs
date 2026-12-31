//! The provider against a FAKE POWERDNS API on the loopback: each request
//! (its line, its head, its body) is kept and answered with the next answer
//! given. The answers have the shapes pdns-auth 5.0 gives (recorded from the
//! container of the scenario powerdns-api): the zone with its `rrsets`, 204
//! for a PATCH, `Unauthorized` (text) for a wrong key, `{"error": …}` for a
//! set it does not take.

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

const ZONES: &str =
    r#"[{"id":"dnsm.test.","name":"dnsm.test.","kind":"Native","serial":1,"url":"/api/v1/servers/localhost/zones/dnsm.test."},{"id":"copy.test.","name":"copy.test.","kind":"Slave","serial":1}]"#;
const ZONE: &str = r#"{"id":"dnsm.test.","name":"dnsm.test.","kind":"Native","rrsets":[
 {"name":"dnsm.test.","type":"SOA","ttl":300,"records":[{"content":"ns.dnsm.test. hostmaster.dnsm.test. 1 10800 3600 604800 3600","disabled":false}],"comments":[]},
 {"name":"dnsm.test.","type":"NS","ttl":300,"records":[{"content":"ns.dnsm.test.","disabled":false}],"comments":[]},
 {"name":"www.dnsm.test.","type":"A","ttl":60,"records":[{"content":"192.0.2.1","disabled":false},{"content":"192.0.2.2","disabled":false},{"content":"192.0.2.9","disabled":true}],"comments":[]},
 {"name":"www.dnsm.test.","type":"AAAA","ttl":300,"records":[{"content":"2001:db8:0::1","disabled":false}],"comments":[]},
 {"name":"wiki.dnsm.test.","type":"CNAME","ttl":300,"records":[{"content":"www.dnsm.test.","disabled":false}],"comments":[]},
 {"name":"dnsm.test.","type":"TXT","ttl":300,"records":[{"content":"\"v=spf1 \" \"-all\"","disabled":false}],"comments":[]},
 {"name":"dnsm.test.","type":"MX","ttl":300,"records":[{"content":"10 mail.dnsm.test.","disabled":false}],"comments":[]},
 {"name":"_sip._tcp.dnsm.test.","type":"SRV","ttl":300,"records":[{"content":"10 5 5060 sip.dnsm.test.","disabled":false}],"comments":[]},
 {"name":"dnsm.test.","type":"CAA","ttl":300,"records":[{"content":"0 issue \"letsencrypt.org\"","disabled":false}],"comments":[]},
 {"name":"dnsm.test.","type":"DNSKEY","ttl":300,"records":[{"content":"257 3 13 abc","disabled":false}],"comments":[]}
]}"#;
const NO_CONTENT: &str = "204 ";
const UNAUTHORIZED: &str = "401 Unauthorized";
const CONFLICT: &str = r#"422 {"error": "RRset wiki.dnsm.test. IN CNAME: Conflicts with pre-existing RRset"}"#;
const NOT_FOUND: &str = "404 Not Found";

type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// A fake API: an answer is `<status> <body>` or a body (200).
fn api(answers: Vec<&'static str>) -> (String, Seen) {
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", sock.local_addr().unwrap().port());
    let seen: Seen = Arc::default();
    let kept = seen.clone();
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((mut c, _)) = sock.accept() else { return };
            let (mut buf, mut head_end) = (Vec::new(), None);
            let mut chunk = [0u8; 4096];
            loop {
                let n = c.read(&mut chunk).unwrap_or(0);
                buf.extend(&chunk[..n]);
                if head_end.is_none() {
                    head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                }
                if let Some(h) = head_end {
                    let head = String::from_utf8_lossy(&buf[..h]).to_ascii_lowercase();
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                    if buf.len() >= h + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let h = head_end.unwrap_or(buf.len());
            let head = String::from_utf8_lossy(&buf[..h]).into_owned();
            let line = head.lines().next().unwrap_or("").to_string();
            kept.lock().unwrap().push((line, head, String::from_utf8_lossy(&buf[h..]).into_owned()));
            let (status, body) = match answer.split_once(' ').filter(|(s, _)| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())) {
                Some((s, b)) => (s.to_string(), b),
                None => ("200".to_string(), answer),
            };
            let _ = c.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    (url, seen)
}

const KEY: &str = "k3y-of-the-test";

fn provider(dir: &std::path::Path, api: &str) -> Powerdns {
    let p = dir.join("key");
    std::fs::write(&p, format!("{KEY}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let y = format!("api: {api}\napi_key_ref: 'file:{}'\n", p.display());
    Powerdns::new(&PowerdnsConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 10).unwrap()
}

fn body(seen: &Seen, i: usize) -> Value {
    serde_json::from_str(&seen.lock().unwrap()[i].2).unwrap()
}

// tests: list zones
#[test]
fn the_zones_of_the_server_are_listed_with_the_key_in_its_header() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONES]);
    let z = provider(d.path(), &url).list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str())).collect::<Vec<_>>(), [("copy.test", "secondary"), ("dnsm.test", "primary")]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].0, "GET /api/v1/servers/localhost/zones HTTP/1.1");
    assert!(s[0].1.to_ascii_lowercase().contains(&format!("x-api-key: {KEY}")), "{}", s[0].1);
}

// tests: list records
// tests: import zone
#[test]
fn every_managed_type_reads_into_its_canonical_record() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE]);
    let r = provider(d.path(), &url).list_records("dnsm.test").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        [
            "@ 300 TXT v=spf1 -all",
            "@ 300 MX 10 mail.dnsm.test",
            "@ 300 CAA 0 issue \"letsencrypt.org\"",
            "@ 300 NS ns.dnsm.test",
            "_sip._tcp 300 SRV 10 5 5060 sip.dnsm.test",
            "wiki 300 CNAME www.dnsm.test",
            "www 60 A 192.0.2.1",
            "www 60 A 192.0.2.2",
            "www 300 AAAA 2001:db8::1",
        ],
        "SOA, DNSKEY and the disabled record are left out"
    );
    assert_eq!(seen.lock().unwrap()[0].0, "GET /api/v1/servers/localhost/zones/dnsm.test. HTTP/1.1");
}

#[test]
fn a_value_is_written_in_presentation_format_and_reads_back() {
    let z = "dnsm.test";
    for (t, v, want) in [
        (RType::Cname, "www.dnsm.test", "www.dnsm.test."),
        (RType::Mx, "10 mail.dnsm.test", "10 mail.dnsm.test."),
        (RType::Mx, "0 .", "0 ."),
        (RType::Srv, "10 5 5060 sip.dnsm.test", "10 5 5060 sip.dnsm.test."),
        (RType::Txt, "v=spf1 -all", "\"v=spf1 -all\""),
        (RType::Caa, "0 issue \"letsencrypt.org\"", "0 issue \"letsencrypt.org\""),
        (RType::A, "192.0.2.1", "192.0.2.1"),
    ] {
        let r = Record::new(z, "x", t, v, 300).unwrap();
        let c = content_of(z, &r).unwrap();
        assert_eq!(c, want, "{t}");
        assert_eq!(record_of(z, "x.dnsm.test.", t.word(), 300, &c).unwrap().unwrap().value, r.value, "{t}");
    }
    let long = Record::new(z, "k", RType::Txt, &format!("k={}", "x".repeat(300)), 300).unwrap();
    let c = content_of(z, &long).unwrap();
    assert_eq!(c.matches('"').count(), 4, "two strings of at most 255: {c}");
    assert_eq!(record_of(z, "k.dnsm.test.", "TXT", 300, &c).unwrap().unwrap().value, long.value);
    assert!(record_of(z, "x.dnsm.test.", "SOA", 300, "a b 1 2 3 4 5").unwrap().is_none());
}

// tests: create record
#[test]
fn an_add_replaces_the_whole_set_with_the_new_value_and_keeps_the_disabled_one() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE, NO_CONTENT]);
    let r = Record::new("dnsm.test", "www", RType::A, "192.0.2.3", 120).unwrap();
    assert_eq!(provider(d.path(), &url).add("dnsm.test", &r).unwrap(), None);
    assert_eq!(seen.lock().unwrap()[1].0, "PATCH /api/v1/servers/localhost/zones/dnsm.test. HTTP/1.1");
    let b = body(&seen, 1);
    let set = &b["rrsets"][0];
    assert_eq!((set["name"].as_str(), set["type"].as_str(), set["changetype"].as_str(), set["ttl"].as_u64()), (Some("www.dnsm.test."), Some("A"), Some("REPLACE"), Some(120)));
    let contents: Vec<(&str, bool)> = set["records"].as_array().unwrap().iter().map(|r| (r["content"].as_str().unwrap(), r["disabled"].as_bool().unwrap())).collect();
    assert_eq!(contents, [("192.0.2.1", false), ("192.0.2.2", false), ("192.0.2.9", true), ("192.0.2.3", false)]);
}

#[test]
fn an_add_to_a_new_name_sends_a_set_of_one_in_presentation_format() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE, NO_CONTENT]);
    let r = Record::new("dnsm.test", "big", RType::Txt, &"y".repeat(300), 300).unwrap();
    provider(d.path(), &url).add("dnsm.test", &r).unwrap();
    let b = body(&seen, 1);
    assert_eq!(b["rrsets"][0]["name"], "big.dnsm.test.");
    let c = b["rrsets"][0]["records"][0]["content"].as_str().unwrap();
    assert!(c.starts_with('"') && c.contains("\" \""), "{c}");
}

// tests: delete record
#[test]
fn a_removal_replaces_the_set_without_it_and_the_last_one_deletes_the_set() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE, NO_CONTENT, ZONE, NO_CONTENT, ZONE]);
    let p = provider(d.path(), &url);
    p.remove("dnsm.test", &Record::new("dnsm.test", "www", RType::A, "192.0.2.1", 60).unwrap()).unwrap();
    let b = body(&seen, 1);
    assert_eq!(b["rrsets"][0]["changetype"], "REPLACE");
    assert_eq!(b["rrsets"][0]["records"].as_array().unwrap().len(), 2, "the other value and the disabled one");
    p.remove("dnsm.test", &Record::new("dnsm.test", "wiki", RType::Cname, "www.dnsm.test", 300).unwrap()).unwrap();
    let b = body(&seen, 3);
    assert_eq!((b["rrsets"][0]["changetype"].as_str(), b["rrsets"][0]["name"].as_str()), (Some("DELETE"), Some("wiki.dnsm.test.")));
    // a record that is not there: nothing sent
    p.remove("dnsm.test", &Record::new("dnsm.test", "nope", RType::A, "192.0.2.7", 60).unwrap()).unwrap();
    assert_eq!(seen.lock().unwrap().len(), 5);
}

// tests: set ttl
#[test]
fn a_ttl_is_the_set_sent_again_with_it() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE, NO_CONTENT, ZONE]);
    let p = provider(d.path(), &url);
    p.set_ttl("dnsm.test", &Record::new("dnsm.test", "@", RType::Mx, "10 mail.dnsm.test", 300).unwrap(), 3600).unwrap();
    let b = body(&seen, 1);
    assert_eq!((b["rrsets"][0]["ttl"].as_u64(), b["rrsets"][0]["records"][0]["content"].as_str()), (Some(3600), Some("10 mail.dnsm.test.")));
    let e = p.set_ttl("dnsm.test", &Record::new("dnsm.test", "@", RType::Mx, "20 other.dnsm.test", 300).unwrap(), 60).unwrap_err();
    assert!(e.contains("no record"), "{e}");
}

#[test]
fn a_refusal_says_its_meaning_and_never_the_key() {
    let d = tempfile::tempdir().unwrap();
    let (url, _) = api(vec![UNAUTHORIZED, ZONE, CONFLICT, NOT_FOUND]);
    let p = provider(d.path(), &url);
    let e = p.list_zones().unwrap_err();
    assert!(e.contains("HTTP 401 Unauthorized") && e.contains("the API key is not the server's") && !e.contains(KEY), "{e}");
    let e = p.add("dnsm.test", &Record::new("dnsm.test", "wiki", RType::Cname, "other.dnsm.test", 300).unwrap()).unwrap_err();
    assert!(e.contains("Conflicts with pre-existing RRset") && e.contains("a CNAME stands alone") && !e.contains(KEY), "{e}");
    let e = p.list_records("nope.test").unwrap_err();
    assert!(e.contains("the zone is not on this server"), "{e}");
}

#[test]
fn the_entry_is_checked_before_any_call() {
    let ok = |y: &str| PowerdnsConfig::from_options(&serde_yaml::from_str(y).unwrap());
    assert_eq!(ok("api: https://pdns.example.net\napi_key_ref: 'env:PDNS_KEY'\n").unwrap().server_id, "localhost");
    let e = ok("api: http://pdns.example.net:8081\napi_key_ref: 'env:PDNS_KEY'\n").unwrap_err();
    assert!(e.contains("http only on the loopback"), "{e}");
    let e = ok("api: https://pdns.example.net\napi_key_ref: 'plain-secret'\n").unwrap_err();
    assert!(e.contains("named by a reference") && !e.contains("plain-secret"), "{e}");
    assert!(ok("api: https://pdns.example.net\nserver_id: 'a/b'\napi_key_ref: 'env:PDNS_KEY'\n").unwrap_err().contains("server_id"));
    assert!(ok("api: https://pdns.example.net\napi_key: x\napi_key_ref: 'env:PDNS_KEY'\n").unwrap_err().contains("unknown field"));
}

#[test]
fn an_api_that_does_not_answer_is_said_so() {
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    drop(sock);
    let d = tempfile::tempdir().unwrap();
    let e = provider(d.path(), &format!("http://127.0.0.1:{port}")).list_zones().unwrap_err();
    assert!(e.starts_with("powerdns zones:") && !e.contains(KEY), "{e}");
    assert!(provider(d.path(), "http://127.0.0.1:1").zone_updated("dnsm.test").is_none());
}

// tests: list records
// tests: export zone
#[test]
fn an_answer_without_its_sets_is_no_empty_zone_and_an_odd_record_hides_no_other() {
    let d = tempfile::tempdir().unwrap();
    const ODD: &str = r#"{"rrsets":[{"name":"www.dnsm.test.","type":"A","ttl":60,"records":[{"content":"192.0.2.1"}]},{"name":"odd.dnsm.test.","type":"A","ttl":60,"records":[{"content":"no address"}]}]}"#;
    let (url, _) = api(vec!["", "{}", ODD]);
    let p = provider(d.path(), &url);
    for _ in 0..2 {
        assert!(p.list_records("dnsm.test").unwrap_err().contains("without record sets"));
    }
    assert_eq!(p.list_records("dnsm.test").unwrap().len(), 1);
    assert_eq!(p.left_out()[0].name, "odd");
}

#[test]
fn an_answer_cut_on_its_way_is_an_error() {
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", sock.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let (mut c, _) = sock.accept().unwrap();
        // the whole request first and an orderly end after it: a close with bytes unread is a reset, which may overtake the answer
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match c.read(&mut buf) {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => return,
            }
        }
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 90000\r\n\r\n{\"rrsets\":[");
        let _ = c.shutdown(std::net::Shutdown::Write);
        let _ = c.read(&mut buf);
    });
    let d = tempfile::tempdir().unwrap();
    let e = provider(d.path(), &url).list_records("dnsm.test").unwrap_err();
    assert!(e.contains("ended early"), "{e}");
}

// tests: add record
/// ONE SET IS READ FOR ONE CHANGE, not the whole zone; a name of a wildcard is itself in the
/// question, and a server that does not know the question (it sends everything) changes nothing.
#[test]
fn a_change_reads_its_own_set_and_not_the_zone() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE, NO_CONTENT, ZONE, NO_CONTENT]);
    let p = provider(d.path(), &url);
    let rec = |name: &str| Record::new("dnsm.test", name, RType::A, "192.0.2.77", 60).unwrap();
    p.add("dnsm.test", &rec("fresh")).unwrap();
    p.add("dnsm.test", &rec("*.lab")).unwrap();
    let asked: Vec<String> = seen.lock().unwrap().iter().map(|s| s.0.clone()).filter(|l| l.starts_with("GET")).collect();
    assert_eq!(asked, [
        "GET /api/v1/servers/localhost/zones/dnsm.test.?rrset_name=fresh.dnsm.test.&rrset_type=A HTTP/1.1",
        "GET /api/v1/servers/localhost/zones/dnsm.test.?rrset_name=%2A.lab.dnsm.test.&rrset_type=A HTTP/1.1",
    ]);
}

// tests: set signing, show signing
#[test]
fn signing_makes_one_key_and_its_end_deletes_every_key() {
    const KEYS: &str = r#"[{"id":7,"keytype":"csk","active":true,"ds":["1 13 2 ab"]},{"id":9,"keytype":"zsk","active":false}]"#;
    let dir = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec!["[]", r#"201 {"id":7}"#, NO_CONTENT, KEYS, KEYS, NO_CONTENT, NO_CONTENT, NO_CONTENT]);
    let p = provider(dir.path(), &url);
    assert!(!p.signing("dnsm.test").unwrap().enabled);
    p.set_signing("dnsm.test", true).unwrap();
    let s = p.signing("dnsm.test").unwrap();
    assert!(s.enabled);
    assert_eq!(s.ds, ["1 13 2 ab"]);
    p.set_signing("dnsm.test", false).unwrap();
    let base = "/api/v1/servers/localhost/zones/dnsm.test.";
    let lines: Vec<String> = seen.lock().unwrap().iter().map(|s| s.0.trim_end_matches(" HTTP/1.1").to_string()).collect();
    assert_eq!(lines[1..3], [format!("POST {base}/cryptokeys"), format!("PUT {base}/rectify")]);
    assert_eq!(lines[5..], [format!("DELETE {base}/cryptokeys/7"), format!("DELETE {base}/cryptokeys/9"), format!("PUT {base}/rectify")]);
}
