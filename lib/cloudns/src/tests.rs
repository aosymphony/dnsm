//! The provider against a FAKE CLOUDNS API on the loopback: each request
//! (its path and its form) is kept and answered with the next answer given.
//! The answers have the shapes of ClouDNS's documentation (wiki articles
//! 56–59, 49, 121) and of the answers recorded live by cert's dns-01 lane
//! (`is-updated` a bare `true`/`false`, a refused login's words).

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

const ZONES: &str = r#"[{"name":"aomation.net","type":"master","zone":"domain","status":"1"},{"name":"lab.example.net","type":"slave","zone":"domain","status":"1"}]"#;
const RECORDS: &str = r#"{
 "101":{"id":"101","type":"A","host":"","record":"192.0.2.10","ttl":"3600","status":1},
 "102":{"id":"102","type":"CNAME","host":"wiki","record":"ao01.aomation.net","ttl":"300","status":1},
 "103":{"id":"103","type":"TXT","host":"","record":"v=spf1 -all","ttl":"3600","status":1},
 "104":{"id":"104","type":"MX","host":"","record":"mx.aomation.net","priority":"10","ttl":"3600","status":1},
 "105":{"id":"105","type":"SRV","host":"_sip._tcp","record":"sip.aomation.net","priority":"10","weight":"5","port":"5060","ttl":"3600","status":1},
 "106":{"id":"106","type":"CAA","host":"","record":"","caa_flag":"0","caa_type":"issue","caa_value":"letsencrypt.org","ttl":"3600","status":1},
 "107":{"id":"107","type":"NS","host":"","record":"pns31.cloudns.net","ttl":"3600","status":1},
 "108":{"id":"108","type":"AAAA","host":"ao01","record":"2001:db8::1","ttl":"300","status":1},
 "109":{"id":"109","type":"ALIAS","host":"www","record":"x.example.org","ttl":"300","status":1},
 "112":{"id":"112","type":"SSHFP","host":"ao01","record":"9f86d081884c7d65","algorithm":"4","fp_type":"2","ttl":"3600","status":1},
 "110":{"id":"110","type":"WR","host":"old","record":"https://example.org","ttl":"300","status":1},
 "111":{"id":"111","type":"MX","host":"nomail","record":"","priority":"0","failover":"0","ttl":"3600","status":1}
}"#;
const ADDED: &str = r#"{"status":"Success","statusDescription":"The record was added successfully.","data":{"id":265984713}}"#;
const OK: &str = r#"{"status":"Success","statusDescription":"The record was modified successfully."}"#;
const REFUSED_LOGIN: &str = r#"{"status":"Failed","statusDescription":"Invalid authentication, incorrect user ID or password."}"#;
const NO_PERMISSION: &str = r#"{"status":"Failed","statusDescription":"You don't have permission to do that."}"#;
const IP_NOT_ALLOWED: &str = r#"{"status":"Failed","statusDescription":"Your IP address is not allowed to use the API."}"#;
const RATE_LIMITED: &str = r#"{"status":"Failed","statusDescription":"Too many requests. Rate limit exceeded."}"#;

type Seen = Arc<Mutex<Vec<(String, String)>>>;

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
            let line = String::from_utf8_lossy(&buf[..h]).lines().next().unwrap_or("").to_string();
            kept.lock().unwrap().push((line, String::from_utf8_lossy(&buf[h..]).into_owned()));
            let (status, answer) = match answer.strip_prefix("429 ") {
                Some(b) => ("429 Too Many Requests", b),
                None => ("200 OK", answer),
            };
            let _ = c.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).as_bytes());
        }
    });
    (url, seen)
}

fn secret(dir: &std::path::Path, name: &str, value: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, format!("{value}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    format!("file:{}", p.display())
}

fn provider(dir: &std::path::Path, api: &str) -> Cloudns {
    let y = format!("sub_auth_user_ref: '{}'\nauth_password_ref: '{}'\napi: {api}\nmin_interval_ms: 50\n", secret(dir, "user", "ao-dnsm"), secret(dir, "pw", "pa55 w&rd=1"));
    let mut p = Cloudns::new(&CloudnsConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 10).unwrap();
    p.retry_pause = Duration::from_millis(100);
    p
}

const LOGIN: &str = "sub-auth-user=ao-dnsm&auth-password=pa55+w%26rd%3D1";

// tests: list zones
#[test]
fn the_zones_of_the_login_are_listed() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONES]);
    let z = provider(d.path(), &url).list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str())).collect::<Vec<_>>(), [("aomation.net", "primary"), ("lab.example.net", "secondary")]);
    assert_eq!(seen.lock().unwrap()[0], ("POST /dns/list-zones.json HTTP/1.1".to_string(), format!("{LOGIN}&page=1&rows-per-page=100")));
}

// tests: list records
#[test]
fn every_managed_type_reads_into_its_canonical_record() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![RECORDS, "[]"]);
    let p = provider(d.path(), &url);
    let r = p.list_records("aomation.net").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        [
            "@ 3600 A 192.0.2.10",
            "@ 3600 TXT v=spf1 -all",
            "@ 3600 MX 10 mx.aomation.net",
            "@ 3600 CAA 0 issue \"letsencrypt.org\"",
            "@ 3600 NS pns31.cloudns.net",
            "_sip._tcp 3600 SRV 10 5 5060 sip.aomation.net",
            "ao01 300 AAAA 2001:db8::1",
            "nomail 3600 MX 0 .",
            "wiki 300 CNAME ao01.aomation.net",
            "www 300 ALIAS x.example.org",
        ]
    );
    assert_eq!(r[0].id.as_deref(), Some("101"));
    assert_eq!(seen.lock().unwrap()[0].1, format!("{LOGIN}&domain-name=aomation.net"));
    // a zone without records answers an empty list
    assert!(p.list_records("aomation.net").unwrap().is_empty());
}

// tests: create record
#[test]
fn a_record_is_added_with_its_types_own_fields() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ADDED, ADDED, ADDED, ADDED]);
    let p = provider(d.path(), &url);
    let z = "aomation.net";
    for (name, t, v) in
        [("wiki", RType::Cname, "ao02.aomation.net"), ("@", RType::Mx, "20 mx2.aomation.net"), ("_sip._tcp", RType::Srv, "10 5 5061 sip.aomation.net"), ("@", RType::Caa, "0 issuewild \";\"")]
    {
        assert_eq!(p.add(z, &Record::new(z, name, t, v, 300).unwrap()).unwrap().as_deref(), Some("265984713"));
    }
    let s = seen.lock().unwrap();
    let pre = format!("{LOGIN}&domain-name=aomation.net");
    assert_eq!(s[0], ("POST /dns/add-record.json HTTP/1.1".to_string(), format!("{pre}&record-type=CNAME&host=wiki&ttl=300&record=ao02.aomation.net")));
    assert_eq!(s[1].1, format!("{pre}&record-type=MX&host=&ttl=300&priority=20&record=mx2.aomation.net"));
    assert_eq!(s[2].1, format!("{pre}&record-type=SRV&host=_sip._tcp&ttl=300&priority=10&weight=5&port=5061&record=sip.aomation.net"));
    assert_eq!(s[3].1, format!("{pre}&record-type=CAA&host=&ttl=300&caa_flag=0&caa_type=issuewild&caa_value=%3B"));
}

// tests: set ttl
#[test]
fn a_ttl_is_changed_by_sending_the_record_again_and_only_cloudns_values_are_taken() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![OK, RECORDS, OK]);
    let p = provider(d.path(), &url);
    let z = "aomation.net";
    let mut r = Record::new(z, "wiki", RType::Cname, "ao01.aomation.net", 300).unwrap();
    r.id = Some("102".into());
    p.set_ttl(z, &r, 3600).unwrap();
    assert_eq!(seen.lock().unwrap()[0], ("POST /dns/mod-record.json HTTP/1.1".to_string(), format!("{LOGIN}&domain-name=aomation.net&record-id=102&host=wiki&ttl=3600&record=ao01.aomation.net")));
    // without an id: found by its value first
    r.id = None;
    p.set_ttl(z, &r, 60).unwrap();
    assert!(seen.lock().unwrap()[2].1.contains("&record-id=102&"));
    // a ttl ClouDNS does not take: refused before any call
    let e = p.set_ttl(z, &r, 120).unwrap_err();
    assert!(e.contains("ClouDNS takes 60, 300"), "{e}");
    assert!(p.add(z, &Record::new(z, "x", RType::A, "192.0.2.1", 7).unwrap()).is_err());
    assert_eq!(seen.lock().unwrap().len(), 3);
}

// tests: delete record
#[test]
fn a_record_is_removed_by_its_id_or_found_by_its_value() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![OK, RECORDS, OK, RECORDS]);
    let p = provider(d.path(), &url);
    let z = "aomation.net";
    let mut r = Record::new(z, "@", RType::Mx, "10 mx.aomation.net", 3600).unwrap();
    r.id = Some("104".into());
    p.remove(z, &r).unwrap();
    r.id = None;
    p.remove(z, &r).unwrap();
    // a record that is not there: nothing removed, no error
    p.remove(z, &Record::new(z, "nope", RType::A, "192.0.2.99", 300).unwrap()).unwrap();
    let s = seen.lock().unwrap();
    assert_eq!(s[0], ("POST /dns/delete-record.json HTTP/1.1".to_string(), format!("{LOGIN}&domain-name=aomation.net&record-id=104")));
    assert_eq!((s[1].0.as_str(), s[2].1.ends_with("&record-id=104"), s.len()), ("POST /dns/records.json HTTP/1.1", true, 4));
}

// tests: apply zone
#[test]
fn each_refusal_says_what_it_means_and_never_carries_the_login() {
    let d = tempfile::tempdir().unwrap();
    for (answer, words, means) in [
        (REFUSED_LOGIN, "incorrect user ID or password", "the login is not one ClouDNS knows"),
        (IP_NOT_ALLOWED, "Your IP address is not allowed", "not on the API sub-user's IP whitelist"),
        (NO_PERMISSION, "You don't have permission to do that.", "the zone must be delegated to it"),
        ("<html>502</html>", "not JSON", ""),
    ] {
        let (url, seen) = api(vec![answer]);
        let e = provider(d.path(), &url).list_records("aomation.net").unwrap_err();
        assert!(e.starts_with("cloudns records: ") && e.contains(words) && e.contains(means), "{e}");
        assert!(!e.contains("pa55") && !e.contains("ao-dnsm"), "{e}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    let e = provider(d.path(), "http://127.0.0.1:9").list_zones().unwrap_err();
    assert!(e.starts_with("cloudns list-zones: ") && !e.contains("pa55"), "{e}");
}

// tests: apply zone
#[test]
fn the_rate_limit_is_waited_out_then_said() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec!["429 {}", RATE_LIMITED, ZONES]);
    let start = Instant::now();
    assert_eq!(provider(d.path(), &url).list_zones().unwrap().len(), 2);
    assert!(start.elapsed() >= Duration::from_millis(300));
    assert_eq!(seen.lock().unwrap().len(), 3);
    let (url, _) = api(vec![RATE_LIMITED; 4]);
    let e = provider(d.path(), &url).list_zones().unwrap_err();
    assert!(e.contains("rate limit was reached") && e.contains("(asked 4 times)"), "{e}");
}

// tests: check record
#[test]
fn the_zone_is_published_when_cloudns_says_so() {
    let d = tempfile::tempdir().unwrap();
    let (url, _) = api(vec!["false", "true", r#"{"status":"Success"}"#]);
    let p = provider(d.path(), &url);
    assert!(!p.zone_updated("aomation.net").unwrap().unwrap());
    assert!(p.zone_updated("aomation.net").unwrap().unwrap());
    assert!(p.zone_updated("aomation.net").is_none());
}

// tests: list providers
#[test]
fn the_login_is_references_one_kind_and_an_https_api() {
    let ok = "sub_auth_user_ref: 'env:AO_DNSM_CLOUDNS_USER'\nauth_password_ref: 'file:/appl/ao/config/secrets/dnsm/cloudns-auth-password'\n";
    let c = CloudnsConfig::from_options(&serde_yaml::from_str(ok).unwrap()).unwrap();
    assert_eq!((c.api.as_str(), c.min_interval_ms, c.retries), ("https://api.cloudns.net", 250, 3));
    CloudnsConfig::from_options(&serde_yaml::from_str("auth_id_ref: 'safe://bao/kv/ao/dnsm/cloudns#auth-id'\nauth_password_ref: 'safe://bao/kv/ao/dnsm/cloudns#auth-password'\n").unwrap()).unwrap();
    for (what, y) in [
        ("a password written in", ok.replace("'file:/appl/ao/config/secrets/dnsm/cloudns-auth-password'", "hunter2")),
        ("a user written in", ok.replace("'env:AO_DNSM_CLOUDNS_USER'", "hunter2")),
        ("two logins", format!("{ok}auth_id_ref: 'env:X'\n")),
        ("no login", "auth_password_ref: 'env:X'\n".to_string()),
        ("plain http off the loopback", format!("{ok}api: http://api.cloudns.net\n")),
        ("a login in the URL", format!("{ok}api: https://u:hunter2@api.cloudns.net\n")),
        ("a pace faster than the limit", format!("{ok}min_interval_ms: 10\n")),
        ("an unknown key", format!("{ok}password: hunter2\n")),
    ] {
        let r = CloudnsConfig::from_options(&serde_yaml::from_str(&y).unwrap());
        assert!(r.is_err(), "{what} must be refused");
        assert!(!r.unwrap_err().contains("hunter2"), "{what}: the refusal repeats the value");
    }
    // a sub-user's name of odd characters, an id that is no number: refused before any call, unrepeated
    let d = tempfile::tempdir().unwrap();
    let y = format!("sub_auth_user_ref: '{}'\nauth_password_ref: '{}'\n", secret(d.path(), "u", "ao dnsm"), secret(d.path(), "p", "x"));
    let e = Cloudns::new(&CloudnsConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 5).err().unwrap();
    assert!(e.contains("sub-auth-user is one name") && !e.contains("ao dnsm"), "{e}");
    let y = format!("auth_id_ref: '{}'\nauth_password_ref: '{}'\n", secret(d.path(), "i", "bs29@x"), secret(d.path(), "p2", "x"));
    let e = Cloudns::new(&CloudnsConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 5).err().unwrap();
    assert!(e.contains("is a number") && !e.contains("bs29@x"), "{e}");
}

// tests: create record
#[test]
fn a_type_cloudns_is_not_written_for_is_refused_before_any_call() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![]);
    let p = provider(d.path(), &url);
    let r = Record::new("aomation.net", "_443._tcp.www", RType::Tlsa, "3 1 1 0a1b", 3600).unwrap();
    assert!(p.add("aomation.net", &r).unwrap_err().contains("TLSA records are not written by this provider"));
    assert!(seen.lock().unwrap().is_empty());
}
