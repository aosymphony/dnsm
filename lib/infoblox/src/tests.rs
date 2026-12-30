//! The provider against a FAKE WAPI on the loopback: each request (its line,
//! its head, its body) is kept and answered with the next answer given. The
//! answers have the shapes of the WAPI reference (paged results
//! `{"result": […], "next_page_id": …}`, a `_ref` string for POST, PUT and
//! DELETE, `{"Error", "code", "text"}` for a refusal, an HTML page for 401).

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

const ZONES: &str = r#"{"result":[{"_ref":"zone_auth/ZG5zLnpvbmUk:ddi.test/default","fqdn":"ddi.test","view":"default","zone_format":"FORWARD"},{"_ref":"zone_auth/ZG5zLnpvbmUl:192.0.2.0%2F24/default","fqdn":"192.0.2.0/24","view":"default","zone_format":"IPV4"}]}"#;
const ZONE_TTL: &str = r#"{"result":[{"_ref":"zone_auth/ZG5zLnpvbmUk:ddi.test/default","fqdn":"ddi.test","soa_default_ttl":3600}]}"#;
const A_PAGE1: &str = r#"{"result":[{"_ref":"record:a/ZG5zLmJpbmRfYSQx:www.ddi.test/default","name":"www.ddi.test","ipv4addr":"192.0.2.1","ttl":60,"use_ttl":true}],"next_page_id":"789c:5d8e"}"#;
const A_PAGE2: &str = r#"{"result":[{"_ref":"record:a/ZG5zLmJpbmRfYSQy:www.ddi.test/default","name":"www.ddi.test","ipv4addr":"192.0.2.2","use_ttl":false}]}"#;
const AAAA: &str = r#"{"result":[{"_ref":"record:aaaa/x1:ddi.test/default","name":"ddi.test","ipv6addr":"2001:db8:0::1","ttl":300,"use_ttl":true}]}"#;
const CNAME: &str = r#"{"result":[{"_ref":"record:cname/x2:wiki.ddi.test/default","name":"wiki.ddi.test","canonical":"www.ddi.test","ttl":300,"use_ttl":true}]}"#;
const TXT: &str = r#"{"result":[{"_ref":"record:txt/x3:ddi.test/default","name":"ddi.test","text":"v=spf1 -all","ttl":300,"use_ttl":true}]}"#;
const MX: &str = r#"{"result":[{"_ref":"record:mx/x4:ddi.test/default","name":"ddi.test","preference":10,"mail_exchanger":"mail.ddi.test","ttl":300,"use_ttl":true}]}"#;
const CAA_UNKNOWN: &str = r#"400 {"Error":"AdmConProtoError: Unknown object type (record:caa)","code":"Client.Ibap.Proto","text":"Unknown object type (record:caa)"}"#;
const SRV: &str =
    r#"{"result":[{"_ref":"record:srv/x5:_sip._tcp.ddi.test/default","name":"_sip._tcp.ddi.test","priority":10,"weight":5,"port":5060,"target":"sip.ddi.test","ttl":300,"use_ttl":true}]}"#;
const NS: &str = r#"{"result":[{"_ref":"record:ns/x6:ddi.test/default","name":"ddi.test","nameserver":"ns1.ddi.test"}]}"#;
const EMPTY: &str = r#"{"result":[]}"#;
const REF: &str = r#""record:a/ZG5zLmJpbmRfYSQz:new.ddi.test/default""#;
const UNAUTHORIZED: &str = "401 <html><head><title>401 Authorization Required</title></head><body>Authorization Required</body></html>";
const CONFLICT: &str = r#"400 {"Error":"AdmConDataError: None (IBDataConflictError: IB.Data.Conflict:The record 'www.ddi.test' already exists.)","code":"Client.Ibap.Data.Conflict","text":"The record 'www.ddi.test' already exists."}"#;
const NO_PERMISSION: &str = r#"403 {"Error":"AdmConProtoError: Write permission denied","code":"Client.Ibap.Auth","text":"Write permission denied"}"#;

type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// A fake WAPI: an answer is `<status> <body>` or a body (200).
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

const PASSWORD: &str = "pa55:w&rd";

fn secret(dir: &std::path::Path, name: &str, value: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, format!("{value}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    format!("file:{}", p.display())
}

fn provider(dir: &std::path::Path, api: &str) -> Infoblox {
    let y = format!("api: {api}\nusername_ref: '{}'\npassword_ref: '{}'\n", secret(dir, "user", "ao-dnsm"), secret(dir, "pw", PASSWORD));
    Infoblox::new(&InfobloxConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 10).unwrap()
}

fn body(seen: &Seen, i: usize) -> Value {
    serde_json::from_str(&seen.lock().unwrap()[i].2).unwrap()
}

// tests: list zones
#[test]
fn the_forward_zones_of_the_view_are_listed_with_basic_auth() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONES]);
    let z = provider(d.path(), &url).list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str())).collect::<Vec<_>>(), [("ddi.test", "primary")]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].0, "GET /wapi/v2.12/zone_auth?view=default&_return_fields=fqdn,zone_format,view&_paging=1&_return_as_object=1&_max_results=1000 HTTP/1.1");
    let want = format!("authorization: basic {}", STANDARD.encode(format!("ao-dnsm:{PASSWORD}")).to_ascii_lowercase());
    assert!(s[0].1.to_ascii_lowercase().contains(&want), "{}", s[0].1);
}

// tests: list records
// tests: import zone
#[test]
fn every_object_reads_into_its_canonical_record_page_by_page() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![ZONE_TTL, A_PAGE1, A_PAGE2, AAAA, CNAME, TXT, MX, CAA_UNKNOWN, SRV, NS, EMPTY, EMPTY]);
    let r = provider(d.path(), &url).list_records("ddi.test").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        [
            "@ 300 AAAA 2001:db8::1",
            "@ 300 TXT v=spf1 -all",
            "@ 300 MX 10 mail.ddi.test",
            "@ 3600 NS ns1.ddi.test",
            "_sip._tcp 300 SRV 10 5 5060 sip.ddi.test",
            "wiki 300 CNAME www.ddi.test",
            "www 60 A 192.0.2.1",
            "www 3600 A 192.0.2.2",
        ],
        "a record without its own ttl has the zone's; a WAPI without record:caa reads none"
    );
    assert_eq!(r.iter().find(|x| x.rtype == RType::Cname).unwrap().id.as_deref(), Some("record:cname/x2:wiki.ddi.test/default"));
    let s = seen.lock().unwrap();
    assert!(s[1].0.starts_with("GET /wapi/v2.12/record:a?zone=ddi.test&view=default&_return_fields=name,ttl,use_ttl,ipv4addr,disable&_paging=1"), "{}", s[1].0);
    assert!(s[2].0.contains("&_page_id=789c:5d8e "), "{}", s[2].0);
    assert!(s[10].0.starts_with("GET /wapi/v2.12/record:ptr?"), "{}", s[10].0);
}

/// A disabled record is not answered by the grid, and an address in a host record is there already: both are said.
#[test]
fn a_disabled_record_and_a_host_record_are_said_and_are_no_records_of_the_list() {
    let d = tempfile::tempdir().unwrap();
    let a = r#"{"result":[{"_ref":"record:a/1:old.ddi.test/default","name":"old.ddi.test","ipv4addr":"192.0.2.9","use_ttl":false,"disable":true},{"_ref":"record:a/2:www.ddi.test/default","name":"www.ddi.test","ipv4addr":"192.0.2.1","use_ttl":false,"disable":false}]}"#;
    let host = r#"{"result":[{"_ref":"record:host/3:srv1.ddi.test/default","name":"srv1.ddi.test","configure_for_dns":true,"ipv4addrs":[{"ipv4addr":"192.0.2.7","host":"srv1.ddi.test"}]},{"_ref":"record:host/4:dhcp.ddi.test/default","name":"dhcp.ddi.test","configure_for_dns":false,"ipv4addrs":[{"ipv4addr":"192.0.2.8"}]}]}"#;
    let (url, _) = api(vec![ZONE_TTL, a, EMPTY, EMPTY, EMPTY, EMPTY, EMPTY, EMPTY, EMPTY, EMPTY, host]);
    let p = provider(d.path(), &url);
    assert_eq!(p.list_records("ddi.test").unwrap().iter().map(Record::line).collect::<Vec<_>>(), ["www 3600 A 192.0.2.1"]);
    let left: Vec<String> = p.left_out().iter().map(|l| format!("{} {} {}", l.name, l.rtype, l.why)).collect();
    assert_eq!(left, ["old A it is disabled in the grid", "srv1 A it is in a host record of the grid"]);
}

// tests: create record
#[test]
fn an_add_posts_the_object_with_its_own_ttl() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![REF, REF, REF, REF]);
    let p = provider(d.path(), &url);
    let id = p.add("ddi.test", &Record::new("ddi.test", "new", RType::A, "192.0.2.3", 120).unwrap()).unwrap();
    assert_eq!(id.as_deref(), Some("record:a/ZG5zLmJpbmRfYSQz:new.ddi.test/default"));
    assert_eq!(seen.lock().unwrap()[0].0, "POST /wapi/v2.12/record:a HTTP/1.1");
    assert_eq!(body(&seen, 0), json!({"name": "new.ddi.test", "view": "default", "ttl": 120, "use_ttl": true, "ipv4addr": "192.0.2.3"}));
    p.add("ddi.test", &Record::new("ddi.test", "@", RType::Mx, "10 mail.ddi.test", 300).unwrap()).unwrap();
    assert_eq!(body(&seen, 1)["preference"], 10);
    assert_eq!(body(&seen, 1)["mail_exchanger"], "mail.ddi.test");
    p.add("ddi.test", &Record::new("ddi.test", "@", RType::Caa, "0 issue \"letsencrypt.org\"", 300).unwrap()).unwrap();
    assert_eq!((body(&seen, 2)["ca_flag"].as_u64(), body(&seen, 2)["ca_tag"].as_str(), body(&seen, 2)["ca_value"].as_str()), (Some(0), Some("issue"), Some("letsencrypt.org")));
    let long = "t=".to_string() + &"x".repeat(300);
    p.add("ddi.test", &Record::new("ddi.test", "k", RType::Txt, &long, 300).unwrap()).unwrap();
    assert_eq!(body(&seen, 3)["text"].as_str(), Some(long.as_str()));
}

// tests: set ttl
// tests: delete record
#[test]
fn a_ttl_is_put_and_a_removal_deleted_by_the_ref() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(vec![REF]);
    let p = provider(d.path(), &url);
    let mut r = Record::new("ddi.test", "www", RType::A, "192.0.2.1", 60).unwrap();
    r.id = Some("record:a/ZG5zLmJpbmRfYSQx:www.ddi.test/default".into());
    p.set_ttl("ddi.test", &r, 600).unwrap();
    assert_eq!(seen.lock().unwrap()[0].0, "PUT /wapi/v2.12/record:a/ZG5zLmJpbmRfYSQx:www.ddi.test/default HTTP/1.1");
    assert_eq!(body(&seen, 0), json!({"ttl": 600, "use_ttl": true}));
    // without its ref: found again by its value
    let (url, seen) = api(vec![A_PAGE2, REF]);
    let p = provider(d.path(), &url);
    p.remove("ddi.test", &Record::new("ddi.test", "www", RType::A, "192.0.2.2", 60).unwrap()).unwrap();
    let s = seen.lock().unwrap();
    assert!(s[0].0.starts_with("GET /wapi/v2.12/record:a?zone=ddi.test"), "{}", s[0].0);
    assert_eq!(s[1].0, "DELETE /wapi/v2.12/record:a/ZG5zLmJpbmRfYSQy:www.ddi.test/default HTTP/1.1");
}

#[test]
fn a_refusal_says_its_meaning_and_never_the_login() {
    let d = tempfile::tempdir().unwrap();
    let (url, _) = api(vec![UNAUTHORIZED, CONFLICT, NO_PERMISSION]);
    let p = provider(d.path(), &url);
    let b64 = STANDARD.encode(format!("ao-dnsm:{PASSWORD}"));
    let clean = |e: &str| assert!(!e.contains(PASSWORD) && !e.contains(&b64), "{e}");
    let e = p.list_zones().unwrap_err();
    clean(&e);
    assert!(e.contains("HTTP 401 Authorization Required") && e.contains("the login is not one the grid knows"), "{e}");
    let e = p.add("ddi.test", &Record::new("ddi.test", "www", RType::A, "192.0.2.1", 60).unwrap()).unwrap_err();
    clean(&e);
    assert!(e.contains("already exists") && e.contains("Client.Ibap.Data.Conflict") && e.contains("holds this record already"), "{e}");
    let e = p.add("ddi.test", &Record::new("ddi.test", "x", RType::A, "192.0.2.1", 60).unwrap()).unwrap_err();
    clean(&e);
    assert!(e.contains("may not do this"), "{e}");
}

#[test]
fn the_entry_is_checked_before_any_call() {
    let ok = |y: &str| InfobloxConfig::from_options(&serde_yaml::from_str(y).unwrap());
    let c = ok("api: https://gm.example.net\nusername_ref: 'env:IB_USER'\npassword_ref: 'env:IB_PW'\n").unwrap();
    assert_eq!((c.wapi_version.as_str(), c.view.as_str()), ("v2.12", "default"));
    assert!(ok("api: http://gm.example.net\nusername_ref: 'env:IB_USER'\npassword_ref: 'env:IB_PW'\n").unwrap_err().contains("http only on the loopback"));
    let e = ok("api: https://gm.example.net\nusername_ref: 'env:IB_USER'\npassword_ref: 'hunter2'\n").unwrap_err();
    assert!(e.contains("named by a reference") && !e.contains("hunter2"), "{e}");
    assert!(ok("api: https://gm.example.net\nwapi_version: '2.12'\nusername_ref: 'env:IB_USER'\npassword_ref: 'env:IB_PW'\n").unwrap_err().contains("wapi_version"));
    assert!(ok("api: https://gm.example.net\nca_file: ca.pem\nusername_ref: 'env:IB_USER'\npassword_ref: 'env:IB_PW'\n").unwrap_err().contains("absolute path"));
    // a CA file that holds no certificate is refused when the provider is made
    let d = tempfile::tempdir().unwrap();
    let ca = d.path().join("ca.pem");
    std::fs::write(&ca, "not a certificate\n").unwrap();
    let y = format!("api: https://gm.example.net\nca_file: {}\nusername_ref: '{}'\npassword_ref: '{}'\n", ca.display(), secret(d.path(), "u", "ao"), secret(d.path(), "p", "pw"));
    let e = Infoblox::new(&InfobloxConfig::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap(), 5).err().unwrap();
    assert!(e.contains("no certificate"), "{e}");
}

#[test]
fn every_managed_type_has_its_object_and_its_body_reads_back() {
    let z = "ddi.test";
    for (t, v) in [
        (RType::A, "192.0.2.1"),
        (RType::Aaaa, "2001:db8::1"),
        (RType::Cname, "www.ddi.test"),
        (RType::Txt, "v=spf1 -all"),
        (RType::Mx, "10 mail.ddi.test"),
        (RType::Caa, "0 issue \"letsencrypt.org\""),
        (RType::Srv, "10 5 5060 sip.ddi.test"),
        (RType::Ns, "ns1.ddi.test"),
        (RType::Ptr, "host.ddi.test"),
    ] {
        let r = Record::new(z, "x", t, v, 300).unwrap();
        let mut b = body_of(z, "default", &r).unwrap();
        b["_ref"] = json!("record:x/1");
        let back = record_of(z, t, &b, 1).unwrap();
        assert_eq!(back.key(), r.key(), "{t}");
        assert_eq!(back.ttl, 300);
    }
}
