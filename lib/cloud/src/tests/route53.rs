//! Route 53 against a fake API with the answer shapes of the API reference
//! (ListHostedZones, ListResourceRecordSets, ChangeResourceRecordSets,
//! GetChange, the error answers).

use super::*;
use crate::route53::*;
use dnsm_core::model::{RType, Record};
use dnsm_core::provider::Provider;
use fndn_prim::sigv4;
use std::time::Duration;

const ZONES_1: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones><HostedZone><Id>/hostedzone/Z1AAAAAAAAAAAA</Id><Name>example.net.</Name><CallerReference>r1</CallerReference><Config><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>9</ResourceRecordSetCount></HostedZone></HostedZones><IsTruncated>true</IsTruncated><NextMarker>Z2BBBBBBBBBBBB</NextMarker><MaxItems>1</MaxItems></ListHostedZonesResponse>"#;
const ZONES_2: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones><HostedZone><Id>/hostedzone/Z2BBBBBBBBBBBB</Id><Name>internal.example.org.</Name><Config><PrivateZone>true</PrivateZone></Config><ResourceRecordSetCount>3</ResourceRecordSetCount></HostedZone></HostedZones><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListHostedZonesResponse>"#;
const ONE_ZONE: &str = r#"<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/Z1AAAAAAAAAAAA</Id><Name>example.net.</Name></HostedZone></HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>"#;

fn rrsets(sets: &str, next: Option<(&str, &str)>) -> String {
    let more = match next {
        Some((n, t)) => format!("<IsTruncated>true</IsTruncated><NextRecordName>{n}</NextRecordName><NextRecordType>{t}</NextRecordType>"),
        None => "<IsTruncated>false</IsTruncated>".into(),
    };
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets>{sets}</ResourceRecordSets>{more}<MaxItems>300</MaxItems></ListResourceRecordSetsResponse>"#)
}

fn set(name: &str, t: &str, ttl: u32, values: &[&str]) -> String {
    let v: String = values.iter().map(|v| format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", crate::xml::escape(v))).collect();
    format!("<ResourceRecordSet><Name>{name}</Name><Type>{t}</Type><TTL>{ttl}</TTL><ResourceRecords>{v}</ResourceRecords></ResourceRecordSet>")
}

const CHANGED: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/C2682N5HXP0BZ4</Id><Status>PENDING</Status><SubmittedAt>2026-12-23T10:00:00.000Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>"#;

fn error(code: &str, msg: &str) -> String {
    format!(r#"<?xml version="1.0"?><ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>{code}</Code><Message>{msg}</Message></Error><RequestId>r-1</RequestId></ErrorResponse>"#)
}

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const TOKEN: &str = "FQoGZXIvYXdzEXAMPLETOKEN";

fn provider(dir: &std::path::Path, url: &str, extra: &str) -> Route53 {
    let y = format!("access_key_id_ref: '{}'\nsecret_access_key_ref: '{}'\napi: {url}\n{extra}", secret(dir, "id", "AKIDEXAMPLE"), secret(dir, "sk", SECRET));
    let mut p = Route53::new(&Route53Config::from_options(&yaml(&y)).unwrap(), 10).unwrap();
    p.http.retry_pause = Duration::from_millis(50);
    p
}

/// The signature the request carries is the one its parts as received make.
fn signed_as_received(s: &Seen, secret_key: &str) {
    let auth = s.header("authorization").unwrap();
    let date = s.header("x-amz-date").unwrap();
    assert!(auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{}/us-east-1/route53/aws4_request,SignedHeaders=", &date[..8])), "{auth}");
    let signed: Vec<&str> = auth.split("SignedHeaders=").nth(1).unwrap().split(',').next().unwrap().split(';').collect();
    let headers: Vec<(String, String)> = signed.iter().map(|h| (h.to_string(), s.header(h).unwrap_or_else(|| panic!("{h} signed, not sent")).to_string())).collect();
    let target = s.line.split(' ').nth(1).unwrap();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let canon = sigv4::canonical_request(s.line.split(' ').next().unwrap(), &sigv4::uri_encode_path(path), &sigv4::canonical_query_raw(query), &headers, &sigv4::sha256_hex(s.body.as_bytes()));
    let sts = sigv4::string_to_sign(date, &sigv4::scope(&date[..8], "us-east-1", "route53"), &canon.request);
    let want = sigv4::signature(&sigv4::signing_key(secret_key, &date[..8], "us-east-1", "route53"), &sts);
    assert!(auth.ends_with(&format!("Signature={want}")), "{auth} vs {want}");
}

// tests: list zones
#[test]
fn the_hosted_zones_are_listed_page_by_page_and_signed() {
    let d = tempfile::tempdir().unwrap();
    let (url, seen) = api(ok(&[ZONES_1, ZONES_2]));
    let tok = secret(d.path(), "tok", TOKEN);
    let z = provider(d.path(), &url, &format!("session_token_ref: '{tok}'\n")).list_zones().unwrap();
    assert_eq!(z.iter().map(|z| (z.name.as_str(), z.kind.as_str(), z.records)).collect::<Vec<_>>(), [("example.net", "primary", Some(9)), ("internal.example.org", "private", Some(3))]);
    let s = seen.lock().unwrap();
    assert_eq!(s[0].line, "GET /2013-04-01/hostedzone?maxitems=100 HTTP/1.1");
    assert_eq!(s[1].line, "GET /2013-04-01/hostedzone?marker=Z2BBBBBBBBBBBB&maxitems=100 HTTP/1.1");
    assert_eq!(s[0].header("x-amz-security-token"), Some(TOKEN));
    for r in s.iter() {
        signed_as_received(r, SECRET);
        assert!(r.header("authorization").unwrap().contains("x-amz-security-token"));
    }
}

// tests: list records
#[test]
fn the_record_sets_are_read_page_by_page_alias_and_policy_sets_left_out() {
    let d = tempfile::tempdir().unwrap();
    let page1 = rrsets(
        &[
            set("example.net.", "A", 300, &["192.0.2.10", "192.0.2.11"]),
            set("example.net.", "MX", 3600, &["10 mx.example.net."]),
            set("example.net.", "NS", 172800, &["ns-1.awsdns-01.org."]),
            set("example.net.", "SOA", 900, &["ns-1.awsdns-01.org. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400"]),
            set("example.net.", "TXT", 300, &["\"v=spf1 -all\"", "\"part one \" \"part two\""]),
        ]
        .concat(),
        Some(("\\052.apps.example.net.", "CNAME")),
    );
    let alias = "<ResourceRecordSet><Name>alias.example.net.</Name><Type>A</Type><AliasTarget><HostedZoneId>Z2</HostedZoneId><DNSName>lb.example.org.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget></ResourceRecordSet>";
    let weighted = "<ResourceRecordSet><Name>w.example.net.</Name><Type>A</Type><SetIdentifier>one</SetIdentifier><Weight>10</Weight><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.99</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>";
    let page2 = rrsets(&[set("\\052.apps.example.net.", "CNAME", 60, &["ingress.example.net."]), alias.into(), weighted.into(), set("_sip._tcp.example.net.", "SRV", 300, &["10 5 5060 sip.example.net."]), set("example.net.", "CAA", 300, &["0 issue \"letsencrypt.org\""])].concat(), None);
    let (url, seen) = api(ok(&[ONE_ZONE, &page1, &page2]));
    let p = provider(d.path(), &url, "");
    let r = p.list_records("example.net").unwrap();
    assert_eq!(
        r.iter().map(Record::line).collect::<Vec<_>>(),
        [
            "*.apps 60 CNAME ingress.example.net",
            "@ 300 A 192.0.2.10",
            "@ 300 A 192.0.2.11",
            "@ 300 TXT part one part two",
            "@ 300 TXT v=spf1 -all",
            "@ 3600 MX 10 mx.example.net",
            "@ 300 CAA 0 issue \"letsencrypt.org\"",
            "@ 172800 NS ns-1.awsdns-01.org",
            "_sip._tcp 300 SRV 10 5 5060 sip.example.net",
        ]
    );
    assert_eq!(p.left_out().into_iter().map(|l| (l.name, l.why)).collect::<Vec<_>>(), [("alias".to_string(), "an alias".to_string()), ("w".to_string(), "a routing policy".to_string())]);
    let s = seen.lock().unwrap();
    assert_eq!(s[1].line, "GET /2013-04-01/hostedzone/Z1AAAAAAAAAAAA/rrset?maxitems=300 HTTP/1.1");
    assert_eq!(s[2].line, "GET /2013-04-01/hostedzone/Z1AAAAAAAAAAAA/rrset?maxitems=300&name=%5C052.apps.example.net.&type=CNAME HTTP/1.1");
    signed_as_received(&s[2], SECRET);
}

// tests: create record
// tests: check record
#[test]
fn a_record_is_added_to_its_set_as_read_and_the_change_waited_for() {
    let d = tempfile::tempdir().unwrap();
    let www = rrsets(&set("www.example.net.", "A", 300, &["192.0.2.1"]), None);
    let insync = r#"<GetChangeResponse><ChangeInfo><Id>/change/C2682N5HXP0BZ4</Id><Status>INSYNC</Status></ChangeInfo></GetChangeResponse>"#;
    let (url, seen) = api(ok(&[ONE_ZONE, &www, CHANGED, insync]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    assert!(p.zone_updated(z).is_none(), "no change of this process yet: it cannot say");
    p.add(z, &Record::new(z, "www", RType::A, "192.0.2.2", 300).unwrap()).unwrap();
    assert!(p.zone_updated(z).unwrap().unwrap());
    let s = seen.lock().unwrap();
    assert_eq!(s[1].line, "GET /2013-04-01/hostedzone/Z1AAAAAAAAAAAA/rrset?maxitems=10&name=www.example.net.&type=A HTTP/1.1");
    assert_eq!(s[2].line, "POST /2013-04-01/hostedzone/Z1AAAAAAAAAAAA/rrset/ HTTP/1.1");
    assert!(s[2].body.contains("<Action>DELETE</Action><ResourceRecordSet><Name>www.example.net.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change><Change><Action>CREATE</Action><ResourceRecordSet><Name>www.example.net.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord><ResourceRecord><Value>192.0.2.2</Value></ResourceRecord></ResourceRecords>"), "{}", s[2].body);
    assert_eq!(s[2].header("content-type"), Some("application/xml"));
    signed_as_received(&s[2], SECRET);
    assert_eq!(s[3].line, "GET /2013-04-01/change/C2682N5HXP0BZ4 HTTP/1.1");
}

// tests: create record
#[test]
fn a_new_set_holds_its_values_in_the_presentation_form() {
    let d = tempfile::tempdir().unwrap();
    let none = rrsets(&set("zz.example.net.", "A", 300, &["192.0.2.1"]), None);
    let (url, seen) = api(ok(&[ONE_ZONE, &none, CHANGED, &rrsets("", None), CHANGED]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    p.add(z, &Record::new(z, "_dmarc", RType::Txt, "v=DMARC1; p=reject & more", 3600).unwrap()).unwrap();
    p.add(z, &Record::new(z, "@", RType::Mx, "20 mx2.example.net", 3600).unwrap()).unwrap();
    let s = seen.lock().unwrap();
    assert!(s[2].body.contains("<Name>_dmarc.example.net.</Name><Type>TXT</Type><TTL>3600</TTL><ResourceRecords><ResourceRecord><Value>&quot;v=DMARC1; p=reject &amp; more&quot;</Value>"), "{}", s[2].body);
    assert!(s[4].body.contains("<Name>example.net.</Name><Type>MX</Type><TTL>3600</TTL><ResourceRecords><ResourceRecord><Value>20 mx2.example.net.</Value>"), "{}", s[4].body);
}

// tests: delete record
// tests: set ttl
#[test]
fn a_removal_keeps_the_rest_or_deletes_the_last_and_a_ttl_is_the_sets() {
    let d = tempfile::tempdir().unwrap();
    let two = rrsets(&set("www.example.net.", "A", 300, &["192.0.2.1", "192.0.2.2"]), None);
    let one = rrsets(&set("www.example.net.", "A", 300, &["192.0.2.1"]), None);
    let (url, seen) = api(ok(&[ONE_ZONE, &two, CHANGED, &one, CHANGED, &one, &one, CHANGED, &rrsets("", None)]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    let r = |v: &str| Record::new(z, "www", RType::A, v, 300).unwrap();
    p.remove(z, &r("192.0.2.2")).unwrap();
    p.remove(z, &r("192.0.2.1")).unwrap();
    // not there: nothing sent
    p.remove(z, &r("192.0.2.9")).unwrap();
    p.set_ttl(z, &r("192.0.2.1"), 60).unwrap();
    let e = p.set_ttl(z, &r("192.0.2.1"), 60).unwrap_err();
    assert!(e.contains("no record www 300 A 192.0.2.1 in example.net"), "{e}");
    let s = seen.lock().unwrap();
    let created = |i: usize| s[i].body.split("<Action>CREATE</Action>").nth(1).unwrap_or_default().to_string();
    assert!(created(2).contains("192.0.2.1") && !created(2).contains("192.0.2.2"), "{}", s[2].body);
    assert!(s[4].body.contains("<Action>DELETE</Action><ResourceRecordSet><Name>www.example.net.</Name><Type>A</Type><TTL>300</TTL>"), "{}", s[4].body);
    assert!(s[5].line.starts_with("GET "));
    assert!(!s[4].body.contains("CREATE"), "{}", s[4].body);
    assert!(s[7].body.contains("<Action>DELETE</Action>") && created(7).contains("<TTL>60</TTL>"), "{}", s[7].body);
    assert_eq!(s.len(), 9);
}

// tests: apply zone
#[test]
fn each_refusal_says_what_it_means_and_never_the_secret() {
    let d = tempfile::tempdir().unwrap();
    for (status, body, words, means) in [
        (403, error("InvalidClientTokenId", "The security token included in the request is invalid."), "InvalidClientTokenId: The security token", "the login was refused"),
        (403, error("SignatureDoesNotMatch", &format!("The request signature we calculated does not match ... {SECRET}")), "SignatureDoesNotMatch", "this host's clock"),
        (403, error("AccessDenied", "User: arn:aws:iam::1:user/dnsm is not authorized to perform: route53:ListResourceRecordSets"), "AccessDenied", "no rights to this hosted zone"),
        (404, error("NoSuchHostedZone", "No hosted zone found with ID: Z1AAAAAAAAAAAA"), "NoSuchHostedZone", "check hosted_zone_id"),
        (400, r#"<InvalidChangeBatch xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Messages><Message>RRSet of type CNAME with DNS name www.example.net. is not permitted as it conflicts with other records</Message></Messages></InvalidChangeBatch>"#.to_string(), "InvalidChangeBatch: RRSet of type CNAME", "nothing of it was made"),
        (502, "<html>bad gateway</html>".to_string(), "HTTP 502", "the service failed"),
    ] {
        let (url, _) = api(vec![(200, ONE_ZONE.into()), (status, body)]);
        let e = provider(d.path(), &url, "").list_records("example.net").unwrap_err();
        assert!(e.starts_with("route53 ListResourceRecordSets: HTTP ") && e.contains(words) && e.contains(means), "{e}");
        assert!(!e.contains(SECRET) && !e.contains("wJalr"), "{e}");
    }
    let e = provider(d.path(), "http://127.0.0.1:9", "").list_zones().unwrap_err();
    assert!(e.starts_with("route53 ListHostedZones: ") && !e.contains(SECRET), "{e}");
}

// tests: apply zone
#[test]
fn throttling_is_waited_out_then_said() {
    let d = tempfile::tempdir().unwrap();
    let thr = (400, error("Throttling", "Rate exceeded"));
    let (url, seen) = api(vec![thr.clone(), (429, String::new()), (200, ONE_ZONE.into())]);
    assert_eq!(provider(d.path(), &url, "").list_zones().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap().len(), 3);
    let (url, _) = api(vec![thr; 4]);
    let e = provider(d.path(), &url, "").list_zones().unwrap_err();
    assert!(e.contains("Route 53's rate limit was reached") && e.ends_with("(asked 4 times)"), "{e}");
}

// tests: list providers
#[test]
fn a_pinned_hosted_zone_is_checked_and_the_entry_holds_references_only() {
    let d = tempfile::tempdir().unwrap();
    let got = r#"<GetHostedZoneResponse><HostedZone><Id>/hostedzone/Z1AAAAAAAAAAAA</Id><Name>example.net.</Name><ResourceRecordSetCount>4</ResourceRecordSetCount></HostedZone></GetHostedZoneResponse>"#;
    let (url, seen) = api(ok(&[got, got]));
    let p = provider(d.path(), &url, "hosted_zone_id: /hostedzone/Z1AAAAAAAAAAAA\n");
    assert_eq!(p.list_zones().unwrap()[0].name, "example.net");
    let e = p.list_records("example.org").unwrap_err();
    assert!(e.contains("the hosted zone Z1AAAAAAAAAAAA (hosted_zone_id) is example.net, not example.org"), "{e}");
    assert_eq!(seen.lock().unwrap()[0].line, "GET /2013-04-01/hostedzone/Z1AAAAAAAAAAAA HTTP/1.1");
    let ok = "access_key_id_ref: 'env:AWS_ID'\nsecret_access_key_ref: 'safe://bao/kv/ao/dnsm/route53#secret'\n";
    let c = Route53Config::from_options(&yaml(ok)).unwrap();
    assert_eq!((c.api.as_str(), c.region.as_str(), c.retries), ("https://route53.amazonaws.com", "us-east-1", 3));
    for (what, y) in [
        ("a secret written in", ok.replace("'safe://bao/kv/ao/dnsm/route53#secret'", "hunter2")),
        ("plain http off the loopback", format!("{ok}api: http://route53.amazonaws.com\n")),
        ("a login in the URL", format!("{ok}api: https://AKID:hunter2@route53.amazonaws.com\n")),
        ("a zone id of another form", format!("{ok}hosted_zone_id: hunter2\n")),
        ("an unknown key", format!("{ok}secret_access_key: hunter2\n")),
    ] {
        let r = Route53Config::from_options(&yaml(&y));
        assert!(r.is_err(), "{what} must be refused");
        assert!(!r.unwrap_err().contains("hunter2"), "{what}: the refusal repeats the value");
    }
    let y = format!("access_key_id_ref: '{}'\nsecret_access_key_ref: '{}'\n", secret(d.path(), "bad", "AKID hunter2"), secret(d.path(), "s", "x"));
    let e = Route53::new(&Route53Config::from_options(&yaml(&y)).unwrap(), 5).err().unwrap();
    assert!(e.contains("an access key id is letters and digits") && !e.contains("hunter2"), "{e}");
}

// tests: create record
// tests: apply zone
#[test]
fn an_alias_is_never_overwritten_and_a_text_is_replaced_as_it_was_written() {
    let d = tempfile::tempdir().unwrap();
    let alias = rrsets("<ResourceRecordSet><Name>lb.example.net.</Name><Type>A</Type><AliasTarget><HostedZoneId>Z2</HostedZoneId><DNSName>lb.example.org.</DNSName></AliasTarget></ResourceRecordSet>", None);
    let txt = rrsets(&set("example.net.", "TXT", 300, &["\"part one \" \"part two\""]), None);
    let (url, seen) = api(ok(&[ONE_ZONE, &alias, &txt, CHANGED]));
    let p = provider(d.path(), &url, "");
    let z = "example.net";
    let e = p.add(z, &Record::new(z, "lb", RType::A, "192.0.2.5", 300).unwrap()).unwrap_err();
    assert!(e.contains("an alias"), "{e}");
    p.add(z, &Record::new(z, "@", RType::Txt, "v=spf1 -all", 300).unwrap()).unwrap();
    let s = seen.lock().unwrap();
    assert_eq!(s.iter().filter(|s| s.line.starts_with("POST")).count(), 1);
    let (old, new) = s[3].body.split_once("<Action>CREATE</Action>").unwrap();
    assert!(old.contains("<Value>&quot;part one &quot; &quot;part two&quot;</Value>"), "{old}");
    assert!(new.contains("<Value>&quot;part one part two&quot;</Value>") && new.contains("v=spf1 -all"), "{new}");
}

// tests: list steering
// tests: set weight
#[test]
fn a_weight_changes_and_nothing_else_of_its_set() {
    let d = tempfile::tempdir().unwrap();
    let w = |id: &str, n: u32, rest: &str| format!("<ResourceRecordSet><Name>www.example.net.</Name><Type>A</Type><SetIdentifier>{id}</SetIdentifier><Weight>{n}</Weight>{rest}</ResourceRecordSet>");
    let plain = "<TTL>60</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords><HealthCheckId>hc-1</HealthCheckId>";
    let alias = "<AliasTarget><HostedZoneId>Z2</HostedZoneId><DNSName>lb.example.org.</DNSName><EvaluateTargetHealth>true</EvaluateTargetHealth></AliasTarget>";
    let page = rrsets(&[set("example.net.", "A", 300, &["192.0.2.10"]), w("fra", 30, plain), w("ber", 10, alias)].concat(), None);
    let done = "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>";
    let (url, seen) = api(ok(&[ONE_ZONE, &page, &page, done, &page]));
    let p = provider(d.path(), &url, "");
    let s = p.steering("example.net").unwrap();
    assert_eq!(s.iter().map(|s| (s.name.as_str(), s.id.as_str(), s.policy.as_str(), s.weight, s.health_check.as_str(), s.answers.join(","))).collect::<Vec<_>>(), [("www", "fra", "weighted", Some(30), "hc-1", "192.0.2.1".to_string()), ("www", "ber", "weighted", Some(10), "", "alias lb.example.org".into())]);
    p.set_weight("example.net", &s[1], 0).unwrap();
    let body = seen.lock().unwrap()[3].body.clone();
    assert!(body.contains(&format!("<Action>DELETE</Action>{}</Change><Change><Action>CREATE</Action>{}</Change>", w("ber", 10, alias), w("ber", 0, alias))), "{body}");
    // the set is another one now: nothing is sent
    let mut other = s[0].clone();
    other.weight = Some(31);
    assert!(p.set_weight("example.net", &other, 5).unwrap_err().contains("another one now"));
    assert_eq!(seen.lock().unwrap().len(), 5);
}
