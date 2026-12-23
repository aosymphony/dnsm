//! The presentation form, names, the XML reader.

use crate::sets::*;
use crate::xml;
use dnsm_core::model::RType;

const Z: &str = "example.net";

// tests: list records
#[test]
fn values_go_to_the_presentation_form_and_back() {
    for (t, canon, shown) in [
        (RType::A, "192.0.2.1", "192.0.2.1"),
        (RType::Cname, "ao01.example.net", "ao01.example.net."),
        (RType::Mx, "10 mx.example.net", "10 mx.example.net."),
        (RType::Mx, "0 .", "0 ."),
        (RType::Srv, "10 5 5060 sip.example.net", "10 5 5060 sip.example.net."),
        (RType::Caa, "0 issue \"letsencrypt.org\"", "0 issue \"letsencrypt.org\""),
        (RType::Txt, "v=spf1 -all", "\"v=spf1 -all\""),
        (RType::Txt, "say \"hi\" \\o/", "\"say \\\"hi\\\" \\\\o/\""),
    ] {
        assert_eq!(to_presentation(t, canon), shown, "{t} {canon}");
        assert_eq!(from_presentation(Z, t, shown).unwrap(), canon, "{t} {shown}");
    }
    let long = "k=".to_string() + &"a".repeat(300);
    let q = txt_quote(&long);
    assert!(q.starts_with('"') && q.contains("\" \"") && q.split("\" \"").next().unwrap().len() == 256, "{q}");
    assert_eq!(txt_unquote(&q), long);
    assert_eq!(txt_unquote("\"a\\065b\""), "aAb");
    assert_eq!(txt_unquote("plain"), "plain");
}

#[test]
fn names_come_back_relative() {
    for (given, want) in [("example.net.", "@"), ("WWW.example.net.", "www"), ("\\052.apps.example.net.", "*.apps"), ("www.example.net", "www")] {
        assert_eq!(name_of(Z, given).unwrap(), want, "{given}");
    }
    assert!(name_of(Z, "www.example.org.").is_err());
    assert_eq!(fqdn_dot(Z, "@"), "example.net.");
    assert_eq!(fqdn_dot(Z, "www"), "www.example.net.");
}

#[test]
fn the_xml_reader_reads_an_answer() {
    let d = xml::parse("<?xml version=\"1.0\"?>\n<!-- c --><a:R xmlns:a=\"x\"><a:B k='1'>x &amp; &lt;y&gt; &#65;&#x42;</a:B><C/><D><E>1</E><E><![CDATA[<2>]]></E></D></a:R>").unwrap();
    assert_eq!(d.name, "R");
    assert_eq!(d.text_of("B"), "x & <y> AB");
    assert!(d.child("C").is_some());
    assert_eq!(d.child("D").unwrap().all("E").map(|e| e.text.as_str()).collect::<Vec<_>>(), ["1", "<2>"]);
    assert_eq!(d.find("E").unwrap().text, "1");
    assert!(xml::parse("<a><b></a>").is_err());
    assert!(xml::parse("<a>").is_err());
    assert_eq!(xml::escape("a<b&\"c\""), "a&lt;b&amp;&quot;c&quot;");
}

#[test]
fn an_endpoint_is_https_or_the_loopback() {
    use crate::http::*;
    for ok in ["https://route53.amazonaws.com", "http://127.0.0.1:8080", "http://[::1]:9", "http://localhost:1"] {
        assert!(check_url("x", ok).is_ok(), "{ok}");
    }
    for bad in ["http://route53.amazonaws.com", "https://u:hunter2@x.example", "https://x.example/?k=hunter2", "ftp://x", "http://127.0.0.2:1", "https://"] {
        let e = check_url("x", bad).unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
    }
    assert!(same_origin("http://127.0.0.1:5/a", "http://127.0.0.1:5/b?x"));
    assert!(!same_origin("https://management.azure.com", "https://management.azure.com.evil.example/x"));
    assert!(!same_origin("https://management.azure.com", "https://other.example/x"));
    assert_eq!(authority("http://127.0.0.1:5/a"), "127.0.0.1:5");
    assert_eq!(String::from_utf8(form(&[("a b", "c&d=é")])).unwrap(), "a+b=c%26d%3D%C3%A9");
}
