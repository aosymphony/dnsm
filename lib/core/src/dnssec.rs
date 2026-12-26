//! DNSSEC, READ AND CHECKED: a zone's keys (DNSKEY) as its authoritative
//! servers answer them, whether they sign (an RRSIG over the SOA), the DS
//! records its parent holds — and whether the chain holds: a DS of the
//! parent that is the digest of one of the zone's key-signing keys.
//!
//! The states:
//! - `unsigned` — no server answers a DNSKEY, the parent holds no DS;
//! - `unanchored` — the zone is signed, the parent holds no DS (the DS to
//!   publish there is said);
//! - `secure` — every server signs with the same keys and a DS of the
//!   parent is the digest of a key-signing key;
//! - `broken` — the parent holds DS records none of the keys matches, or
//!   DS records for a zone that answers no key (validators refuse it);
//! - `inconsistent` — the servers answer different keys, or one of them
//!   does not sign.
//!
//! The key tag is RFC 4034 appendix B's, the DS digest RFC 4034 §5.1.4
//! (SHA-1, type 1), RFC 4509 (SHA-256, type 2) and RFC 6605 (SHA-384,
//! type 4) over the owner's wire name and the key's RDATA.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use serde::Serialize;

use crate::wire;

pub const TYPE_DS: u16 = 43;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_DNSKEY: u16 = 48;
const TYPE_SOA: u16 = 6;
const TYPE_OPT: u16 = 41;

/// A question with EDNS0 and the DO bit (RFC 3225): the signatures come
/// with the answer.
pub fn question_do(name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut m = wire::question(name, qtype, false)?;
    // ARCOUNT 1: the OPT record — root name, type 41, 1232 bytes, DO set
    m[10..12].copy_from_slice(&1u16.to_be_bytes());
    m.push(0);
    m.extend(TYPE_OPT.to_be_bytes());
    m.extend(1232u16.to_be_bytes());
    m.extend(0x0000_8000u32.to_be_bytes());
    m.extend(0u16.to_be_bytes());
    Ok(m)
}

/// One key of the zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Key {
    pub tag: u16,
    pub flags: u16,
    pub algorithm: u8,
    /// `ksk` (the SEP bit: what the parent's DS names), `zsk`.
    pub role: &'static str,
    /// Its DS as the parent would hold it, SHA-256: `<tag> <alg> 2 <hex>`.
    pub ds: String,
    /// The public key, base64.
    pub key: String,
}

/// THE KEY TAG of a DNSKEY's RDATA (RFC 4034 appendix B).
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 { *b as u32 } else { (*b as u32) << 8 };
    }
    ac += (ac >> 16) & 0xffff;
    (ac & 0xffff) as u16
}

/// THE DS DIGEST of the key `rdata` of `zone` by digest type (1 SHA-1, 2
/// SHA-256, 4 SHA-384), lower-case hex; `None` for a type not computed.
pub fn ds_digest(zone: &str, rdata: &[u8], digest_type: u8) -> Option<String> {
    let alg = match digest_type {
        1 => &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        2 => &aws_lc_rs::digest::SHA256,
        4 => &aws_lc_rs::digest::SHA384,
        _ => return None,
    };
    let mut data = wire::name_wire(&zone.to_ascii_lowercase()).ok()?;
    data.extend(rdata);
    Some(wire::hex(aws_lc_rs::digest::digest(alg, &data).as_ref()))
}

/// A key of its RDATA.
pub fn key_of(zone: &str, rdata: &[u8]) -> Option<Key> {
    if rdata.len() < 5 {
        return None;
    }
    let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
    let algorithm = rdata[3];
    let tag = key_tag(rdata);
    Some(Key {
        tag,
        flags,
        algorithm,
        role: if flags & 1 == 1 { "ksk" } else { "zsk" },
        ds: format!("{tag} {algorithm} 2 {}", ds_digest(zone, rdata, 2)?),
        key: base64::engine::general_purpose::STANDARD.encode(&rdata[4..]),
    })
}

/// One DS of the parent, as its text (`<tag> <alg> <type> <hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ds {
    pub ds: String,
    /// The key it names, when one of the zone's keys matches it.
    pub matches: Option<u16>,
}

/// What one server of the zone answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerKeys {
    pub server: String,
    pub status: String,
    /// The key tags it answers, sorted.
    pub keys: Vec<u16>,
    /// Whether its SOA comes with an RRSIG.
    pub signs: bool,
}

/// THE REPORT of `check dnssec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub zone: String,
    pub state: &'static str,
    pub keys: Vec<Key>,
    pub servers: Vec<ServerKeys>,
    /// The parent's DS records and which key each names.
    pub parent_ds: Vec<Ds>,
    /// Who the parent's DS were asked of, or why they could not be.
    pub parent: String,
    /// The DS records to publish at the parent (one per key-signing key).
    pub ds_to_publish: Vec<String>,
    /// What the state means, in one line.
    pub says: String,
}

/// The keys a server answers (flags, rdata) and whether it signs the SOA.
type Answered = (Vec<(u16, Vec<u8>)>, bool);

fn ask_keys(server: SocketAddr, zone: &str, timeout: Duration) -> Result<Answered, String> {
    let a = wire::ask(server, &question_do(zone, TYPE_DNSKEY)?, timeout)?;
    if a.rcode != 0 {
        return Err(wire::rcode_word(a.rcode).to_string());
    }
    let keys: Vec<(u16, Vec<u8>)> = a.answers.iter().filter(|r| r.rtype == TYPE_DNSKEY).map(|r| (key_tag(&r.rdata), r.rdata.clone())).collect();
    let soa = wire::ask(server, &question_do(zone, TYPE_SOA)?, timeout)?;
    let signs = soa.answers.iter().any(|r| r.rtype == TYPE_RRSIG && r.rdata.len() >= 2 && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == TYPE_SOA);
    Ok((keys, signs))
}

/// The DS texts `servers` answer for `zone`.
pub fn ask_ds(servers: &[(String, SocketAddr)], zone: &str, timeout: Duration) -> Result<Vec<String>, String> {
    let mut last = "no parent server to ask".to_string();
    for (n, a) in servers {
        match question_do(zone, TYPE_DS).and_then(|q| wire::ask(*a, &q, timeout)) {
            Ok(m) if m.rcode == 0 || m.rcode == 3 => {
                let mut ds: Vec<String> = m.answers.iter().filter(|r| r.rtype == TYPE_DS).filter_map(|r| r.text.clone()).collect();
                ds.sort();
                ds.dedup();
                return Ok(ds);
            }
            Ok(m) => last = format!("{n} answers {}", wire::rcode_word(m.rcode)),
            Err(e) => last = format!("{n}: {e}"),
        }
    }
    Err(last)
}

/// Does the DS text `ds` name the key `rdata` of `zone`?
pub fn ds_names(zone: &str, ds: &str, rdata: &[u8]) -> bool {
    let p: Vec<&str> = ds.split_whitespace().collect();
    let [tag, alg, dt, hex] = p.as_slice() else { return false };
    tag.parse::<u16>().ok() == Some(key_tag(rdata))
        && alg.parse::<u8>().ok() == rdata.get(3).copied()
        && dt.parse::<u8>().ok().and_then(|t| ds_digest(zone, rdata, t)).is_some_and(|d| d.eq_ignore_ascii_case(hex))
}

/// THE CHECK: the keys every server answers, whether each signs, the
/// parent's DS (`parent` the parent's servers, or why there are none).
pub fn check(zone: &str, servers: &[(String, SocketAddr)], parent: Result<Vec<(String, SocketAddr)>, String>, timeout: Duration) -> Report {
    let mut keys: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut per_server = Vec::new();
    for (n, a) in servers {
        match ask_keys(*a, zone, timeout) {
            Ok((ks, signs)) => {
                let mut tags: Vec<u16> = ks.iter().map(|(t, _)| *t).collect();
                tags.sort();
                tags.dedup();
                for k in ks {
                    if !keys.iter().any(|(_, r)| *r == k.1) {
                        keys.push(k);
                    }
                }
                per_server.push(ServerKeys { server: n.clone(), status: "NOERROR".into(), keys: tags, signs });
            }
            Err(e) => per_server.push(ServerKeys { server: n.clone(), status: format!("not reached: {e}"), keys: Vec::new(), signs: false }),
        }
    }
    keys.sort();
    let key_list: Vec<Key> = keys.iter().filter_map(|(_, r)| key_of(zone, r)).collect();
    let (parent_ds, parent_said) = match parent.and_then(|p| ask_ds(&p, zone, timeout).map(|d| (d, p.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>().join(", ")))) {
        Ok((d, who)) => (d, format!("asked of {who}")),
        Err(e) => (Vec::new(), format!("not asked: {e}")),
    };
    let parent_ds: Vec<Ds> = parent_ds.into_iter().map(|d| Ds { matches: keys.iter().find(|(_, r)| ds_names(zone, &d, r)).map(|(t, _)| *t), ds: d }).collect();
    let ds_to_publish: Vec<String> = key_list.iter().filter(|k| k.role == "ksk").map(|k| k.ds.clone()).collect();
    let reached: Vec<&ServerKeys> = per_server.iter().filter(|s| s.status == "NOERROR").collect();
    let same_keys = reached.windows(2).all(|w| w[0].keys == w[1].keys);
    let signed = !keys.is_empty();
    let all_sign = !reached.is_empty() && reached.iter().all(|s| s.signs);
    let anchored = parent_ds.iter().any(|d| d.matches.is_some_and(|t| key_list.iter().any(|k| k.tag == t && k.role == "ksk")));
    let (state, says) = if !signed && parent_ds.is_empty() {
        ("unsigned", "no server answers a DNSKEY and the parent holds no DS — the zone is not signed".to_string())
    } else if !signed {
        ("broken", format!("the parent holds {} DS record(s) but no server answers a key — validators refuse every answer of the zone", parent_ds.len()))
    } else if !same_keys || !all_sign {
        ("inconsistent", "the servers answer different keys, or one of them does not sign — a rollover or a secondary behind".to_string())
    } else if parent_ds.is_empty() {
        ("unanchored", format!("signed, but the parent holds no DS — publish at the parent: {}", ds_to_publish.join(" | ")))
    } else if anchored {
        ("secure", format!("signed by every server, the parent's DS names the key-signing key {}", parent_ds.iter().filter_map(|d| d.matches).map(|t| t.to_string()).collect::<Vec<_>>().join(", ")))
    } else {
        ("broken", format!("the parent's DS ({}) name none of the zone's key-signing keys — validators refuse every answer; publish: {}", parent_ds.iter().map(|d| d.ds.clone()).collect::<Vec<_>>().join(" | "), ds_to_publish.join(" | ")))
    };
    Report { zone: zone.to_string(), state, keys: key_list, servers: per_server, parent_ds, parent: parent_said, ds_to_publish, says }
}

/// The parent zone of `zone` (`example.net` of `lab.example.net`); `None`
/// below a top-level domain.
pub fn parent_of(zone: &str) -> Option<&str> {
    zone.split_once('.').map(|(_, p)| p).filter(|p| p.contains('.') || !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4034 §5.4 and RFC 4509 §2.3: dskey.example.com's key 60485.
    const KEY: &str = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==";

    fn rdata() -> Vec<u8> {
        let mut r = vec![1, 0, 3, 5];
        r.extend(base64::engine::general_purpose::STANDARD.decode(KEY).unwrap());
        r
    }

    // tests: check dnssec
    #[test]
    fn the_key_tag_and_the_ds_digests_are_the_rfcs() {
        let r = rdata();
        assert_eq!(key_tag(&r), 60485);
        assert_eq!(ds_digest("dskey.example.com", &r, 1).unwrap(), "2bb183af5f22588179a53b0a98631fad1a292118");
        assert_eq!(ds_digest("dskey.example.com", &r, 2).unwrap(), "d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a");
        assert!(ds_names("dskey.example.com", "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118", &r));
        assert!(!ds_names("dskey.example.com", "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292119", &r));
        assert!(ds_digest("dskey.example.com", &r, 3).is_none());
        let k = key_of("dskey.example.com", &r).unwrap();
        assert_eq!((k.role, k.algorithm, k.ds.starts_with("60485 5 2 d4b7d520")), ("zsk", 5, true));
        assert_eq!(parent_of("lab.example.net"), Some("example.net"));
    }

    // tests: check dnssec
    #[test]
    fn a_question_asks_for_the_signatures() {
        let q = question_do("example.net", TYPE_DNSKEY).unwrap();
        assert_eq!(&q[10..12], &[0, 1]);
        assert_eq!(&q[q.len() - 11..], &[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    }

    // tests: check dnssec
    #[test]
    fn a_zone_no_server_reaches_with_no_parent_is_unsigned() {
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let r = check("example.net", &[("dead".into(), dead)], Err("no parent".into()), Duration::from_millis(200));
        assert_eq!(r.state, "unsigned");
        assert!(r.servers[0].status.starts_with("not reached"));
        assert_eq!(r.parent, "not asked: no parent");
    }
}
