//! THE MODEL: a zone holds records; a record is a NAME below the zone, a
//! TYPE, a VALUE and a time to live. One name and one type are a record set
//! (the values of `www A`); the plan compares sets, not single lines.
//!
//! Every record is held in ONE CANONICAL FORM, whichever provider or file it
//! came from, so that equal records compare equal:
//!
//! - the name is relative to its zone, lower case, `@` for the zone itself
//!   (`www`, `_acme-challenge.ao`, `@`);
//! - a value that names a host (CNAME, NS, PTR, the target of MX and SRV) is
//!   that host's full name, lower case, without the final dot — a value is
//!   always absolute; `@` stands for the zone;
//! - A and AAAA are the address as the standard library writes it
//!   (`2001:db8::1`);
//! - MX is `<preference> <host>`, SRV `<priority> <weight> <port> <target>`,
//!   CAA `<flags> <tag> "<value>"`;
//! - TXT is the text itself, without quotes (one string of any length; the
//!   wire splits it into strings of 255 bytes).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The record types dnsm manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum RType {
    A,
    Aaaa,
    Cname,
    Txt,
    Mx,
    Caa,
    Srv,
    Ns,
    Ptr,
}

/// Every type, in the order lists show them.
pub const TYPES: [RType; 9] = [RType::A, RType::Aaaa, RType::Cname, RType::Txt, RType::Mx, RType::Caa, RType::Srv, RType::Ns, RType::Ptr];

impl RType {
    /// `A`, `AAAA`, … as the DNS writes them.
    pub fn word(self) -> &'static str {
        match self {
            RType::A => "A",
            RType::Aaaa => "AAAA",
            RType::Cname => "CNAME",
            RType::Txt => "TXT",
            RType::Mx => "MX",
            RType::Caa => "CAA",
            RType::Srv => "SRV",
            RType::Ns => "NS",
            RType::Ptr => "PTR",
        }
    }

    /// The type's number on the wire (RFC 1035, 3596, 2782, 8659).
    pub fn code(self) -> u16 {
        match self {
            RType::A => 1,
            RType::Ns => 2,
            RType::Cname => 5,
            RType::Ptr => 12,
            RType::Mx => 15,
            RType::Txt => 16,
            RType::Aaaa => 28,
            RType::Srv => 33,
            RType::Caa => 257,
        }
    }

    /// The type of a wire number; `None` for one dnsm does not manage (SOA,
    /// DNSKEY, …).
    pub fn of_code(code: u16) -> Option<RType> {
        TYPES.iter().copied().find(|t| t.code() == code)
    }

    /// A type's word, any case.
    pub fn parse(s: &str) -> Result<RType, String> {
        let w = s.trim().to_ascii_uppercase();
        TYPES.iter().copied().find(|t| t.word() == w).ok_or_else(|| format!("`{s}`: a record type is one of {}", TYPES.iter().map(|t| t.word()).collect::<Vec<_>>().join(", ")))
    }
}

impl fmt::Display for RType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

impl TryFrom<String> for RType {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        RType::parse(&s)
    }
}

impl From<RType> for String {
    fn from(t: RType) -> String {
        t.word().to_string()
    }
}

/// One record, canonical.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Record {
    /// Below the zone (`www`), `@` for the zone itself.
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: RType,
    /// The canonical value.
    pub value: String,
    /// Seconds.
    pub ttl: u32,
    /// The provider's id of the record, where it has one (ClouDNS); never
    /// compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Record {
    /// A record of canonical parts (checked).
    pub fn new(zone: &str, name: &str, rtype: RType, value: &str, ttl: u32) -> Result<Record, String> {
        let name = rel_name(zone, name)?;
        let value = canon_value(zone, rtype, value)?;
        check_ttl(ttl)?;
        Ok(Record { name, rtype, value, ttl, id: None })
    }

    /// The record's full name (`www.example.net`; the zone for `@`).
    pub fn fqdn(&self, zone: &str) -> String {
        fqdn(zone, &self.name)
    }

    /// What identifies the record apart from its time to live: name, type, value.
    pub fn key(&self) -> (String, RType, String) {
        (self.name.clone(), self.rtype, self.value.clone())
    }

    /// One line: `www  300  A  192.0.2.1`.
    pub fn line(&self) -> String {
        format!("{} {} {} {}", self.name, self.ttl, self.rtype, self.value)
    }
}

/// A time to live: 1 second to 68 years (RFC 2181 §8).
pub fn check_ttl(ttl: u32) -> Result<(), String> {
    if (1..=2_147_483_647).contains(&ttl) {
        Ok(())
    } else {
        Err(format!("ttl {ttl}: 1 to 2147483647 seconds"))
    }
}

/// A zone's name: lower case, at least two labels, no final dot.
pub fn check_zone(zone: &str) -> Result<(), String> {
    let ok = zone.contains('.')
        && !zone.ends_with('.')
        && zone.len() <= 253
        && zone.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'));
    if ok {
        Ok(())
    } else {
        Err(format!("zone `{zone}`: a zone's name in lower case, without the final dot (aomation.net)"))
    }
}

/// A host name (labels of letters, digits, `-`, `_`; `*` as the first
/// label), lower case, no final dot.
fn check_host(what: &str, h: &str) -> Result<(), String> {
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').enumerate().all(|(i, l)| !l.is_empty() && l.len() <= 63 && (l == "*" && i == 0 || l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')));
    if ok {
        Ok(())
    } else {
        Err(format!("{what} `{h}`: not a DNS name (labels of letters, digits, - and _, `*` only as the first)"))
    }
}

/// `name` relative to `zone`: `@` and the zone itself are `@`; a name with
/// a final dot or ending in the zone is cut back; anything else is taken as
/// relative already.
pub fn rel_name(zone: &str, name: &str) -> Result<String, String> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() || n == "@" || n.trim_end_matches('.') == zone {
        return Ok("@".into());
    }
    let rel = if let Some(abs) = n.strip_suffix('.') {
        abs.strip_suffix(&format!(".{zone}")).map(str::to_string).ok_or_else(|| format!("name `{name}` does not lie in the zone {zone}"))?
    } else {
        n.strip_suffix(&format!(".{zone}")).map(str::to_string).unwrap_or(n)
    };
    check_host("name", &rel)?;
    Ok(rel)
}

/// The full name of `name` (relative, `@`) in `zone`.
pub fn fqdn(zone: &str, name: &str) -> String {
    if name == "@" || name.is_empty() {
        zone.to_string()
    } else {
        format!("{name}.{zone}")
    }
}

/// A host in a value: absolute, lower case, no final dot; `@` the zone.
fn canon_host(zone: &str, what: &str, h: &str) -> Result<String, String> {
    let h = h.trim().to_ascii_lowercase();
    let h = if h == "@" { zone.to_string() } else { h.trim_end_matches('.').to_string() };
    check_host(what, &h)?;
    Ok(h)
}

fn num<T: std::str::FromStr>(what: &str, s: &str) -> Result<T, String> {
    s.parse::<T>().map_err(|_| format!("{what} `{s}`: not a number of its range"))
}

/// THE CANONICAL VALUE of a record of type `t` in `zone`.
pub fn canon_value(zone: &str, t: RType, value: &str) -> Result<String, String> {
    let v = value.trim();
    let parts: Vec<&str> = v.split_whitespace().collect();
    let say = |e: String| format!("{t} value: {e}");
    match t {
        RType::A => v.parse::<Ipv4Addr>().map(|a| a.to_string()).map_err(|_| say(format!("`{v}` is no IPv4 address"))),
        RType::Aaaa => v.parse::<Ipv6Addr>().map(|a| a.to_string()).map_err(|_| say(format!("`{v}` is no IPv6 address"))),
        RType::Cname | RType::Ns | RType::Ptr => canon_host(zone, "the host", v).map_err(say),
        RType::Mx => match parts.as_slice() {
            // `0 .`: the null MX (RFC 7505) — the domain takes no mail
            [p, h] => Ok(format!("{} {}", num::<u16>("the preference", p).map_err(say)?, if *h == "." { ".".to_string() } else { canon_host(zone, "the mail host", h).map_err(say)? })),
            _ => Err(say(format!("`{v}`: <preference> <host> (10 mail.example.net)"))),
        },
        RType::Srv => match parts.as_slice() {
            [p, w, port, h] => Ok(format!(
                "{} {} {} {}",
                num::<u16>("the priority", p).map_err(say)?,
                num::<u16>("the weight", w).map_err(say)?,
                num::<u16>("the port", port).map_err(say)?,
                if *h == "." { ".".to_string() } else { canon_host(zone, "the target", h).map_err(say)? }
            )),
            _ => Err(say(format!("`{v}`: <priority> <weight> <port> <target> (10 5 443 host.example.net)"))),
        },
        RType::Caa => {
            let mut it = v.splitn(3, char::is_whitespace);
            let (Some(flags), Some(tag), Some(val)) = (it.next(), it.next(), it.next()) else {
                return Err(say(format!("`{v}`: <flags> <tag> \"<value>\" (0 issue \"letsencrypt.org\")")));
            };
            let flags = num::<u8>("the flags", flags).map_err(say)?;
            let tag = tag.to_ascii_lowercase();
            if tag.is_empty() || tag.len() > 15 || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(say(format!("the tag `{tag}`: letters and digits (issue, issuewild, iodef)")));
            }
            let val = val.trim();
            let val = val.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(val);
            if val.contains('"') {
                return Err(say("a CAA value holds no quote".into()));
            }
            Ok(format!("{flags} {tag} \"{val}\""))
        }
        RType::Txt => {
            let t = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') && !v[1..v.len() - 1].contains('"') { &v[1..v.len() - 1] } else { v };
            if t.len() > 4000 {
                return Err(say("longer than 4000 bytes".into()));
            }
            if t.contains(['\n', '\r']) {
                return Err(say("a TXT value is one line".into()));
            }
            Ok(t.to_string())
        }
    }
}

/// A zone as a provider lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneInfo {
    pub name: String,
    /// `primary` (records written here), `secondary` (a copy), or the
    /// provider's word.
    #[serde(default)]
    pub kind: String,
    /// How many records it holds, where the provider says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const Z: &str = "example.net";

    #[test]
    fn names_are_relative_lower_case_and_at_for_the_zone() {
        for (given, want) in
            [("WWW", "www"), ("www.example.net", "www"), ("www.example.net.", "www"), ("@", "@"), ("example.net.", "@"), ("", "@"), ("_acme-challenge.ao", "_acme-challenge.ao"), ("*.apps", "*.apps")]
        {
            assert_eq!(rel_name(Z, given).unwrap(), want, "{given}");
        }
        assert!(rel_name(Z, "www.example.org.").unwrap_err().contains("does not lie in the zone"));
        assert!(rel_name(Z, "a b").is_err());
        assert!(rel_name(Z, "a.*.b").is_err());
        assert_eq!(fqdn(Z, "@"), Z);
        assert_eq!(fqdn(Z, "wiki"), "wiki.example.net");
    }

    // tests: create record
    // tests: list records
    #[test]
    fn every_type_has_one_canonical_value() {
        for (t, given, want) in [
            (RType::A, " 192.0.2.1 ", "192.0.2.1"),
            (RType::Aaaa, "2001:DB8:0:0::1", "2001:db8::1"),
            (RType::Cname, "AO01.Example.NET.", "ao01.example.net"),
            (RType::Cname, "@", "example.net"),
            (RType::Ns, "pns31.cloudns.net", "pns31.cloudns.net"),
            (RType::Ptr, "host.example.net.", "host.example.net"),
            (RType::Mx, "10   Mail.example.net.", "10 mail.example.net"),
            (RType::Mx, "0 .", "0 ."),
            (RType::Srv, "10 5 443 sip.example.net.", "10 5 443 sip.example.net"),
            (RType::Srv, "0 0 0 .", "0 0 0 ."),
            (RType::Caa, "0 ISSUE letsencrypt.org", "0 issue \"letsencrypt.org\""),
            (RType::Caa, "128 iodef \"mailto:sec@example.net\"", "128 iodef \"mailto:sec@example.net\""),
            (RType::Txt, "\"v=spf1 -all\"", "v=spf1 -all"),
            (RType::Txt, "plain text", "plain text"),
        ] {
            assert_eq!(canon_value(Z, t, given).unwrap(), want, "{t} {given}");
        }
        for (t, bad) in [
            (RType::A, "300.1.1.1"),
            (RType::Aaaa, "192.0.2.1"),
            (RType::Mx, "mail.example.net"),
            (RType::Mx, "70000 m.example.net"),
            (RType::Srv, "1 2 3"),
            (RType::Caa, "0 issue"),
            (RType::Caa, "0 is-sue x"),
            (RType::Cname, "a b"),
            (RType::Txt, "two\nlines"),
        ] {
            assert!(canon_value(Z, t, bad).is_err(), "{t} {bad} must be refused");
        }
    }

    #[test]
    fn types_read_and_write_their_words_and_codes() {
        for t in TYPES {
            assert_eq!(RType::parse(&t.word().to_lowercase()).unwrap(), t);
            assert_eq!(RType::of_code(t.code()), Some(t));
        }
        assert_eq!(RType::of_code(6), None, "SOA is not managed");
        assert!(RType::parse("SOA").unwrap_err().contains("one of A, AAAA, CNAME"));
        assert!(check_ttl(0).is_err() && check_ttl(60).is_ok());
        assert!(check_zone("aomation.net").is_ok() && check_zone("aomation.net.").is_err() && check_zone("net").is_err() && check_zone("Aomation.net").is_err());
        let r = Record::new(Z, "Wiki", RType::Cname, "ao01.example.net.", 300).unwrap();
        assert_eq!((r.line(), r.fqdn(Z)), ("wiki 300 CNAME ao01.example.net".to_string(), "wiki.example.net".to_string()));
    }
}
