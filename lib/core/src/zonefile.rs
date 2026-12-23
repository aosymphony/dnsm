//! ZONE FILES (RFC 1035 §5, as BIND writes them): a zone's records written
//! out for a person or another server (`export zone --format bind`), and read
//! in from one (`import zone --from file`).
//!
//! Read: `$ORIGIN` and `$TTL`, one record per line (`name [ttl] [IN] TYPE
//! value`), a blank name meaning the name before, `@` the origin, a name
//! without a final dot relative to the origin, `;` comments, parentheses
//! spanning lines (the SOA), quoted TXT strings (several joined into one).
//! The types dnsm does not manage (SOA, DNSKEY, …) are counted and left out.

use crate::model::{canon_value, check_ttl, RType, Record};

/// What a read zone file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub records: Vec<Record>,
    /// Records of types dnsm does not manage, by type word.
    pub skipped: Vec<String>,
}

/// The lines of a zone file joined across parentheses, comments removed
/// (a `;` inside quotes stays).
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut cur, mut depth) = (String::new(), 0i32);
    for raw in text.lines() {
        let mut line = String::new();
        let (mut quoted, mut escaped) = (false, false);
        for ch in raw.chars() {
            if escaped {
                escaped = false;
                line.push(ch);
                continue;
            }
            match ch {
                '\\' if quoted => {
                    escaped = true;
                    line.push(ch);
                }
                '"' => {
                    quoted = !quoted;
                    line.push(ch);
                }
                ';' if !quoted => break,
                '(' if !quoted => {
                    depth += 1;
                    line.push(' ');
                }
                ')' if !quoted => {
                    depth -= 1;
                    line.push(' ');
                }
                _ => line.push(ch),
            }
        }
        if depth > 0 {
            cur.push_str(&line);
            cur.push(' ');
            continue;
        }
        cur.push_str(&line);
        out.push(std::mem::take(&mut cur));
        depth = 0;
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// The fields of a line: words, a quoted string one field (quotes kept).
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for ch in line.chars() {
        if escaped {
            escaped = false;
            cur.push(ch);
        } else if ch == '\\' && quoted {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
            cur.push(ch);
        } else if ch.is_whitespace() && !quoted {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A name of the file to its full name (no final dot).
fn absolute(name: &str, origin: &str) -> String {
    if name == "@" {
        origin.to_string()
    } else if let Some(n) = name.strip_suffix('.') {
        n.to_ascii_lowercase()
    } else {
        format!("{}.{origin}", name.to_ascii_lowercase())
    }
}

/// A value's host fields made absolute (a relative host is the origin's).
fn absolute_hosts(t: RType, f: &[String], origin: &str) -> String {
    let abs = |h: &str| if h == "." { ".".to_string() } else { absolute(h, origin) };
    match (t, f) {
        (RType::Cname | RType::Ns | RType::Ptr | RType::Alias, [h]) => abs(h),
        (RType::Naptr, [o, p, fl, sv, re, h]) => format!("{o} {p} {fl} {sv} {re} {}", abs(h)),
        (RType::Svcb | RType::Https, [p, h, rest @ ..]) => [vec![p.clone(), abs(h)], rest.to_vec()].concat().join(" "),
        (RType::Mx, [p, h]) => format!("{p} {}", abs(h)),
        (RType::Srv, [a, b, c, h]) => format!("{a} {b} {c} {}", abs(h)),
        (RType::Txt, _) => f.iter().map(|s| s.trim_matches('"')).collect::<Vec<_>>().join(""),
        _ => f.join(" "),
    }
}

/// READS a zone file of `zone`.
pub fn read(zone: &str, text: &str) -> Result<Read, String> {
    let (mut origin, mut ttl, mut last) = (zone.to_string(), 3600u32, String::new());
    let (mut records, mut skipped) = (Vec::new(), Vec::new());
    for (i, line) in logical_lines(text).iter().enumerate() {
        let at = |e: String| format!("line {}: {e}", i + 1);
        if line.trim().is_empty() {
            continue;
        }
        let f = fields(line);
        match f[0].as_str() {
            "$ORIGIN" => {
                origin = f.get(1).map(|o| o.trim_end_matches('.').to_ascii_lowercase()).ok_or_else(|| at("$ORIGIN without a name".into()))?;
                continue;
            }
            "$TTL" => {
                ttl = f.get(1).and_then(|t| t.parse().ok()).ok_or_else(|| at("$TTL without seconds".into()))?;
                continue;
            }
            d if d.starts_with('$') => return Err(at(format!("{d}: not read (only $ORIGIN and $TTL)"))),
            _ => {}
        }
        let mut k = 0;
        let name = if line.starts_with(char::is_whitespace) {
            if last.is_empty() {
                return Err(at("a record without a name and none before it".into()));
            }
            last.clone()
        } else {
            k = 1;
            absolute(&f[0], &origin)
        };
        last = name.clone();
        let mut rttl = ttl;
        let mut rtype = None;
        while k < f.len() {
            let w = &f[k];
            if let Ok(t) = w.parse::<u32>() {
                rttl = t;
            } else if w.eq_ignore_ascii_case("IN") {
            } else {
                rtype = Some(w.to_ascii_uppercase());
                k += 1;
                break;
            }
            k += 1;
        }
        let Some(tw) = rtype else { return Err(at("no record type".into())) };
        let Ok(t) = RType::parse(&tw) else {
            skipped.push(tw);
            continue;
        };
        if name != zone && !name.ends_with(&format!(".{zone}")) {
            return Err(at(format!("{name} does not lie in the zone {zone}")));
        }
        check_ttl(rttl).map_err(at)?;
        let value = absolute_hosts(t, &f[k..], &origin);
        let value = canon_value(zone, t, &value).map_err(at)?;
        let rel = crate::model::rel_name(zone, &format!("{name}."))?;
        records.push(Record { name: rel, rtype: t, value, ttl: rttl, id: None });
    }
    records.sort();
    records.dedup_by(|a, b| a.key() == b.key());
    Ok(Read { records, skipped })
}

/// A TXT value as zone-file strings: quoted, `"` and `\` escaped, split at
/// 255 bytes.
fn txt_strings(v: &str) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let bytes = v.as_bytes();
    if bytes.len() <= 255 {
        return format!("\"{}\"", esc(v));
    }
    bytes.chunks(255).map(|c| format!("\"{}\"", esc(&String::from_utf8_lossy(c)))).collect::<Vec<_>>().join(" ")
}

/// WRITES `records` of `zone` as a zone file (`$ORIGIN`, `$TTL`, one record
/// per line, hosts absolute with their final dot).
pub fn write(zone: &str, records: &[Record]) -> String {
    let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(3600);
    let mut out = format!("; zone {zone} — written by aoex dnsm export zone\n$ORIGIN {zone}.\n$TTL {ttl}\n");
    let w = records.iter().map(|r| r.name.len()).max().unwrap_or(1).max(1);
    for r in records {
        let dot = |h: &str| if h == "." { ".".to_string() } else { format!("{h}.") };
        let value = match r.rtype {
            RType::Cname | RType::Ns | RType::Ptr | RType::Alias => dot(&r.value),
            RType::Naptr => match r.value.rsplit_once(' ') {
                Some((head, h)) => format!("{head} {}", dot(h)),
                None => r.value.clone(),
            },
            RType::Svcb | RType::Https => {
                let mut p: Vec<String> = r.value.splitn(3, ' ').map(String::from).collect();
                if let Some(h) = p.get_mut(1) {
                    *h = dot(h);
                }
                p.join(" ")
            }
            RType::Mx | RType::Srv => {
                let mut p: Vec<String> = r.value.split(' ').map(String::from).collect();
                if let Some(h) = p.last_mut() {
                    *h = dot(h);
                }
                p.join(" ")
            }
            RType::Txt => txt_strings(&r.value),
            _ => r.value.clone(),
        };
        out.push_str(&format!("{:<w$} {:>6} IN {:<5} {value}\n", r.name, r.ttl, r.rtype.word()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"$ORIGIN example.net.
$TTL 300
@   IN SOA ns1.example.net. admin.example.net. ( 2026112901 ; serial
            3600 600 86400 60 )
    IN NS  ns1
    3600 IN MX 10 mail
www          A     192.0.2.1
             A     192.0.2.2
wiki 60 IN CNAME ao01.example.net.
@  TXT "v=spf1 " "include:x.net -all" ; two strings
_sip._tcp SRV 10 5 5060 sip.example.net.
@ CAA 0 issue "letsencrypt.org"
@ DNSKEY 257 3 13 abc
"#;

    // tests: import zone
    #[test]
    fn a_zone_file_reads_into_canonical_records() {
        let r = read("example.net", FILE).unwrap();
        assert_eq!(
            r.records.iter().map(Record::line).collect::<Vec<_>>(),
            [
                "@ 300 TXT v=spf1 include:x.net -all",
                "@ 3600 MX 10 mail.example.net",
                "@ 300 CAA 0 issue \"letsencrypt.org\"",
                "@ 300 NS ns1.example.net",
                "_sip._tcp 300 SRV 10 5 5060 sip.example.net",
                "wiki 60 CNAME ao01.example.net",
                "www 300 A 192.0.2.1",
                "www 300 A 192.0.2.2",
            ]
        );
        assert_eq!(r.skipped, ["SOA", "DNSKEY"]);
        let mx = r.records.iter().find(|x| x.rtype == RType::Mx).unwrap();
        assert_eq!((mx.ttl, mx.value.as_str()), (3600, "10 mail.example.net"));
        assert!(read("example.net", "www.example.org. A 192.0.2.1\n").unwrap_err().contains("does not lie in the zone"));
        assert!(read("example.net", "  A 192.0.2.1\n").is_err());
        assert!(read("example.net", "$INCLUDE x\n").is_err());
    }

    // tests: export zone
    // tests: import zone
    #[test]
    fn what_is_written_reads_back_the_same() {
        let r = read("example.net", FILE).unwrap();
        let text = write("example.net", &r.records);
        assert!(text.contains("$ORIGIN example.net.\n") && text.contains("wiki ") && text.contains(" IN CNAME ao01.example.net.\n"), "{text}");
        let back = read("example.net", &text).unwrap();
        assert_eq!(back.records, r.records);
        let long = Record::new("example.net", "k", RType::Txt, &"x".repeat(300), 60).unwrap();
        let back = read("example.net", &write("example.net", std::slice::from_ref(&long))).unwrap();
        assert_eq!(back.records[0].value, long.value);
    }
}
