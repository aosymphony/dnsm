//! THE SERVICE PARAMETERS of SVCB and HTTPS records (RFC 9460): their
//! canonical text and their wire form.
//!
//! Canonical: `<key>=<value>` (`no-default-alpn` alone), the keys in the
//! order of their numbers, each once, values unquoted — `alpn` and
//! `mandatory` comma lists (alpn in its given order, mandatory sorted by
//! number), `port` a number, `ipv4hint` / `ipv6hint` comma lists of
//! addresses as the standard library writes them, `ech` base64 as given, a
//! key dnsm has no name for as `key<N>` with its value in visible ASCII
//! (another byte as `\DDD`).

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine;

const NAMES: [(&str, u16); 8] = [("mandatory", 0), ("alpn", 1), ("no-default-alpn", 2), ("port", 3), ("ipv4hint", 4), ("ech", 5), ("ipv6hint", 6), ("dohpath", 7)];

/// A key's number from its name (`alpn`, `key65000`).
fn key_number(k: &str) -> Result<u16, String> {
    if let Some((_, n)) = NAMES.iter().find(|(n, _)| *n == k) {
        return Ok(*n);
    }
    k.strip_prefix("key").and_then(|n| n.parse::<u16>().ok()).filter(|n| *n != 65535).ok_or_else(|| format!("the parameter `{k}`: one of {} or key<N>", NAMES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")))
}

/// A key's name from its number.
fn key_name(n: u16) -> String {
    NAMES.iter().find(|(_, x)| *x == n).map(|(k, _)| k.to_string()).unwrap_or_else(|| format!("key{n}"))
}

fn unquote(v: &str) -> &str {
    v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v)
}

/// One parameter's canonical value (empty for no-default-alpn).
fn canon_value(n: u16, v: &str) -> Result<String, String> {
    let v = unquote(v);
    let list = |v: &str| -> Vec<String> { v.split(',').map(|x| x.trim().to_string()).collect() };
    Ok(match n {
        0 => {
            let mut keys = list(v).iter().map(|k| key_number(k)).collect::<Result<Vec<_>, _>>()?;
            keys.sort();
            if keys.windows(2).any(|w| w[0] == w[1]) || keys.contains(&0) {
                return Err("mandatory: each key once, never `mandatory`".into());
            }
            keys.into_iter().map(key_name).collect::<Vec<_>>().join(",")
        }
        1 => {
            let ids = list(v);
            if ids.iter().any(|i| i.is_empty() || i.len() > 255 || i.contains([',', '\\', '"'])) {
                return Err(format!("alpn `{v}`: protocol ids (h2,h3), each 1–255 bytes"));
            }
            ids.join(",")
        }
        2 => {
            if !v.is_empty() {
                return Err("no-default-alpn takes no value".into());
            }
            String::new()
        }
        3 => v.parse::<u16>().map_err(|_| format!("port `{v}`: 0–65535"))?.to_string(),
        4 => list(v).iter().map(|a| a.parse::<Ipv4Addr>().map(|a| a.to_string()).map_err(|_| format!("ipv4hint `{a}`: no IPv4 address"))).collect::<Result<Vec<_>, _>>()?.join(","),
        6 => list(v).iter().map(|a| a.parse::<Ipv6Addr>().map(|a| a.to_string()).map_err(|_| format!("ipv6hint `{a}`: no IPv6 address"))).collect::<Result<Vec<_>, _>>()?.join(","),
        5 => {
            base64::engine::general_purpose::STANDARD.decode(v).map_err(|_| format!("ech `{v}`: base64"))?;
            v.to_string()
        }
        _ => {
            if v.is_empty() || v.contains(char::is_whitespace) || v.contains('"') {
                return Err(format!("{}: a value of visible characters", key_name(n)));
            }
            v.to_string()
        }
    })
}

/// THE CANONICAL PARAMETERS of the words after priority and target.
pub fn canon_params(words: &[String]) -> Result<String, String> {
    let mut seen = std::collections::BTreeMap::new();
    for w in words {
        let (k, v) = match w.split_once('=') {
            Some((k, v)) => (k.to_ascii_lowercase(), v.to_string()),
            None => (w.to_ascii_lowercase(), String::new()),
        };
        let n = key_number(&k)?;
        if n != 2 && v.is_empty() {
            return Err(format!("the parameter {k} needs a value ({k}=…)"));
        }
        if seen.insert(n, canon_value(n, &v)?).is_some() {
            return Err(format!("the parameter {k} is named twice"));
        }
    }
    if let Some(m) = seen.get(&0) {
        for k in m.split(',') {
            if !seen.contains_key(&key_number(k)?) {
                return Err(format!("mandatory names {k}, which is not given"));
            }
        }
    }
    Ok(seen.into_iter().map(|(n, v)| if n == 2 { key_name(n) } else { format!("{}={v}", key_name(n)) }).collect::<Vec<_>>().join(" "))
}

/// A value of key<N> as bytes (`\DDD` read back).
fn raw_bytes(v: &str) -> Result<Vec<u8>, String> {
    let b = v.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) {
            let d: u16 = std::str::from_utf8(&b[i + 1..i + 4]).unwrap_or("0").parse().unwrap_or(0);
            out.push(u8::try_from(d).map_err(|_| format!("`{v}`: \\DDD above 255"))?);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// THE WIRE FORM of canonical parameters (keys ascending, as canon_params
/// writes them).
pub fn params_wire(canonical: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for w in canonical.split_whitespace() {
        let (k, v) = w.split_once('=').unwrap_or((w, ""));
        let n = key_number(k)?;
        let value: Vec<u8> = match n {
            0 => v.split(',').map(key_number).collect::<Result<Vec<_>, _>>()?.into_iter().flat_map(u16::to_be_bytes).collect(),
            1 => v.split(',').flat_map(|id| std::iter::once(id.len() as u8).chain(id.bytes())).collect(),
            2 => Vec::new(),
            3 => v.parse::<u16>().map_err(|e| e.to_string())?.to_be_bytes().to_vec(),
            4 => v.split(',').map(|a| a.parse::<Ipv4Addr>().map(|a| a.octets().to_vec()).map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?.concat(),
            6 => v.split(',').map(|a| a.parse::<Ipv6Addr>().map(|a| a.octets().to_vec()).map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?.concat(),
            5 => base64::engine::general_purpose::STANDARD.decode(v).map_err(|e| e.to_string())?,
            _ => raw_bytes(v)?,
        };
        out.extend(n.to_be_bytes());
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value);
    }
    Ok(out)
}

/// THE CANONICAL TEXT of parameters on the wire.
pub fn params_text(mut b: &[u8]) -> Result<String, String> {
    let short = || "an SVCB parameter that ends early".to_string();
    let mut words = Vec::new();
    while !b.is_empty() {
        let n = u16::from_be_bytes([*b.first().ok_or_else(short)?, *b.get(1).ok_or_else(short)?]);
        let l = u16::from_be_bytes([*b.get(2).ok_or_else(short)?, *b.get(3).ok_or_else(short)?]) as usize;
        let v = b.get(4..4 + l).ok_or_else(short)?;
        b = &b[4 + l..];
        let text = match n {
            0 => v.chunks(2).map(|c| key_name(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).collect::<Vec<_>>().join(","),
            1 => {
                let (mut ids, mut i) = (Vec::new(), 0);
                while i < v.len() {
                    let l = v[i] as usize;
                    ids.push(String::from_utf8_lossy(v.get(i + 1..i + 1 + l).ok_or_else(short)?).into_owned());
                    i += 1 + l;
                }
                ids.join(",")
            }
            2 => String::new(),
            3 if l == 2 => u16::from_be_bytes([v[0], v[1]]).to_string(),
            4 => v.chunks(4).filter(|c| c.len() == 4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string()).collect::<Vec<_>>().join(","),
            6 => v.chunks(16).filter_map(|c| <[u8; 16]>::try_from(c).ok()).map(|c| Ipv6Addr::from(c).to_string()).collect::<Vec<_>>().join(","),
            5 => base64::engine::general_purpose::STANDARD.encode(v),
            _ => v.iter().map(|c| if c.is_ascii_graphic() && *c != b'"' && *c != b'\\' { (*c as char).to_string() } else { format!("\\{c:03}") }).collect(),
        };
        words.push(if n == 2 { key_name(n) } else { format!("{}={text}", key_name(n)) });
    }
    Ok(words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    // tests: create record
    #[test]
    fn service_parameters_have_one_canonical_form_and_read_back_from_the_wire() {
        let c = canon_params(&w("port=8443 ALPN=\"h3,h2\" ipv6hint=2001:DB8:0::1 mandatory=port,alpn no-default-alpn ipv4hint=192.0.2.1,192.0.2.2 key65000=x")).unwrap();
        assert_eq!(c, "mandatory=alpn,port alpn=h3,h2 no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1 key65000=x");
        assert_eq!(params_text(&params_wire(&c).unwrap()).unwrap(), c);
        let e = canon_params(&w("ech=AEX+/w==")).unwrap();
        assert_eq!(params_text(&params_wire(&e).unwrap()).unwrap(), e);
        for bad in ["port=99999", "alpn", "mandatory=port", "port=1 port=2", "nokey=1", "ipv4hint=::1", "no-default-alpn=1"] {
            assert!(canon_params(&w(bad)).is_err(), "{bad} must be refused");
        }
    }
}
