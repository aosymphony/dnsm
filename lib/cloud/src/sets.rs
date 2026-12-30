//! RECORD SETS: one name and one type of a zone, its values and its one time
//! to live — how Route 53, Azure DNS and Google Cloud DNS hold records — and
//! dnsm's single-record seam made of them; and the PRESENTATION FORM the
//! services write values in (absolute hosts with the final dot, TXT as
//! quoted strings of at most 255 bytes).

use dnsm_core::model::{canon_value, rel_name, RType, Record};

/// One record set, canonical.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Set {
    pub name: String,
    pub rtype: RType,
    pub ttl: u32,
    pub values: Vec<String>,
    /// How the service knows this state of the set again (its etag, its values as written): a change of the set names
    /// it, and the service refuses the change when somebody changed the set meanwhile. Empty: nothing read.
    pub seen: String,
}

impl Set {
    /// Its records, canonical (no ids: a set's service has none per record).
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.values.iter().map(|v| Record { name: self.name.clone(), rtype: self.rtype, value: v.clone(), ttl: self.ttl, id: None })
    }
}

/// A service that holds record sets.
pub trait SetStore {
    /// The set of `name` (relative, `@`) and `t` in `zone`, if there is one.
    fn get_set(&self, zone: &str, name: &str, t: RType) -> Result<Option<Set>, String>;
    /// Makes `old` (what is there now; `None`: nothing) into `new` (`None`:
    /// no set). ONLY from that state: a set made or changed meanwhile is a refusal, never overwritten.
    fn put_set(&self, zone: &str, old: Option<&Set>, new: Option<&Set>) -> Result<(), String>;
}

/// Adds `r` to its set (the set takes `r`'s time to live); nothing when it
/// is there with that time to live.
pub fn add(s: &dyn SetStore, zone: &str, r: &Record) -> Result<Option<String>, String> {
    let old = s.get_set(zone, &r.name, r.rtype)?;
    let mut new = old.clone().unwrap_or_else(|| Set { name: r.name.clone(), rtype: r.rtype, ttl: r.ttl, values: Vec::new(), seen: String::new() });
    if new.values.contains(&r.value) && new.ttl == r.ttl {
        return Ok(None);
    }
    if !new.values.contains(&r.value) {
        new.values.push(r.value.clone());
    }
    new.ttl = r.ttl;
    s.put_set(zone, old.as_ref(), Some(&new))?;
    Ok(None)
}

/// Removes exactly `r`: the set without it, or no set when it was the last;
/// nothing when it is not there.
pub fn remove(s: &dyn SetStore, zone: &str, r: &Record) -> Result<(), String> {
    let Some(old) = s.get_set(zone, &r.name, r.rtype)? else { return Ok(()) };
    if !old.values.contains(&r.value) {
        return Ok(());
    }
    let mut new = old.clone();
    new.values.retain(|v| v != &r.value);
    s.put_set(zone, Some(&old), if new.values.is_empty() { None } else { Some(&new) })
}

/// Gives `r`'s set the time to live `ttl` (one set, one time to live).
pub fn set_ttl(s: &dyn SetStore, zone: &str, r: &Record, ttl: u32) -> Result<(), String> {
    let old = s.get_set(zone, &r.name, r.rtype)?.filter(|o| o.values.contains(&r.value)).ok_or_else(|| format!("no record {} in {zone}", r.line()))?;
    if old.ttl == ttl {
        return Ok(());
    }
    let new = Set { ttl, ..old.clone() };
    s.put_set(zone, Some(&old), Some(&new))
}

/// The records of `sets`, sorted.
pub fn records_of(sets: Vec<Set>) -> Vec<Record> {
    let mut out: Vec<Record> = sets.iter().flat_map(Set::records).collect();
    out.sort();
    out
}

/// `zone`'s name with the final dot.
pub fn zone_dot(zone: &str) -> String {
    format!("{zone}.")
}

/// The full name of `name` (relative, `@`) with the final dot.
pub fn fqdn_dot(zone: &str, name: &str) -> String {
    format!("{}.", dnsm_core::model::fqdn(zone, name))
}

/// A name as a service writes it (absolute, maybe with the final dot, `*`
/// maybe as `\052`), relative to `zone`.
pub fn name_of(zone: &str, n: &str) -> Result<String, String> {
    let n = unescape_name(n).to_ascii_lowercase();
    let n = n.trim_end_matches('.');
    rel_name(zone, &format!("{n}."))
}

/// `\OOO` (a byte by its OCTAL number, as Route 53 writes `*` = `\052`) and
/// `\X` in a presented name.
fn unescape_name(n: &str) -> String {
    let b = n.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let d = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            out.push(d.min(255) as u8);
            i += 4;
        } else if b[i] == b'\\' && i + 1 < b.len() {
            out.push(b[i + 1]);
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A host with the final dot (the root `.` stays).
fn dot(h: &str) -> String {
    if h == "." || h.ends_with('.') {
        h.to_string()
    } else {
        format!("{h}.")
    }
}

/// THE PRESENTATION FORM of a canonical value (zone-file style): hosts
/// absolute with the final dot, TXT as quoted strings of at most 255 bytes.
pub fn to_presentation(t: RType, value: &str) -> String {
    let p: Vec<&str> = value.split(' ').collect();
    match (t, p.as_slice()) {
        (RType::Cname | RType::Ns | RType::Ptr, _) => dot(value),
        (RType::Mx, [pr, h]) => format!("{pr} {}", dot(h)),
        (RType::Srv, [pr, w, port, h]) => format!("{pr} {w} {port} {}", dot(h)),
        (RType::Txt, _) => txt_quote(value),
        _ => value.to_string(),
    }
}

/// THE CANONICAL VALUE of one in the presentation form.
pub fn from_presentation(zone: &str, t: RType, value: &str) -> Result<String, String> {
    match t {
        RType::Txt => canon_value(zone, t, &txt_unquote(value)),
        _ => canon_value(zone, t, value),
    }
}

/// A text as quoted strings of at most 255 bytes each (`"` and `\` escaped).
pub fn txt_quote(text: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if cur.len() + c.len_utf8() > 255 {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() || parts.is_empty() {
        parts.push(cur);
    }
    parts.iter().map(|p| format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\""))).collect::<Vec<_>>().join(" ")
}

/// The text of quoted strings (`"a" "b"` → `ab`; `\"`, `\\`, `\DDD`); a
/// value that is not quoted is the text itself.
pub fn txt_unquote(v: &str) -> String {
    let v = v.trim();
    if !v.starts_with('"') {
        return v.to_string();
    }
    let b = v.as_bytes();
    let (mut out, mut i, mut inside) = (Vec::new(), 0, false);
    while i < b.len() {
        match b[i] {
            b'"' => inside = !inside,
            b'\\' if inside && i + 3 < b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) => {
                let d = (b[i + 1] - b'0') as u32 * 100 + (b[i + 2] - b'0') as u32 * 10 + (b[i + 3] - b'0') as u32;
                out.push(d.min(255) as u8);
                i += 3;
            }
            b'\\' if inside && i + 1 < b.len() => {
                out.push(b[i + 1]);
                i += 1;
            }
            c if inside => out.push(c),
            _ => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
