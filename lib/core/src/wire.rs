//! THE DNS MESSAGES dnsm speaks (RFC 1035), no more: a question and its
//! answer read back (the check against the authoritative servers, the NS of
//! a zone), a dynamic update that adds or deletes records of any managed type
//! (RFC 2136), a zone transfer (AXFR, RFC 5936) and the TSIG signature of a
//! request and of its answers (RFC 8945, HMAC-SHA-256/384/512 — every message
//! of a transfer verified, the later ones over the earlier signature).
//! Messages travel over TCP, or over UDP with TCP taken when the answer is
//! truncated. Taken over from cert's dns-01 driver and widened from TXT to
//! every type dnsm manages.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use aws_lc_rs::hmac;
use zeroize::Zeroizing;

pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_TSIG: u16 = 250;
pub const TYPE_AXFR: u16 = 252;
pub const CLASS_IN: u16 = 1;
pub const CLASS_NONE: u16 = 254;
pub const CLASS_ANY: u16 = 255;
const OPCODE_UPDATE: u16 = 5 << 11;
const FLAG_RD: u16 = 0x0100;
const FLAG_TC: u16 = 0x0200;
/// Seconds a signature's time may differ from the verifier's clock.
const FUDGE: u16 = 300;

/// A name in wire form: lower case, labels of 1–63 bytes, 255 in all.
pub fn name_wire(name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 || !label.is_ascii() {
            return Err(format!("`{name}`: not a DNS name (a label of 1–63 ASCII bytes)"));
        }
        out.push(label.len() as u8);
        out.extend(label.to_ascii_lowercase().bytes());
    }
    out.push(0);
    if out.len() > 255 {
        return Err(format!("`{name}`: not a DNS name (longer than 255 bytes)"));
    }
    Ok(out)
}

/// The RDATA of a TXT record: strings of at most 255 bytes.
pub fn txt_rdata(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in value.as_bytes().chunks(255) {
        out.push(chunk.len() as u8);
        out.extend(chunk);
    }
    if value.is_empty() {
        out.push(0);
    }
    out
}

fn random_id() -> u16 {
    let mut b = [0u8; 2];
    let _ = aws_lc_rs::rand::fill(&mut b);
    u16::from_be_bytes(b)
}

fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.extend(id.to_be_bytes());
    m.extend(flags.to_be_bytes());
    for c in counts {
        m.extend(c.to_be_bytes());
    }
    m
}

/// A question: `qtype` of `name`, recursion asked for or not.
pub fn question(name: &str, qtype: u16, recurse: bool) -> Result<Vec<u8>, String> {
    let mut m = header(random_id(), if recurse { FLAG_RD } else { 0 }, [1, 0, 0, 0]);
    m.extend(name_wire(name)?);
    m.extend(qtype.to_be_bytes());
    m.extend(CLASS_IN.to_be_bytes());
    Ok(m)
}

/// What an update does with one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The record is added to what the name holds.
    Add,
    /// This record, and no other of the name, is deleted.
    Delete,
}

/// One record of an update: its full name, type, time to live and RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rr {
    pub fqdn: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    pub change: Change,
}

/// A dynamic update (RFC 2136) of `zone`: the records of `rrs` added (with
/// their ttl) or deleted (exactly that record: class NONE, ttl 0), in order,
/// in one message — the server applies all or none.
pub fn update_rrs(zone: &str, rrs: &[Rr]) -> Result<Vec<u8>, String> {
    let mut m = header(random_id(), OPCODE_UPDATE, [1, 0, rrs.len() as u16, 0]);
    m.extend(name_wire(zone)?);
    m.extend(TYPE_SOA.to_be_bytes());
    m.extend(CLASS_IN.to_be_bytes());
    for r in rrs {
        m.extend(name_wire(&r.fqdn)?);
        m.extend(r.rtype.to_be_bytes());
        let (class, ttl) = match r.change {
            Change::Add => (CLASS_IN, r.ttl),
            Change::Delete => (CLASS_NONE, 0),
        };
        m.extend(class.to_be_bytes());
        m.extend(ttl.to_be_bytes());
        m.extend((r.rdata.len() as u16).to_be_bytes());
        m.extend(&r.rdata);
    }
    Ok(m)
}

/// A dynamic update of one TXT record (cert's dns-01 record).
pub fn update(zone: &str, name: &str, value: &str, ttl: u32, change: Change) -> Result<Vec<u8>, String> {
    update_rrs(zone, &[Rr { fqdn: name.into(), rtype: TYPE_TXT, ttl, rdata: txt_rdata(value), change }])
}

/// THE RDATA of a record of a managed type, from its canonical value
/// (model::canon_value).
pub fn rdata_of(rtype: crate::model::RType, value: &str) -> Result<Vec<u8>, String> {
    use crate::model::RType;
    let p: Vec<&str> = value.split_whitespace().collect();
    let num = |s: &str| s.parse::<u16>().map_err(|_| format!("`{s}`: not a number of 0–65535"));
    let host = |h: &str| if h == "." { Ok(vec![0]) } else { name_wire(h) };
    Ok(match (rtype, p.as_slice()) {
        (RType::A, _) => value.parse::<std::net::Ipv4Addr>().map_err(|e| e.to_string())?.octets().to_vec(),
        (RType::Aaaa, _) => value.parse::<std::net::Ipv6Addr>().map_err(|e| e.to_string())?.octets().to_vec(),
        (RType::Cname | RType::Ns | RType::Ptr, _) => name_wire(value)?,
        (RType::Txt, _) => txt_rdata(value),
        (RType::Mx, [pref, h]) => [num(pref)?.to_be_bytes().to_vec(), host(h)?].concat(),
        (RType::Srv, [pr, w, port, h]) => [num(pr)?.to_be_bytes().to_vec(), num(w)?.to_be_bytes().to_vec(), num(port)?.to_be_bytes().to_vec(), host(h)?].concat(),
        (RType::Caa, _) => {
            let mut it = value.splitn(3, ' ');
            let (Some(f), Some(tag), Some(v)) = (it.next(), it.next(), it.next()) else { return Err(format!("CAA `{value}`")) };
            let v = v.trim_matches('"');
            let mut out = vec![f.parse::<u8>().map_err(|e| e.to_string())?, tag.len() as u8];
            out.extend(tag.bytes());
            out.extend(v.bytes());
            out
        }
        (RType::Tlsa, [u, s, m, h]) => [vec![byte(u)?, byte(s)?, byte(m)?], unhex(h)?].concat(),
        (RType::Sshfp, [a, f, h]) => [vec![byte(a)?, byte(f)?], unhex(h)?].concat(),
        (RType::Ds, [k, a, d, h]) => [num(k)?.to_be_bytes().to_vec(), vec![byte(a)?, byte(d)?], unhex(h)?].concat(),
        (RType::Naptr, _) => {
            let w = crate::model::words(value)?;
            let [o, pref, flags, services, regexp, repl] = w.as_slice() else { return Err(format!("NAPTR `{value}`")) };
            let cs = |s: &str| {
                let s = s.trim_matches('"');
                [vec![s.len() as u8], s.as_bytes().to_vec()].concat()
            };
            [num(o)?.to_be_bytes().to_vec(), num(pref)?.to_be_bytes().to_vec(), cs(flags), cs(services), cs(regexp), host(repl)?].concat()
        }
        (RType::Svcb | RType::Https, [prio, target, ..]) => {
            let params = value.splitn(3, ' ').nth(2).unwrap_or("");
            [num(prio)?.to_be_bytes().to_vec(), host(target)?, crate::svcb::params_wire(params)?].concat()
        }
        (RType::Alias, _) => return Err(format!("ALIAS {value}: a provider's type, it has no wire form — an RFC 2136 server cannot hold it (use a CNAME below the zone, or a provider that flattens)")),
        _ => return Err(format!("{rtype} `{value}`: not its canonical form")),
    })
}

fn byte(s: &str) -> Result<u8, String> {
    s.parse::<u8>().map_err(|_| format!("`{s}`: not a number of 0–255"))
}

/// Hex digits to bytes.
pub fn unhex(h: &str) -> Result<Vec<u8>, String> {
    if !h.len().is_multiple_of(2) {
        return Err(format!("`{h}`: an odd count of hex digits"));
    }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| format!("`{h}`: not hex"))).collect()
}

/// Bytes as lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A <character-string> at `at` of `r`: its text and where the next field starts.
fn char_string(r: &[u8], at: usize) -> Result<(String, usize), String> {
    let l = *r.get(at).ok_or("a character string that ends early")? as usize;
    let s = r.get(at + 1..at + 1 + l).ok_or("a character string that ends early")?;
    Ok((String::from_utf8_lossy(s).into_owned(), at + 1 + l))
}

/// The canonical text of a record's RDATA at `at` (`len` bytes) of message
/// `m` (names may point back into the message): every managed type, SOA as
/// `<primary> <mailbox> <serial> …`; `None` for a type not read.
fn rdata_text(m: &[u8], rtype: u16, at: usize, len: usize) -> Result<Option<String>, String> {
    let r = m.get(at..at + len).ok_or("a DNS record longer than its message")?;
    let host = |at: usize| -> Result<String, String> {
        let n = read_name(m, at)?.0;
        Ok(if n == "." { ".".into() } else { n.trim_end_matches('.').to_string() })
    };
    let short = || "a record that ends early".to_string();
    Ok(match rtype {
        1 if len == 4 => Some(std::net::Ipv4Addr::new(r[0], r[1], r[2], r[3]).to_string()),
        28 if len == 16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(r).map_err(|_| short())?).to_string()),
        2 | 5 | 12 => Some(host(at)?),
        15 => Some(format!("{} {}", u16_at(m, at)?, host(at + 2)?)),
        33 => Some(format!("{} {} {} {}", u16_at(m, at)?, u16_at(m, at + 2)?, u16_at(m, at + 4)?, host(at + 6)?)),
        TYPE_TXT => {
            let (mut t, mut i) = (Vec::new(), 0);
            while i < r.len() {
                let l = r[i] as usize;
                t.extend(r.get(i + 1..i + 1 + l).ok_or("a TXT record that ends early")?);
                i += 1 + l;
            }
            Some(String::from_utf8_lossy(&t).into_owned())
        }
        257 if len >= 2 => {
            let tl = r[1] as usize;
            let tag = r.get(2..2 + tl).ok_or_else(short)?;
            Some(format!("{} {} \"{}\"", r[0], String::from_utf8_lossy(tag).to_ascii_lowercase(), String::from_utf8_lossy(&r[2 + tl..])))
        }
        52 if len > 3 => Some(format!("{} {} {} {}", r[0], r[1], r[2], hex(&r[3..]))),
        44 if len > 2 => Some(format!("{} {} {}", r[0], r[1], hex(&r[2..]))),
        43 if len > 4 => Some(format!("{} {} {} {}", u16::from_be_bytes([r[0], r[1]]), r[2], r[3], hex(&r[4..]))),
        35 if len > 4 => {
            let (flags, next) = char_string(r, 4)?;
            let (services, next) = char_string(r, next)?;
            let (regexp, next) = char_string(r, next)?;
            Some(format!("{} {} \"{flags}\" \"{services}\" \"{regexp}\" {}", u16::from_be_bytes([r[0], r[1]]), u16::from_be_bytes([r[2], r[3]]), host(at + next)?))
        }
        64 | 65 if len > 2 => {
            let (target, end) = read_name(m, at + 2)?;
            let target = if target == "." { ".".to_string() } else { target.trim_end_matches('.').to_string() };
            let params = crate::svcb::params_text(m.get(end..at + len).ok_or_else(short)?)?;
            let prio = u16::from_be_bytes([r[0], r[1]]);
            Some(if params.is_empty() { format!("{prio} {target}") } else { format!("{prio} {target} {params}") })
        }
        TYPE_SOA => {
            let (primary, next) = read_name(m, at)?;
            let (mailbox, next) = read_name(m, next)?;
            let serial = m.get(next..next + 4).ok_or_else(short)?.iter().fold(0u32, |s, b| s << 8 | *b as u32);
            Some(format!("{} {} {serial}", primary.trim_end_matches('.'), mailbox.trim_end_matches('.')))
        }
        _ => None,
    })
}

/// One record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// Where the record starts in its message.
    pub start: usize,
    /// Its RDATA, as sent.
    pub rdata: Vec<u8>,
    /// The record's value in its canonical text (model::canon_value), the
    /// TXT strings joined, a name without its final dot.
    pub text: Option<String>,
}

/// A message read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    /// The answer section.
    pub answers: Vec<Record>,
    /// The additional section (a TSIG record is its last).
    pub additional: Vec<Record>,
}

fn u16_at(m: &[u8], at: usize) -> Result<u16, String> {
    m.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| "a DNS message that ends early".to_string())
}

/// A name at `at` (compression followed): the name with its final dot, and
/// where the bytes after it start.
fn read_name(m: &[u8], mut at: usize) -> Result<(String, usize), String> {
    let short = || "a DNS message that ends early".to_string();
    let (mut name, mut after, mut hops) = (String::new(), None, 0);
    loop {
        let len = *m.get(at).ok_or_else(short)? as usize;
        if len & 0xc0 == 0xc0 {
            let to = (len & 0x3f) << 8 | *m.get(at + 1).ok_or_else(short)? as usize;
            after.get_or_insert(at + 2);
            hops += 1;
            if hops > 32 || to >= m.len() {
                return Err("a DNS name that points in circles".into());
            }
            at = to;
        } else if len == 0 {
            return Ok((if name.is_empty() { ".".into() } else { name }, after.unwrap_or(at + 1)));
        } else if len > 63 {
            return Err("a DNS label longer than 63 bytes".into());
        } else {
            let label = m.get(at + 1..at + 1 + len).ok_or_else(short)?;
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            name.push('.');
            at += 1 + len;
        }
    }
}

/// Reads a message: its header, and its answer and additional sections.
pub fn parse(m: &[u8]) -> Result<Message, String> {
    if m.len() < 12 {
        return Err("a DNS message shorter than its header".into());
    }
    let flags = u16_at(m, 2)?;
    let counts = [u16_at(m, 4)?, u16_at(m, 6)?, u16_at(m, 8)?, u16_at(m, 10)?];
    let mut at = 12;
    for _ in 0..counts[0] {
        at = read_name(m, at)?.1 + 4;
    }
    let mut sections: [Vec<Record>; 3] = Default::default();
    for (s, n) in counts[1..].iter().enumerate() {
        for _ in 0..*n {
            let start = at;
            let (name, next) = read_name(m, at)?;
            let (rtype, class, len) = (u16_at(m, next)?, u16_at(m, next + 2)?, u16_at(m, next + 8)? as usize);
            let data_at = next + 10;
            let rdata = m.get(data_at..data_at + len).ok_or("a DNS record longer than its message")?.to_vec();
            let ttl = m.get(next + 4..next + 8).ok_or("a DNS record that ends early")?.iter().fold(0u32, |t, b| t << 8 | *b as u32);
            let text = rdata_text(m, rtype, data_at, len)?;
            sections[s].push(Record { name, rtype, class, ttl, start, rdata, text });
            at = data_at + len;
        }
    }
    let [answers, _, additional] = sections;
    Ok(Message { id: u16_at(m, 0)?, rcode: (flags & 0x000f) as u8, truncated: flags & FLAG_TC != 0, answers, additional })
}

/// What a response code says.
pub fn rcode_word(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR (the server does not read the request)",
        2 => "SERVFAIL (the server failed)",
        3 => "NXDOMAIN (no such name)",
        4 => "NOTIMP (the server does not take dynamic updates)",
        5 => "REFUSED (the server's policy refuses this update — its key, its zone or its record type is not allowed)",
        9 => "NOTAUTH (the server is not authoritative for the zone, or it refuses the key)",
        10 => "NOTZONE (the name is not in the zone)",
        _ => "an error",
    }
}

/// One message over TCP (two bytes of length in front), its answer read.
pub fn exchange_tcp(server: SocketAddr, msg: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let at = |e: &dyn std::fmt::Display| format!("{server}: {e}");
    let mut c = TcpStream::connect_timeout(&server, timeout).map_err(|e| at(&e))?;
    c.set_read_timeout(Some(timeout)).and_then(|()| c.set_write_timeout(Some(timeout))).map_err(|e| at(&e))?;
    let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
    framed.extend(msg);
    c.write_all(&framed).map_err(|e| at(&e))?;
    let mut len = [0u8; 2];
    c.read_exact(&mut len).map_err(|e| at(&e))?;
    let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut answer).map_err(|e| at(&e))?;
    Ok(answer)
}

/// A question asked over UDP; TCP when the answer is truncated or UDP fails.
/// The answer must carry the question's id.
pub fn ask(server: SocketAddr, msg: &[u8], timeout: Duration) -> Result<Message, String> {
    let udp = || -> Result<Vec<u8>, String> {
        let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(timeout.min(Duration::from_secs(3)))).map_err(|e| e.to_string())?;
        sock.connect(server).and_then(|()| sock.send(msg)).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
        Ok(buf[..n].to_vec())
    };
    let answer = match udp().and_then(|a| parse(&a)) {
        Ok(a) if !a.truncated => a,
        _ => parse(&exchange_tcp(server, msg, timeout)?).map_err(|e| format!("{server}: {e}"))?,
    };
    if msg.len() >= 2 && answer.id != u16::from_be_bytes([msg[0], msg[1]]) {
        return Err(format!("{server}: an answer to another question"));
    }
    Ok(answer)
}

/// A TSIG algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsigAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl TsigAlg {
    /// `hmac-sha256` (the default), `hmac-sha384`, `hmac-sha512`. HMAC-MD5
    /// and HMAC-SHA-1 are not spoken.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim_end_matches('.').to_ascii_lowercase().as_str() {
            "hmac-sha256" => Ok(TsigAlg::Sha256),
            "hmac-sha384" => Ok(TsigAlg::Sha384),
            "hmac-sha512" => Ok(TsigAlg::Sha512),
            other => Err(format!("`{other}`: a TSIG algorithm is hmac-sha256, hmac-sha384 or hmac-sha512")),
        }
    }
    pub fn word(self) -> &'static str {
        match self {
            TsigAlg::Sha256 => "hmac-sha256",
            TsigAlg::Sha384 => "hmac-sha384",
            TsigAlg::Sha512 => "hmac-sha512",
        }
    }
    fn hmac(self) -> hmac::Algorithm {
        match self {
            TsigAlg::Sha256 => hmac::HMAC_SHA256,
            TsigAlg::Sha384 => hmac::HMAC_SHA384,
            TsigAlg::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// A TSIG key: its name, its algorithm, its secret (in this process for one
/// command).
pub struct TsigKey {
    pub name: String,
    pub alg: TsigAlg,
    pub secret: Zeroizing<Vec<u8>>,
}

/// The TSIG variables that are signed (RFC 8945 §4.3.3).
fn tsig_variables(key: &TsigKey, time: u64, fudge: u16, error: u16, other: &[u8]) -> Result<Vec<u8>, String> {
    let mut v = name_wire(&key.name)?;
    v.extend(CLASS_ANY.to_be_bytes());
    v.extend(0u32.to_be_bytes());
    v.extend(name_wire(key.alg.word())?);
    v.extend(&time.to_be_bytes()[2..]);
    v.extend(fudge.to_be_bytes());
    v.extend(error.to_be_bytes());
    v.extend((other.len() as u16).to_be_bytes());
    v.extend(other);
    Ok(v)
}

/// Signs `msg` at `time` (seconds since the epoch): the TSIG record is
/// appended, the additional count raised. Returns the signature — the
/// answer's is made over it.
pub fn tsig_sign(msg: &mut Vec<u8>, key: &TsigKey, time: u64) -> Result<Vec<u8>, String> {
    let mut signed = msg.clone();
    signed.extend(tsig_variables(key, time, FUDGE, 0, &[])?);
    let mac = hmac::sign(&hmac::Key::new(key.alg.hmac(), &key.secret), &signed).as_ref().to_vec();
    let mut rdata = name_wire(key.alg.word())?;
    rdata.extend(&time.to_be_bytes()[2..]);
    rdata.extend(FUDGE.to_be_bytes());
    rdata.extend((mac.len() as u16).to_be_bytes());
    rdata.extend(&mac);
    rdata.extend(&msg[0..2]);
    rdata.extend([0u8; 4]);
    let original = msg.len();
    msg.extend(name_wire(&key.name)?);
    msg.extend(TYPE_TSIG.to_be_bytes());
    msg.extend(CLASS_ANY.to_be_bytes());
    msg.extend(0u32.to_be_bytes());
    msg.extend((rdata.len() as u16).to_be_bytes());
    msg.extend(rdata);
    let additional = u16_at(msg, 10)? + 1;
    msg[10..12].copy_from_slice(&additional.to_be_bytes());
    debug_assert!(original < msg.len());
    Ok(mac)
}

/// What a TSIG error code says.
fn tsig_error_word(code: u16) -> &'static str {
    match code {
        16 => "BADSIG (the server computes another signature: the secret differs)",
        17 => "BADKEY (the server does not know the key's name or its algorithm)",
        18 => "BADTIME (the clocks differ by more than the signature allows)",
        22 => "BADTRUNC",
        _ => "a TSIG error",
    }
}

/// The TSIG error an answer carries, in words — whoever signed it or not: a
/// server that refuses a key says so in an unsigned TSIG record.
pub fn tsig_error(parsed: &Message) -> Option<&'static str> {
    let tsig = parsed.additional.last().filter(|r| r.rtype == TYPE_TSIG)?;
    let r = &tsig.rdata;
    let at = read_name(r, 0).ok()?.1;
    let mac_len = u16_at(r, at + 8).ok()? as usize;
    match u16_at(r, at + 12 + mac_len).ok()? {
        0 => None,
        code => Some(tsig_error_word(code)),
    }
}

/// VERIFIES THE ANSWER to a request signed with `key` (`request_mac`, at
/// `now`): the answer's last record is the TSIG of that key and algorithm,
/// its time is within the fudge, and its signature — over the request's
/// signature, the answer and the TSIG variables — is the key's. An answer
/// without a valid signature is no answer of the server.
pub fn tsig_verify(answer: &[u8], parsed: &Message, key: &TsigKey, request_mac: &[u8], now: u64) -> Result<(), String> {
    let tsig = parsed.additional.last().filter(|r| r.rtype == TYPE_TSIG).ok_or("the answer is not signed (no TSIG record)")?;
    if name_wire(&tsig.name)? != name_wire(&key.name)? {
        return Err(format!("the answer is signed with another key ({})", tsig.name));
    }
    let r = &tsig.rdata;
    let (alg, at) = read_name(r, 0)?;
    if alg.trim_end_matches('.') != key.alg.word() {
        return Err(format!("the answer is signed with {} — the key is {}", alg.trim_end_matches('.'), key.alg.word()));
    }
    let short = || "a TSIG record that ends early".to_string();
    let time = r.get(at..at + 6).ok_or_else(short)?.iter().fold(0u64, |t, b| t << 8 | *b as u64);
    let fudge = u16_at(r, at + 6)?;
    let mac_len = u16_at(r, at + 8)? as usize;
    let mac = r.get(at + 10..at + 10 + mac_len).ok_or_else(short)?;
    let after = at + 10 + mac_len;
    let (original_id, error, other_len) = (u16_at(r, after)?, u16_at(r, after + 2)?, u16_at(r, after + 4)? as usize);
    let other = r.get(after + 6..after + 6 + other_len).ok_or_else(short)?;
    if error != 0 {
        return Err(format!("the server answers {}", tsig_error_word(error)));
    }
    if now.abs_diff(time) > fudge.max(1) as u64 {
        return Err(format!("the answer's signature is from another time ({} s off)", now.abs_diff(time)));
    }
    // what was signed: the request's signature, the answer without its TSIG record, the variables
    let mut signed = (request_mac.len() as u16).to_be_bytes().to_vec();
    signed.extend(request_mac);
    let mut body = answer[..tsig.start].to_vec();
    body[0..2].copy_from_slice(&original_id.to_be_bytes());
    let additional = u16_at(&body, 10)?.saturating_sub(1);
    body[10..12].copy_from_slice(&additional.to_be_bytes());
    signed.extend(body);
    signed.extend(tsig_variables(key, time, fudge, error, other)?);
    hmac::verify(&hmac::Key::new(key.alg.hmac(), &key.secret), &signed, mac).map_err(|_| "the answer's signature does not verify with the key — it is not the server's answer".to_string())
}

/// The parts of a TSIG record: algorithm, time, fudge, MAC, original id,
/// error, other data.
struct TsigParts {
    alg: String,
    time: u64,
    fudge: u16,
    mac: Vec<u8>,
    original_id: u16,
    error: u16,
}

fn tsig_parts(tsig: &Record) -> Result<TsigParts, String> {
    let r = &tsig.rdata;
    let (alg, at) = read_name(r, 0)?;
    let short = || "a TSIG record that ends early".to_string();
    let time = r.get(at..at + 6).ok_or_else(short)?.iter().fold(0u64, |t, b| t << 8 | *b as u64);
    let fudge = u16_at(r, at + 6)?;
    let mac_len = u16_at(r, at + 8)? as usize;
    let mac = r.get(at + 10..at + 10 + mac_len).ok_or_else(short)?.to_vec();
    let after = at + 10 + mac_len;
    Ok(TsigParts { alg: alg.trim_end_matches('.').to_string(), time, fudge, mac, original_id: u16_at(r, after)?, error: u16_at(r, after + 2)? })
}

/// VERIFIES A LATER MESSAGE of a transfer (RFC 8945 §5.3.1): its MAC is
/// over the prior MAC, the unsigned messages since, this message without
/// its TSIG and the timers only. Returns its MAC, the next one's prior.
fn tsig_verify_next(answer: &[u8], parsed: &Message, key: &TsigKey, prior_mac: &[u8], unsigned: &[Vec<u8>], now: u64) -> Result<Vec<u8>, String> {
    let tsig = parsed.additional.last().filter(|r| r.rtype == TYPE_TSIG).ok_or("a message of the transfer is not signed")?;
    if name_wire(&tsig.name)? != name_wire(&key.name)? {
        return Err(format!("a message of the transfer is signed with another key ({})", tsig.name));
    }
    let t = tsig_parts(tsig)?;
    if t.alg != key.alg.word() {
        return Err(format!("a message of the transfer is signed with {} — the key is {}", t.alg, key.alg.word()));
    }
    if t.error != 0 {
        return Err(format!("the server answers {}", tsig_error_word(t.error)));
    }
    if now.abs_diff(t.time) > t.fudge.max(1) as u64 {
        return Err(format!("a message's signature is from another time ({} s off)", now.abs_diff(t.time)));
    }
    let mut signed = (prior_mac.len() as u16).to_be_bytes().to_vec();
    signed.extend(prior_mac);
    for u in unsigned {
        signed.extend(u);
    }
    let mut body = answer[..tsig.start].to_vec();
    body[0..2].copy_from_slice(&t.original_id.to_be_bytes());
    let additional = u16_at(&body, 10)?.saturating_sub(1);
    body[10..12].copy_from_slice(&additional.to_be_bytes());
    signed.extend(body);
    signed.extend(&t.time.to_be_bytes()[2..]);
    signed.extend(t.fudge.to_be_bytes());
    hmac::verify(&hmac::Key::new(key.alg.hmac(), &key.secret), &signed, &t.mac).map_err(|_| "a message of the transfer does not verify with the key — it is not the server's".to_string())?;
    Ok(t.mac)
}

/// The MAC of a signed message (after it was verified).
fn tsig_mac(parsed: &Message) -> Result<Vec<u8>, String> {
    let tsig = parsed.additional.last().filter(|r| r.rtype == TYPE_TSIG).ok_or("not signed")?;
    Ok(tsig_parts(tsig)?.mac)
}

/// Reads one length-framed message of a TCP stream.
fn read_framed(c: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len = [0u8; 2];
    c.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut m).map_err(|e| e.to_string())?;
    Ok(m)
}

/// THE ZONE TRANSFER (AXFR, RFC 5936) of `zone` from `server` over TCP:
/// every record of the zone, the SOA first. With a key the request is
/// signed and every answer verified — the first over the request's MAC, the
/// later ones over the prior MAC; the last message must be signed, and at
/// most 99 unsigned messages may stand between two signed ones.
pub fn axfr(server: SocketAddr, zone: &str, key: Option<&TsigKey>, now: u64, timeout: Duration) -> Result<Vec<Record>, String> {
    let at = |e: &dyn std::fmt::Display| format!("AXFR {zone} from {server}: {e}");
    let mut q = question(zone, TYPE_AXFR, false)?;
    let id = u16::from_be_bytes([q[0], q[1]]);
    let request_mac = match key {
        Some(k) => Some(tsig_sign(&mut q, k, now)?),
        None => None,
    };
    let mut c = TcpStream::connect_timeout(&server, timeout).map_err(|e| at(&e))?;
    c.set_read_timeout(Some(timeout)).and_then(|()| c.set_write_timeout(Some(timeout))).map_err(|e| at(&e))?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend(&q);
    c.write_all(&framed).map_err(|e| at(&e))?;
    let mut records: Vec<Record> = Vec::new();
    let mut soas = 0;
    let mut prior: Option<Vec<u8>> = None;
    let mut unsigned: Vec<Vec<u8>> = Vec::new();
    let mut first = true;
    while soas < 2 {
        let raw = read_framed(&mut c).map_err(|e| at(&e))?;
        let p = parse(&raw).map_err(|e| at(&e))?;
        if p.id != id {
            return Err(at(&"an answer to another request"));
        }
        if p.rcode != 0 {
            let tsig = tsig_error(&p).map(|e| format!(" — the server answers {e}")).unwrap_or_default();
            return Err(at(&format!("{}{tsig}", rcode_word(p.rcode))));
        }
        if let (Some(k), Some(rm)) = (key, &request_mac) {
            let signed = p.additional.last().is_some_and(|r| r.rtype == TYPE_TSIG);
            if first {
                tsig_verify(&raw, &p, k, rm, now).map_err(|e| at(&e))?;
                prior = Some(tsig_mac(&p).map_err(|e| at(&e))?);
            } else if signed {
                prior = Some(tsig_verify_next(&raw, &p, k, prior.as_deref().unwrap_or_default(), &unsigned, now).map_err(|e| at(&e))?);
                unsigned.clear();
            } else {
                unsigned.push(raw.clone());
                if unsigned.len() > 99 {
                    return Err(at(&"more than 99 unsigned messages in a row"));
                }
            }
        }
        if first && p.answers.first().map(|r| r.rtype) != Some(TYPE_SOA) {
            return Err(at(&"the transfer does not start with the zone's SOA (not authoritative for it?)"));
        }
        first = false;
        if p.answers.is_empty() {
            return Err(at(&"a message of the transfer without records"));
        }
        for r in p.answers {
            if r.rtype == TYPE_SOA {
                soas += 1;
                if soas == 2 {
                    break;
                }
            }
            records.push(r);
        }
    }
    if key.is_some() && !unsigned.is_empty() {
        return Err(at(&"the transfer's last message is not signed"));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> TsigKey {
        TsigKey { name: "ao-acme.".into(), alg: TsigAlg::Sha256, secret: Zeroizing::new(b"0123456789abcdef0123456789abcdef".to_vec()) }
    }

    #[test]
    fn names_and_txt_strings_take_their_wire_form() {
        assert_eq!(name_wire("_acme-challenge.AO.example.net.").unwrap(), b"\x0f_acme-challenge\x02ao\x07example\x03net\x00");
        assert_eq!(name_wire(".").unwrap(), [0]);
        assert!(name_wire(&format!("{}.net", "a".repeat(64))).is_err());
        assert!(name_wire(&vec!["abcdefgh"; 40].join(".")).is_err());
        let long = "x".repeat(300);
        let r = txt_rdata(&long);
        assert_eq!((r[0], r[256], r.len()), (255, 45, 302));
    }

    #[test]
    fn an_update_reads_back_as_rfc_2136_says() {
        let m = update("example.net", "_acme-challenge.a.example.net", "tok", 60, Change::Add).unwrap();
        // opcode UPDATE, one zone, one update
        assert_eq!((m[2] >> 3, &m[4..12]), (5, &[0, 1, 0, 0, 0, 1, 0, 0][..]));
        // the zone section reads as a question does; the update is in the authority section's place
        let (zone, at) = read_name(&m, 12).unwrap();
        assert_eq!((zone.as_str(), u16_at(&m, at).unwrap(), u16_at(&m, at + 2).unwrap()), ("example.net.", TYPE_SOA, CLASS_IN));
        let (name, at) = read_name(&m, at + 4).unwrap();
        assert_eq!(name, "_acme-challenge.a.example.net.");
        assert_eq!((u16_at(&m, at).unwrap(), u16_at(&m, at + 2).unwrap(), &m[at + 4..at + 8], &m[at + 10..]), (TYPE_TXT, CLASS_IN, &[0, 0, 0, 60][..], &b"\x03tok"[..]));
        let d = update("example.net", "_acme-challenge.a.example.net", "tok", 60, Change::Delete).unwrap();
        let at = d.len() - 14;
        assert_eq!((u16_at(&d, at + 2).unwrap(), &d[at + 4..at + 8]), (CLASS_NONE, &[0, 0, 0, 0][..]), "a delete of one record: class NONE, ttl 0");
    }

    /// An answer as a server builds it: the request's header turned into a
    /// response, signed over the request's signature.
    fn signed_answer(request: &[u8], request_mac: &[u8], key: &TsigKey, time: u64, rcode: u8) -> Vec<u8> {
        let mut a = request[..12].to_vec();
        a[2] |= 0x80;
        a[3] = rcode;
        a[4..12].copy_from_slice(&[0; 8]);
        let mut signed = (request_mac.len() as u16).to_be_bytes().to_vec();
        signed.extend(request_mac);
        signed.extend(&a);
        signed.extend(tsig_variables(key, time, FUDGE, 0, &[]).unwrap());
        let mac = hmac::sign(&hmac::Key::new(key.alg.hmac(), &key.secret), &signed);
        let mut rdata = name_wire(key.alg.word()).unwrap();
        rdata.extend(&time.to_be_bytes()[2..]);
        rdata.extend(FUDGE.to_be_bytes());
        rdata.extend((mac.as_ref().len() as u16).to_be_bytes());
        rdata.extend(mac.as_ref());
        rdata.extend(&a[0..2]);
        rdata.extend([0u8; 4]);
        a.extend(name_wire(&key.name).unwrap());
        a.extend(TYPE_TSIG.to_be_bytes());
        a.extend(CLASS_ANY.to_be_bytes());
        a.extend(0u32.to_be_bytes());
        a.extend((rdata.len() as u16).to_be_bytes());
        a.extend(rdata);
        a[11] = 1;
        a
    }

    #[test]
    fn a_request_is_signed_and_only_the_keys_answer_is_taken() {
        let k = key();
        let mut m = update("example.net", "_acme-challenge.a.example.net", "tok", 60, Change::Add).unwrap();
        let unsigned = m.clone();
        let mac = tsig_sign(&mut m, &k, 1_800_000_000).unwrap();
        assert_eq!(mac.len(), 32);
        let p = parse(&m).unwrap();
        let t = p.additional.last().unwrap();
        assert_eq!((t.name.as_str(), t.rtype, t.class, t.start), ("ao-acme.", TYPE_TSIG, CLASS_ANY, unsigned.len()));
        // the signature is over the message as it was before the record, and the variables
        let mut signed = unsigned.clone();
        signed.extend(tsig_variables(&k, 1_800_000_000, FUDGE, 0, &[]).unwrap());
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &k.secret), &signed, &mac).unwrap();

        let answer = signed_answer(&m, &mac, &k, 1_800_000_002, 0);
        let parsed = parse(&answer).unwrap();
        tsig_verify(&answer, &parsed, &k, &mac, 1_800_000_010).unwrap();
        // another secret, a changed answer, another time, no signature: each refused
        let other = TsigKey { secret: Zeroizing::new(b"another-secret-another-secret-00".to_vec()), ..key() };
        assert!(tsig_verify(&answer, &parsed, &other, &mac, 1_800_000_010).unwrap_err().contains("does not verify"));
        let mut changed = answer.clone();
        changed[3] = 5;
        assert!(tsig_verify(&changed, &parse(&changed).unwrap(), &k, &mac, 1_800_000_010).is_err());
        assert!(tsig_verify(&answer, &parsed, &k, &mac, 1_800_009_999).unwrap_err().contains("another time"));
        assert!(tsig_verify(&answer, &parsed, &k, b"not-the-request's-signature-0000", 1_800_000_010).is_err());
        let bare = &answer[..12];
        let mut bare = bare.to_vec();
        bare[11] = 0;
        assert!(tsig_verify(&bare, &parse(&bare).unwrap(), &k, &mac, 1_800_000_010).unwrap_err().contains("not signed"));
        assert_eq!(tsig_error(&parsed), None);
        // a server that refuses the key answers unsigned, the TSIG error in the record (RFC 8945 §5.3.2)
        let mut refused = m[..12].to_vec();
        refused[2] |= 0x80;
        refused[3] = 9;
        refused[4..12].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        refused.extend(name_wire("some-key").unwrap());
        refused.extend([0, 250, 0, 255, 0, 0, 0, 0]);
        let mut rdata = name_wire("hmac-sha256").unwrap();
        rdata.extend([0, 0, 0x6b, 0x49, 0xd2, 0, 1, 0x2c, 0, 0]);
        rdata.extend(&m[0..2]);
        rdata.extend([0, 17, 0, 0]);
        refused.extend((rdata.len() as u16).to_be_bytes());
        refused.extend(rdata);
        let p = parse(&refused).unwrap();
        assert_eq!(p.rcode, 9);
        assert!(tsig_error(&p).unwrap().starts_with("BADKEY"));
    }

    #[test]
    fn an_answer_is_read_with_its_compressed_names() {
        // a TXT answer: the question, then two records whose names point back at it
        let mut m = header(7, 0x8400, [1, 2, 0, 0]);
        m.extend(name_wire("_acme-challenge.a.example.net").unwrap());
        m.extend(TYPE_TXT.to_be_bytes());
        m.extend(CLASS_IN.to_be_bytes());
        for v in ["one", "two"] {
            m.extend([0xc0, 12]);
            m.extend(TYPE_TXT.to_be_bytes());
            m.extend(CLASS_IN.to_be_bytes());
            m.extend(60u32.to_be_bytes());
            let r = txt_rdata(v);
            m.extend((r.len() as u16).to_be_bytes());
            m.extend(r);
        }
        let p = parse(&m).unwrap();
        assert_eq!((p.id, p.rcode, p.truncated), (7, 0, false));
        assert_eq!(
            p.answers.iter().map(|r| (r.name.as_str(), r.text.as_deref().unwrap())).collect::<Vec<_>>(),
            vec![("_acme-challenge.a.example.net.", "one"), ("_acme-challenge.a.example.net.", "two")]
        );
        // a pointer to itself, a record past the end: refused, no loop, no panic
        let mut looped = header(7, 0x8400, [0, 1, 0, 0]);
        looped.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(parse(&looped).is_err());
        assert!(parse(&m[..m.len() - 2]).is_err());
        assert!(parse(&[0; 5]).is_err());
    }

    // tests: create record
    // tests: delete record
    // tests: set ttl
    #[test]
    fn every_managed_type_writes_and_reads_its_canonical_value() {
        use crate::model::RType;
        for (t, v) in [
            (RType::A, "192.0.2.1"),
            (RType::Aaaa, "2001:db8::1"),
            (RType::Cname, "ao01.example.net"),
            (RType::Ns, "pns31.cloudns.net"),
            (RType::Ptr, "host.example.net"),
            (RType::Mx, "10 mail.example.net"),
            (RType::Srv, "10 5 443 sip.example.net"),
            (RType::Caa, "0 issue \"letsencrypt.org\""),
            (RType::Txt, "v=spf1 -all"),
            (RType::Tlsa, "3 1 1 0a1b2c3d"),
            (RType::Sshfp, "4 2 9f86d081884c7d65"),
            (RType::Ds, "2371 13 2 1f987cc6"),
            (RType::Naptr, "100 10 \"s\" \"SIP+D2U\" \"\" _sip._udp.example.net"),
            (RType::Svcb, "1 svc.example.net alpn=h2,h3 port=8443"),
            (RType::Https, "1 . alpn=h3 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"),
            (RType::Https, "0 cdn.example.org"),
        ] {
            assert_eq!(crate::model::canon_value("example.net", t, v).unwrap(), v, "{t} {v} is canonical");
            let rdata = rdata_of(t, v).unwrap();
            let mut m = header(1, 0x8400, [0, 1, 0, 0]);
            m.extend(name_wire("x.example.net").unwrap());
            m.extend(t.code().to_be_bytes());
            m.extend(CLASS_IN.to_be_bytes());
            m.extend(300u32.to_be_bytes());
            m.extend((rdata.len() as u16).to_be_bytes());
            m.extend(&rdata);
            let p = parse(&m).unwrap();
            assert_eq!((p.answers[0].text.as_deref(), p.answers[0].ttl), (Some(v), 300), "{t}");
        }
        assert!(rdata_of(RType::Alias, "cdn.example.org").unwrap_err().contains("no wire form"));
    }

    /// A transfer as a server sends it: `messages` of records, the first
    /// signed over the request's MAC, every later one signed when `signed[i]`.
    fn transfer(request: &[u8], key: &TsigKey, messages: Vec<Vec<(String, u16, Vec<u8>)>>, signed: Vec<bool>, time: u64) -> Vec<Vec<u8>> {
        let req = parse(request).unwrap();
        let request_mac = tsig_parts(req.additional.last().unwrap()).unwrap().mac;
        let (mut out, mut prior, mut unsigned): (Vec<Vec<u8>>, Vec<u8>, Vec<Vec<u8>>) = (Vec::new(), request_mac, Vec::new());
        for (i, recs) in messages.into_iter().enumerate() {
            let mut a = header(u16::from_be_bytes([request[0], request[1]]), 0x8400, [0, recs.len() as u16, 0, 0]);
            for (n, t, rd) in recs {
                a.extend(name_wire(&n).unwrap());
                a.extend(t.to_be_bytes());
                a.extend(CLASS_IN.to_be_bytes());
                a.extend(60u32.to_be_bytes());
                a.extend((rd.len() as u16).to_be_bytes());
                a.extend(rd);
            }
            if !signed[i] {
                unsigned.push(a.clone());
                out.push(a);
                continue;
            }
            let mut data = (prior.len() as u16).to_be_bytes().to_vec();
            data.extend(&prior);
            for u in unsigned.drain(..) {
                data.extend(u);
            }
            data.extend(&a);
            if i == 0 {
                data.extend(tsig_variables(key, time, FUDGE, 0, &[]).unwrap());
            } else {
                data.extend(&time.to_be_bytes()[2..]);
                data.extend(FUDGE.to_be_bytes());
            }
            let mac = hmac::sign(&hmac::Key::new(key.alg.hmac(), &key.secret), &data).as_ref().to_vec();
            let mut rdata = name_wire(key.alg.word()).unwrap();
            rdata.extend(&time.to_be_bytes()[2..]);
            rdata.extend(FUDGE.to_be_bytes());
            rdata.extend((mac.len() as u16).to_be_bytes());
            rdata.extend(&mac);
            rdata.extend(&a[0..2]);
            rdata.extend([0u8; 4]);
            a.extend(name_wire(&key.name).unwrap());
            a.extend(TYPE_TSIG.to_be_bytes());
            a.extend(CLASS_ANY.to_be_bytes());
            a.extend(0u32.to_be_bytes());
            a.extend((rdata.len() as u16).to_be_bytes());
            a.extend(rdata);
            a[11] = 1;
            prior = mac;
            out.push(a);
        }
        out
    }

    fn serve(answer: impl FnOnce(Vec<u8>) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let q = read_framed(&mut c).unwrap();
            for m in answer(q) {
                let mut f = (m.len() as u16).to_be_bytes().to_vec();
                f.extend(m);
                let _ = c.write_all(&f);
            }
        });
        at
    }

    // tests: list records
    // tests: import zone
    #[test]
    fn a_signed_transfer_is_read_and_every_message_verified() {
        let soa = || {
            let mut r = name_wire("ns.example.net").unwrap();
            r.extend(name_wire("admin.example.net").unwrap());
            r.extend([0, 0, 0, 7, 0, 0, 14, 16, 0, 0, 2, 88, 0, 1, 81, 128, 0, 0, 0, 60]);
            ("example.net".to_string(), TYPE_SOA, r)
        };
        let a = |n: &str, ip: [u8; 4]| (n.to_string(), 1u16, ip.to_vec());
        let now = 1_800_000_000;
        let msgs = move || vec![vec![soa(), a("www.example.net", [192, 0, 2, 1])], vec![a("www.example.net", [192, 0, 2, 2])], vec![a("x.example.net", [192, 0, 2, 3]), soa()]];
        let k = key();
        let k2 = TsigKey { name: k.name.clone(), alg: k.alg, secret: k.secret.clone() };
        let at = serve(move |q| transfer(&q, &k2, msgs(), vec![true, false, true], now));
        let recs = axfr(at, "example.net", Some(&k), now, Duration::from_secs(5)).unwrap();
        assert_eq!(
            recs.iter().map(|r| (r.name.as_str(), r.rtype, r.text.clone().unwrap())).collect::<Vec<_>>(),
            vec![
                ("example.net.", TYPE_SOA, "ns.example.net admin.example.net 7".to_string()),
                ("www.example.net.", 1, "192.0.2.1".into()),
                ("www.example.net.", 1, "192.0.2.2".into()),
                ("x.example.net.", 1, "192.0.2.3".into())
            ]
        );
        // the last message unsigned: refused
        let k3 = TsigKey { name: k.name.clone(), alg: k.alg, secret: k.secret.clone() };
        let at = serve(move |q| transfer(&q, &k3, msgs(), vec![true, false, false], now));
        assert!(axfr(at, "example.net", Some(&k), now, Duration::from_secs(5)).unwrap_err().contains("last message is not signed"));
        // signed with another secret: refused
        let other = TsigKey { name: k.name.clone(), alg: k.alg, secret: Zeroizing::new(b"another-secret-another-secret-00".to_vec()) };
        let at = serve(move |q| transfer(&q, &other, msgs(), vec![true, true, true], now));
        assert!(axfr(at, "example.net", Some(&k), now, Duration::from_secs(5)).unwrap_err().contains("does not verify"));
    }
}
