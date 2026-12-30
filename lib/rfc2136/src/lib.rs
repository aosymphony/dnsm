//! THE RFC 2136 PROVIDER: any name server that takes TSIG-signed dynamic
//! updates (RFC 2136, RFC 8945) — BIND (`update-policy`, `allow-transfer`
//! for the key), Knot, PowerDNS (`dnsupdate=yes`), Windows DNS. Taken over
//! from cert's dns-01 driver (one TXT record) and widened:
//!
//! - READ: the zone's records by a zone transfer (AXFR over TCP), signed with
//!   the key, every message of the answer verified;
//! - WRITE: one signed update per change to the zone's primary (`server`),
//!   its signed answer checked — a set-ttl is a delete and an add in ONE
//!   update (the server applies both or neither);
//! - the zones: an RFC 2136 server lists none — they are the zones
//!   dnsm.yaml gives this provider.
//!
//! The key's secret is named by reference (base64, as `tsig-keygen` writes
//! it) and read when the provider is made.
//!
//! UNSIGNED (`unsigned: true`, no key): updates and the zone transfer are
//! sent without TSIG — for a server that admits by address only (Windows
//! DNS with a zone taking nonsecure updates and transfers to listed
//! servers; a lab BIND with `allow-update { 127.0.0.1; }`). Anyone the
//! server admits by address can then change the zone: said by `list
//! providers`, never the default. Windows DNS's own secure updates
//! (GSS-TSIG, Kerberos) are not spoken.

use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dnsm_core::model::{canon_value, rel_name, RType, Record, ZoneInfo};
use dnsm_core::provider::{Leaves, LeftOut, Provider};
use dnsm_core::wire::{self, Change, Rr, TsigAlg, TsigKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

fn default_alg() -> String {
    "hmac-sha256".into()
}

/// An RFC 2136 provider's configuration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rfc2136Config {
    /// The zone's primary, where updates go: `host:port` or `host` (53).
    pub server: String,
    /// The TSIG key's name, as the server knows it (empty only when unsigned).
    #[serde(default)]
    pub key_name: String,
    /// `hmac-sha256` (the default), `hmac-sha384` or `hmac-sha512`.
    #[serde(default = "default_alg")]
    pub algorithm: String,
    /// The reference to the key's secret (base64; empty only when unsigned).
    #[serde(default)]
    pub secret_ref: String,
    /// true: no TSIG — updates and transfers admitted by the server by
    /// address alone (key_name and secret_ref then absent).
    #[serde(default)]
    pub unsigned: bool,
    /// The server the zone is transferred from; empty = `server`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transfer_server: String,
}

fn check_server(key: &str, s: &str) -> Result<(), String> {
    if s.is_empty() || s.contains(char::is_whitespace) || s.contains('/') {
        Err(format!("rfc2136 {key} `{s}`: a host or host:port"))
    } else {
        Ok(())
    }
}

impl Rfc2136Config {
    /// Reads the entry's keys.
    pub fn from_options(options: &serde_yaml::Mapping) -> Result<Rfc2136Config, String> {
        let c: Rfc2136Config = serde_yaml::from_value(serde_yaml::Value::Mapping(options.clone())).map_err(|e| format!("rfc2136: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// A server, a key name, an algorithm spoken, a reference.
    pub fn validate(&self) -> Result<(), String> {
        check_server("server", &self.server)?;
        if !self.transfer_server.is_empty() {
            check_server("transfer_server", &self.transfer_server)?;
        }
        if self.unsigned {
            if !self.key_name.is_empty() || !self.secret_ref.is_empty() {
                return Err("rfc2136 unsigned: true takes no key_name and no secret_ref — a key is either used or not".into());
            }
            return Ok(());
        }
        wire::name_wire(&self.key_name).ok().filter(|n| n.len() > 1).ok_or_else(|| format!("rfc2136 key_name `{}`: the TSIG key's name (or unsigned: true)", self.key_name))?;
        TsigAlg::parse(&self.algorithm).map_err(|e| format!("rfc2136 algorithm {e}"))?;
        dnsm_core::secret::check("rfc2136 secret_ref", &self.secret_ref)
    }
}

fn address(s: &str) -> Result<SocketAddr, String> {
    let found = if s.parse::<std::net::IpAddr>().is_ok() || !s.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
        (s.trim_matches(['[', ']']), 53).to_socket_addrs()
    } else {
        s.to_socket_addrs()
    };
    found.map_err(|e| format!("rfc2136 {s}: {e}"))?.next().ok_or_else(|| format!("rfc2136 {s}: no address"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Before the bytes of a record kept as read in its id.
const RDATA: &str = "rdata:";

/// The provider of one entry.
pub struct Rfc2136 {
    server: String,
    transfer: String,
    /// None: unsigned.
    key: Option<TsigKey>,
    timeout: Duration,
    left: Leaves,
}

impl Rfc2136 {
    /// The provider, its key read from its reference now.
    pub fn new(cfg: &Rfc2136Config, timeout_secs: u64) -> Result<Self, String> {
        cfg.validate()?;
        let transfer = if cfg.transfer_server.is_empty() { cfg.server.clone() } else { cfg.transfer_server.clone() };
        if cfg.unsigned {
            return Ok(Rfc2136 { server: cfg.server.clone(), transfer, key: None, timeout: Duration::from_secs(timeout_secs), left: Leaves::default() });
        }
        let text = dnsm_core::secret::read("rfc2136 secret_ref", &cfg.secret_ref, "a TSIG key")?;
        let secret = Zeroizing::new(STANDARD.decode(text.trim()).map_err(|_| format!("rfc2136 secret_ref {}: not base64 (the secret as tsig-keygen writes it)", cfg.secret_ref))?);
        if secret.is_empty() {
            return Err(format!("rfc2136 secret_ref {}: an empty key", cfg.secret_ref));
        }
        let alg = TsigAlg::parse(&cfg.algorithm)?;
        Ok(Rfc2136 { server: cfg.server.clone(), transfer, key: Some(TsigKey { name: cfg.key_name.clone(), alg, secret }), timeout: Duration::from_secs(timeout_secs), left: Leaves::default() })
    }

    /// One signed update of `zone`, its signed answer checked.
    fn send(&self, zone: &str, what: &str, rrs: &[Rr]) -> Result<(), String> {
        let said = |why: &dyn std::fmt::Display| format!("rfc2136 {what} at {}: {why}", self.server);
        let t = now();
        let mut msg = wire::update_rrs(zone, rrs).map_err(|e| said(&e))?;
        let mac = match &self.key {
            Some(k) => Some(wire::tsig_sign(&mut msg, k, t).map_err(|e| said(&e))?),
            None => None,
        };
        let answer = wire::exchange_tcp(address(&self.server)?, &msg, self.timeout).map_err(|e| said(&e))?;
        let parsed = wire::parse(&answer).map_err(|e| said(&e))?;
        if parsed.id != u16::from_be_bytes([msg[0], msg[1]]) {
            return Err(said(&"an answer to another request"));
        }
        if parsed.rcode != 0 {
            let tsig = wire::tsig_error(&parsed).map(|e| format!(" — the server answers {e}")).unwrap_or_default();
            return Err(said(&format!("{}{tsig}", wire::rcode_word(parsed.rcode))));
        }
        match (&self.key, mac) {
            (Some(k), Some(mac)) => wire::tsig_verify(&answer, &parsed, k, &mac, t).map_err(|e| said(&e)),
            _ => Ok(()),
        }
    }

    fn rr(&self, zone: &str, r: &Record, ttl: u32, change: Change) -> Result<Rr, String> {
        let as_read = r.id.as_deref().filter(|_| change == Change::Delete).and_then(|i| i.strip_prefix(RDATA));
        let rdata = match as_read {
            Some(h) => wire::unhex(h)?,
            None => wire::rdata_of(r.rtype, &r.value)?,
        };
        Ok(Rr { fqdn: r.fqdn(zone), rtype: r.rtype.code(), ttl, rdata, change })
    }
}

impl Provider for Rfc2136 {
    fn kind(&self) -> &'static str {
        "rfc2136"
    }

    fn no_signing(&self) -> String {
        "rfc2136: a dynamic update carries records, not keys: the server signs by its own setting (BIND: dnssec-policy), then check dnssec".into()
    }

    fn list_zones(&self) -> Result<Vec<ZoneInfo>, String> {
        Ok(Vec::new())
    }

    fn list_records(&self, zone: &str) -> Result<Vec<Record>, String> {
        let all = wire::axfr(address(&self.transfer)?, zone, self.key.as_ref(), now(), self.timeout).map_err(|e| format!("rfc2136 {e}"))?;
        let mut out = Vec::new();
        self.left.begin();
        for r in all {
            let Some(t) = RType::of_code(r.rtype) else { continue };
            let Some(text) = r.text else { continue };
            let read = rel_name(zone, &r.name).and_then(|name| Ok((name, canon_value(zone, t, &text)?)));
            match read {
                Ok((name, value)) => {
                    // a server removes a record by its exact bytes: one written in another way (a long text split
                    // elsewhere) is kept as it is
                    let id = (wire::rdata_of(t, &value).ok().as_deref() != Some(r.rdata.as_slice()) && t == RType::Txt).then(|| format!("{RDATA}{}", wire::hex(&r.rdata)));
                    out.push(Record { name, rtype: t, value, ttl: r.ttl, id });
                }
                Err(e) => self.left.push(zone, &r.name, t.word(), &e),
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn left_out(&self) -> Vec<LeftOut> {
        self.left.all()
    }

    fn add(&self, zone: &str, record: &Record) -> Result<Option<String>, String> {
        let rr = self.rr(zone, record, record.ttl, Change::Add)?;
        self.send(zone, &format!("add {}", record.line()), &[rr]).map(|_| None)
    }

    fn remove(&self, zone: &str, record: &Record) -> Result<(), String> {
        let rr = self.rr(zone, record, 0, Change::Delete)?;
        self.send(zone, &format!("remove {}", record.line()), &[rr])
    }

    fn set_ttl(&self, zone: &str, record: &Record, ttl: u32) -> Result<(), String> {
        let del = self.rr(zone, record, 0, Change::Delete)?;
        let add = self.rr(zone, record, ttl, Change::Add)?;
        self.send(zone, &format!("set-ttl {} → {ttl}", record.line()), &[del, add])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // tests: list providers
    #[test]
    fn a_key_is_a_name_an_algorithm_and_a_referenced_secret() {
        let ok = "server: ns1.example.net\nkey_name: ao-dnsm\nsecret_ref: 'file:/appl/ao/config/secrets/dnsm/tsig-ao-dnsm'\n";
        let c = Rfc2136Config::from_options(&serde_yaml::from_str(ok).unwrap()).unwrap();
        assert_eq!(c.algorithm, "hmac-sha256");
        let u = Rfc2136Config::from_options(&serde_yaml::from_str("server: 192.0.2.53\nunsigned: true\n").unwrap()).unwrap();
        assert!(u.unsigned && Rfc2136::new(&u, 2).unwrap().key.is_none());
        assert!(Rfc2136Config::from_options(&serde_yaml::from_str("server: 192.0.2.53\n").unwrap()).unwrap_err().contains("or unsigned: true"));
        for (what, y) in [
            ("a secret written in", ok.replace("'file:/appl/ao/config/secrets/dnsm/tsig-ao-dnsm'", "c2VjcmV0")),
            ("hmac-md5", format!("{ok}algorithm: hmac-md5\n")),
            ("no key name", ok.replace("ao-dnsm\n", "''\n")),
            ("a server with a path", ok.replace("ns1.example.net", "ns1.example.net/x")),
            ("an unknown key", format!("{ok}secret: c2VjcmV0\n")),
            ("unsigned with a key", format!("{ok}unsigned: true\n")),
        ] {
            let r = Rfc2136Config::from_options(&serde_yaml::from_str(&y).unwrap());
            assert!(r.is_err(), "{what} must be refused");
            assert!(!r.unwrap_err().contains("c2VjcmV0"), "{what}: the refusal repeats the value");
        }
    }

    // tests: create record
    // tests: delete record
    // tests: set ttl
    #[test]
    fn a_secret_that_is_not_base64_is_refused_unrepeated_and_a_dead_server_is_said() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tsig");
        std::fs::write(&p, "not base64 !!\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let y = format!("server: '127.0.0.1:9'\nkey_name: ao-dnsm\nsecret_ref: 'file:{}'\n", p.display());
        let cfg = Rfc2136Config::from_options(&serde_yaml::from_str(&y).unwrap()).unwrap();
        let e = Rfc2136::new(&cfg, 2).err().unwrap();
        assert!(e.contains("not base64") && !e.contains("!!"), "{e}");
        std::fs::write(&p, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n").unwrap();
        let r = Rfc2136::new(&cfg, 2).unwrap();
        let rec = Record::new("example.net", "www", RType::A, "192.0.2.1", 300).unwrap();
        let e = r.add("example.net", &rec).unwrap_err();
        assert!(e.starts_with("rfc2136 add www 300 A 192.0.2.1 at 127.0.0.1:9: "), "{e}");
        assert!(r.list_records("example.net").unwrap_err().starts_with("rfc2136 AXFR example.net from 127.0.0.1:9: "));
        assert!(r.list_zones().unwrap().is_empty());
    }

    // tests: delete record
    #[test]
    fn a_text_split_in_another_way_is_removed_by_its_own_bytes() {
        let u = Rfc2136Config::from_options(&serde_yaml::from_str("server: 192.0.2.53\nunsigned: true\n").unwrap()).unwrap();
        let p = Rfc2136::new(&u, 2).unwrap();
        // "abc" "def", as the zone holds it; dnsm itself would write "abcdef"
        let rdata = [3, b'a', b'b', b'c', 3, b'd', b'e', b'f'];
        let r = Record { id: Some(format!("{RDATA}{}", wire::hex(&rdata))), ..Record::new("example.net", "k", RType::Txt, "abcdef", 300).unwrap() };
        assert_eq!(p.rr("example.net", &r, 0, Change::Delete).unwrap().rdata, rdata);
        assert_eq!(p.rr("example.net", &r, 60, Change::Add).unwrap().rdata, wire::txt_rdata("abcdef"));
    }
}
