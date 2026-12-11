//! THE CHALLENGE HOOK: what an ACME `dns-01` order needs of a DNS provider —
//! the TXT record `_acme-challenge.<name>` published beside what the name
//! holds, waited for, and exactly that record removed after. cert's dns-01
//! driver stands on this seam once it moves from its own ClouDNS and RFC 2136
//! clients to dnsm's providers: one client per provider in the fleet.

use crate::model::{RType, Record};
use crate::provider::Provider;

/// One TXT record of a challenge: where and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    /// The record's name (`_acme-challenge.ao.example.net`, no final dot).
    pub fqdn: String,
    /// The zone it lives in (`example.net`).
    pub zone: String,
    /// The digest of the key authorization, base64url.
    pub value: String,
    pub ttl: u32,
}

impl TxtRecord {
    /// The record as dnsm's model holds it.
    pub fn record(&self) -> Result<Record, String> {
        Record::new(&self.zone, &format!("{}.", self.fqdn), RType::Txt, &self.value, self.ttl)
    }
}

/// Publishes `t` at `provider` (added beside the name's other TXT records).
pub fn set_txt(provider: &dyn Provider, t: &TxtRecord) -> Result<(), String> {
    provider.add(&t.zone, &t.record()?).map(|_| ())
}

/// Removes exactly `t` — found by its value among the name's records when
/// the provider needs its id; nothing there is no error.
pub fn clear_txt(provider: &dyn Provider, t: &TxtRecord) -> Result<(), String> {
    let want = t.record()?;
    match provider.list_records(&t.zone)?.into_iter().find(|r| r.key() == want.key()) {
        Some(r) => provider.remove(&t.zone, &r),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Memory;

    // tests: create record
    // tests: delete record
    #[test]
    fn a_challenge_record_is_added_and_exactly_it_removed() {
        let other = Record::new("example.net", "_acme-challenge.ao", RType::Txt, "another-order", 60).unwrap();
        let m = Memory::with("example.net", vec![other.clone()]);
        let t = TxtRecord { fqdn: "_acme-challenge.ao.example.net".into(), zone: "example.net".into(), value: "digest".into(), ttl: 60 };
        set_txt(&m, &t).unwrap();
        assert_eq!(m.list_records("example.net").unwrap().len(), 2);
        clear_txt(&m, &t).unwrap();
        clear_txt(&m, &t).unwrap();
        let left = m.list_records("example.net").unwrap();
        assert_eq!(left.iter().map(|r| r.value.as_str()).collect::<Vec<_>>(), ["another-order"]);
    }
}
