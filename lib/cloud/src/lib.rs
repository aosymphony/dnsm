//! THE CLOUD DNS PROVIDERS: a zone's records read and written through the
//! HTTP APIs of four cloud DNS services, each behind dnsm's one provider seam
//! ([`dnsm_core::provider::Provider`]):
//!
//! - [`route53`] — Amazon Route 53: hosted zones of record sets, changed in
//!   batches (UPSERT | DELETE of a whole set), every request signed SigV4
//!   ([`fndn_prim::sigv4`]), GetChange INSYNC as the zone's published answer;
//! - [`azure`] — Azure DNS: record sets of a zone in a resource group,
//!   PUT whole or DELETE, a bearer token from Entra ID (client credentials);
//! - [`google`] — Google Cloud DNS: resource record sets of a managed zone,
//!   changed by a change of deletions and additions, a bearer token for a
//!   service account (a JWT signed RS256 by aws-lc-rs) or one minted
//!   elsewhere, changes.get `done` as the zone's published answer;
//! - [`cloudflare`] — Cloudflare: one record at a time, an API token.
//!
//! THREE OF THEM HOLD SETS (Route 53, Azure, Google): one name and one type
//! is one record set with one time to live. Adding a record reads its set
//! and writes the set with the value added; removing one writes the set
//! without it, or deletes the set when it was the last; a time to live is
//! the set's ([`sets`]).
//!
//! COMMON TO ALL ([`http`]): the endpoints are configurable (a stand-in on
//! the loopback may speak plain http; anything else is https), every call is
//! bounded by the command's timeout, a refusal is said in the service's own
//! words with what it means for the estate (the login refused, no rights to
//! the zone, the rate limit — waited out and asked again), and no secret
//! stands in any message: every secret read is struck from every text this
//! crate says. Records of a type dnsm does not manage (SOA, alias records,
//! routing-policy sets, …) are left out of `list_records` and never touched.

/// THE TYPES the cloud providers read and write: the nine every provider
/// has. HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS and ALIAS are left unmanaged
/// (not listed, not written) until each provider's form of them is built.
pub const TYPES: [dnsm_core::model::RType; 9] = {
    use dnsm_core::model::RType::*;
    [A, Aaaa, Cname, Txt, Mx, Caa, Srv, Ns, Ptr]
};

/// A record of a type the cloud providers do not write is refused before any call.
pub fn writes(kind: &str, t: dnsm_core::model::RType) -> Result<(), String> {
    if TYPES.contains(&t) {
        return Ok(());
    }
    Err(format!("{kind}: {t} records are not written by this provider ({} only)", TYPES.iter().map(|t| t.word()).collect::<Vec<_>>().join(", ")))
}

/// Refuses a change of a set the provider holds in a form dnsm does not change.
pub(crate) fn not_left(left: &dnsm_core::provider::Leaves, kind: &str, name: &str, t: dnsm_core::model::RType) -> Result<(), String> {
    match left.all().into_iter().find(|l| l.name == name && l.rtype == t.word()) {
        Some(l) => Err(format!("{kind}: {name} {t} is there as {}, dnsm does not change it", l.why)),
        None => Ok(()),
    }
}

pub mod azure;
pub mod cloudflare;
pub mod google;
pub mod http;
pub mod route53;
pub mod sets;
pub mod xml;

pub use azure::{Azure, AzureConfig};
pub use cloudflare::{Cloudflare, CloudflareConfig};
pub use google::{Google, GoogleConfig};
pub use route53::{Route53, Route53Config};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod types_tests {
    use dnsm_core::model::RType;

    // tests: create record
    #[test]
    fn the_newer_types_are_refused_before_any_call() {
        for t in [RType::Https, RType::Svcb, RType::Tlsa, RType::Sshfp, RType::Naptr, RType::Ds, RType::Alias] {
            let e = crate::writes("route53", t).unwrap_err();
            assert!(e.starts_with(&format!("route53: {t} records are not written")), "{e}");
        }
        for t in crate::TYPES {
            assert!(crate::writes("azure", t).is_ok(), "{t}");
        }
    }
}
