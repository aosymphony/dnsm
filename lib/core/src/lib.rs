//! dnsm-core — the model, the desired state, the plan, the provider seam,
//! the DNS messages, the check against the authoritative servers, zone
//! files, the audit and the challenge hook of the family dnsm (DNS
//! management). See the workspace's Cargo.toml for the crates around it.

pub mod audit;
pub mod challenge;
pub mod check;
pub mod config;
pub mod desired;
pub mod dnssec;
pub mod kube;
pub mod model;
pub mod plan;
pub mod provider;
pub mod secret;
pub mod svcb;
pub mod wire;
pub mod zonefile;

pub use model::{RType, Record, ZoneInfo};
pub use provider::Provider;
