//! THE AUDIT of every change dnsm makes at a provider: one JSON object per
//! line in `$AO_DATA/dnsm/audit.jsonl`, each line carrying the SHA-256 link
//! of the line before (`prev`) — the fleet's journal
//! ([`fndn_prim::journal`], chain `AUDIT`, mode 0600), the pattern of cert's
//! dns-01 audit. A line holds who, when, the zone, the change, the plan's
//! digest, the approval and the outcome — never a secret.

use std::path::Path;

use fndn_prim::journal::{Chain, Journal};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::plan::Change;

/// The time now as an audit line writes it (RFC 3339, UTC).
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The account a change is made as (`AO_USER`, else the login).
pub fn account() -> String {
    ["AO_USER", "USER", "LOGNAME"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty())).unwrap_or_else(|| "unknown".into())
}

/// Appends `object` to the audit file at `path`, its `prev` link set under
/// the journal's lock.
pub fn append(path: &Path, object: &Value) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    Journal::open(path, Chain::AUDIT).append_object(&object.to_string()).map(|_| ())
}

/// Whether a line can be appended to the audit at `path` (looked at before a change is made).
pub fn writable(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let there = path.exists();
    std::fs::OpenOptions::new().append(true).create(true).open(path)?;
    if !there {
        // the journal makes its file itself, with its mode
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// The line of a switch of a zone's signing.
pub fn signing_line(zone: &str, provider: &str, on: bool, digest: &str, approval: &str, error: &str) -> Value {
    let mut v = json!({
        "at": now_rfc3339(),
        "by": account(),
        "action": if on { "sign" } else { "unsign" },
        "zone": zone,
        "provider": provider,
        "name": "@",
        "type": "DNSSEC",
        "value": if on { "on" } else { "off" },
        "digest": digest,
        "outcome": if error.is_empty() { "applied" } else { "failed" },
    });
    for (k, t) in [("approval", approval), ("error", error)] {
        if !t.is_empty() {
            v[k] = json!(t);
        }
    }
    v
}

/// The line of a weight that was changed.
#[allow(clippy::too_many_arguments)]
pub fn weight_line(zone: &str, provider: &str, of: &crate::provider::Steer, weight: u32, digest: &str, approval: &str, error: &str) -> Value {
    let mut v = json!({
        "at": now_rfc3339(),
        "by": account(),
        "action": "set-weight",
        "zone": zone,
        "provider": provider,
        "name": of.name,
        "type": of.rtype,
        "value": format!("{}: {} -> {weight}", of.id, of.weight.unwrap_or_default()),
        "digest": digest,
        "outcome": if error.is_empty() { "applied" } else { "failed" },
    });
    for (k, t) in [("approval", approval), ("error", error)] {
        if !t.is_empty() {
            v[k] = json!(t);
        }
    }
    v
}

/// The line of one change.
pub fn change_line(zone: &str, provider: &str, c: &Change, digest: &str, approval: &str, outcome: &str, error: &str) -> Value {
    let r = &c.record;
    let mut v = json!({
        "at": now_rfc3339(),
        "by": account(),
        "action": c.op.word(),
        "zone": zone,
        "provider": provider,
        "name": r.name,
        "type": r.rtype.word(),
        "value": r.value,
        "ttl": c.ttl.unwrap_or(r.ttl),
        "digest": digest,
        "outcome": outcome,
    });
    if let Some(old) = c.ttl.map(|_| r.ttl) {
        v["old_ttl"] = json!(old);
    }
    if !approval.is_empty() {
        v["approval"] = json!(approval);
    }
    if !error.is_empty() {
        v["error"] = json!(error);
    }
    v
}

/// Checks the chain of the audit file: the number of lines when whole,
/// else the first broken line's number.
pub fn verify(path: &Path) -> std::io::Result<Result<usize, u64>> {
    if !path.exists() {
        return Ok(Ok(0));
    }
    let v = Journal::open(path, Chain::AUDIT).verify()?;
    Ok(match v.breaks.first() {
        Some(n) => Err(*n),
        None => Ok(v.records as usize),
    })
}

/// The lines of the audit file (each a JSON object), oldest first.
pub fn lines(path: &Path) -> std::io::Result<Vec<Value>> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RType, Record};
    use crate::plan::Op;

    // tests: list audit
    #[test]
    fn lines_are_chained_and_an_edit_is_found() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("dnsm/audit.jsonl");
        assert_eq!(verify(&p).unwrap(), Ok(0));
        let r = Record::new("example.net", "wiki", RType::Cname, "ao01.example.net", 300).unwrap();
        for op in [Op::Add, Op::Remove] {
            append(&p, &change_line("example.net", "lab", &Change { op, record: r.clone(), ttl: None }, "0123456789ab", "", "applied", "")).unwrap();
        }
        assert_eq!(verify(&p).unwrap(), Ok(2));
        let l = lines(&p).unwrap();
        assert_eq!((l[0]["action"].as_str(), l[1]["action"].as_str(), l[1]["prev"].is_string()), (Some("add"), Some("remove"), true));
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace("ao01.example.net", "ao09.example.net")).unwrap();
        // the first line edited: the second line's link no longer fits
        assert_eq!(verify(&p).unwrap(), Err(2));
    }
}
