//! A SECRET IS NAMED, NEVER WRITTEN: a provider's configuration holds
//! references (`env:NAME`, `file:/path` mode 0600, `safe://<backend>/<path>#<field>`,
//! `vault:…`, `credential:<name>`) — the fleet's one grammar and resolution
//! ([`fndn_prim::secret`]: safe's resolver for `safe://`, its policy and its
//! audit line) — and the value is read when a provider is made, held for the
//! command only, never printed, never in a message.

use fndn_prim::secret::SecretRef;
use zeroize::Zeroizing;

/// Checks a reference's grammar (the value is never repeated).
pub fn check(key: &str, reference: &str) -> Result<(), String> {
    SecretRef::parse(reference).map(|_| ()).map_err(|e| match e {
        fndn_prim::secret::RefError::Plain => format!("{key}: a secret is named by a reference — {} — never written into the configuration", fndn_prim::secret::SCHEMES),
        other => format!("{key}: {other}"),
    })
}

/// The secret `reference` names, read now for `reason` (one line end
/// dropped, surrounding blanks trimmed). The error names the reference,
/// never a value.
pub fn read(key: &str, reference: &str, reason: &str) -> Result<Zeroizing<String>, String> {
    check(key, reference)?;
    let r = SecretRef::parse(reference).map_err(|e| format!("{key}: {e}"))?;
    let s = r.resolve("dnsm", reason).map_err(|e| format!("{key}: {e}"))?;
    let text = s.text().ok_or_else(|| format!("{key} {reference}: the value is no UTF-8 text"))?;
    Ok(Zeroizing::new(text.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_reference_is_read_and_a_value_is_refused_unrepeated() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pw");
        std::fs::write(&p, "s3cret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read("auth_password_ref", &format!("file:{}", p.display()), "test").unwrap().as_str(), "s3cret");
        let e = check("auth_password_ref", "hunter2").unwrap_err();
        assert!(e.contains("named by a reference") && !e.contains("hunter2"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = read("auth_password_ref", &format!("file:{}", p.display()), "test").unwrap_err();
        assert!(!e.contains("s3cret"), "{e}");
        assert!(read("k", "env:DNSM_TEST_SURELY_UNSET", "test").unwrap_err().contains("not set"));
    }
}
