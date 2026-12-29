//! Opt-in, challenge-scoped duplicate-grant diagnostic for managed local homes.
//! Neither a name match nor a missing proof establishes independent authorization.

use std::path::{Path, PathBuf};

use acct_protocol::{AccountScope, CodexGrantAuditData, CodexGrantAuditSlot};
use ring::hmac;
use serde_json::Value;

use super::{headless::Headless, identity::parse_auth};
use crate::{
    paths::Paths,
    vault::{decode_json, read_bytes},
    CoreError,
};

const GRANT_DOMAIN: &[u8] = b"LoginFerry.CodexGrantAudit.v1\0grant\0";
const SNAPSHOT_DOMAIN: &[u8] = b"LoginFerry.CodexGrantAudit.v1\0snapshot\0";

#[derive(PartialEq, Eq)]
struct LocalSlot {
    alias: String,
    scope: AccountScope,
    path: PathBuf,
}

// Only challenge-scoped, domain-separated tags survive an individual read in
// memory. The snapshot tag is never returned, stored, logged or reused.
#[derive(PartialEq, Eq)]
enum Observation {
    Missing,
    Unreadable,
    Present {
        snapshot: Vec<u8>,
        proof: Option<String>,
    },
}

fn mac(key: &hmac::Key, domain: &[u8], data: &[u8]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(key);
    context.update(domain);
    context.update(data);
    context.sign()
}

fn observe(
    key: &hmac::Key,
    path: &Path,
    read: &impl Fn(&Path) -> Result<Option<Vec<u8>>, CoreError>,
) -> Observation {
    let raw = match read(path) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Observation::Missing,
        Err(_) => return Observation::Unreadable,
    };
    let snapshot = mac(key, SNAPSHOT_DOMAIN, &raw).as_ref().to_vec();
    let proof = (|| {
        // Parsing the complete supported identity is required for a proof.
        // Invalid or API-key profiles cannot be counted as independent grants.
        parse_auth(&raw).ok()?;
        let json: Value = decode_json(&raw, "authentication").ok()?;
        let refresh = json["tokens"]["refresh_token"].as_str()?;
        if refresh.trim().is_empty() {
            return None;
        }
        Some(
            mac(key, GRANT_DOMAIN, refresh.as_bytes())
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    })();
    Observation::Present { snapshot, proof }
}

fn roster(paths: &Paths) -> Result<Vec<LocalSlot>, CoreError> {
    let headless = Headless::from_paths(paths).map_err(|_| {
        CoreError::blocked("The managed Codex profile roots could not be safely confirmed")
    })?;
    let mut slots = vec![LocalSlot {
        alias: "desktop".into(),
        scope: AccountScope::Desktop,
        path: paths.codex_desktop_home.join("auth.json"),
    }];
    slots.extend(
        headless
            .registered_slots()
            .map_err(|_| {
                CoreError::blocked("The managed Codex profile list could not be safely confirmed")
            })?
            .into_iter()
            .map(|(alias, home)| LocalSlot {
                alias,
                scope: AccountScope::Headless,
                path: home.join("auth.json"),
            }),
    );
    Ok(slots)
}

fn reason(observation: Observation) -> (Option<String>, Option<String>) {
    match observation {
        Observation::Missing => (None, Some("not_logged_in".into())),
        Observation::Unreadable => (None, Some("unreadable_or_unsafe".into())),
        Observation::Present {
            proof: Some(proof), ..
        } => (Some(proof), None),
        Observation::Present { proof: None, .. } => {
            (None, Some("unsupported_or_invalid_auth".into()))
        }
    }
}

/// Read current managed native credential files only. The caller supplies a
/// fresh, single-use random 32-byte challenge shared by its authorized devices.
/// This is a point-in-time equality diagnostic, never a global refresh lease.
pub fn audit_grants(paths: &Paths, challenge: &[u8; 32]) -> Result<CodexGrantAuditData, CoreError> {
    audit_with(paths, challenge, |path| read_bytes(path, true))
}

fn audit_with(
    paths: &Paths,
    challenge: &[u8; 32],
    read: impl Fn(&Path) -> Result<Option<Vec<u8>>, CoreError>,
) -> Result<CodexGrantAuditData, CoreError> {
    if challenge.iter().all(|byte| *byte == 0) {
        return Err(CoreError::InvalidArgs(
            "A fresh nonzero 32-byte audit challenge is required".into(),
        ));
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, challenge);
    let slots = roster(paths)?;
    let before: Vec<_> = slots
        .iter()
        .map(|slot| observe(&key, &slot.path, &read))
        .collect();
    if roster(paths)? != slots {
        return Err(CoreError::blocked(
            "The managed Codex profile list changed during the grant audit",
        ));
    }
    let mut results = Vec::with_capacity(slots.len());
    for (slot, prior) in slots.iter().zip(before) {
        let actual = observe(&key, &slot.path, &read);
        let (proof, reason) = if actual == prior {
            reason(actual)
        } else {
            (None, Some("changed_during_audit".into()))
        };
        results.push(CodexGrantAuditSlot {
            alias: slot.alias.clone(),
            scope: slot.scope,
            proof,
            reason,
        });
    }
    if roster(paths)? != slots {
        return Err(CoreError::blocked(
            "The managed Codex profile list changed during the grant audit",
        ));
    }
    Ok(CodexGrantAuditData { slots: results })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::tests::auth;
    use std::{cell::Cell, fs};

    fn fixture() -> (tempfile::TempDir, Paths) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(
            tmp.path().join("profile"),
            tmp.path().join("data"),
            None,
            None,
        );
        fs::create_dir_all(&paths.codex_desktop_home).unwrap();
        (tmp, paths)
    }

    fn registered(paths: &Paths, alias: &str) -> PathBuf {
        let dir = paths.codex_accounts_root.join(alias);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("config.toml"),
            b"cli_auth_credentials_store = \"file\"",
        )
        .unwrap();
        dir
    }

    #[test]
    fn grant_audit_is_challenge_scoped_and_ignores_owner_for_equality() {
        let (_tmp, paths) = fixture();
        let a = auth("alpha", 1);
        fs::write(paths.codex_desktop_home.join("auth.json"), &a).unwrap();
        let copy = registered(&paths, "copy");
        let mut b: Value = serde_json::from_slice(&auth("beta", 1)).unwrap();
        let a_json: Value = serde_json::from_slice(&a).unwrap();
        b["tokens"]["refresh_token"] = a_json["tokens"]["refresh_token"].clone();
        fs::write(copy.join("auth.json"), serde_json::to_vec(&b).unwrap()).unwrap();
        let different = registered(&paths, "different");
        fs::write(different.join("auth.json"), auth("gamma", 1)).unwrap();
        registered(&paths, "empty");
        let invalid = registered(&paths, "invalid");
        fs::write(invalid.join("auth.json"), b"not json").unwrap();
        let first = audit_grants(&paths, &[1; 32]).unwrap();
        let second = audit_grants(&paths, &[2; 32]).unwrap();
        let tag = |data: &CodexGrantAuditData, alias: &str| {
            data.slots
                .iter()
                .find(|s| s.alias == alias)
                .unwrap()
                .proof
                .clone()
        };
        let desktop = tag(&first, "desktop").unwrap();
        assert_eq!(desktop.len(), 64);
        assert!(desktop
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(tag(&first, "copy").as_deref(), Some(desktop.as_str()));
        assert_ne!(tag(&first, "different"), Some(desktop.clone()));
        assert_ne!(tag(&second, "desktop"), Some(desktop));
        assert!(tag(&first, "empty").is_none() && tag(&first, "invalid").is_none());
        assert_eq!(
            first
                .slots
                .iter()
                .find(|s| s.alias == "empty")
                .unwrap()
                .reason
                .as_deref(),
            Some("not_logged_in")
        );
        assert_eq!(
            first
                .slots
                .iter()
                .find(|s| s.alias == "invalid")
                .unwrap()
                .reason
                .as_deref(),
            Some("unsupported_or_invalid_auth")
        );
        assert!(audit_grants(&paths, &[0; 32]).is_err());
        assert!(!paths.data_dir.exists());
    }

    #[test]
    fn grant_audit_detects_changed_credentials_and_roster_without_proof() {
        let (_tmp, paths) = fixture();
        let slot = registered(&paths, "slot");
        fs::write(slot.join("auth.json"), auth("synthetic", 1)).unwrap();
        let desktop = paths.codex_desktop_home.join("auth.json");
        let counter = Cell::new(0);
        let changed = audit_with(&paths, &[3; 32], |path| {
            if path == desktop {
                let n = counter.get();
                counter.set(n + 1);
                Ok(Some(auth("synthetic", if n == 0 { 1 } else { 2 })))
            } else {
                read_bytes(path, true)
            }
        })
        .unwrap();
        let row = changed.slots.iter().find(|s| s.alias == "desktop").unwrap();
        assert!(row.proof.is_none());
        assert_eq!(row.reason.as_deref(), Some("changed_during_audit"));
        let changed_roster = Cell::new(false);
        let result = audit_with(&paths, &[4; 32], |path| {
            if !changed_roster.replace(true) {
                registered(&paths, "added");
            }
            read_bytes(path, true)
        });
        assert!(result.is_err());
    }
}
