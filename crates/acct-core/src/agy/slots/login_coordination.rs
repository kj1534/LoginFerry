//! Explicit GCP region authorization, one-attempt receipts, and local project labels.
//! These are host-local vault metadata, not changes to native token files.
use super::*;
use acct_protocol::{
    valid_agy_credential_identity as valid_id, valid_agy_project_id, valid_agy_project_note,
    AgyLoginReceipt, AgyLoginReceiptData, AgyProjectNoteData,
};

const RECEIPT_TTL: i64 = 15 * 60;
const MAX_RECEIPTS: usize = 128;
const MAX_PROJECT_NOTES: usize = 256;

pub(super) fn validate_extra(
    billing: Option<&AgyLoginBilling>,
    expected_identity: Option<&str>,
    region_from: Option<&str>,
    attempt: Option<&str>,
) -> Result<(), CoreError> {
    if attempt.is_some_and(|id| !valid_id(id))
        || attempt.is_some() && billing.is_none()
        || region_from.is_some_and(|id| !valid_id(id))
        || region_from.is_some()
            && (expected_identity.is_some()
                || !matches!(
                    billing,
                    Some(AgyLoginBilling::Gcp {
                        location: Some(_),
                        ..
                    })
                ))
    {
        return Err(CoreError::InvalidArgs(
            "Invalid AGY login attempt or source-region selection".into(),
        ));
    }
    Ok(())
}

pub(super) fn region_source(
    vault: &AgyVault,
    source: Option<&str>,
    billing: Option<&AgyLoginBilling>,
    existing_target: bool,
) -> Result<Option<AgyCredentialSlot>, CoreError> {
    let Some(id) = source else { return Ok(None) };
    let Some(AgyLoginBilling::Gcp {
        project_id,
        location: Some(wanted),
    }) = billing
    else {
        return Err(CoreError::InvalidArgs(
            "An AGY region change requires a GCP project and destination region".into(),
        ));
    };
    if existing_target {
        return login_selection_error("agy_login_selection_changed", "Use a new alias for the independently authorized region; no existing slot will be overwritten");
    }
    let Some(slot) = vault.slot(id) else {
        return login_selection_error(
            "agy_login_selection_changed",
            "The selected source AGY credential no longer exists",
        );
    };
    if vault
        .credentials
        .iter()
        .filter(|s| s.credential_id == id)
        .count()
        != 1
    {
        return login_selection_error(
            "agy_login_selection_changed",
            "The selected source AGY credential is ambiguous",
        );
    }
    let token = &slot.token_payload;
    let old = token.effective_location().filter(|v| {
        ["global", "us", "eu"]
            .iter()
            .any(|r| v.eq_ignore_ascii_case(r))
    });
    let Some(old) = old else {
        return login_selection_error(
            "agy_login_selection_changed",
            "The saved source AGY region has not been confirmed",
        );
    };
    let previous = AgyLoginBilling::Gcp {
        project_id: project_id.clone(),
        location: Some(old.into()),
    };
    if slot.account_sub.is_empty()
        || slot.account_sub.starts_with("unverified:")
        || !token_matches_billing(token, &previous)
        || old.eq_ignore_ascii_case(wanted)
        || slot.health == super::CredentialHealth::Revoked
        || vault.switch_pending_conflict(slot)
        || !vault.accounts.iter().any(|a| {
            a.sub == slot.account_sub && !a.disabled && a.status != super::AccountStatus::Revoked
        })
    {
        return login_selection_error("agy_login_selection_changed", "The selected source AGY project, account or region changed; refresh before authorizing a different region");
    }
    Ok(Some(slot.clone()))
}
pub(super) fn validate_region_result(
    source: Option<&AgyCredentialSlot>,
    token: &AgyOAuthTokenFile,
) -> Result<(), CoreError> {
    let Some(source) = source else { return Ok(()) };
    // Region is the only requested route difference. A known original license
    // subtype must also be restated by the new native authorization.
    if token_sub(token) != source.account_sub
        || source.token_payload.project_id != token.project_id
        || !token.is_business()
        || !super::same_name(&source.token_payload.id_token_email, &token.id_token_email)
        || source.token_payload.wif_provider != token.wif_provider
        || source
            .token_payload
            .license_type
            .as_deref()
            .map(str::to_ascii_lowercase)
            != token.license_type.as_deref().map(str::to_ascii_lowercase)
    {
        return login_selection_error("agy_login_billing_mismatch", "The new region authorization did not confirm the same Google account, project and known license; no credential was saved");
    }
    Ok(())
}
fn timely(saved: i64, now: i64) -> bool {
    saved > 0 && saved <= now && now.saturating_sub(saved) <= RECEIPT_TTL
}
pub(super) fn prepare_attempt(
    vault: &mut AgyVault,
    attempt: Option<&str>,
    now: i64,
) -> Result<(), CoreError> {
    let Some(attempt) = attempt else {
        return Ok(());
    };
    if vault.login_receipts.contains_key(attempt) {
        return login_selection_error(
            "agy_login_selection_changed",
            "This one-time login attempt was already recorded; read its receipt instead",
        );
    }
    vault
        .login_receipts
        .retain(|id, r| valid_id(id) && id == &r.attempt && timely(r.saved_at, now));
    if vault.login_receipts.len() >= MAX_RECEIPTS {
        return Err(CoreError::blocked("Too many recent AGY login receipts; wait for expired receipts before starting a new authorization"));
    }
    Ok(())
}
pub(super) fn make_receipt(
    attempt: &str,
    alias: &str,
    source: Option<&str>,
    slot: &AgyCredentialSlot,
    now: i64,
) -> Result<AgyLoginReceipt, CoreError> {
    if !valid_id(attempt)
        || !valid_id(&slot.credential_id)
        || source.is_some_and(|id| !valid_id(id))
    {
        return Err(CoreError::InvalidConfig(
            "Invalid AGY login receipt identity".into(),
        ));
    }
    let token = &slot.token_payload;
    let auth_method = token
        .auth_method_str()
        .filter(|v| matches!(*v, "consumer" | "gcp" | "business"))
        .ok_or_else(|| {
            CoreError::InvalidConfig("AGY login receipt lacks confirmed billing metadata".into())
        })?;
    Ok(AgyLoginReceipt {
        attempt: attempt.into(),
        alias: alias.into(),
        credential_identity: slot.credential_id.clone(),
        source_identity: source.map(str::to_owned),
        auth_method: auth_method.into(),
        project_id: token.project_id.clone(),
        location: token.effective_location().map(str::to_owned),
        saved_at: now,
    })
}
pub(super) fn lookup_receipt(vault: &AgyVault, attempt: &str, now: i64) -> AgyLoginReceiptData {
    let receipt = vault
        .login_receipts
        .get(attempt)
        .filter(|r| {
            r.attempt == attempt
                && timely(r.saved_at, now)
                && valid_id(&r.credential_identity)
                && r.source_identity.as_deref().is_none_or(valid_id)
        })
        .cloned();
    AgyLoginReceiptData {
        attempt: attempt.into(),
        receipt,
    }
}
pub fn login_receipt(paths: &Paths, attempt: &str) -> Result<AgyLoginReceiptData, CoreError> {
    if !valid_id(attempt) {
        return Err(CoreError::InvalidArgs(
            "Invalid AGY login attempt ID".into(),
        ));
    }
    let vault = AgyStore::new(paths).load_readonly()?.unwrap_or_default();
    Ok(lookup_receipt(&vault, attempt, Utc::now().timestamp()))
}
pub fn project_note(
    paths: &Paths,
    project_id: &str,
    name: Option<&str>,
) -> Result<AgyProjectNoteData, CoreError> {
    if !valid_agy_project_id(project_id) || name.is_some_and(|s| !valid_agy_project_note(s)) {
        return Err(CoreError::InvalidArgs(
            "Invalid local AGY project note".into(),
        ));
    }
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let mut vault = store.load()?;
    let result = set_note(&mut vault, project_id, name)?;
    store.save(&vault)?;
    Ok(result)
}
pub(super) fn set_note(
    vault: &mut AgyVault,
    project_id: &str,
    name: Option<&str>,
) -> Result<AgyProjectNoteData, CoreError> {
    if !vault.credentials.iter().any(|slot| {
        slot.token_payload.is_business()
            && slot.token_payload.project_id.as_deref() == Some(project_id)
    }) {
        return Err(CoreError::blocked(
            "No saved AGY credential refers to this Google Cloud project",
        ));
    }
    if let Some(name) = name {
        if !vault.project_notes.contains_key(project_id)
            && vault.project_notes.len() >= MAX_PROJECT_NOTES
        {
            return Err(CoreError::blocked("Too many local AGY project notes"));
        }
        vault.project_notes.insert(project_id.into(), name.into());
    } else {
        vault.project_notes.remove(project_id);
    }
    Ok(AgyProjectNoteData {
        project_id: project_id.into(),
        project_name: name.map(str::to_owned),
    })
}
/// Prefill the documented next-sign-in settings in this fresh private Gemini
/// directory only. This does not establish an authorization or change an
/// existing user's region; older clients may ignore the prefill.
pub(super) fn write_project_prefill(
    dir: &Path,
    billing: &AgyLoginBilling,
) -> Result<(), CoreError> {
    let AgyLoginBilling::Gcp {
        project_id,
        location,
    } = billing
    else {
        return Ok(());
    };
    if !billing.is_valid() {
        return Err(CoreError::InvalidArgs("Invalid AGY project prefill".into()));
    }
    let mut gcp = serde_json::json!({"project":project_id});
    if let Some(location) = location {
        gcp["location"] = serde_json::json!(location.to_ascii_lowercase());
    }
    let config = dir.join("antigravity-cli").join("settings.json");
    atomic_write(&config, &encode_json(&serde_json::json!({"gcp":gcp}))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recent_receipts_are_bounded_and_expire_without_reopening_a_live_attempt() {
        let mut vault = AgyVault::default();
        let now = 1_800_000_000;
        for _ in 0..MAX_RECEIPTS {
            let attempt = new_credential_id();
            vault.login_receipts.insert(
                attempt.clone(),
                AgyLoginReceipt {
                    attempt,
                    alias: "fixture".into(),
                    credential_identity: new_credential_id(),
                    source_identity: None,
                    auth_method: "consumer".into(),
                    project_id: None,
                    location: None,
                    saved_at: now,
                },
            );
        }
        let prior = vault.login_receipts.keys().next().unwrap().clone();
        assert!(prepare_attempt(&mut vault, Some(&prior), now).is_err());
        assert!(prepare_attempt(&mut vault, Some(&new_credential_id()), now).is_err());
        assert_eq!(vault.login_receipts.len(), MAX_RECEIPTS);
        assert!(prepare_attempt(
            &mut vault,
            Some(&new_credential_id()),
            now + RECEIPT_TTL + 1
        )
        .is_ok());
        assert!(vault.login_receipts.is_empty());
        assert!(lookup_receipt(&vault, &prior, now + RECEIPT_TTL + 1)
            .receipt
            .is_none());
    }
}
