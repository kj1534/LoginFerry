//! Safe public intent metadata from locally selected AGY identity/route.
//! Exact token and vault versions stay private to the device-side transaction.
use super::slots::{
    parse_cli_token, refresh_hash, token_sub, AgyAccount, AgyCredentialSlot, AgyOAuthTokenFile,
    AgyVault, AuthMethod, CredentialHealth,
};
use crate::CoreError;
use acct_protocol::{
    AgyIntentAuthMethod, AgyIntentLicense, AgyIntentRoute, AgySwitchIntentAccount,
    AgySwitchIntentRequest,
};
use sha2::{Digest, Sha256};

fn owner(sub: &str) -> Result<String, CoreError> {
    if sub.is_empty() || sub.starts_with("unverified:") {
        return Err(CoreError::blocked("The AGY Google account identity could not be confirmed; verify the saved authorization in the original provider before preparing a switch"));
    }
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.agy-intent.google-sub.v1\0");
    hash.update(sub.as_bytes());
    Ok(format!("{:x}", hash.finalize()))
}

pub(crate) fn intent_route(token: &AgyOAuthTokenFile) -> Result<AgyIntentRoute, CoreError> {
    if !token.region_is_consistent() {
        return Err(CoreError::blocked(
            "AGY credential region fields disagree; inspect the source before preparing a switch",
        ));
    }
    let project_id = token
        .project_id
        .as_ref()
        .filter(|id| acct_protocol::valid_agy_project_id(id))
        .cloned();
    let location = token
        .effective_location()
        .map(str::to_ascii_lowercase)
        .filter(|loc| matches!(loc.as_str(), "global" | "us" | "eu"));
    let license = match token
        .license_type
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("payg") => AgyIntentLicense::Payg,
        Some("enterprise") => AgyIntentLicense::Enterprise,
        _ => AgyIntentLicense::Unknown,
    };
    let method = match token.auth_method {
        Some(AuthMethod::Consumer)
            if token.project_id.is_none()
                && token.effective_location().is_none()
                && license == AgyIntentLicense::Unknown =>
        {
            AgyIntentAuthMethod::Consumer
        }
        Some(AuthMethod::Gcp) if project_id.is_some() => AgyIntentAuthMethod::Gcp,
        Some(AuthMethod::Business) if project_id.is_some() => AgyIntentAuthMethod::Business,
        _ => AgyIntentAuthMethod::Unknown,
    };
    Ok(AgyIntentRoute {
        method,
        project_id,
        location,
        license,
    })
}

fn email(email: &str) -> Option<String> {
    let normalized = email.trim();
    (!normalized.is_empty()).then(|| normalized.to_owned())
}

pub(crate) fn observe_intent_accounts(
    vault: &AgyVault,
    account: &AgyAccount,
    target: &AgyCredentialSlot,
    current_raw: Option<&[u8]>,
    request: &AgySwitchIntentRequest,
) -> Result<(Option<AgySwitchIntentAccount>, AgySwitchIntentAccount), CoreError> {
    if account.disabled
        || target.health == CredentialHealth::Revoked
        || target.account_sub != account.sub
        || target.credential_id != request.credential_id
        || target.alias(account) != request.target_alias
    {
        return Err(CoreError::blocked("The selected AGY authorization changed or is no longer usable; reread the account list and select it again"));
    }
    let token_subject = token_sub(&target.token_payload);
    if !token_subject.starts_with("unverified:") && token_subject != account.sub {
        return Err(CoreError::blocked("The selected AGY authorization and saved account identity disagree; verify this authorization before switching"));
    }
    let target_route = intent_route(&target.token_payload)?;
    if target_route.method == AgyIntentAuthMethod::Unknown {
        return Err(CoreError::blocked("The selected AGY authorization has no confirmed login route; verify whether it is a subscription or the intended Google Cloud project before switching"));
    }
    let current = match current_raw {
        None => None,
        Some(raw) => {
            let token = parse_cli_token(raw)?;
            let actual_sub = token_sub(&token);
            let slot = vault.active_slot(raw, &token);
            let route = intent_route(&token)?;
            let (alias, credential_id, known_sub, pending) = match slot {
                Some(slot) => {
                    let account = vault.accounts.iter().find(|item| item.sub == slot.account_sub)
                        .ok_or_else(|| CoreError::blocked("AGY current saved authorization has no matching saved account; inspect the AGY account list"))?;
                    if !actual_sub.starts_with("unverified:") && actual_sub != account.sub {
                        return Err(CoreError::blocked("AGY current saved account and native subject disagree; inspect the native source before switching"));
                    }
                    let pending = vault.active.as_ref().is_some_and(|active| {
                        active.credential_id == slot.credential_id
                            && active.backed_up_refresh_hash == refresh_hash(&token)
                            && slot.refresh_hash != active.backed_up_refresh_hash
                    });
                    (
                        slot.alias(account).to_owned(),
                        Some(slot.credential_id.clone()),
                        account.sub.clone(),
                        pending,
                    )
                }
                None => ("active".into(), None, actual_sub, false),
            };
            Some(AgySwitchIntentAccount {
                alias,
                owner: owner(&known_sub)?,
                email: email(&token.id_token_email),
                saved: credential_id.is_some(),
                credential_id,
                reauth_pending: pending,
                route,
            })
        }
    };
    let same_slot = current
        .as_ref()
        .and_then(|row| row.credential_id.as_deref())
        == Some(target.credential_id.as_str());
    let pending = same_slot && current.as_ref().is_some_and(|row| row.reauth_pending);
    if request.apply_saved && !pending {
        return Err(CoreError::blocked("This AGY authorization has no confirmed saved replacement to apply; reread the native login state"));
    }
    if same_slot && !request.apply_saved {
        return Err(CoreError::blocked("The selected AGY authorization is already active; if a saved replacement is pending, select Apply saved authorization"));
    }
    Ok((
        current,
        AgySwitchIntentAccount {
            alias: target.alias(account).to_owned(),
            credential_id: Some(target.credential_id.clone()),
            owner: owner(&account.sub)?,
            email: email(&target.token_payload.id_token_email).or_else(|| email(&account.email)),
            saved: true,
            reauth_pending: pending,
            route: target_route,
        },
    ))
}
