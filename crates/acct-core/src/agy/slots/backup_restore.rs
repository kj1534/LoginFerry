//! Backup merge policy. A source selector is its visible account route, not an email.
//! Never change a local primary/active selection or reuse a portable credential ID.
use super::{
    extract_jwt_sub, new_credential_id, refresh_hash, same_name, unverified_sub, validate_alias,
    AccountStatus, AgyAccount, AgyCredentialSlot, AgyOAuthTokenFile, AgyVault, AuthMethod,
    CoreError, CredentialHealth,
};
use acct_protocol::{BackupItemDecision as Decision, BackupItemDetail, BackupItemReason as Reason};
use std::collections::{BTreeMap, BTreeSet};

fn private_alias(alias: &str, email: &str, secrets: &[&str]) -> String {
    if alias.len() > 128
        || validate_alias(alias).is_err()
        || alias.contains('@')
        || same_name(alias, email)
        || crate::redact::redact_text(alias, secrets) != alias
    {
        "（敏感或邮箱式别名已隐去）".into()
    } else {
        alias.into()
    }
}

fn known_region(token: &AgyOAuthTokenFile) -> Option<String> {
    let value = token.effective_location()?.to_ascii_lowercase();
    matches!(value.as_str(), "global" | "us" | "eu").then_some(value)
}

fn slot_sensitive(slot: &AgyCredentialSlot) -> [&str; 7] {
    let token = &slot.token_payload;
    [
        slot.credential_id.as_str(),
        slot.account_sub.as_str(),
        slot.refresh_hash.as_str(),
        token.id_token_email.as_str(),
        token.token.refresh_token.as_str(),
        token.token.access_token.as_str(),
        token.id_token.as_deref().unwrap_or(""),
    ]
}
fn item(
    index: usize,
    slot: &AgyCredentialSlot,
    owner: Option<&AgyAccount>,
    secrets: &[&str],
) -> BackupItemDetail {
    let token = &slot.token_payload;
    let alias = owner
        .map(|a| slot.alias(a))
        .or(slot.selector.as_deref())
        .unwrap_or("（缺少账号记录）");
    BackupItemDetail {
        index: index + 1,
        alias: private_alias(
            alias,
            owner.map_or(token.id_token_email.as_str(), |a| a.email.as_str()),
            secrets,
        ),
        auth_method: token
            .auth_method
            .as_ref()
            .and_then(|m| match m {
                AuthMethod::Consumer => Some("consumer"),
                AuthMethod::Business => Some("business"),
                AuthMethod::Gcp => Some("gcp"),
                AuthMethod::Other(_) => None,
            })
            .map(str::to_owned),
        project_id: token
            .project_id
            .as_ref()
            .filter(|p| {
                acct_protocol::valid_agy_project_id(p)
                    && crate::redact::redact_text(p, secrets) == **p
            })
            .cloned(),
        location: known_region(token),
        decision: Decision::Conflict,
        reason: Reason::InvalidCredential,
    }
}

fn route_metadata_equal(a: &AgyOAuthTokenFile, b: &AgyOAuthTokenFile) -> bool {
    // Missing region/license is not equality with an explicit value. Do not
    // equate two different source billing methods just because both use GCP.
    a.region_is_consistent()
        && b.region_is_consistent()
        && a.auth_method == b.auth_method
        && a.project_id == b.project_id
        && match (a.effective_location(), b.effective_location()) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
        && a.license_type == b.license_type
        && a.wif_provider == b.wif_provider
}

fn route_confirmed(token: &AgyOAuthTokenFile) -> bool {
    match token.auth_method {
        Some(AuthMethod::Consumer) => {
            token.project_id.is_none() && token.effective_location().is_none()
        }
        Some(AuthMethod::Business | AuthMethod::Gcp) => {
            token
                .project_id
                .as_deref()
                .is_some_and(acct_protocol::valid_agy_project_id)
                && known_region(token).is_some()
        }
        _ => false,
    }
}

/// A missing or unfamiliar field is not evidence that the backup belongs to
/// a different route. Use this conservative overlap only for the local
/// revocation/rotation veto, not to merge or rename restored slots.
fn route_overlaps(a: &AgyOAuthTokenFile, b: &AgyOAuthTokenFile) -> bool {
    let billing = |t: &AgyOAuthTokenFile| match t.auth_method {
        Some(AuthMethod::Consumer) => Some(false),
        Some(AuthMethod::Business | AuthMethod::Gcp) => Some(true),
        _ => None,
    };
    let left = billing(a);
    let right = billing(b);
    if left.zip(right).is_some_and(|(a, b)| a != b) {
        return false;
    }
    if left == Some(true) && right == Some(true) {
        let projects = a
            .project_id
            .as_deref()
            .filter(|p| acct_protocol::valid_agy_project_id(p))
            .zip(
                b.project_id
                    .as_deref()
                    .filter(|p| acct_protocol::valid_agy_project_id(p)),
            );
        if projects.is_some_and(|(a, b)| a != b) {
            return false;
        }
        if projects.is_some()
            && known_region(a)
                .zip(known_region(b))
                .is_some_and(|(a, b)| a != b)
        {
            return false;
        }
        // Only known explicit billing subtypes distinguish a revoked route.
        // A legacy omission or arbitrary unfamiliar string cannot do so.
        let license = |t: &AgyOAuthTokenFile| {
            t.license_type
                .as_deref()
                .map(str::to_ascii_lowercase)
                .filter(|v| matches!(v.as_str(), "payg" | "enterprise"))
        };
        if projects.is_some() && license(a).zip(license(b)).is_some_and(|(a, b)| a != b) {
            return false;
        }
    }
    true
}

fn shadows_other_email(vault: &AgyVault, sub: &str, alias: &str) -> bool {
    vault
        .accounts
        .iter()
        .any(|a| a.sub != sub && same_name(&a.email, alias))
}

fn email_shadowed_by_other_alias(vault: &AgyVault, sub: &str, email: &str) -> bool {
    vault
        .accounts
        .iter()
        .any(|a| a.sub != sub && same_name(&a.alias, email))
        || vault.credentials.iter().any(|s| {
            s.account_sub != sub && s.selector.as_deref().is_some_and(|a| same_name(a, email))
        })
}

fn result(mut detail: BackupItemDetail, decision: Decision, reason: Reason) -> BackupItemDetail {
    detail.decision = decision;
    detail.reason = reason;
    detail
}

fn unverified(slot: &mut AgyCredentialSlot) {
    if slot.health != CredentialHealth::Revoked {
        slot.health = CredentialHealth::Unverified;
        slot.last_verified_at = 0;
    }
}

/// Build the whole merge in memory; preview never modifies the caller's vault.
/// On apply publish only the staged, already-validated in-memory result. The
/// caller owns the operation lock and atomically persists it once.
pub(crate) fn restore_missing_detailed(
    vault: &mut AgyVault,
    accounts: Vec<AgyAccount>,
    credentials: Vec<AgyCredentialSlot>,
    apply: bool,
) -> Result<Vec<BackupItemDetail>, CoreError> {
    // A stale local digest is not evidence of grant absence. Do not append any
    // credential to a vault with inconsistent grant metadata.
    if vault.credentials.iter().any(|slot| {
        slot.token_payload.token.refresh_token.trim().is_empty()
            || refresh_hash(&slot.token_payload) != slot.refresh_hash
    }) {
        return Err(CoreError::blocked(
            "The local AGY saved grant metadata is inconsistent; verify the existing vault before restoring",
        ));
    }
    let mut source = BTreeMap::new();
    for account in accounts {
        if account.sub.is_empty() || source.insert(account.sub.clone(), account).is_some() {
            return Err(CoreError::CredentialInvalid(
                "Invalid AGY backup identity".into(),
            ));
        }
    }
    // Preserve original archive order (and the source's primary alias where it
    // is present). Never synthesize a second route under an occupied alias.
    let source_primary: BTreeSet<_> = credentials
        .iter()
        .filter(|s| s.selector.is_none())
        .map(|s| s.account_sub.clone())
        .collect();
    let pending: BTreeSet<_> = vault
        .pending_refresh
        .keys()
        .cloned()
        .chain(vault.pending_refresh.values().map(refresh_hash))
        .collect();
    let planned_details = {
        let secrets: Vec<_> = credentials
            .iter()
            .chain(vault.credentials.iter())
            .flat_map(slot_sensitive)
            .chain(
                source
                    .values()
                    .chain(vault.accounts.iter())
                    .flat_map(|a| [a.sub.as_str(), a.email.as_str()]),
            )
            .chain(pending.iter().map(String::as_str))
            .chain(vault.pending_refresh.values().flat_map(|t| {
                [
                    t.token.refresh_token.as_str(),
                    t.token.access_token.as_str(),
                    t.id_token.as_deref().unwrap_or(""),
                    t.id_token_email.as_str(),
                ]
            }))
            .chain(vault.active.iter().flat_map(|a| {
                [
                    a.credential_id.as_str(),
                    a.sub.as_str(),
                    a.email.as_str(),
                    a.refresh_hash.as_str(),
                    a.token_sha256.as_str(),
                    a.backed_up_refresh_hash.as_str(),
                ]
            }))
            .collect();
        credentials
            .iter()
            .enumerate()
            .map(|(index, slot)| item(index, slot, source.get(&slot.account_sub), &secrets))
            .collect::<Vec<_>>()
    };
    let mut staged = vault.clone();
    let local_count = vault.credentials.len();
    let mut details = Vec::with_capacity(credentials.len());
    for (mut slot, detail) in credentials.into_iter().zip(planned_details) {
        let owner = source.get(&slot.account_sub);
        let Some(owner) = owner else {
            details.push(result(detail, Decision::Conflict, Reason::IdentityMismatch));
            continue;
        };
        let alias = slot.alias(owner).to_owned();
        let token = &slot.token_payload;
        if validate_alias(&alias).is_err()
            || owner.email.trim().is_empty()
            || token.id_token_email.trim().is_empty()
            || token.token.refresh_token.trim().is_empty()
            || refresh_hash(token) != slot.refresh_hash
            || !token.region_is_consistent()
            || (token.auth_method == Some(AuthMethod::Consumer) && token.project_id.is_some())
        {
            details.push(result(
                detail,
                Decision::Conflict,
                Reason::InvalidCredential,
            ));
            continue;
        }
        if !same_name(owner.email.trim(), token.id_token_email.trim())
            || token
                .id_token
                .as_deref()
                .and_then(extract_jwt_sub)
                .is_some_and(|sub| sub != owner.sub)
            || (owner.sub.starts_with("unverified:")
                && owner.sub != unverified_sub(&token.id_token_email))
        {
            details.push(result(detail, Decision::Conflict, Reason::IdentityMismatch));
            continue;
        }

        // A current or pending grant must never appear twice, even when a
        // backup supplies a different subject, billing route or alias.
        if pending.contains(&slot.refresh_hash) {
            details.push(result(detail, Decision::Skipped, Reason::PendingRotation));
            continue;
        }
        let mut same_grants = staged
            .credentials
            .iter()
            .filter(|s| s.refresh_hash == slot.refresh_hash);
        if let Some(known) = same_grants.next() {
            let (decision, reason) =
                if same_grants.next().is_some() || known.account_sub != owner.sub {
                    (Decision::Conflict, Reason::GrantIdentityConflict)
                } else if !route_metadata_equal(token, &known.token_payload) {
                    (Decision::Conflict, Reason::GrantRouteConflict)
                } else {
                    (Decision::Skipped, Reason::DuplicateGrant)
                };
            details.push(result(detail, decision, reason));
            continue;
        }
        if let Some(active) = vault.active.as_ref().filter(|a| {
            a.refresh_hash == slot.refresh_hash || a.backed_up_refresh_hash == slot.refresh_hash
        }) {
            let (decision, reason) = if active.sub == owner.sub {
                (Decision::Skipped, Reason::DuplicateGrant)
            } else {
                (Decision::Conflict, Reason::GrantIdentityConflict)
            };
            details.push(result(detail, decision, reason));
            continue;
        }

        let local_account = vault.accounts.iter().find(|a| a.sub == owner.sub);
        if local_account.is_some_and(|a| !same_name(a.email.trim(), owner.email.trim())) {
            details.push(result(detail, Decision::Conflict, Reason::IdentityMismatch));
            continue;
        }
        // The unverified subject is derived from the email, so the same value
        // across two vaults is not independent identity proof. Preserve an
        // archived source grouping when creating it, but never merge a new
        // grant into a previously existing email-derived account.
        if local_account.is_some() && owner.sub.starts_with("unverified:") {
            details.push(result(
                detail,
                Decision::Conflict,
                Reason::UnverifiedIdentityConflict,
            ));
            continue;
        }
        if local_account.is_some_and(|a| {
            a.disabled != owner.disabled
                || (a.status == AccountStatus::Revoked) != (owner.status == AccountStatus::Revoked)
                || (a.status == AccountStatus::Revoked && slot.health != CredentialHealth::Revoked)
        }) {
            details.push(result(
                detail,
                Decision::Conflict,
                Reason::AccountStateConflict,
            ));
            continue;
        }
        let account = staged.accounts.iter().find(|a| a.sub == owner.sub);
        // An alias cannot alias an existing credential ID, another owner, or
        // an alternate route. Existing alias resolution takes precedence over
        // email lookup; do not add an owner or alias that would conceal a
        // newly ambiguous email behind a different owner's alias.
        if staged
            .credentials
            .iter()
            .any(|s| same_name(&s.credential_id, &alias))
            || staged
                .accounts
                .iter()
                .any(|a| a.sub != owner.sub && same_name(&a.alias, &alias))
            || staged.credentials.iter().any(|s| {
                s.account_sub != owner.sub
                    && s.selector.as_deref().is_some_and(|s| same_name(s, &alias))
            })
            || shadows_other_email(&staged, &owner.sub, &alias)
            || (account.is_none()
                && email_shadowed_by_other_alias(&staged, &owner.sub, &owner.email))
        {
            details.push(result(detail, Decision::Conflict, Reason::AliasConflict));
            continue;
        }
        let account_alias = account.map(|a| a.alias.as_str());
        let alias_slots = |s: &&AgyCredentialSlot| {
            s.account_sub == owner.sub
                && s.selector
                    .as_deref()
                    .or(account_alias)
                    .is_some_and(|a| same_name(a, &alias))
        };
        let existing_slots: Vec<_> = staged
            .credentials
            .iter()
            .enumerate()
            .filter(|(_, s)| alias_slots(s))
            .collect();
        let local_alias: Vec<_> = existing_slots
            .iter()
            .filter(|(i, _)| *i < local_count)
            .collect();
        if existing_slots
            .iter()
            .any(|(_, s)| !route_metadata_equal(token, &s.token_payload))
            || (!local_alias.is_empty()
                && (!route_confirmed(token) || owner.sub.starts_with("unverified:")))
        {
            details.push(result(detail, Decision::Conflict, Reason::AliasConflict));
            continue;
        }
        if local_alias
            .iter()
            .any(|(_, s)| pending.contains(&s.refresh_hash))
            || vault.credentials.iter().any(|s| {
                s.account_sub == owner.sub
                    && pending.contains(&s.refresh_hash)
                    && route_overlaps(token, &s.token_payload)
            })
            || vault.pending_refresh.values().any(|p| {
                let sub = super::token_sub(p);
                (sub == owner.sub
                    || (sub.starts_with("unverified:")
                        && same_name(p.id_token_email.trim(), owner.email.trim())))
                    && route_overlaps(token, p)
            })
        {
            details.push(result(detail, Decision::Skipped, Reason::PendingRotation));
            continue;
        }
        // Do not bring a route for which this device only has revoked local
        // credentials back to life via a renamed, older grant.
        let local_route: Vec<_> = vault
            .credentials
            .iter()
            .filter(|s| s.account_sub == owner.sub && route_overlaps(token, &s.token_payload))
            .collect();
        if local_route
            .iter()
            .any(|s| s.health == CredentialHealth::Revoked)
            && !local_route.iter().any(|s| {
                s.health != CredentialHealth::Revoked
                    && route_confirmed(token)
                    && route_metadata_equal(token, &s.token_payload)
            })
            && slot.health != CredentialHealth::Revoked
        {
            details.push(result(detail, Decision::Conflict, Reason::RevokedRoute));
            continue;
        }
        let alternative = !existing_slots.is_empty();
        // Imported grants under a locally existing alias are fallbacks, not a
        // reason to replace local preference or an active record.
        if !local_alias.is_empty() && slot.health != CredentialHealth::Revoked {
            let earliest = local_alias
                .iter()
                .filter(|(_, s)| s.health != CredentialHealth::Revoked)
                .map(|(_, s)| s.updated_at)
                .min()
                .and_then(|t| t.checked_sub(1));
            let Some(earliest) = earliest else {
                details.push(result(
                    detail,
                    Decision::Conflict,
                    Reason::RoutePreferenceConflict,
                ));
                continue;
            };
            slot.updated_at = slot.updated_at.min(earliest);
            unverified(&mut slot);
        }
        // When the source subject was unresolved, or an independent account
        // shares its email with another subject, retain its slot as unverified.
        // The existing email lookup refuses ambiguity; only the original,
        // distinct alias selects it. No health/status is promoted.
        let independent = owner.sub.starts_with("unverified:")
            || staged
                .accounts
                .iter()
                .any(|a| a.sub != owner.sub && same_name(&a.email, &owner.email));
        if independent {
            unverified(&mut slot);
        }
        if owner.status == AccountStatus::Revoked {
            slot.health = CredentialHealth::Revoked;
            slot.last_verified_at = 0;
        }

        if let Some((_, existing)) = existing_slots.first() {
            // Keep the canonical local/source alias spelling and exact selector.
            slot.selector = existing.selector.clone();
        } else if let Some(account) = account {
            slot.selector = (!same_name(&account.alias, &alias)).then_some(alias.clone());
        } else {
            let mut restored = owner.clone();
            let primary_free = validate_alias(&owner.alias).is_ok()
                && staged.check_alias(&owner.alias, &owner.sub).is_ok()
                && !shadows_other_email(&staged, &owner.sub, &owner.alias);
            // A named slot can be restored independently even if the source's
            // primary alias is already owned by a different identity. Use the
            // preserved visible slot alias as the new account primary rather
            // than publishing an empty/colliding primary account.
            if !source_primary.contains(&owner.sub) || !primary_free {
                restored.alias = alias.clone();
            }
            if independent && restored.status != AccountStatus::Revoked {
                restored.status = AccountStatus::ValidationRequired;
            }
            slot.selector = (!same_name(&restored.alias, &alias)).then_some(alias.clone());
            staged.accounts.push(restored);
        }
        slot.credential_id = new_credential_id();
        staged.credentials.push(slot);
        let reason = if independent {
            Reason::IndependentUnverifiedSlot
        } else if alternative {
            Reason::AlternateGrant
        } else {
            Reason::MissingSlot
        };
        details.push(result(
            detail,
            if apply {
                Decision::Restored
            } else {
                Decision::WouldRestore
            },
            reason,
        ));
    }
    // A primary may have been present in the archive but rejected for a
    // conflict, pending rotation or invalid grant. Never publish a newly
    // created account's empty primary in that case. Promote its first actual
    // restored visible route, preserving every visible alias and all existing
    // local account/slot preferences.
    for account in &mut staged.accounts {
        if vault.accounts.iter().any(|a| a.sub == account.sub)
            || staged
                .credentials
                .iter()
                .any(|s| s.account_sub == account.sub && s.selector.is_none())
        {
            continue;
        }
        if let Some(alias) = staged
            .credentials
            .iter()
            .find(|s| s.account_sub == account.sub)
            .and_then(|s| s.selector.clone())
        {
            account.alias = alias.clone();
            for slot in staged.credentials.iter_mut().filter(|s| {
                s.account_sub == account.sub
                    && s.selector.as_deref().is_some_and(|a| same_name(a, &alias))
            }) {
                slot.selector = None;
            }
        }
    }
    if apply {
        // The legacy vault reader infers primary routes from the order of
        // sibling slots that have no explicit selector. If an existing owner
        // retained only a named route, putting a newly restored primary after
        // it would cause the reader to reinterpret the primary as a secondary
        // alias on the next load. Insert that first primary ahead of named
        // siblings; leave all pre-existing slots and other additions in their
        // relative order.
        let added = staged.credentials.split_off(local_count);
        for slot in added {
            let first_primary = slot.selector.is_none()
                && !staged
                    .credentials
                    .iter()
                    .any(|s| s.account_sub == slot.account_sub && s.selector.is_none());
            let before = first_primary
                .then(|| {
                    staged
                        .credentials
                        .iter()
                        .position(|s| s.account_sub == slot.account_sub)
                })
                .flatten();
            if let Some(first) = before {
                staged.credentials.insert(first, slot);
            } else {
                staged.credentials.push(slot);
            }
        }
        *vault = staged;
    }
    Ok(details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agy::slots::{parse_cli_token, ActiveAgyRecord, CredentialSource};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::json;

    const EMAIL: &str = "synthetic@example.invalid";
    fn account(sub: &str, alias: &str) -> AgyAccount {
        AgyAccount {
            sub: sub.into(),
            email: EMAIL.into(),
            alias: alias.into(),
            disabled: false,
            status: AccountStatus::Ok,
            updated_at: 100,
        }
    }
    fn slot(
        owner: &AgyAccount,
        selector: Option<&str>,
        grant: &str,
        method: &str,
        project: Option<&str>,
        region: Option<&str>,
        license: Option<&str>,
    ) -> AgyCredentialSlot {
        let jwt = (!owner.sub.starts_with("unverified:")).then(|| {
            format!(
                "synthetic.{}.signature",
                URL_SAFE_NO_PAD.encode(json!({"sub":owner.sub}).to_string())
            )
        });
        let mut token=parse_cli_token(&serde_json::to_vec(&json!({"id_token_email":owner.email,"id_token":jwt,"token":{"refresh_token":grant,"access_token":"synthetic-access"},"auth_method":method,"project_id":project,"location":region,"license_type":license})).unwrap()).unwrap();
        token.token.refresh_token = grant.into();
        AgyCredentialSlot {
            credential_id: new_credential_id(),
            account_sub: owner.sub.clone(),
            selector: selector.map(str::to_owned),
            label: "synthetic fixture".into(),
            source: CredentialSource::NativeAgyLogin,
            refresh_hash: refresh_hash(&token),
            token_payload: token,
            health: CredentialHealth::Valid,
            last_verified_at: 100,
            updated_at: 100,
        }
    }

    #[test]
    fn full_archive_keeps_consumer_gcp_projects_regions_and_known_licenses_distinct() {
        let owner = account("subject-fixture", "971021");
        let consumer = slot(&owner, None, "grant-consumer", "consumer", None, None, None);
        let global = slot(
            &owner,
            Some("971021-gcp"),
            "grant-global",
            "gcp",
            Some("fixture-project"),
            Some("global"),
            Some("payg"),
        );
        let us = slot(
            &owner,
            Some("971021-gcp-us"),
            "grant-us",
            "gcp",
            Some("fixture-project"),
            Some("us"),
            Some("payg"),
        );
        let enterprise = slot(
            &owner,
            Some("971021-enterprise"),
            "grant-enterprise",
            "gcp",
            Some("fixture-project"),
            Some("us"),
            Some("enterprise"),
        );
        let other_project = slot(
            &owner,
            Some("971021-gcp-second"),
            "grant-other-project",
            "gcp",
            Some("fixture-other"),
            Some("us"),
            Some("payg"),
        );
        let archive = vec![
            consumer.clone(),
            global.clone(),
            us.clone(),
            enterprise.clone(),
            other_project.clone(),
        ];
        let active = ActiveAgyRecord::new(
            &consumer,
            &consumer.token_payload,
            b"synthetic active fixture",
        );
        let mut vault = AgyVault {
            accounts: vec![owner.clone()],
            credentials: vec![consumer.clone()],
            active: Some(active.clone()),
            ..AgyVault::default()
        };
        let preview =
            restore_missing_detailed(&mut vault, vec![owner.clone()], archive.clone(), false)
                .unwrap();
        assert_eq!(
            preview
                .iter()
                .filter(|d| d.decision == Decision::WouldRestore)
                .count(),
            4
        );
        assert_eq!(preview[0].reason, Reason::DuplicateGrant);
        assert_eq!(vault.credentials.len(), 1);
        assert!(vault.active.as_ref() == Some(&active));
        let applied =
            restore_missing_detailed(&mut vault, vec![owner.clone()], archive.clone(), true)
                .unwrap();
        assert_eq!(
            applied
                .iter()
                .filter(|d| d.decision == Decision::Restored)
                .count(),
            4
        );
        assert_eq!(vault.accounts.len(), 1);
        assert_eq!(vault.visible_accounts().len(), 5);
        assert!(vault.active.as_ref() == Some(&active));
        for original in [&global, &us, &enterprise, &other_project] {
            let alias = original.selector.as_deref().unwrap();
            let restored = vault.resolve_switch_target(alias).unwrap().1;
            assert_eq!(&restored.token_payload, &original.token_payload);
            assert_eq!(restored.source, original.source);
            assert_ne!(restored.credential_id, original.credential_id);
        }
        let again = restore_missing_detailed(&mut vault, vec![owner], archive, true).unwrap();
        assert!(again
            .iter()
            .all(|d| d.decision == Decision::Skipped && d.reason == Reason::DuplicateGrant));
        assert_eq!(vault.credentials.len(), 5);
    }

    #[test]
    fn distinct_subjects_with_same_email_keep_identity_separate_and_email_lookup_ambiguous() {
        let original = account("subject-one", "consumer");
        let first = slot(&original, None, "grant-one", "consumer", None, None, None);
        let verified = account("subject-two", "project");
        let second = slot(
            &verified,
            None,
            "grant-two",
            "gcp",
            Some("fixture-project"),
            Some("us"),
            None,
        );
        let unresolved = account(&unverified_sub(EMAIL), "pending-project");
        let third = slot(
            &unresolved,
            None,
            "grant-three",
            "gcp",
            Some("fixture-project"),
            Some("eu"),
            None,
        );
        let mut vault = AgyVault {
            accounts: vec![original.clone()],
            credentials: vec![first],
            ..AgyVault::default()
        };
        let details = restore_missing_detailed(
            &mut vault,
            vec![verified.clone(), unresolved.clone()],
            vec![second, third],
            true,
        )
        .unwrap();
        assert!(details
            .iter()
            .all(|d| d.decision == Decision::Restored
                && d.reason == Reason::IndependentUnverifiedSlot));
        assert_eq!(vault.accounts.len(), 3);
        assert!(vault.active.is_none());
        assert!(vault.resolve_account(EMAIL).is_err());
        for a in [&verified, &unresolved] {
            let (account, slot) = vault.resolve_switch_target(&a.alias).unwrap();
            assert_eq!(account.sub, a.sub);
            assert_eq!(account.status, AccountStatus::ValidationRequired);
            assert_eq!(slot.health, CredentialHealth::Unverified);
        }
        let additional = slot(
            &unresolved,
            Some("pending-second"),
            "grant-another-unverified",
            "gcp",
            Some("fixture-project"),
            Some("global"),
            None,
        );
        let conflict =
            restore_missing_detailed(&mut vault, vec![unresolved], vec![additional], true).unwrap();
        assert_eq!(conflict[0].reason, Reason::UnverifiedIdentityConflict);
        assert_eq!(vault.credentials.len(), 3);
    }

    #[test]
    fn ambiguous_email_cannot_be_masked_by_the_other_owners_alias() {
        for original_alias in [EMAIL, "consumer"] {
            let original = account("subject-one", original_alias);
            let first = slot(&original, None, "grant-one", "consumer", None, None, None);
            let restored_alias = if original_alias == EMAIL {
                "project"
            } else {
                EMAIL
            };
            let restored = account("subject-two", restored_alias);
            let second = slot(
                &restored,
                None,
                "grant-two",
                "gcp",
                Some("fixture-project"),
                Some("us"),
                None,
            );
            let mut vault = AgyVault {
                accounts: vec![original.clone()],
                credentials: vec![first],
                ..AgyVault::default()
            };
            let details =
                restore_missing_detailed(&mut vault, vec![restored], vec![second], true).unwrap();
            assert_eq!(details[0].decision, Decision::Conflict);
            assert_eq!(details[0].reason, Reason::AliasConflict);
            assert_eq!(vault.accounts.len(), 1);
            assert_eq!(vault.credentials.len(), 1);
            assert_eq!(vault.resolve_account(EMAIL).unwrap().sub, original.sub);
        }
    }

    #[test]
    fn duplicate_grant_drift_alias_collision_pending_and_revoked_are_explicit() {
        let owner = account("subject-fixture", "consumer");
        let consumer = slot(&owner, None, "grant-consumer", "consumer", None, None, None);
        let mut revoked = slot(
            &owner,
            Some("revoked-project"),
            "grant-revoked",
            "gcp",
            Some("revoked-project"),
            Some("global"),
            None,
        );
        revoked.health = CredentialHealth::Revoked;
        let pending = slot(
            &owner,
            Some("pending"),
            "grant-pending",
            "gcp",
            Some("pending-project"),
            Some("us"),
            None,
        );
        let mut vault = AgyVault {
            accounts: vec![owner.clone()],
            credentials: vec![consumer.clone(), revoked],
            ..AgyVault::default()
        };
        vault
            .pending_refresh
            .insert("old-fixture-digest".into(), pending.token_payload.clone());
        let mut duplicate_route = consumer.clone();
        duplicate_route.token_payload.auth_method = Some(AuthMethod::Gcp);
        duplicate_route.token_payload.project_id = Some("changed-project".into());
        duplicate_route.token_payload.location = Some("us".into());
        let other = account("another-subject", "other");
        let duplicate_owner = slot(&other, None, "grant-consumer", "consumer", None, None, None);
        let alias_conflict = slot(
            &owner,
            None,
            "grant-alias-conflict",
            "gcp",
            Some("fixture-project"),
            Some("us"),
            None,
        );
        let resurrect = slot(
            &owner,
            Some("revoked-new-alias"),
            "grant-older",
            "gcp",
            Some("revoked-project"),
            Some("global"),
            None,
        );
        let details = restore_missing_detailed(
            &mut vault,
            vec![owner.clone(), other],
            vec![
                duplicate_route,
                duplicate_owner,
                alias_conflict,
                pending,
                resurrect,
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            details.iter().map(|d| d.reason).collect::<Vec<_>>(),
            vec![
                Reason::GrantRouteConflict,
                Reason::GrantIdentityConflict,
                Reason::AliasConflict,
                Reason::PendingRotation,
                Reason::RevokedRoute
            ]
        );
        assert_eq!(vault.credentials.len(), 2);
        assert_eq!(vault.pending_refresh.len(), 1);
        // A genuinely distinct grant on the same explicit alias/route remains
        // a lower-priority fallback, never replaces the local preferred grant.
        let fallback = slot(
            &owner,
            None,
            "grant-secondary",
            "consumer",
            None,
            None,
            None,
        );
        let result =
            restore_missing_detailed(&mut vault, vec![owner.clone()], vec![fallback], true)
                .unwrap();
        assert_eq!(result[0].reason, Reason::AlternateGrant);
        assert_eq!(
            vault.resolve_switch_target(&owner.alias).unwrap().1,
            &consumer
        );
        assert_eq!(
            vault.credentials.last().unwrap().health,
            CredentialHealth::Unverified
        );
    }

    #[test]
    fn encrypted_restore_vetoes_ambiguous_revoked_and_pending_routes_but_keeps_proven_distinct_routes(
    ) {
        use crate::{agy::slots::AgyStore, backup, paths::Paths};
        use acct_protocol::AccountProvider;
        let owner = account("verified-subject-fixture", "consumer");
        let consumer = slot(&owner, None, "local-consumer", "consumer", None, None, None);
        let mut revoked = slot(
            &owner,
            Some("local-enterprise"),
            "revoked-grant",
            "gcp",
            Some("revoked-project"),
            Some("global"),
            Some("enterprise"),
        );
        revoked.health = CredentialHealth::Revoked;
        let pending = slot(
            &owner,
            Some("pending-payg"),
            "pending-old",
            "gcp",
            Some("pending-project"),
            Some("eu"),
            Some("payg"),
        );
        let mut pending_rotated = pending.token_payload.clone();
        pending_rotated.token.refresh_token = "pending-new".into();
        let active = ActiveAgyRecord::new(
            &consumer,
            &consumer.token_payload,
            b"synthetic active fixture",
        );
        let mut local = AgyVault {
            accounts: vec![owner.clone()],
            credentials: vec![consumer.clone(), revoked.clone(), pending.clone()],
            active: Some(active.clone()),
            ..AgyVault::default()
        };
        local
            .pending_refresh
            .insert(pending.refresh_hash.clone(), pending_rotated.clone());
        let archived_revoked = slot(
            &owner,
            Some("older-renamed-enterprise"),
            "stale-revoked-grant",
            "business",
            Some("revoked-project"),
            Some("global"),
            None,
        );
        let archived_pending = slot(
            &owner,
            Some("older-renamed-payg"),
            "stale-pending-grant",
            "gcp",
            Some("pending-project"),
            Some("eu"),
            None,
        );
        let other_subtype = slot(
            &owner,
            Some("clear-payg"),
            "distinct-payg",
            "gcp",
            Some("revoked-project"),
            Some("global"),
            Some("payg"),
        );
        let other_region = slot(
            &owner,
            Some("clear-region"),
            "distinct-region",
            "gcp",
            Some("revoked-project"),
            Some("us"),
            Some("enterprise"),
        );
        let other_project = slot(
            &owner,
            Some("clear-project"),
            "distinct-project",
            "gcp",
            Some("different-project"),
            Some("eu"),
            Some("enterprise"),
        );
        let mut mismatch = slot(
            &owner,
            Some("wrong-email"),
            "mismatched-identity",
            "gcp",
            Some("fixture-mismatch"),
            Some("us"),
            Some("payg"),
        );
        mismatch.token_payload.id_token_email = "different@example.invalid".into();
        mismatch.token_payload.id_token = None;
        let input = AgyVault {
            accounts: vec![owner],
            credentials: vec![
                archived_revoked,
                archived_pending,
                other_subtype.clone(),
                other_region.clone(),
                other_project.clone(),
                mismatch,
            ],
            ..AgyVault::default()
        };
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        std::fs::create_dir(src.path().join("home")).unwrap();
        std::fs::create_dir(dst.path().join("home")).unwrap();
        let source = Paths::from_dirs(src.path().join("home"), src.path().join("data"), None, None);
        let target = Paths::from_dirs(dst.path().join("home"), dst.path().join("data"), None, None);
        AgyStore::new(&source).save(&input).unwrap();
        AgyStore::new(&target).save(&local).unwrap();
        let pass = b"synthetic encrypted overlap regression";
        let archive = backup::create(&source, AccountProvider::Agy, pass).unwrap();
        let dst_backup = target.data_dir.join("backups");
        std::fs::create_dir_all(&dst_backup).unwrap();
        std::fs::copy(
            source.data_dir.join("backups").join(&archive.name),
            dst_backup.join(&archive.name),
        )
        .unwrap();
        let preview = backup::inspect(&target, &archive.name, pass, false).unwrap();
        assert_eq!(
            preview.details.iter().map(|d| d.reason).collect::<Vec<_>>(),
            vec![
                Reason::RevokedRoute,
                Reason::PendingRotation,
                Reason::MissingSlot,
                Reason::MissingSlot,
                Reason::MissingSlot,
                Reason::IdentityMismatch
            ]
        );
        assert_eq!((preview.skipped, preview.restored), (3, 0));
        let applied = backup::inspect(&target, &archive.name, pass, true).unwrap();
        assert_eq!((applied.skipped, applied.restored), (3, 3));
        let saved = AgyStore::new(&target).load().unwrap();
        assert_eq!(saved.credentials.len(), 6);
        assert!(saved.active.as_ref() == Some(&active));
        for previous in [&consumer, &revoked, &pending] {
            assert_eq!(saved.slot(&previous.credential_id).unwrap(), previous);
        }
        assert_eq!(
            saved.pending_refresh.get(&pending.refresh_hash),
            Some(&pending_rotated)
        );
        for distinct in [&other_subtype, &other_region, &other_project] {
            assert_eq!(
                saved
                    .resolve_switch_target(distinct.selector.as_deref().unwrap())
                    .unwrap()
                    .1
                    .token_payload,
                distinct.token_payload
            );
        }
    }

    #[test]
    fn skipped_primary_does_not_publish_a_phantom_account_alias() {
        use crate::{agy::slots::AgyStore, backup, paths::Paths};
        use acct_protocol::AccountProvider;
        let owner = account("verified-new-subject", "phantom-primary");
        let mut invalid = slot(
            &owner,
            None,
            "fixture-invalid",
            "consumer",
            None,
            None,
            None,
        );
        invalid.token_payload.id_token_email = "mismatch@example.invalid".into();
        let good = slot(
            &owner,
            Some("restored-visible"),
            "fixture-valid",
            "gcp",
            Some("fixture-project"),
            Some("eu"),
            Some("payg"),
        );
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        std::fs::create_dir(src.path().join("home")).unwrap();
        std::fs::create_dir(dst.path().join("home")).unwrap();
        let source = Paths::from_dirs(src.path().join("home"), src.path().join("data"), None, None);
        let target = Paths::from_dirs(dst.path().join("home"), dst.path().join("data"), None, None);
        AgyStore::new(&source)
            .save(&AgyVault {
                accounts: vec![owner],
                credentials: vec![invalid, good],
                ..AgyVault::default()
            })
            .unwrap();
        let pass = b"synthetic encrypted phantom primary regression";
        let archive = backup::create(&source, AccountProvider::Agy, pass).unwrap();
        let dir = target.data_dir.join("backups");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(
            source.data_dir.join("backups").join(&archive.name),
            dir.join(&archive.name),
        )
        .unwrap();
        let preview = backup::inspect(&target, &archive.name, pass, false).unwrap();
        assert_eq!(preview.details[0].reason, Reason::IdentityMismatch);
        assert_eq!(preview.details[1].decision, Decision::WouldRestore);
        let apply = backup::inspect(&target, &archive.name, pass, true).unwrap();
        assert_eq!(apply.details[0].reason, Reason::IdentityMismatch);
        assert_eq!(apply.details[1].decision, Decision::Restored);
        let vault = AgyStore::new(&target).load().unwrap();
        assert_eq!(vault.visible_accounts().len(), 1);
        assert_eq!(vault.visible_accounts()[0].alias, "restored-visible");
        assert!(vault.resolve_switch_target("phantom-primary").is_err());
        assert!(vault.resolve_switch_target("restored-visible").is_ok());
    }

    #[test]
    fn per_item_report_redacts_email_alias_and_old_protocol_defaults_to_empty() {
        let owner = account("subject-fixture", EMAIL);
        let token = slot(
            &owner,
            None,
            "secret-refresh-fixture",
            "gcp",
            Some("fixture-project"),
            Some("us"),
            None,
        );
        let mut vault = AgyVault::default();
        let details =
            restore_missing_detailed(&mut vault, vec![owner], vec![token], false).unwrap();
        let json = serde_json::to_string(&details).unwrap();
        for private in [EMAIL, "secret-refresh-fixture", "subject-fixture"] {
            assert!(!json.contains(private));
        }
        assert!(json.contains("fixture-project"));
        assert!(json.contains("would_restore"));
        let old:acct_protocol::BackupData=serde_json::from_value(json!({"name":"fixture.acctbak","provider":"agy","created_at":"2026-01-01","accounts":1,"skipped":0,"restored":1})).unwrap();
        assert!(old.details.is_empty());
    }
}
