//! One verified Google identity may have multiple billing routes. Keep sub as
//! the identity, and make the selector an alias for a route, not a replacement sub.
use super::{
    same_name, AgyAccount, AgyCredentialSlot, AgyOAuthTokenFile, AgyVault, AuthMethod, CoreError,
    CredentialHealth,
};

impl AgyOAuthTokenFile {
    // AGY may omit metadata when it refreshes a token. Only a positive
    // contradiction may invalidate identity, never a missing optional field.
    pub(in crate::agy) fn conflicts_with(&self, saved: &Self) -> bool {
        let changed_method = self
            .auth_method
            .as_ref()
            .zip(saved.auth_method.as_ref())
            .is_some_and(|(a, b)| a != b && !(a.is_business() && b.is_business()));
        let changed_project = (self.is_business() || saved.is_business())
            && self
                .project_id
                .as_ref()
                .zip(saved.project_id.as_ref())
                .is_some_and(|(a, b)| a != b);
        changed_method
            || changed_project
            || self
                .license_type
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .zip(
                    saved
                        .license_type
                        .as_deref()
                        .filter(|v| !v.trim().is_empty()),
                )
                .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
            || self
                .wif_provider
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .zip(
                    saved
                        .wif_provider
                        .as_deref()
                        .filter(|v| !v.trim().is_empty()),
                )
                .is_some_and(|(a, b)| a != b)
    }

    /// Both native spellings may be omitted, but if present they cannot disagree.
    pub(in crate::agy) fn region_is_consistent(&self) -> bool {
        !self
            .location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .zip(self.extra.get("region").and_then(super::text))
            .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
    }

    /// Exact credential readback cannot positively contradict a known region.
    /// This does not change the legacy account/project route grouping rule.
    pub(in crate::agy) fn region_conflicts_with(&self, saved: &Self) -> bool {
        !self.region_is_consistent()
            || !saved.region_is_consistent()
            || ((self.is_business() || saved.is_business())
                && self
                    .effective_location()
                    .zip(saved.effective_location())
                    .is_some_and(|(actual, expected)| !actual.eq_ignore_ascii_case(expected)))
    }

    // Historical coarse display grouping, not evidence that a replacement,
    // new authorization, or a pending/revoked route is the same grant.
    pub(super) fn same_route(&self, other: &Self) -> bool {
        self.is_business() == other.is_business()
            && (!self.is_business() || self.project_id == other.project_id)
    }

    pub(super) fn confirmed_billing(&self) -> bool {
        match self.auth_method {
            Some(AuthMethod::Consumer) => {
                self.project_id.is_none() && self.effective_location().is_none()
            }
            Some(AuthMethod::Business | AuthMethod::Gcp) => {
                self.region_is_consistent()
                    && self
                        .project_id
                        .as_deref()
                        .is_some_and(acct_protocol::valid_agy_project_id)
            }
            _ => false,
        }
    }

    // Positive route separation only: absent/unknown metadata cannot prove a
    // second route. This is symmetric and deliberately independent of aliases,
    // email, and refresh grant identity.
    pub(super) fn confirmed_distinct_route(&self, other: &Self) -> bool {
        if !self.confirmed_billing() || !other.confirmed_billing() {
            return false;
        }
        if self.is_business() != other.is_business() {
            return true;
        }
        if !self.is_business() {
            return false;
        }
        if self.project_id != other.project_id {
            return true;
        }
        let region = |t: &Self| {
            t.effective_location()
                .map(str::to_ascii_lowercase)
                .filter(|v| matches!(v.as_str(), "global" | "us" | "eu"))
        };
        let license = |t: &Self| {
            t.license_type
                .as_deref()
                .map(str::to_ascii_lowercase)
                .filter(|v| matches!(v.as_str(), "payg" | "enterprise"))
        };
        region(self).zip(region(other)).is_some_and(|(a, b)| a != b)
            || license(self)
                .zip(license(other))
                .is_some_and(|(a, b)| a != b)
            || self
                .wif_provider
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .zip(
                    other
                        .wif_provider
                        .as_deref()
                        .filter(|v| !v.trim().is_empty()),
                )
                .is_some_and(|(a, b)| a != b)
    }

    pub(super) fn same_display_route(&self, other: &Self) -> bool {
        self.same_route(other) && !self.conflicts_with(other) && !self.region_conflicts_with(other)
    }

    // Reauthorization is not a new route. Both known route coordinates must
    // match and known subtype/federation metadata cannot disappear or drift.
    pub(in crate::agy) fn replacement_route_matches(&self, other: &Self) -> bool {
        if !self.confirmed_billing()
            || !other.confirmed_billing()
            || self.is_business() != other.is_business()
            || self.project_id != other.project_id
            || self.wif_provider != other.wif_provider
            || self.license_type.as_deref().map(str::to_ascii_lowercase)
                != other.license_type.as_deref().map(str::to_ascii_lowercase)
            || self.conflicts_with(other)
            || self.region_conflicts_with(other)
        {
            return false;
        }
        if self.is_business() {
            self.license_type
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
                && self
                    .effective_location()
                    .zip(other.effective_location())
                    .is_some_and(|(a, b)| !a.trim().is_empty() && a.eq_ignore_ascii_case(b))
        } else {
            true
        }
    }
}

impl AgyCredentialSlot {
    pub(crate) fn alias<'a>(&'a self, account: &'a AgyAccount) -> &'a str {
        self.selector.as_deref().unwrap_or(&account.alias)
    }
}

impl AgyVault {
    pub(super) fn named_slot(&self, name: &str) -> Option<&AgyCredentialSlot> {
        self.slot(name).or_else(|| {
            self.credentials.iter().find(|s| {
                s.selector
                    .as_deref()
                    .is_some_and(|alias| same_name(alias, name))
            })
        })
    }

    pub(crate) fn visible_accounts(&self) -> Vec<AgyAccount> {
        let mut entries = self.accounts.clone();
        for slot in &self.credentials {
            let Some(name) = &slot.selector else {
                continue;
            };
            if entries
                .iter()
                .any(|account| same_name(&account.alias, name))
            {
                continue;
            }
            if let Some(account) = self
                .accounts
                .iter()
                .find(|account| account.sub == slot.account_sub)
            {
                let mut entry = account.clone();
                entry.alias.clone_from(name);
                entries.push(entry);
            }
        }
        entries
    }

    pub(crate) fn select_account(&self, name: &str) -> Result<AgyAccount, CoreError> {
        let mut account = self.resolve_account(name)?.clone();
        if let Some(name) = self.named_slot(name).and_then(|s| s.selector.as_ref()) {
            account.alias.clone_from(name);
        }
        Ok(account)
    }

    pub(crate) fn preferred_route(&self, account: &AgyAccount) -> Option<&AgyCredentialSlot> {
        self.resolve_slot(&account.alias, &account.sub).ok()
    }

    pub(super) fn route_slot(
        &self,
        sub: &str,
        selector: Option<&str>,
    ) -> Option<&AgyCredentialSlot> {
        let eligible: Vec<_> = self
            .credentials
            .iter()
            .filter(|s| {
                s.account_sub == sub
                    && s.selector.as_deref() == selector
                    && s.health != CredentialHealth::Revoked
            })
            .collect();
        // Older explicit aliases may already contain distinct routes. Never
        // silently pick the newest of a proven region/subtype collision.
        if eligible.iter().enumerate().any(|(i, a)| {
            eligible[..i]
                .iter()
                .any(|b| !a.token_payload.same_display_route(&b.token_payload))
        }) {
            return None;
        }
        eligible
            .into_iter()
            .max_by_key(|slot| (slot.health == CredentialHealth::Valid, slot.updated_at))
    }

    // An old vault may only have an account alias. Keep the first slot as its
    // primary route and recover named alternatives deterministically on read.
    pub(super) fn restore_routes(&mut self) {
        for i in 0..self.credentials.len() {
            let slot = &self.credentials[i];
            if slot.selector.is_some() {
                continue;
            }
            let mut siblings = self.credentials[..i]
                .iter()
                .filter(|s| s.account_sub == slot.account_sub);
            if let Some(matched) = siblings
                .clone()
                .find(|s| s.token_payload.same_display_route(&slot.token_payload))
            {
                self.credentials[i].selector = matched.selector.clone();
                continue;
            }
            if siblings.next().is_none() {
                continue;
            }
            let Some(account) = self.accounts.iter().find(|a| a.sub == slot.account_sub) else {
                continue;
            };
            let suffix = if slot.token_payload.is_business() {
                "gcp"
            } else {
                "consumer"
            };
            let stem = if super::validate_alias(&account.alias).is_ok() {
                account.alias.as_str()
            } else {
                "agy"
            };
            let base = format!("{stem}-{suffix}");
            let mut name = base.clone();
            for n in 2.. {
                if self.check_alias(&name, &account.sub).is_ok()
                    && !same_name(&account.alias, &name)
                {
                    break;
                }
                name = format!("{base}-{n}");
            }
            self.credentials[i].selector = Some(name);
        }
    }

    pub(super) fn name_route(&mut self, id: &str, name: Option<&str>) -> Result<String, CoreError> {
        let slot = self
            .slot(id)
            .ok_or_else(|| CoreError::blocked("Unknown AGY credential"))?;
        let sub = slot.account_sub.clone();
        let old = slot.selector.clone();
        let account = self.resolve_account(id)?;
        let previous = slot.alias(account);
        let Some(name) = name else {
            return Ok(previous.to_owned());
        };
        if name == previous {
            return Ok(name.to_owned());
        }
        if !same_name(name, previous) {
            self.check_alias(name, &sub)?;
            if old.is_some() && same_name(&account.alias, name) {
                return Err(CoreError::InvalidArgs(
                    "AGY account alias is already in use by a different billing route".into(),
                ));
            }
        }
        if old.is_none() {
            self.ensure_account(&sub, "", Some(name), None)?;
        } else {
            for slot in self
                .credentials
                .iter_mut()
                .filter(|s| s.account_sub == sub && s.selector == old)
            {
                slot.selector = Some(name.to_owned());
            }
        }
        Ok(name.to_owned())
    }
}
