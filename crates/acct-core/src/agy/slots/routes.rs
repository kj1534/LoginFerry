//! One verified Google identity may have multiple billing routes. Keep sub as
//! the identity, and make the selector an alias for a route, not a replacement sub.
use super::{
    same_name, AgyAccount, AgyCredentialSlot, AgyOAuthTokenFile, AgyVault, CoreError,
    CredentialHealth,
};

impl AgyOAuthTokenFile {
    // AGY may omit metadata when it refreshes a token. Only a positive
    // contradiction may invalidate identity, never a missing optional field.
    pub(super) fn conflicts_with(&self, saved: &Self) -> bool {
        let changed_method = self.auth_method.is_some()
            && saved.auth_method.is_some()
            && self.is_business() != saved.is_business();
        let changed_project = (self.is_business() || saved.is_business())
            && self
                .project_id
                .as_ref()
                .zip(saved.project_id.as_ref())
                .is_some_and(|(a, b)| a != b);
        changed_method || changed_project
    }

    pub(super) fn same_route(&self, other: &Self) -> bool {
        self.is_business() == other.is_business()
            && (!self.is_business() || self.project_id == other.project_id)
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
        self.credentials
            .iter()
            .filter(|s| {
                s.account_sub == sub
                    && s.selector.as_deref() == selector
                    && s.health != CredentialHealth::Revoked
            })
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
                .find(|s| s.token_payload.same_route(&slot.token_payload))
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
