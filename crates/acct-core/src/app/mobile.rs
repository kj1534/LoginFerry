//! Restricted local operations for the paired mobile view. No command strings,
//! paths, credentials or account identifiers are accepted from a browser.
use acct_protocol::{AccountEntry, AccountProvider, AccountScope};

use crate::{
    agy::{
        slots::{self, AgyStore},
        Confirmation,
    },
    codex::{
        headless::Headless,
        service::{Service, SwitchOptions},
    },
    paths::Paths,
    CoreError,
};

/// Read the roster without launching a provider or requesting its quota.
pub fn accounts(paths: &Paths, provider: AccountProvider) -> Result<Vec<AccountEntry>, CoreError> {
    let mut roster = match provider {
        AccountProvider::Codex => super::accounts_list(paths, Some(provider))?.accounts,
        AccountProvider::Agy => slots::accounts_from_disk(paths)?,
    };
    // The 15-minute, paired phone session cannot capture login data. Do not
    // compare a rotating desktop save capability when revalidating a read.
    for row in &mut roster {
        row.login_save_binding = None;
    }
    Ok(roster)
}

#[derive(PartialEq, Eq)]
enum Identity {
    Desktop { from: String, to: String },
    Headless { from: Option<String>, to: String },
    Agy(Confirmation),
}

/// Only the local server holds this selection. It is never serialized.
pub struct Selection {
    account: AccountEntry,
    binding: Identity,
}

fn changed() -> CoreError {
    CoreError::blocked("The selected account changed. Refresh the list first")
}

impl Selection {
    pub fn prepare(paths: &Paths, account: &AccountEntry) -> Result<Self, CoreError> {
        if account.active || !accounts(paths, account.provider)?.contains(account) {
            return Err(changed());
        }
        let selected = Self {
            account: account.clone(),
            binding: Self::bind(paths, account)?,
        };
        selected.run(paths, true)?;
        Ok(selected)
    }

    fn bind(paths: &Paths, account: &AccountEntry) -> Result<Identity, CoreError> {
        match (account.provider, account.scope) {
            (AccountProvider::Codex, Some(AccountScope::Desktop)) => {
                let service = Service::from_paths(paths)?;
                let from = service.current()?.ok_or_else(changed)?.owner();
                let to = service.verify(&account.alias)?.owner();
                if from == to {
                    return Err(changed());
                }
                Ok(Identity::Desktop { from, to })
            }
            (AccountProvider::Codex, Some(AccountScope::Headless)) => {
                let slots = Headless::from_paths(paths)?;
                Ok(Identity::Headless {
                    from: slots.default_alias()?,
                    to: slots.verify(&account.alias)?.owner(),
                })
            }
            (AccountProvider::Agy, None) => {
                let vault = AgyStore::new(paths).load()?;
                let (_, slot) = vault.resolve_switch_target(&account.alias)?;
                Ok(Identity::Agy(Confirmation::new(
                    slot,
                    slots::read_active_token(paths)?.as_deref(),
                )))
            }
            _ => Err(changed()),
        }
    }

    pub fn commit(self, paths: &Paths) -> Result<(), CoreError> {
        if !accounts(paths, self.account.provider)?.contains(&self.account)
            || Self::bind(paths, &self.account)? != self.binding
        {
            return Err(changed());
        }
        self.run(paths, false)
    }

    fn run(&self, paths: &Paths, dry_run: bool) -> Result<(), CoreError> {
        match &self.binding {
            Identity::Desktop { from, to } => {
                Service::from_paths(paths)?.switch_checked(
                    &self.account.alias,
                    SwitchOptions {
                        dry_run,
                        ..Default::default()
                    },
                    Some((from, to)),
                )?;
            }
            Identity::Headless { from, to } => {
                Headless::from_paths(paths)?.switch_default_checked(
                    &self.account.alias,
                    dry_run,
                    Some((from.as_deref(), to)),
                )?;
            }
            Identity::Agy(expected) => {
                expected.switch(paths, &self.account.alias, dry_run)?;
            }
        }
        Ok(())
    }
}
