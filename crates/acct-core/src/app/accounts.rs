use std::path::Path;

use acct_protocol::{
    AccountAction, AccountActionData, AccountProvider, AccountScope, AccountsListData, RecoverData,
    ServiceAction, ServiceData, SwitchData, SwitchScope,
};

use crate::{
    agy,
    codex::{
        headless::{same_alias, Headless},
        service::{Service, SwitchOptions},
    },
    paths::Paths,
    vault::{resolved_path, within},
    CoreError,
};

pub fn accounts_list(
    paths: &Paths,
    provider: Option<AccountProvider>,
) -> Result<AccountsListData, CoreError> {
    let mut data = AccountsListData::default();
    if provider != Some(AccountProvider::Agy) {
        data = Service::from_paths(paths)?.list_accounts(Some(&Headless::from_paths(paths)?))?;
    }
    if provider != Some(AccountProvider::Codex) {
        data.accounts.extend(agy::list(paths)?);
    }
    Ok(data)
}

pub fn account_save_if_new(
    paths: &Paths,
    provider: AccountProvider,
) -> Result<acct_protocol::AutoSaveData, CoreError> {
    let alias = match provider {
        AccountProvider::Codex => Service::from_paths(paths)?.save_if_new()?,
        AccountProvider::Agy => agy::slots::save_if_new(paths)?,
    };
    Ok(acct_protocol::AutoSaveData {
        saved: alias.is_some(),
        alias,
    })
}

pub enum AccountRequest<'a> {
    Login {
        alias: &'a str,
        scope: AccountScope,
        json: bool,
    },
    Save {
        alias: &'a str,
        scope: AccountScope,
    },
    Import {
        path: &'a Path,
        alias: Option<&'a str>,
    },
    Verify {
        alias: &'a str,
        scope: Option<AccountScope>,
    },
    Rename {
        old: &'a str,
        new: &'a str,
        scope: Option<AccountScope>,
    },
    Remove {
        alias: &'a str,
        scope: Option<AccountScope>,
    },
}

pub fn account(
    paths: &Paths,
    provider: AccountProvider,
    request: AccountRequest<'_>,
) -> Result<AccountActionData, CoreError> {
    if provider == AccountProvider::Agy {
        return match request {
            AccountRequest::Login { alias, json, .. } => {
                validate_name(alias)?;
                agy::slots::login(paths, alias, json)
            }
            AccountRequest::Save { alias, .. } => {
                validate_name(alias)?;
                agy::slots::save(paths, alias)
            }
            AccountRequest::Import { path, alias } => {
                if let Some(alias) = alias {
                    validate_name(alias)?;
                }
                agy::slots::import(paths, path, alias)
            }
            AccountRequest::Verify { alias, .. } => agy::slots::verify(paths, alias),
            AccountRequest::Rename { old, new, .. } => {
                validate_name(new)?;
                agy::slots::rename(paths, old, new)
            }
            AccountRequest::Remove { alias, .. } => agy::slots::remove(paths, alias),
        };
    }
    let service = Service::from_paths(paths)?;
    let headless = Headless::from_paths(paths)?;
    let scope_for = |alias: &str| -> Result<AccountScope, CoreError> {
        if headless
            .registered_slots()?
            .iter()
            .any(|(found, _)| same_alias(found, alias))
        {
            Ok(AccountScope::Headless)
        } else {
            Ok(AccountScope::Desktop)
        }
    };
    // An explicit `--scope` wins over the alias guess, so same-named desktop and headless
    // slots can be addressed deterministically.
    let resolve_scope =
        |explicit: Option<AccountScope>, alias: &str| -> Result<AccountScope, CoreError> {
            match explicit {
                Some(scope) => Ok(scope),
                None => scope_for(alias),
            }
        };
    let action_data = |action, alias: &str, scope| AccountActionData {
        action,
        provider,
        alias: alias.into(),
        scope: Some(scope),
        previous_alias: None,
        verified: None,
        action_required: None,
        action_url: None,
        action_email: None,
    };
    match request {
        AccountRequest::Login { alias, scope, json } => {
            validate_name(alias)?;
            match scope {
                AccountScope::Desktop => service.login_desktop(alias, json)?,
                AccountScope::Headless => {
                    headless.login(alias, None, json)?;
                }
            };
            Ok(action_data(AccountAction::Login, alias, scope))
        }
        AccountRequest::Save { alias, scope } => {
            validate_name(alias)?;
            match scope {
                AccountScope::Desktop => {
                    service.save_current_desktop(Some(alias))?;
                }
                AccountScope::Headless => {
                    headless.save(alias)?;
                }
            };
            Ok(action_data(AccountAction::Save, alias, scope))
        }
        AccountRequest::Import { path, alias } => {
            if let Some(alias) = alias {
                validate_name(alias)?;
            }
            let source = resolved_path(path)?;
            let root = resolved_path(&paths.codex_accounts_root)?;
            if within(&source, &root) {
                let alias = alias
                    .or_else(|| source.parent()?.file_name()?.to_str())
                    .ok_or_else(|| CoreError::InvalidArgs("A headless alias is required".into()))?;
                headless.import(alias, &source)?;
                return Ok(action_data(
                    AccountAction::Import,
                    alias,
                    AccountScope::Headless,
                ));
            }
            let (_, alias) = service.import_account_with_alias(&source, alias)?;
            Ok(action_data(
                AccountAction::Import,
                &alias,
                AccountScope::Desktop,
            ))
        }
        AccountRequest::Verify { alias, scope } => {
            let scope = resolve_scope(scope, alias)?;
            match scope {
                AccountScope::Desktop => service.verify(alias)?,
                AccountScope::Headless => headless.verify(alias)?,
            };
            let mut result = action_data(AccountAction::Verify, alias, scope);
            result.verified = Some(true);
            Ok(result)
        }
        AccountRequest::Rename { old, new, scope } => {
            validate_name(new)?;
            let scope = resolve_scope(scope, old)?;
            match scope {
                AccountScope::Desktop => service.rename_account(old, new)?,
                AccountScope::Headless => headless.rename(old, new)?,
            }
            let mut result = action_data(AccountAction::Rename, new, scope);
            result.previous_alias = Some(old.into());
            Ok(result)
        }
        AccountRequest::Remove { alias, scope } => {
            let scope = resolve_scope(scope, alias)?;
            match scope {
                AccountScope::Desktop => service.remove_account(alias)?,
                AccountScope::Headless => headless.remove(alias)?,
            }
            Ok(action_data(AccountAction::Remove, alias, scope))
        }
    }
}

fn validate_name(alias: &str) -> Result<(), CoreError> {
    if alias.is_empty() || alias.trim() != alias || alias.chars().any(char::is_control) {
        return Err(CoreError::InvalidArgs("Invalid account alias".into()));
    }
    Ok(())
}

pub fn switch_codex(
    paths: &Paths,
    alias: &str,
    scope: SwitchScope,
    options: SwitchOptions<'_>,
) -> Result<SwitchData, CoreError> {
    match scope {
        SwitchScope::Desktop => Ok(Service::from_paths(paths)?.switch(alias, options)?.data),
        SwitchScope::HeadlessDefault => {
            if options.source_owner.is_some() || options.state_backend.is_some() {
                return Err(CoreError::InvalidArgs(
                    "Source owner and state backend only apply to desktop switching".into(),
                ));
            }
            Headless::from_paths(paths)?.switch_default(alias, options.dry_run)?;
            Ok(SwitchData {
                dry_run: options.dry_run,
                provider: AccountProvider::Codex,
                target_alias: alias.into(),
                scope: Some(scope),
                state_backend: None,
                actions: vec!["Set the default headless Codex account".into()],
                rollback_available: false,
                sessions: Vec::new(),
            })
        }
    }
}

pub fn switch_agy(
    paths: &Paths,
    alias: &str,
    force_stop_external: bool,
    dry_run: bool,
) -> Result<SwitchData, CoreError> {
    agy::switch(paths, alias, force_stop_external, dry_run)
}

pub fn recover(paths: &Paths, provider: Option<AccountProvider>) -> Result<RecoverData, CoreError> {
    match provider {
        Some(AccountProvider::Codex) => Service::from_paths(paths)?.recover(),
        Some(AccountProvider::Agy) => agy::recover(paths),
        None => {
            let codex_pending = !crate::journal::pending_files(&paths.data_dir)?.is_empty();
            if agy::has_pending_tx(&paths.data_dir)? {
                if codex_pending {
                    Service::from_paths(paths)?.recover()?;
                }
                agy::recover(paths)
            } else {
                Service::from_paths(paths)?.recover()
            }
        }
    }
}

pub fn service_agy(
    paths: &Paths,
    action: ServiceAction,
    lines: Option<usize>,
) -> Result<ServiceData, CoreError> {
    agy::service(paths, action, lines)
}

pub fn service_codex(paths: &Paths, action: ServiceAction) -> Result<ServiceData, CoreError> {
    crate::codex::service::service_codex(paths, action)
}
