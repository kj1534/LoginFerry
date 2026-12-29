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

/// Read-only local snapshot used by management Agent. In particular, AGY
/// must not invoke its native login/status client during a heartbeat.
pub fn accounts_list_from_disk(
    paths: &Paths,
    provider: AccountProvider,
) -> Result<AccountsListData, CoreError> {
    match provider {
        AccountProvider::Agy => Ok(AccountsListData {
            accounts: agy::slots::accounts_from_disk(paths)?,
        }),
        AccountProvider::Codex => accounts_list(paths, Some(AccountProvider::Codex)),
    }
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

pub fn agy_login_receipt(
    paths: &Paths,
    attempt: &str,
) -> Result<acct_protocol::AgyLoginReceiptData, CoreError> {
    agy::slots::login_receipt(paths, attempt)
}
pub fn agy_project_note(
    paths: &Paths,
    project_id: &str,
    name: Option<&str>,
) -> Result<acct_protocol::AgyProjectNoteData, CoreError> {
    agy::slots::project_note(paths, project_id, name)
}

pub enum AccountRequest<'a> {
    Login {
        alias: &'a str,
        scope: AccountScope,
        json: bool,
        expect_new: bool,
        expected_owner: Option<&'a str>,
        codex_device_auth: bool,
        agy_billing: Option<acct_protocol::AgyLoginBilling>,
        agy_expected_identity: Option<&'a str>,
        agy_region_from: Option<&'a str>,
        agy_attempt: Option<&'a str>,
        agy_no_browser: bool,
    },
    Save {
        alias: &'a str,
        scope: AccountScope,
        expected_login: Option<&'a str>,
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
    if matches!(&request, AccountRequest::Login{scope,expect_new,expected_owner,..}
        if (provider!=AccountProvider::Codex || *scope!=AccountScope::Desktop) && (*expect_new || expected_owner.is_some()))
    {
        return Err(CoreError::InvalidArgs(
            "Bound new-account/reauthorization options require a Codex shared login".into(),
        ));
    }
    if let AccountRequest::Login {
        scope,
        json,
        agy_billing,
        agy_expected_identity,
        agy_region_from,
        agy_attempt,
        agy_no_browser,
        codex_device_auth,
        ..
    } = &request
    {
        if *codex_device_auth {
            use std::io::{self, IsTerminal};
            if provider != AccountProvider::Codex || *json {
                return Err(CoreError::InvalidArgs(
                    "--codex-device-auth requires an interactive Codex login; omit --json".into(),
                ));
            }
            // A device code belongs only in the user's original terminal.
            // Never send it to structured output, app logs, or a captured call.
            if !io::stdin().is_terminal()
                || !io::stdout().is_terminal()
                || !io::stderr().is_terminal()
            {
                return Err(CoreError::blocked(
                    "Codex device-code login requires a visible interactive terminal. Open the terminal on the selected device; do not redirect or share its authorization code",
                ));
            }
        }
        if *agy_no_browser
            && (provider != AccountProvider::Agy
                || *scope != AccountScope::Desktop
                || *json
                || matches!(
                    agy_billing,
                    Some(acct_protocol::AgyLoginBilling::Gcp { .. })
                ))
        {
            return Err(CoreError::InvalidArgs("AGY --no-browser requires a shared interactive subscription login; for GCP use the native interactive SSH flow".into()));
        }
        if agy_billing.is_some()
            || agy_expected_identity.is_some()
            || agy_region_from.is_some()
            || agy_attempt.is_some()
        {
            if provider != AccountProvider::Agy || *scope != AccountScope::Desktop {
                return Err(CoreError::InvalidArgs(
                    "AGY billing options require an AGY shared login".into(),
                ));
            }
            let Some(billing) = agy_billing else {
                return Err(CoreError::InvalidArgs(
                    "An AGY expected identity requires an explicit billing mode".into(),
                ));
            };
            if !billing.is_valid()
                || agy_expected_identity
                    .is_some_and(|v| !acct_protocol::valid_agy_credential_identity(v))
            {
                return Err(CoreError::InvalidArgs(
                    "Invalid AGY billing route or credential identity".into(),
                ));
            }
            if *json && matches!(billing, acct_protocol::AgyLoginBilling::Gcp { .. }) {
                return Err(CoreError::InvalidArgs(
                    "GCP billing login requires an interactive terminal; omit --json".into(),
                ));
            }
        }
    }
    if provider == AccountProvider::Agy {
        return match request {
            AccountRequest::Login {
                alias,
                json,
                agy_billing,
                agy_expected_identity,
                agy_region_from,
                agy_attempt,
                agy_no_browser,
                ..
            } => {
                validate_name(alias)?;
                agy::slots::login_advanced_with_manual_code(
                    paths,
                    alias,
                    json,
                    agy::slots::AgyLoginBinding {
                        billing: agy_billing.as_ref(),
                        expected_identity: agy_expected_identity,
                        region_from: agy_region_from,
                        attempt: agy_attempt,
                    },
                    agy_no_browser,
                )
            }
            AccountRequest::Save {
                alias,
                scope,
                expected_login,
            } => {
                validate_name(alias)?;
                match expected_login {
                    Some(expected) if scope == AccountScope::Desktop => {
                        agy::slots::save_checked(paths, alias, expected)
                    }
                    Some(_) => Err(CoreError::InvalidArgs(
                        "A checked save applies only to the shared login".into(),
                    )),
                    None => agy::slots::save(paths, alias),
                }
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
        login_identity: None,
        imported_aliases: None,
        action_required: None,
        action_url: None,
        action_email: None,
    };
    match request {
        AccountRequest::Login {
            alias,
            scope,
            json,
            expect_new,
            expected_owner,
            codex_device_auth,
            ..
        } => {
            validate_name(alias)?;
            let owner = match scope {
                AccountScope::Desktop => service.login_desktop(
                    alias,
                    json,
                    expect_new,
                    expected_owner,
                    codex_device_auth,
                )?,
                AccountScope::Headless => headless
                    .login(alias, None, json, codex_device_auth)?
                    .owner(),
            };
            let mut receipt = action_data(AccountAction::Login, alias, scope);
            receipt.login_identity = Some(owner);
            Ok(receipt)
        }
        AccountRequest::Save {
            alias,
            scope,
            expected_login,
        } => {
            validate_name(alias)?;
            match (scope, expected_login) {
                (AccountScope::Desktop, Some(expected)) => {
                    service.save_current_checked(alias, expected)?
                }
                (AccountScope::Desktop, None) => {
                    service.save_current_desktop(Some(alias))?;
                }
                (AccountScope::Headless, None) => {
                    headless.save(alias)?;
                }
                (AccountScope::Headless, Some(_)) => {
                    return Err(CoreError::InvalidArgs(
                        "A checked save applies only to the shared login".into(),
                    ))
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
