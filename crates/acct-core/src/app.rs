//! Local commands shared by the CLI and other callers.

mod accounts;

// Read-only, short-lived selection for a save, not an authentication primitive.
pub(crate) fn login_save_binding(
    profile: &std::path::Path,
    data: &std::path::Path,
    raw: &[u8],
    saved: Option<&[u8]>,
    fields: &[&str],
    state: acct_protocol::LoginSaveState,
) -> Option<String> {
    use ring::hmac;
    let host = batch_switch::machine().ok()?;
    let principal = batch_switch::principal().ok()?;
    let profile = crate::vault::resolved_root(profile).ok()?;
    let data = crate::vault::resolved_root(data).ok()?;
    let bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs()
        / 300;
    let context = serde_json::to_vec(&(
        "LoginFerry.save.v2",
        host,
        principal,
        profile,
        data,
        bucket,
        fields,
        state,
    ))
    .ok()?;
    // The credential never leaves the target. Scope the version proof to this host,
    // profile and time window; do not emit a reusable or cross-host grant digest.
    let key = hmac::Key::new(hmac::HMAC_SHA256, raw);
    let mut mac = hmac::Context::with_key(&key);
    mac.update(&(context.len() as u64).to_be_bytes());
    mac.update(&context);
    if let Some(saved) = saved {
        mac.update(saved);
    }
    Some(
        mac.sign()
            .as_ref()
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect(),
    )
}

/// Non-authenticating continuity fingerprints for the local CLI execution
/// context. Never return a raw machine ID, boot ID, SID, UID or persistent
/// generated device identifier. A principal cannot be bound without machine
/// context; unavailable evidence remains absent rather than being guessed.
pub fn host_context_fingerprints() -> (Option<String>, Option<String>) {
    use sha2::{Digest, Sha256};
    let Ok(machine) = batch_switch::machine() else {
        return (None, None);
    };
    let mut instance = Sha256::new();
    instance.update(b"LoginFerry.host-evidence.instance.v1\0");
    instance.update(machine);
    let instance = format!("{:x}", instance.finalize());
    let principal = batch_switch::principal().ok().map(|principal| {
        let mut hash = Sha256::new();
        hash.update(b"LoginFerry.host-evidence.principal.v1\0");
        hash.update(machine);
        hash.update((principal.len() as u64).to_be_bytes());
        hash.update(principal);
        format!("{:x}", hash.finalize())
    });
    (Some(instance), principal)
}

pub mod agy_switch_intent;
pub mod batch_switch;
mod diagnostics;
pub(crate) mod intent_context;
pub(crate) mod intent_ledger;
pub mod mobile;
pub mod recovery_inspect;
pub mod switch_intent;

pub use accounts::{
    account, account_save_if_new, accounts_list, accounts_list_from_disk, agy_login_receipt,
    agy_project_note, recover, service_agy, service_codex, switch_agy, switch_codex,
    AccountRequest,
};
#[cfg(test)]
pub(crate) use diagnostics::status_fixture;
pub use diagnostics::{
    doctor, overview, overview_independent, overview_with_provider_errors, status,
};

use std::{
    ffi::OsString,
    time::{Duration, Instant},
};

use acct_protocol::{
    error_codes as codes, AccountScope, ErrorInfo, ExitCode, JobResumePlan, JobsListData,
    MagpieQuotaData, QuotaData, ScheduleWarmupData, WakeupPlanData, WarmupData,
};

use crate::{
    agy,
    codex::{
        headless::{self, same_alias, Headless, RunResult, RunTarget},
        quota::{self as codex_quota, QuotaOptions},
        service::Service,
    },
    magpie,
    paths::Paths,
    schedule::{self, WarmupScheduleRequest},
    vault::reject_reparse_or_symlink,
    CoreError,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuotaTarget {
    #[default]
    All,
    Codex,
    Agy,
    Magpie,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuotaScope {
    #[default]
    All,
    Headless,
    Desktop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaMode {
    Native,
    Offline,
    Direct,
}

pub type BatchResult<T> = (T, ExitCode, Vec<String>, Option<ErrorInfo>);

pub fn quota(
    paths: &Paths,
    target: QuotaTarget,
    accounts_filter: &[String],
    scope: QuotaScope,
    offline: bool,
    timeout_secs: u64,
) -> Result<BatchResult<QuotaData>, CoreError> {
    quota_for_gateways(
        paths,
        target,
        accounts_filter,
        scope,
        offline,
        timeout_secs,
        &[],
    )
}

pub fn quota_for_gateways(
    paths: &Paths,
    target: QuotaTarget,
    accounts_filter: &[String],
    scope: QuotaScope,
    offline: bool,
    timeout_secs: u64,
    gateways: &[String],
) -> Result<BatchResult<QuotaData>, CoreError> {
    let mode = if offline {
        QuotaMode::Offline
    } else {
        QuotaMode::Native
    };
    quota_in_mode(
        paths,
        target,
        accounts_filter,
        scope,
        mode,
        timeout_secs,
        gateways,
    )
}

pub fn quota_in_mode(
    paths: &Paths,
    target: QuotaTarget,
    accounts_filter: &[String],
    scope: QuotaScope,
    mode: QuotaMode,
    timeout_secs: u64,
    gateways: &[String],
) -> Result<BatchResult<QuotaData>, CoreError> {
    if mode == QuotaMode::Direct
        && !accounts_filter.is_empty()
        && !matches!(target, QuotaTarget::Codex | QuotaTarget::Agy)
    {
        return Err(CoreError::InvalidArgs(
            "--account requires quota codex or quota agy".into(),
        ));
    }
    let include_magpie = matches!(target, QuotaTarget::All | QuotaTarget::Magpie);
    if !include_magpie && !gateways.is_empty() {
        return Err(CoreError::InvalidArgs(
            "--gateway requires a quota target of all or magpie".into(),
        ));
    }
    let gateways = gateways
        .iter()
        .map(|gateway| {
            magpie::client::parse_gateway_filter(gateway)
                .map_err(|error| CoreError::InvalidArgs(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let options = QuotaOptions {
        binary: None,
        offline: mode == QuotaMode::Offline,
        timeout_secs,
    };
    let mut data = QuotaData::default();
    let mut outcome = Batch::default();
    if matches!(target, QuotaTarget::All | QuotaTarget::Codex) {
        let entries = if mode == QuotaMode::Direct {
            codex_quota::direct::query(paths, accounts_filter, scope, timeout_secs)
        } else {
            codex_entries(paths, accounts_filter, scope, &options)
        };
        match entries {
            Ok(entries) if entries.is_empty() && target == QuotaTarget::Codex => {
                return Err(CoreError::InvalidArgs(
                    "No Codex accounts matched the requested scope".into(),
                ));
            }
            Ok(entries) => data.codex = entries,
            Err(error) if target == QuotaTarget::All => {
                data.codex_error = Some(error.error_info());
                outcome.record(data.codex_error.as_ref());
            }
            Err(error) => return Err(error),
        }
        if mode == QuotaMode::Direct && schedule::observe_reset_quota(paths, &data.codex).is_err() {
            outcome.warnings.push("Reset-triggered warmup could not record the quota observation; no new warmup event was armed".into());
        }
        for entry in &data.codex {
            outcome.record(entry.error.as_ref());
        }
    }
    if matches!(target, QuotaTarget::All | QuotaTarget::Agy) {
        let filter = if target == QuotaTarget::Agy {
            accounts_filter
        } else {
            &[]
        };
        let entries = if mode == QuotaMode::Direct {
            agy::quota::query_direct(paths, filter, timeout_secs)
        } else {
            agy::quota::query_all(paths, None, filter, timeout_secs)
        };
        match entries {
            Ok(entries) => data.agy = entries,
            Err(error) if target == QuotaTarget::All => {
                data.agy_error = Some(error.error_info());
                outcome.record(data.agy_error.as_ref());
            }
            Err(error) => return Err(error),
        }
        for entry in &data.agy {
            outcome.record(entry.error.as_ref());
        }
    }
    if include_magpie {
        let setup = magpie::overlay::read(paths).and_then(|mut annotations| {
            let mut configs = magpie::client::Config::load_all(paths)?;
            if !gateways.is_empty() {
                configs.retain(|config| config.matches_gateway(&gateways));
                if configs.is_empty() {
                    return Err(CoreError::InvalidArgs(
                        "No Magpie gateways matched the requested URLs".into(),
                    ));
                }
            }
            let first = configs
                .first()
                .ok_or_else(|| CoreError::InvalidConfig("Magpie is not configured".into()))?;
            // All configs share the full secret set, including filtered gateways.
            first.redact_annotations(&mut annotations);
            Ok((configs, annotations))
        });
        match setup {
            Ok((configs, annotations)) => {
                let started = Instant::now();
                let budget = Duration::from_secs(timeout_secs);
                let results = crate::parallel::map(&configs, |config| {
                    let mut batch = Batch::default();
                    let result =
                        query_magpie(config, annotations.clone(), started, budget, &mut batch);
                    (result, batch)
                });
                for (result, batch) in results {
                    outcome.successes += batch.successes;
                    outcome.errors.extend(batch.errors);
                    outcome.warnings.extend(batch.warnings);
                    data.magpie_gateways.push(result);
                }
                data.magpie = data.magpie_gateways.first().cloned();
            }
            Err(error) if target == QuotaTarget::Magpie => return Err(error),
            Err(error) => {
                let error = error.error_info();
                outcome.record(Some(&error));
                data.magpie = Some(MagpieQuotaData {
                    error: Some(error),
                    ..MagpieQuotaData::default()
                });
            }
        }
    }
    Ok(outcome.finish(data))
}

fn query_magpie(
    config: &magpie::client::Config,
    annotations: Vec<acct_protocol::MagpieAnnotation>,
    started: Instant,
    budget: Duration,
    outcome: &mut Batch,
) -> MagpieQuotaData {
    let mut data = MagpieQuotaData {
        gateway: config.gateway(),
        gateway_name: config.gateway_name(),
        annotations,
        ..MagpieQuotaData::default()
    };
    let client = || {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(CoreError::CommandFailed(
                "Magpie quota time budget exhausted".into(),
            ));
        }
        Ok(config.client_with_timeout(remaining))
    };
    match client().and_then(|client| client.quotas()) {
        Ok(quotas) => {
            if quotas.is_empty() {
                outcome.record(None);
            }
            for quota in &quotas {
                outcome.record(quota.error.as_ref());
            }
            if !quotas.is_empty() && quotas.iter().all(|quota| quota.error.is_some()) {
                data.error = Some(
                    CoreError::CommandFailed("All Magpie upstreams reported errors".into())
                        .error_info(),
                );
            }
            data.quotas = quotas;
        }
        Err(error) => {
            data.error = Some(error.error_info());
            outcome.record(data.error.as_ref());
        }
    }
    // A successful model catalog cannot mask a failed quota request.
    match client().and_then(|client| client.models()) {
        Ok(models) => data.models = models,
        Err(error) => {
            let error = error.error_info();
            outcome.record(Some(&error));
            if data.error.is_some() {
                outcome.warnings.push(error.message);
            } else {
                data.error = Some(error);
            }
        }
    }
    data
}

fn codex_entries(
    paths: &Paths,
    filter: &[String],
    scope: QuotaScope,
    options: &QuotaOptions,
) -> Result<Vec<acct_protocol::CodexQuotaEntry>, CoreError> {
    let mut slots = Vec::new();
    let mut found = vec![false; filter.len()];
    let mut select = |alias: &str, desktop: bool| {
        let mut selected = filter.is_empty();
        for (index, name) in filter.iter().enumerate() {
            if same_alias(name, alias) || desktop && same_alias(name, "desktop") {
                found[index] = true;
                selected = true;
            }
        }
        selected
    };
    if scope != QuotaScope::Headless {
        let auth = paths.codex_desktop_home.join("auth.json");
        reject_reparse_or_symlink(&auth)?;
        if auth.is_file()
            || scope == QuotaScope::Desktop
            || filter.iter().any(|alias| same_alias(alias, "desktop"))
        {
            let account = Service::from_paths(paths)?
                .active_account()
                .or_else(|error| {
                    if matches!(error, CoreError::CredentialInvalid(_)) {
                        Ok(None)
                    } else {
                        Err(error)
                    }
                })?;
            let alias = account.map_or_else(|| "desktop".into(), |entry| entry.alias);
            if select(&alias, true) {
                slots.push((
                    alias,
                    AccountScope::Desktop,
                    paths.codex_desktop_home.clone(),
                ));
            }
        }
    }
    if scope != QuotaScope::Desktop {
        for (alias, home) in Headless::from_paths(paths)?.registered_slots()? {
            if select(&alias, false) {
                slots.push((alias, AccountScope::Headless, home));
            }
        }
    }
    if found.contains(&false) {
        return Err(CoreError::InvalidArgs(
            "A requested Codex account is outside the selected scope or does not exist".into(),
        ));
    }
    Ok(crate::parallel::map(&slots, |(alias, scope, home)| {
        codex_quota::query_managed(paths, alias, *scope, home, options)
    }))
}

pub fn warmup(
    paths: &Paths,
    aliases: &[String],
    all: bool,
    timeout_secs: u64,
) -> Result<BatchResult<WarmupData>, CoreError> {
    let headless = Headless::from_paths(paths)?;
    let aliases = if all {
        if !aliases.is_empty() {
            return Err(CoreError::InvalidArgs(
                "Select aliases or pass --all".into(),
            ));
        }
        headless
            .list_accounts()?
            .accounts
            .into_iter()
            .map(|entry| entry.alias)
            .collect()
    } else {
        let mut unique = Vec::new();
        for alias in aliases {
            if !unique.iter().any(|name: &String| same_alias(name, alias)) {
                unique.push(alias.clone());
            }
        }
        unique
    };
    if aliases.is_empty() && !all {
        return Err(CoreError::InvalidArgs(
            "Select a headless alias or pass --all".into(),
        ));
    }
    let data = headless.warmup(
        &aliases,
        &QuotaOptions {
            timeout_secs,
            ..Default::default()
        },
    );
    let mut batch = Batch::default();
    for result in &data.results {
        batch.record(result.error.as_ref());
    }
    Ok(batch.finish(data))
}

pub fn run_codex(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    command: &[OsString],
) -> Result<RunResult, CoreError> {
    Headless::from_paths(paths)?.run(target, no_job_bind, command)
}

pub fn run_agy(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    command: &[OsString],
) -> Result<RunResult, CoreError> {
    agy::slots::run(paths, target, no_job_bind, command)
}

pub fn run_agy_with_timeout(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    command: &[OsString],
    seconds: u64,
) -> Result<RunResult, CoreError> {
    agy::slots::run_with_timeout(paths, target, no_job_bind, command, seconds)
}

pub fn jobs_list(paths: &Paths, limit: Option<usize>) -> Result<JobsListData, CoreError> {
    headless::list_jobs(&paths.data_dir, limit)
}

pub fn jobs_resume(
    paths: &Paths,
    job_id: &str,
    offline: bool,
    timeout_secs: u64,
) -> Result<JobResumePlan, CoreError> {
    headless::jobs_resume(paths, job_id, offline, timeout_secs)
}

pub fn wakeup_plan(
    paths: &Paths,
    offline: bool,
    timeout_secs: u64,
) -> Result<WakeupPlanData, CoreError> {
    headless::wakeup_plan(paths, offline, timeout_secs)
}

pub fn schedule_warmup_status(paths: &Paths) -> Result<ScheduleWarmupData, CoreError> {
    schedule::warmup_status(paths)
}

pub fn schedule_warmup_enable(
    paths: &Paths,
    request: WarmupScheduleRequest,
) -> Result<ScheduleWarmupData, CoreError> {
    schedule::warmup_enable(paths, request)
}

pub fn schedule_warmup_disable(paths: &Paths) -> Result<ScheduleWarmupData, CoreError> {
    schedule::warmup_disable(paths)
}

#[derive(Default)]
struct Batch {
    successes: usize,
    errors: Vec<ErrorInfo>,
    warnings: Vec<String>,
}

impl Batch {
    fn record(&mut self, error: Option<&ErrorInfo>) {
        if let Some(error) = error {
            self.errors.push(error.clone());
        } else {
            self.successes += 1;
        }
    }

    fn finish<T>(self, data: T) -> BatchResult<T> {
        let (code, error) = if self.errors.is_empty() {
            (ExitCode::Success, None)
        } else if self.successes > 0 {
            (
                ExitCode::PartialFailure,
                Some(ErrorInfo {
                    code: codes::PARTIAL_FAILURE.into(),
                    message: "One or more results failed".into(),
                    details: None,
                }),
            )
        } else {
            let pick = |code| self.errors.iter().find(|error| error.code == code).cloned();
            if let Some(error) = pick(codes::CREDENTIAL_INVALID) {
                (ExitCode::CredentialInvalid, Some(error))
            } else if let Some(error) =
                pick(codes::RECOVERY_REQUIRED).or_else(|| pick(codes::PREFLIGHT_BLOCKED))
            {
                (ExitCode::PreflightBlocked, Some(error))
            } else if let Some(error) =
                pick(codes::INVALID_ARGS).or_else(|| pick(codes::INVALID_CONFIG))
            {
                (ExitCode::ConfigOrArgError, Some(error))
            } else {
                (ExitCode::GeneralError, self.errors.into_iter().next())
            }
        };
        (data, code, self.warnings, error)
    }
}
