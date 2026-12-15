use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use acct_protocol::{
    AccountProvider, AgyQuotaBuckets, AgyQuotaEntry, AgyQuotaSource, ErrorInfo, JobBinding,
    QuotaWindow,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;

use crate::{
    paths::Paths,
    process::{self, executable, find_program},
    CoreError,
};

use super::{
    require_tx_clear,
    slots::{
        account_action_details, classify_account_action, invalid_grant, isolated_command,
        live_account, merge_token_metadata, parse_cli_token, prepare_homes_root,
        preserve_isolated_dir, read_active_token, read_isolated_token, resolve_for_job_binding,
        write_isolated_token, AccountStatus, AgyAccount, AgyOAuthTokenFile, AgyStore, AgyVault,
        BoundJob,
    },
};

const MINIMUM_VERSION: (u64, u64, u64) = (1, 5, 27);
const GCP_FALLBACK_NOTE: &str = "GCP project billing (fallback)";

pub fn resolve_binary(binary: Option<&Path>) -> Result<PathBuf, CoreError> {
    if let Some(path) = binary {
        if executable(path) {
            return Ok(std::path::absolute(path)?);
        }
        return Err(CoreError::CommandFailed(
            "The specified AGY executable is unavailable".into(),
        ));
    }
    if let Some(path) = find_program(Path::new("agy")) {
        return Ok(path);
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("LOCALAPPDATA")
        .filter(|root| !root.is_empty())
        .map(|root| PathBuf::from(root).join("agy/bin/agy.exe"))
        .filter(|path| executable(path))
    {
        return Ok(std::path::absolute(path)?);
    }
    Err(CoreError::CommandFailed(
        "AGY executable was not found".into(),
    ))
}

fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let mut number = || {
        let part = parts.next()?;
        if part.bytes().all(|byte| byte.is_ascii_digit()) && (part == "0" || !part.starts_with('0'))
        {
            part.parse::<u64>().ok()
        } else {
            None
        }
    };
    let version = (number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

pub fn version(binary: &Path, timeout_secs: u64) -> Result<String, CoreError> {
    let mut command = process::command_for(binary.as_os_str());
    command.arg("--version");
    let (success, bytes) = process::output(&mut command, "AGY version check", timeout_secs)?;
    let version = std::str::from_utf8(&bytes).unwrap_or_default().trim();
    let parsed = parse_version(version).filter(|_| success).ok_or_else(|| {
        CoreError::CommandFailed("AGY --version did not return a plain version".into())
    })?;
    if parsed < MINIMUM_VERSION {
        return Err(CoreError::CommandFailed(
            "AGY 1.5.27 or newer is required".into(),
        ));
    }
    Ok(version.into())
}

pub fn query(
    binary: Option<&Path>,
    timeout_secs: u64,
    slot: Option<(&str, &Path)>,
) -> AgyQuotaEntry {
    let (alias, active) = slot.map_or(("active", true), |(alias, _)| (alias, false));
    let mut entry = entry(alias, active);
    if let Some((_, dir)) = slot {
        if let Ok(Some(token)) = read_isolated_token(dir) {
            apply_token_metadata(&mut entry, &token);
        }
    }
    let result = (|| {
        let binary = resolve_binary(binary)?;
        entry.agy_version = Some(version(&binary, timeout_secs)?);
        usage(&binary, timeout_secs, &mut entry, slot.map(|(_, dir)| dir))
    })();
    entry.error = result.err().map(usage_error_info);
    entry
}

fn usage_error_info(error: CoreError) -> ErrorInfo {
    let mut info = error.error_info();
    if let Some(details) = account_action_details(&error) {
        // The classifier has already checked the link with the protocol policy.
        info.details = Some(details.clone());
    }
    info
}

fn entry(alias: &str, active: bool) -> AgyQuotaEntry {
    AgyQuotaEntry {
        alias: alias.into(),
        active,
        source: AgyQuotaSource::AgyUsageCli,
        agy_version: None,
        snapshot_at: None,
        buckets: AgyQuotaBuckets::default(),
        error: None,
        auth_method: None,
        project_id: None,
        location: None,
        user_tier: None,
        billing_note: None,
    }
}

fn apply_token_metadata(entry: &mut AgyQuotaEntry, token: &AgyOAuthTokenFile) {
    entry.auth_method = token.auth_method_str().map(str::to_owned);
    entry.project_id = token.project_id.clone();
    entry.location = token.effective_location().map(str::to_owned);
    entry.user_tier = token.user_tier.clone();
}

fn is_business(entry: &AgyQuotaEntry) -> bool {
    entry
        .auth_method
        .as_deref()
        .is_some_and(|method| super::slots::AuthMethod::from_raw(method).is_business())
}

fn missing_quota_summary(stdout: &[u8], stderr: &[u8], value: Option<&Value>) -> bool {
    let marker = |text: &str| text.to_ascii_lowercase().contains("no quota summary");
    marker(&String::from_utf8_lossy(stdout))
        || marker(&String::from_utf8_lossy(stderr))
        || value.is_some_and(|value| marker(&value.to_string()))
}

/// GCP project credentials have no consumer quota windows. Any grant or account
/// challenge must still surface as a credential error.
fn business_without_consumer_quota(
    entry: &AgyQuotaEntry,
    error: &CoreError,
    stdout: &[u8],
    stderr: &[u8],
) -> bool {
    if !is_business(entry)
        || !matches!(error, CoreError::CommandFailed(_))
        || account_action_details(error).is_some()
        || invalid_grant(stdout)
        || invalid_grant(stderr)
    {
        return false;
    }
    let value = serde_json::from_slice::<Value>(stdout).ok();
    let message = error.to_string();
    missing_quota_summary(stdout, stderr, value.as_ref())
        || message.contains("no supported quota buckets")
        || message.contains("no quota groups")
}

fn usage(
    binary: &Path,
    timeout_secs: u64,
    entry: &mut AgyQuotaEntry,
    dir: Option<&Path>,
) -> Result<(), CoreError> {
    let mut command = match dir {
        Some(dir) => isolated_command(binary, &std::path::absolute(dir)?),
        None => process::command_for(binary.as_os_str()),
    };
    command.args(["usage", "--json"]);
    let (success, stdout, stderr) =
        process::output_with_stderr(&mut command, "AGY usage", timeout_secs)?;
    let now = Utc::now();
    entry.buckets = match parse_usage(&stdout, &stderr, success, now) {
        Ok(buckets) => buckets,
        Err(error) if business_without_consumer_quota(entry, &error, &stdout, &stderr) => {
            entry.billing_note = Some(GCP_FALLBACK_NOTE.into());
            AgyQuotaBuckets::default()
        }
        Err(error) => return Err(error),
    };
    entry.snapshot_at = Some(now.to_rfc3339_opts(SecondsFormat::AutoSi, true));
    Ok(())
}

pub fn query_all(
    paths: &Paths,
    binary_override: Option<&Path>,
    accounts_filter: &[String],
    timeout_secs: u64,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    let binary = match resolve_binary(binary_override) {
        Ok(binary) => binary,
        Err(error) => {
            let mut active = entry("active", true);
            active.error = Some(error.error_info());
            return Ok(vec![active]);
        }
    };
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let live = read_active_token(paths)?;
    query_all_with(
        &store,
        &binary,
        live.as_deref(),
        accounts_filter,
        timeout_secs,
    )
}

fn project_billing(row: &mut AgyQuotaEntry) {
    row.source = AgyQuotaSource::ProjectBilling;
    row.billing_note = Some("GCP project billing. Consumer quota does not apply.".into());
}

/// The desktop asks for one row at a time. A selected saved alias must never
/// cause a usage request (or a token rotation) for another active account.
pub(crate) fn query_direct(
    paths: &Paths,
    filter: &[String],
    timeout_secs: u64,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let live = read_active_token(paths)?;
    query_direct_with(&store, live.as_deref(), filter, timeout_secs, None)
}

fn query_direct_with(
    store: &AgyStore<'_>,
    live: Option<&[u8]>,
    filter: &[String],
    timeout_secs: u64,
    binary_override: Option<&Path>,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    let mut vault = store.load()?;
    let mut observed = super::slots::live::Live::from_file(&vault, live);
    let active_alias = observed
        .account
        .as_ref()
        .map_or("active", |a| a.alias.as_str());
    let active = live.is_some() && (filter.is_empty() || filter.iter().any(|s| s == active_alias));
    let accounts = vault.visible_accounts();
    for alias in filter {
        if !(accounts.iter().any(|a| &a.alias == alias) || active && alias == active_alias) {
            return Err(CoreError::InvalidArgs(
                "The requested AGY account does not exist".into(),
            ));
        }
    }
    let mut entries = Vec::new();
    let mut targets = Vec::new();
    for account in &accounts {
        if (active && account.alias == active_alias)
            || (!filter.is_empty() && !filter.contains(&account.alias))
        {
            continue;
        }
        let target = QuotaTarget::preferred(&vault, account);
        let mut row = target.entry(&vault, None);
        if is_business(&row) {
            project_billing(&mut row);
            entries.push(row);
        } else {
            targets.push(target);
        }
    }
    if !active && targets.is_empty() {
        return Ok(entries);
    }
    let binary = match resolve_binary(binary_override) {
        Ok(binary) => binary,
        Err(error) => {
            if active {
                let mut row = entry(active_alias, true);
                if let Some(token) = &observed.token {
                    apply_token_metadata(&mut row, token);
                }
                if is_business(&row) {
                    project_billing(&mut row);
                } else {
                    row.error = Some(error.error_info());
                }
                entries.push(row);
            }
            for target in targets {
                let mut row = target.entry(&vault, None);
                row.error = target.error.or_else(|| Some(error.error_info()));
                entries.push(row);
            }
            return Ok(entries);
        }
    };
    let version = version(&binary, timeout_secs);
    if active {
        if version.is_ok() {
            observed.observe(store, &vault, &binary, timeout_secs);
        }
        entries.insert(
            0,
            query_active(
                store,
                &mut vault,
                &observed,
                &binary,
                &version,
                timeout_secs,
                true,
            ),
        );
    }
    entries.extend(query_isolated_targets(
        store,
        &mut vault,
        &targets,
        None,
        &binary,
        &version,
        timeout_secs,
    ));
    Ok(entries)
}

fn query_active(
    store: &AgyStore<'_>,
    vault: &mut AgyVault,
    observed: &super::slots::live::Live,
    binary: &Path,
    version: &Result<String, CoreError>,
    timeout_secs: u64,
    direct: bool,
) -> AgyQuotaEntry {
    let current = &observed.account;
    let live_token = &observed.token;
    let live_slot_id = &observed.slot;
    let mut active = entry(
        current.as_ref().map_or("active", |account| &account.alias),
        true,
    );
    if let Some(token) = live_token {
        apply_token_metadata(&mut active, token);
    }
    let disabled = current.as_ref().is_some_and(|account| account.disabled);
    let active_sub = current.as_ref().map(|account| &account.sub);
    if direct && is_business(&active) {
        project_billing(&mut active);
        return active;
    }
    active.error = match version {
        Ok(version) => {
            active.agy_version = Some(version.clone());
            let mut error = if disabled {
                Some(CoreError::blocked("The AGY account is disabled"))
            } else {
                live_slot_id
                    .as_deref()
                    .map(|id| store.check_slot_idle(id))
                    .transpose()
                    .and_then(|_guard| usage(binary, timeout_secs, &mut active, None))
                    .err()
            };
            if let Some(sub) = active_sub {
                if error.as_ref().and_then(account_action_details).is_some() {
                    let mut updated = vault.clone();
                    updated.mark_validation_required(sub);
                    match store.save(&updated) {
                        Ok(()) => *vault = updated,
                        Err(problem) => error = Some(problem),
                    }
                }
            }
            error.map(usage_error_info)
        }
        Err(error) => Some(error.error_info()),
    };
    active
}

fn route_conflict() -> ErrorInfo {
    CoreError::blocked(
        "Native AGY login differs from the saved route. Verify the credential before retrying",
    )
    .error_info()
}

/// Account-level entries plus the entry that already describes each queried
/// credential, so a job bound to the same slot never pays for a second `agy usage`.
struct AccountQuota {
    entries: Vec<AgyQuotaEntry>,
    by_credential: BTreeMap<String, AgyQuotaEntry>,
}

fn query_all_with(
    store: &AgyStore<'_>,
    binary: &Path,
    live: Option<&[u8]>,
    accounts_filter: &[String],
    timeout_secs: u64,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    let version = version(binary, timeout_secs);
    query_accounts(store, binary, &version, live, accounts_filter, timeout_secs)
        .map(|quota| quota.entries)
}

/// Query every account once. `version` is passed in so callers that also query
/// individual slots probe `agy --version` only once.
fn query_accounts(
    store: &AgyStore<'_>,
    binary: &Path,
    version: &Result<String, CoreError>,
    live: Option<&[u8]>,
    accounts_filter: &[String],
    timeout_secs: u64,
) -> Result<AccountQuota, CoreError> {
    let mut vault = store.load()?;
    let mut selected = std::collections::HashSet::new();
    for name in accounts_filter {
        match vault.select_account(name) {
            Ok(account) => {
                selected.insert(account.alias);
            }
            Err(_) if name.eq_ignore_ascii_case("active") => {}
            Err(error) => return Err(error),
        }
    }
    let mut observed = super::slots::live::Live::from_file(&vault, live);
    if version.is_ok() {
        observed.observe(store, &vault, binary, timeout_secs);
    }
    let active = query_active(
        store,
        &mut vault,
        &observed,
        binary,
        version,
        timeout_secs,
        false,
    );
    let current = observed.account;
    let live_slot_id = observed.slot;
    let mut entries = vec![active];
    let mut by_credential = BTreeMap::new();
    if let Some(id) = &live_slot_id {
        let quota = if observed.conflict {
            // A job can bind a non-preferred credential. Cache that exact ID as
            // blocked so the job pass cannot resurrect stale active evidence.
            let account = vault.select_account(id)?;
            let mut row = entry(&account.alias, false);
            if let Some(slot) = vault.slot(id) {
                apply_token_metadata(&mut row, &slot.token_payload);
            }
            row.error = Some(route_conflict());
            row
        } else {
            entries[0].clone()
        };
        by_credential.insert(id.clone(), quota);
    }
    let targets: Vec<_> = vault
        .visible_accounts()
        .iter()
        .filter(|account| {
            current
                .as_ref()
                .is_none_or(|live| live.alias != account.alias)
                && (accounts_filter.is_empty() || selected.contains(account.alias.as_str()))
        })
        .map(|account| {
            let mut target = QuotaTarget::preferred(&vault, account);
            if observed.conflict && target.slot_id.is_some() && target.slot_id == live_slot_id {
                target.error = Some(route_conflict());
            }
            target
        })
        .collect();
    let results = query_isolated_targets(
        store,
        &mut vault,
        &targets,
        None,
        binary,
        version,
        timeout_secs,
    );
    for (target, quota) in targets.into_iter().zip(results) {
        if let Some(id) = target.slot_id {
            by_credential.insert(id, quota.clone());
        }
        entries.push(quota);
    }
    Ok(AccountQuota {
        entries,
        by_credential,
    })
}

/// Query every account and, for each AGY job, the exact credential it is bound to.
/// The account-level entry only describes an account's preferred slot, so a job on
/// another slot needs its own query; matching slots reuse the entry already fetched.
pub(crate) fn query_all_with_jobs(
    paths: &Paths,
    bindings: &[JobBinding],
    timeout_secs: u64,
) -> Result<(Vec<AgyQuotaEntry>, BTreeMap<String, AgyQuotaEntry>), CoreError> {
    query_all_with_jobs_with(paths, bindings, timeout_secs, None)
}

fn query_all_with_jobs_with(
    paths: &Paths,
    bindings: &[JobBinding],
    timeout_secs: u64,
    binary_override: Option<&Path>,
) -> Result<(Vec<AgyQuotaEntry>, BTreeMap<String, AgyQuotaEntry>), CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let live = read_active_token(paths)?;
    let mode = resolve_binary(binary_override).map(|binary| {
        let version = version(&binary, timeout_secs);
        (binary, version)
    });
    let (entries, mut by_credential) = match &mode {
        Ok((binary, version)) => {
            let quota =
                query_accounts(&store, binary, version, live.as_deref(), &[], timeout_secs)?;
            (quota.entries, quota.by_credential)
        }
        Err(error) => {
            let mut active = entry("active", true);
            active.error = Some(error.error_info());
            (vec![active], BTreeMap::new())
        }
    };
    if !bindings
        .iter()
        .any(|binding| binding.provider == AccountProvider::Agy)
    {
        return Ok((entries, BTreeMap::new()));
    }
    let mut vault = store.load()?;
    let (configured_root, root) = prepare_homes_root(paths)?;
    let live_token = live.as_deref().and_then(|raw| parse_cli_token(raw).ok());
    let live_slot_id = live
        .as_deref()
        .zip(live_token.as_ref())
        .and_then(|(raw, token)| vault.active_slot(raw, token))
        .map(|slot| slot.credential_id.clone());
    let mut job_entries = BTreeMap::new();
    for binding in bindings
        .iter()
        .filter(|binding| binding.provider == AccountProvider::Agy)
    {
        let quota = match resolve_for_job_binding(&vault, binding, &configured_root, &root) {
            Err(error) => {
                let mut quota = entry(&binding.alias, false);
                quota.error = Some(error.error_info());
                quota
            }
            Ok(bound) => {
                let id = bound.slot.credential_id.clone();
                let alias = bound.slot.alias(bound.account).to_owned();
                match by_credential.get(&id) {
                    Some(quota) => quota.clone(),
                    None => {
                        let mut quota = entry(&alias, live_slot_id.as_deref() == Some(&id));
                        quota.error = match &mode {
                            Err(error) => Some(error.error_info()),
                            Ok((binary, version)) => match version {
                                Err(error) => Some(error.error_info()),
                                Ok(version) => {
                                    quota.agy_version = Some(version.clone());
                                    run_isolated_usage(
                                        &store,
                                        &vault,
                                        binary,
                                        timeout_secs,
                                        &id,
                                        &mut quota,
                                    )
                                    .and_then(|query| persist_usage(&store, &mut vault, query))
                                    .err()
                                    .map(usage_error_info)
                                }
                            },
                        };
                        // Later jobs on the same slot reuse this query.
                        by_credential.insert(id, quota.clone());
                        quota
                    }
                }
            }
        };
        job_entries.insert(binding.job_id.clone(), quota);
    }
    Ok((entries, job_entries))
}

// Run independent CLI calls together, then serialize rotations in target order.
// Each group owns at most LIMIT temporary directories, even for very large vaults.
fn query_isolated_targets(
    store: &AgyStore<'_>,
    vault: &mut AgyVault,
    targets: &[QuotaTarget],
    live_slot: Option<&str>,
    binary: &Path,
    version: &Result<String, CoreError>,
    timeout_secs: u64,
) -> Vec<AgyQuotaEntry> {
    let mut entries = Vec::with_capacity(targets.len());
    for group in targets.chunks(crate::parallel::LIMIT) {
        let queries = crate::parallel::map(group, |target| {
            let mut quota = target.entry(vault, live_slot);
            quota.agy_version = version.as_ref().ok().cloned();
            let result = match (&target.error, version, target.slot_id.as_deref()) {
                (Some(error), _, _) => Err(error.clone()),
                (_, Err(error), _) => Err(error.error_info()),
                (_, _, None) => Err(CoreError::CredentialInvalid(
                    "The AGY account has no usable credential slot".into(),
                )
                .error_info()),
                (_, Ok(_), Some(id)) => {
                    run_isolated_usage(store, vault, binary, timeout_secs, id, &mut quota)
                        .map_err(usage_error_info)
                }
            };
            (quota, result)
        });
        for (mut quota, result) in queries {
            quota.error = match result {
                Ok(query) => persist_usage(store, vault, query)
                    .err()
                    .map(usage_error_info),
                Err(error) => Some(error),
            };
            entries.push(quota);
        }
    }
    entries
}

struct IsolatedUsage {
    id: String,
    dir: tempfile::TempDir,
    error: Option<CoreError>,
}

fn run_isolated_usage(
    store: &AgyStore<'_>,
    vault: &AgyVault,
    binary: &Path,
    timeout_secs: u64,
    id: &str,
    entry: &mut AgyQuotaEntry,
) -> Result<IsolatedUsage, CoreError> {
    let slot = vault
        .slot(id)
        .ok_or_else(|| CoreError::blocked("Missing AGY quota slot"))?;
    let _idle = store.check_slot_idle(id)?;
    apply_token_metadata(entry, &slot.token_payload);
    let dir = store.isolated_dir("quota-")?;
    write_isolated_token(dir.path(), &slot.token_payload)?;
    let error = usage(binary, timeout_secs, entry, Some(dir.path())).err();
    Ok(IsolatedUsage {
        id: id.into(),
        dir,
        error,
    })
}

fn persist_usage(
    store: &AgyStore<'_>,
    vault: &mut AgyVault,
    query: IsolatedUsage,
) -> Result<(), CoreError> {
    let IsolatedUsage { id, dir, error } = query;
    let id = id.as_str();
    let persist = (|| {
        let slot = vault
            .slot(id)
            .ok_or_else(|| CoreError::blocked("Missing AGY quota slot"))?;
        let token = slot.token_payload.clone();
        let sub = slot.account_sub.clone();
        let written = read_isolated_token(dir.path())?.filter(|written| *written != token);
        let challenge = error.as_ref().and_then(account_action_details).is_some();
        let revoked = matches!(error, Some(CoreError::CredentialInvalid(_)));
        if written.is_none() && !challenge && !revoked {
            return Ok(());
        }
        // Publish only after a successful save. A failed rotation must never
        // piggyback on the next slot's successful transaction.
        let mut updated = vault.clone();
        if let Some(mut written) = written {
            merge_token_metadata(&mut written, &token);
            updated.record_isolated_token(id, &token, written)?;
        }
        if challenge {
            updated.mark_validation_required(&sub);
        } else if revoked {
            updated.revoke_slot(id)?;
        }
        store.save(&updated)?;
        *vault = updated;
        Ok::<(), CoreError>(())
    })();
    if let Err(problem) = persist {
        return Err(preserve_isolated_dir(dir, problem));
    }
    error.map_or(Ok(()), Err)
}

fn offline_error() -> ErrorInfo {
    ErrorInfo {
        code: "OFFLINE".into(),
        message: "Offline mode: AGY quota snapshot unavailable".into(),
        details: None,
    }
}

fn offline_account_error(vault: &AgyVault, account: &AgyAccount) -> ErrorInfo {
    if account.disabled {
        return CoreError::blocked("The AGY account is disabled").error_info();
    }
    match vault.preferred_route(account) {
        None => {
            CoreError::CredentialInvalid("The AGY account has no usable credential slot".into())
                .error_info()
        }
        Some(_) if account.status == AccountStatus::Revoked => {
            CoreError::CredentialInvalid("The AGY account credentials were revoked".into())
                .error_info()
        }
        Some(_) => offline_error(),
    }
}

fn offline_entry(vault: &AgyVault, account: &AgyAccount) -> AgyQuotaEntry {
    let mut quota = entry(&account.alias, false);
    if let Some(slot) = vault.preferred_route(account) {
        apply_token_metadata(&mut quota, &slot.token_payload);
    }
    quota.error = Some(offline_account_error(vault, account));
    quota
}

/// Offline quota entries report unknown availability instead of running `agy usage`.
/// Nothing here may create local state: `--offline` is used from read-only paths.
pub fn offline_entries(paths: &Paths) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    require_tx_clear(&paths.data_dir)?;
    let vault = AgyStore::new(paths).load_readonly()?.unwrap_or_default();
    let live = read_active_token(paths)?;
    let current = live.as_deref().and_then(|raw| live_account(&vault, raw));
    let live_token = live.as_deref().and_then(|raw| parse_cli_token(raw).ok());
    let mut active = entry(
        current.as_ref().map_or("active", |account| &account.alias),
        true,
    );
    if let Some(token) = &live_token {
        apply_token_metadata(&mut active, token);
    }
    active.error = Some(match &current {
        Some(account) if account.disabled => {
            CoreError::blocked("The AGY account is disabled").error_info()
        }
        _ => offline_error(),
    });
    let mut entries = vec![active];
    entries.extend(
        vault
            .visible_accounts()
            .iter()
            .filter(|account| {
                current
                    .as_ref()
                    .is_none_or(|current| current.alias != account.alias)
            })
            .map(|account| offline_entry(&vault, account)),
    );
    Ok(entries)
}

/// One quota entry a job query must produce.
struct QuotaTarget {
    alias: String,
    slot_id: Option<String>,
    error: Option<ErrorInfo>,
}

impl QuotaTarget {
    fn preferred(vault: &AgyVault, account: &AgyAccount) -> Self {
        Self {
            alias: account.alias.clone(),
            slot_id: vault
                .preferred_route(account)
                .map(|slot| slot.credential_id.clone()),
            error: account
                .disabled
                .then(|| CoreError::blocked("The AGY account is disabled").error_info()),
        }
    }

    fn entry(&self, vault: &AgyVault, live_slot: Option<&str>) -> AgyQuotaEntry {
        let active = live_slot.is_some() && self.slot_id.as_deref() == live_slot;
        let mut quota = entry(&self.alias, active);
        if let Some(slot) = self.slot_id.as_deref().and_then(|id| vault.slot(id)) {
            apply_token_metadata(&mut quota, &slot.token_payload);
        }
        quota
    }
}

/// The bound credential first, then every other account for alternative discovery.
fn quota_targets(
    vault: &AgyVault,
    binding: &JobBinding,
    bound: &Result<BoundJob<'_>, CoreError>,
) -> Vec<QuotaTarget> {
    let (bound_alias, slot_id, error) = match bound {
        Ok(bound) => (
            Some(bound.slot.alias(bound.account).to_owned()),
            Some(bound.slot.credential_id.clone()),
            None,
        ),
        Err(error) => (
            vault
                .select_account(&binding.alias)
                .ok()
                .map(|account| account.alias),
            None,
            Some(error.error_info()),
        ),
    };
    let mut targets = vec![QuotaTarget {
        alias: binding.alias.clone(),
        slot_id,
        error,
    }];
    for account in &vault.visible_accounts() {
        // The binding covers its own route. Other routes on this identity remain alternatives.
        if bound_alias.as_deref() == Some(account.alias.as_str())
            || account.alias.eq_ignore_ascii_case(&binding.alias)
        {
            continue;
        }
        targets.push(QuotaTarget::preferred(vault, account));
    }
    targets
}

/// Query the exact credential a job is bound to, plus the other accounts so callers
/// can suggest an alternative binding. The bound alias keeps its own error even when
/// the account has another healthy slot.
pub fn query_for_job(
    paths: &Paths,
    binding: &JobBinding,
    offline: bool,
    timeout_secs: u64,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    query_for_job_with(paths, binding, offline, timeout_secs, None)
}

fn query_for_job_with(
    paths: &Paths,
    binding: &JobBinding,
    offline: bool,
    timeout_secs: u64,
    binary_override: Option<&Path>,
) -> Result<Vec<AgyQuotaEntry>, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = if offline {
        require_tx_clear(&paths.data_dir)?;
        None
    } else {
        Some(store.lock_clear()?)
    };
    let mut vault = store.load()?;
    let (configured_root, root) = if offline {
        let root = paths.agy_homes_dir();
        let resolved = crate::vault::resolved_path(&root)?;
        (root, resolved)
    } else {
        prepare_homes_root(paths)?
    };
    let bound = resolve_for_job_binding(&vault, binding, &configured_root, &root);
    let live = read_active_token(paths)?;
    let mut observed = super::slots::live::Live::from_file(&vault, live.as_deref());
    let mut targets = quota_targets(&vault, binding, &bound);
    let unavailable = if offline {
        offline_error()
    } else {
        match resolve_binary(binary_override) {
            Ok(binary) => {
                let version = version(&binary, timeout_secs);
                if version.is_ok() {
                    observed.observe(&store, &vault, &binary, timeout_secs);
                }
                if observed.conflict {
                    for row in &mut targets {
                        if row.slot_id.is_some() && row.slot_id == observed.slot {
                            row.error = Some(route_conflict());
                        }
                    }
                    observed.slot = None;
                }
                return Ok(query_isolated_targets(
                    &store,
                    &mut vault,
                    &targets,
                    observed.slot.as_deref(),
                    &binary,
                    &version,
                    timeout_secs,
                ));
            }
            Err(error) => error.error_info(),
        }
    };
    Ok(targets
        .into_iter()
        .map(|target| {
            let mut quota = target.entry(&vault, observed.slot.as_deref());
            quota.error = target.error.or_else(|| Some(unavailable.clone()));
            quota
        })
        .collect())
}

fn parse_usage(
    raw: &[u8],
    stderr: &[u8],
    success: bool,
    now: DateTime<Utc>,
) -> Result<AgyQuotaBuckets, CoreError> {
    let rejected = || CoreError::CredentialInvalid("AGY reported invalid credentials".into());
    let grant_rejected = || invalid_grant(raw) || invalid_grant(stderr);
    let value: Value = serde_json::from_slice(raw).map_err(|_| {
        if let Some(error) = classify_account_action(raw, stderr, None) {
            error
        } else if grant_rejected() {
            rejected()
        } else {
            CoreError::CommandFailed("AGY usage did not return valid JSON".into())
        }
    })?;
    if !success || value["status"] != "SUCCESS" {
        if let Some(error) = classify_account_action(raw, stderr, Some(&value)) {
            return Err(error);
        }
        if grant_rejected() || invalid_grant(value.to_string().as_bytes()) {
            return Err(rejected());
        }
        return Err(CoreError::CommandFailed(
            "AGY usage reported an error".into(),
        ));
    }
    // An explicit auth challenge or grant rejection always wins over usable buckets:
    // a success status must never make a rejected credential look healthy.
    if let Some(error) = classify_account_action(raw, stderr, Some(&value)) {
        return Err(error);
    }
    if grant_rejected() || invalid_grant(value.to_string().as_bytes()) {
        return Err(rejected());
    }
    let groups = value
        .pointer("/command/data/groups")
        .and_then(Value::as_array);
    let mut buckets = AgyQuotaBuckets::default();
    for bucket in groups
        .into_iter()
        .flatten()
        .filter_map(|group| group["buckets"].as_array())
        .flatten()
    {
        let id = bucket["id"]
            .as_str()
            .or_else(|| bucket["bucket_id"].as_str());
        let target = match id {
            Some("gemini-5h" | "gemini_5h") => &mut buckets.gemini_5h,
            Some("gemini-weekly" | "gemini_weekly") => &mut buckets.gemini_weekly,
            Some("3p-5h" | "third_party_5h") => &mut buckets.third_party_5h,
            Some("3p-weekly" | "third_party_weekly") => &mut buckets.third_party_weekly,
            _ => continue,
        };
        let Some(fraction) = bucket["remaining_fraction"].as_f64() else {
            continue;
        };
        let reset = bucket["reset_time"]
            .as_str()
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok());
        *target = Some(QuotaWindow {
            remaining_pct: (((fraction * 100.0) * 100.0).round() / 100.0).clamp(0.0, 100.0),
            reset_at: reset.map(|at| at.to_utc().to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            reset_in_secs: reset.map(|at| (at.timestamp() - now.timestamp()).max(0) as u64),
        });
    }
    if buckets == AgyQuotaBuckets::default() {
        // A successful status must never hide the business "no consumer quota"
        // fallback behind an empty response.
        return Err(CoreError::CommandFailed(if groups.is_none() {
            "AGY usage response has no quota groups".into()
        } else {
            "AGY usage returned no supported quota buckets".into()
        }));
    }
    Ok(buckets)
}

#[cfg(test)]
mod tests;
