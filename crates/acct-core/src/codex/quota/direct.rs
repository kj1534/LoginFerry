//! Passive usage reads. A desktop vault record is never installed, refreshed or
//! written to a temporary home. Each request is bound to one identity snapshot.
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use acct_protocol::{
    error_codes as codes, AccountScope, CodexQuotaEntry, CodexQuotaSource, ErrorInfo,
};
use chrono::Utc;
use serde_json::{json, Value};

use super::{apply, credit_summary, entry, normalize, reset_credits, Limits};
use crate::{
    app::QuotaScope,
    codex::{
        headless::{same_alias, Headless, SlotGuard},
        identity::{parse_auth, Identity},
        service::Service,
    },
    paths::Paths,
    vault::{decode_json, read_bytes},
    CoreError,
};

const USAGE: &str = "https://chatgpt.com/backend-api/wham/usage";
const CREDITS: &str = "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits";

struct Target {
    alias: String,
    scope: AccountScope,
    home: PathBuf,
    credentials: Result<(Identity, Vec<u8>), CoreError>,
}

fn selected(filter: &[String], alias: &str) -> bool {
    filter.is_empty() || filter.iter().any(|name| same_alias(name, alias))
}

fn desktop_targets(service: &Service, filter: &[String]) -> Result<Vec<Target>, CoreError> {
    let vault = service.store().load()?;
    // Invalid ambient login data must not prevent a different saved account
    // from using its own verified snapshot.
    let current = read_bytes(&service.home.join("auth.json"), true).and_then(|raw| {
        raw.map(|raw| parse_auth(&raw).map(|id| (id, raw)))
            .transpose()
    });
    let current_owner = current
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .map(|(id, _)| id.owner());
    let mut targets = Vec::new();
    for (owner, record) in &vault.accounts {
        if !selected(filter, &record.alias) || current_owner.as_ref() == Some(owner) {
            continue;
        }
        let credentials = record.raw().and_then(|raw| {
            let id = parse_auth(&raw)?;
            if id.owner() != *owner {
                return Err(mismatch());
            }
            Ok((id, raw))
        });
        targets.push(Target {
            alias: record.alias.clone(),
            scope: AccountScope::Desktop,
            home: service.home.clone(),
            credentials,
        });
    }
    if let Ok(Some((id, raw))) = current {
        let alias = vault
            .accounts
            .get(&id.owner())
            .map_or(&id.email, |r| &r.alias)
            .clone();
        if selected(filter, &alias) {
            targets.push(Target {
                alias,
                scope: AccountScope::Desktop,
                home: service.home.clone(),
                credentials: Ok((id, raw)),
            });
        }
    } else if let Err(error) = current {
        if filter.is_empty() {
            targets.push(Target {
                alias: "desktop".into(),
                scope: AccountScope::Desktop,
                home: service.home.clone(),
                credentials: Err(error),
            });
        }
    }
    targets.sort_by(|a, b| a.alias.cmp(&b.alias));
    Ok(targets)
}

pub(crate) fn query(
    paths: &Paths,
    filter: &[String],
    scope: QuotaScope,
    timeout_secs: u64,
) -> Result<Vec<CodexQuotaEntry>, CoreError> {
    let desktop = (scope != QuotaScope::Headless)
        .then(|| Service::from_paths(paths))
        .transpose()?;
    let headless = (scope != QuotaScope::Desktop)
        .then(|| Headless::from_paths(paths))
        .transpose()?;
    query_with(
        desktop.as_ref(),
        headless.as_ref(),
        filter,
        Duration::from_secs(timeout_secs),
        get,
    )
}

pub(crate) fn query_with(
    desktop: Option<&Service>,
    headless: Option<&Headless>,
    filter: &[String],
    budget: Duration,
    get: impl Fn(&str, &Identity, &str, Duration) -> Result<Value, ErrorInfo> + Sync,
) -> Result<Vec<CodexQuotaEntry>, CoreError> {
    let mut targets = match desktop {
        Some(service) => desktop_targets(service, filter)?,
        None => Vec::new(),
    };
    if let Some(headless) = headless {
        targets.extend(headless_targets(headless, filter)?);
    }
    for name in filter {
        if targets
            .iter()
            .filter(|t| same_alias(&t.alias, name))
            .count()
            != 1
        {
            return Err(CoreError::InvalidArgs(
                "Select one existing Codex account and its scope".into(),
            ));
        }
    }
    Ok(crate::parallel::map(&targets, |target| {
        read_target(target, budget, true, &get)
    }))
}

fn headless_targets(headless: &Headless, filter: &[String]) -> Result<Vec<Target>, CoreError> {
    let mut targets = vec![];
    for (alias, home) in headless.registered_slots()? {
        if !selected(filter, &alias) || (filter.is_empty() && !home.join("auth.json").is_file()) {
            continue;
        }
        let credentials = read_bytes(&home.join("auth.json"), true).and_then(|raw| {
            let raw = raw.ok_or_else(|| CoreError::CredentialInvalid("No Codex login".into()))?;
            Ok((parse_auth(&raw)?, raw))
        });
        targets.push(Target {
            alias,
            scope: AccountScope::Headless,
            home,
            credentials,
        });
    }
    Ok(targets)
}

// Only the scheduler can call this bounded passive query. It must supply
// explicit, previously confirmed aliases and validate the exact captured owner
// and canonical managed home before any request. An empty set never means all.
pub(crate) struct ScheduledUsageFilter<'a> {
    pub aliases: &'a [String],
    pub skip: &'a std::collections::BTreeSet<String>,
    pub cursor: &'a str,
    pub limit: usize,
    // The post-due callback borrows the actual physical slot lease.
    // Never recursively acquire it. Ordinary probes take their own.
    pub already_locked_slot: Option<&'a SlotGuard>,
}
pub(crate) struct ScheduledUsage {
    pub rows: Vec<(String, CodexQuotaEntry)>,
    pub skipped: Vec<String>,
}

pub(crate) fn scheduled_usage(
    paths: &Paths,
    filter: ScheduledUsageFilter<'_>,
    timeout: u64,
    admit: impl Fn(&str, &str, &str) -> bool + Sync,
) -> Result<ScheduledUsage, CoreError> {
    scheduled_usage_with(
        &Headless::from_paths(paths)?,
        filter,
        Duration::from_secs(timeout),
        admit,
        get,
    )
}

pub(crate) fn scheduled_usage_with(
    headless: &Headless,
    filter: ScheduledUsageFilter<'_>,
    budget: Duration,
    admit: impl Fn(&str, &str, &str) -> bool + Sync,
    get: impl Fn(&str, &Identity, &str, Duration) -> Result<Value, ErrorInfo> + Sync,
) -> Result<ScheduledUsage, CoreError> {
    let mut result = ScheduledUsage {
        rows: vec![],
        skipped: vec![],
    };
    if filter.already_locked_slot.is_some_and(|slot| {
        filter.aliases.len() != 1 || !slot.covers_alias(headless, &filter.aliases[0])
    }) {
        return Err(CoreError::blocked("Invalid scheduled usage lock binding"));
    }
    if filter.aliases.is_empty() {
        return Ok(result);
    }
    let mut targets = std::collections::BTreeMap::new();
    let candidates = headless_targets(headless, filter.aliases)?;
    for missing in filter.aliases.iter().filter(|alias| {
        !candidates
            .iter()
            .any(|target| same_alias(&target.alias, alias))
    }) {
        result.skipped.push(format!(
            "{missing}: registered scheduled slot is missing; no usage request"
        ));
    }
    for target in candidates {
        let Ok((id, _)) = &target.credentials else {
            result.skipped.push(format!(
                "{}: scheduled slot login was not confirmed; no usage request",
                target.alias
            ));
            continue;
        };
        let owner = id.owner();
        if !admit(
            &target.alias,
            &owner,
            &crate::journal::home_string(&target.home),
        ) {
            result.skipped.push(format!(
                "{}: scheduled slot identity or home changed; re-enable with the intended account",
                target.alias
            ));
            continue;
        }
        if !filter.skip.contains(&owner) {
            targets.entry(owner).or_insert(target);
        }
    }
    let mut ordered = targets.into_iter().collect::<Vec<_>>();
    let pivot = ordered.partition_point(|(key, _)| key.as_str() <= filter.cursor);
    ordered.rotate_left(pivot);
    ordered.truncate(filter.limit);
    let samples = crate::parallel::map(&ordered, |(owner, target)| {
        // Re-read under the exact slot lock before dispatch. The request uses
        // only this identity-checked credential snapshot, never a later file.
        // Skip busy/changed rows rather than using a different alias or owner.
        let acquired = if filter.already_locked_slot.is_some() {
            None
        } else {
            match headless.slot_lock(&target.alias) {
                Ok(lock) => Some(lock),
                Err(_) => {
                    return Err(format!(
                        "{}: scheduled slot is unavailable or busy; no usage request",
                        target.alias
                    ));
                }
            }
        };
        let fresh = (|| -> Result<Target, CoreError> {
            let slot = filter
                .already_locked_slot
                .or(acquired.as_ref())
                .ok_or_else(|| CoreError::blocked("Scheduled usage slot lease is missing"))?;
            if !slot.covers_alias(headless, &target.alias) {
                return Err(CoreError::blocked("Scheduled usage slot lease changed"));
            }
            let home = headless.home(&target.alias)?;
            let raw = read_bytes(&home.join("auth.json"), true)?
                .ok_or_else(|| CoreError::blocked("Scheduled login disappeared"))?;
            let id = parse_auth(&raw)?;
            if id.owner() != *owner
                || !admit(&target.alias, owner, &crate::journal::home_string(&home))
            {
                return Err(CoreError::blocked("Scheduled login changed"));
            }
            Ok(Target {
                alias: target.alias.clone(),
                scope: target.scope,
                home,
                credentials: Ok((id, raw)),
            })
        })();
        let row = match fresh {
            Ok(fresh) => Ok((owner.clone(), read_target(&fresh, budget, false, &get))),
            Err(_) => Err(format!(
                "{}: scheduled slot changed or login was unavailable; no usage request",
                target.alias
            )),
        };
        drop(acquired);
        row
    });
    for sample in samples {
        match sample {
            Ok(row) => result.rows.push(row),
            Err(reason) => result.skipped.push(reason),
        }
    }
    Ok(result)
}
fn read_target(
    target: &Target,
    budget: Duration,
    credit_details: bool,
    get: &impl Fn(&str, &Identity, &str, Duration) -> Result<Value, ErrorInfo>,
) -> CodexQuotaEntry {
    let identity = target.credentials.as_ref().ok().map(|(id, _)| id);
    let mut row = entry(
        &target.alias,
        target.scope,
        &target.home,
        identity,
        CodexQuotaSource::LiveHttp,
    );
    match &target.credentials {
        Err(error) => row.error = Some(error.error_info()),
        Ok((id, raw)) => {
            let started = Instant::now();
            let request = |url: &str| {
                let remaining = budget.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(timeout());
                }
                let auth: Value = decode_json(raw, "authentication").map_err(|e| e.error_info())?;
                let token = auth["tokens"]["access_token"]
                    .as_str()
                    .ok_or_else(|| mismatch().error_info())?;
                let result = get(url, id, token, remaining)?;
                for (key, expected) in [("account_id", &id.account_id), ("user_id", &id.user_id)] {
                    if !result[key].is_null() && result[key].as_str() != Some(expected) {
                        return Err(mismatch().error_info());
                    }
                }
                Ok(result)
            };
            if let Err(error) = read_usage(&mut row, credit_details, request) {
                row.error = Some(error);
            } else {
                row.quota_identity = Some(id.owner());
            }
        }
    }
    row
}

fn read_usage(
    row: &mut CodexQuotaEntry,
    credit_details: bool,
    request: impl Fn(&str) -> Result<Value, ErrorInfo>,
) -> Result<(), ErrorInfo> {
    let usage = request(USAGE)?;
    let rate = &usage["rate_limit"];
    let now = Utc::now();
    let ordinary = match (rate["allowed"].as_bool(), rate.get("limit_reached")) {
        (Some(false), _) | (_, Some(Value::Bool(true))) => Some(false),
        (allowed, None | Some(Value::Bool(false)) | Some(Value::Null)) => allowed,
        (_, Some(_)) => None,
    };
    let limits = json!({"plan_type":usage["plan_type"], "primary":rate["primary_window"],"secondary":rate["secondary_window"]});
    let resets = reset_credits(&usage);
    let quota = normalize(&limits, ordinary, now)
        .or_else(|| {
            (ordinary == Some(false) || resets.is_some()).then(|| Limits {
                plan: None,
                ordinary,
                windows: Default::default(),
            })
        })
        .ok_or_else(|| {
            failure(
                codes::QUOTA_RESPONSE,
                "Codex returned no supported quota windows",
            )
        })?;
    apply(row, quota, CodexQuotaSource::LiveHttp, now);
    row.rate_limit_reset_credits = resets;
    // Credit detail is optional. Never request a redemption or reserve capacity.
    if let Some(summary) = row.rate_limit_reset_credits.as_mut() {
        // Usage can contain no rows or a capped subset. Ask the existing read-only
        // endpoint once, only for a foreground detail read with useful missing data.
        use acct_protocol::{ResetCreditExpiryStatus, ResetCreditStatus, ResetCreditType};
        let known = summary.credits.as_ref().map_or(0, |rows| {
            rows.iter()
                .filter(|r| r.status == Some(ResetCreditStatus::Available))
                .count() as u64
        });
        let missing_fields = summary.credits.as_ref().is_some_and(|rows| {
            rows.iter()
                .filter(|r| {
                    !matches!(
                        r.status,
                        Some(ResetCreditStatus::Redeemed | ResetCreditStatus::Redeeming)
                    )
                })
                .any(|r| {
                    r.status != Some(ResetCreditStatus::Available)
                        || r.reset_type != Some(ResetCreditType::CodexRateLimits)
                        || r.name.trim().is_empty()
                        || r.description.as_deref().is_none_or(str::is_empty)
                        || r.granted_at.is_none()
                        || (r.expires_at.is_none()
                            && r.expiry_status != Some(ResetCreditExpiryStatus::Never))
                })
        });
        if credit_details
            && summary.available_count > 0
            && (known < summary.available_count || missing_fields)
        {
            match request(CREDITS).and_then(|v| {
                credit_summary(&v).ok_or_else(|| {
                    failure(
                        codes::QUOTA_RESPONSE,
                        "No valid reset-credit balance returned",
                    )
                })
            }) {
                Ok(mut details) => {
                    // The later response has its own authoritative count. Do not splice
                    // rows from different instants or discard detail just because the count changed.
                    details.details_snapshot_at = Some(super::timestamp(Utc::now()));
                    *summary = details;
                }
                Err(error) => summary.details_error = Some(detail_failure(error)),
            }
        }
    }
    Ok(())
}

fn detail_failure(error: ErrorInfo) -> ErrorInfo {
    let code = match error.code.as_str() {
        codes::CREDENTIAL_INVALID => codes::CREDENTIAL_INVALID,
        codes::QUOTA_FORBIDDEN => codes::QUOTA_FORBIDDEN,
        codes::QUOTA_RATE_LIMITED => codes::QUOTA_RATE_LIMITED,
        codes::QUOTA_TIMEOUT => codes::QUOTA_TIMEOUT,
        codes::QUOTA_NETWORK => codes::QUOTA_NETWORK,
        _ => codes::QUOTA_RESPONSE,
    };
    ErrorInfo {
        code: code.into(),
        message: "Reset-card detail query failed".into(),
        details: error
            .details
            .as_ref()
            .and_then(|v| v["http_status"].as_u64())
            .filter(|s| (100..=599).contains(s))
            .map(|s| json!({"http_status":s})),
    }
}

fn mismatch() -> CoreError {
    CoreError::CredentialInvalid("Codex quota identity does not match the selected account".into())
}

fn failure(code: &str, message: &str) -> ErrorInfo {
    ErrorInfo {
        code: code.into(),
        message: message.into(),
        details: None,
    }
}

fn timeout() -> ErrorInfo {
    failure(codes::QUOTA_TIMEOUT, "Codex quota request timed out")
}

fn http_error(error: ureq::Error) -> ErrorInfo {
    match error {
        ureq::Error::StatusCode(status) => {
            let (code, message) = match status {
                401 => (codes::CREDENTIAL_INVALID, "Codex login expired or invalid"),
                403 => (codes::QUOTA_FORBIDDEN, "Codex quota access denied"),
                429 => (codes::QUOTA_RATE_LIMITED, "Codex quota rate limited"),
                _ => (codes::QUOTA_RESPONSE, "Codex quota request failed"),
            };
            ErrorInfo {
                code: code.into(),
                message: format!("{message} (HTTP {status})"),
                details: Some(json!({"http_status": status})),
            }
        }
        ureq::Error::Timeout(_) => timeout(),
        _ => failure(codes::QUOTA_NETWORK, "Codex quota network error"),
    }
}

fn get(url: &str, id: &Identity, token: &str, budget: Duration) -> Result<Value, ErrorInfo> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(budget))
        .max_redirects(0)
        .build()
        .into();
    let mut response = agent
        .get(url)
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .header("ChatGPT-Account-Id", &id.account_id)
        .call()
        .map_err(http_error)?;
    if !response.status().is_success() {
        return Err(http_error(ureq::Error::StatusCode(
            response.status().as_u16(),
        )));
    }
    response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_json()
        .map_err(|error| match error {
            ureq::Error::Timeout(_) => timeout(),
            _ => failure(codes::QUOTA_RESPONSE, "Unreadable Codex quota response"),
        })
}

#[test]
fn direct_http_errors_have_specific_codes_without_response_bodies() {
    for (status, expected) in [
        (401, codes::CREDENTIAL_INVALID),
        (403, codes::QUOTA_FORBIDDEN),
        (429, codes::QUOTA_RATE_LIMITED),
        (503, codes::QUOTA_RESPONSE),
    ] {
        let error = http_error(ureq::Error::StatusCode(status));
        assert_eq!(error.code, expected);
        assert_eq!(error.details, Some(json!({"http_status":status})));
    }
}

#[test]
fn reset_details_only_fetch_once_preserve_latest_coherent_receipt_and_known_data_on_error() {
    use std::cell::Cell;
    let make_row = || {
        entry(
            "fixture",
            AccountScope::Headless,
            &PathBuf::from("synthetic"),
            None,
            CodexQuotaSource::LiveHttp,
        )
    };
    let known_card = json!({"id":"private-id","status":"available","reset_type":"codex_rate_limits","granted_at":"2026-12-01T00:00:00Z","expires_at":null,"title":"Full reset (Weekly + 5 hr)","description":"Ready to redeem"});
    let calls = Cell::new(0);
    let mut row = make_row();
    read_usage(&mut row,true,|url|{
        calls.set(calls.get()+1);
        Ok(match url {
            USAGE=>json!({"rate_limit":{"allowed":true},"rate_limit_reset_credits":{"available_count":3,"credits":[known_card.clone()]}}),
            CREDITS=>json!({"available_count":2,"total_earned_count":4,"credits":[known_card.clone(),{"status":"unknown","reset_type":"unknown","expires_at":null}]}),
            _=>panic!("unexpected endpoint"),
        })
    }).unwrap();
    assert_eq!(calls.get(), 2);
    assert!(row.windows.five_hour.is_none() && row.windows.seven_day.is_none());
    let summary = row.rate_limit_reset_credits.unwrap();
    assert_eq!(summary.available_count, 2);
    assert_eq!(summary.total_earned_count, Some(4));
    assert_eq!(summary.credits.as_ref().unwrap().len(), 2);
    assert!(summary.details_snapshot_at.is_some());
    assert!(summary.details_error.is_none());
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("private-id"));

    for (detail_reads, balance, original_rows, expected_requests, fail) in [
        (true, 1, Value::Null, 2, true),
        (true, 1, json!([known_card.clone()]), 1, false),
        (
            true,
            1,
            json!([{"status":"unknown","reset_type":"codex_rate_limits","expires_at":null}]),
            2,
            true,
        ),
        (
            true,
            1,
            json!([{"reset_type":"codex_rate_limits","expires_at":null}]),
            2,
            true,
        ),
        (
            true,
            1,
            json!([{"status":"available","reset_type":"unknown","expires_at":null}]),
            2,
            true,
        ),
        (
            true,
            1,
            json!([{"status":"available","reset_type":"codex_rate_limits","expires_at":null,"granted_at":"2026-12-01T00:00:00Z","title":"Reset"}]),
            2,
            true,
        ),
        (
            true,
            1,
            json!([{"status":"redeemed","reset_type":"codex_rate_limits"}]),
            2,
            true,
        ),
        (
            true,
            1,
            json!([known_card.clone(),{"status":"redeemed"}]),
            1,
            false,
        ),
        (
            true,
            0,
            json!([{"status":"unknown","reset_type":"unknown"}]),
            1,
            false,
        ),
        (
            false,
            1,
            json!([{"status":"unknown","reset_type":"unknown"}]),
            1,
            false,
        ),
        (true, 0, Value::Null, 1, false),
        (false, 9, Value::Null, 1, false), // scheduled usage observation never fetches details
    ] {
        calls.set(0);
        let mut row = make_row();
        read_usage(&mut row,detail_reads,|url| {
            calls.set(calls.get()+1);
            match url {
                USAGE=>Ok(json!({"rate_limit":{"allowed":true},"rate_limit_reset_credits":{"available_count":balance,"credits":original_rows.clone()}})),
                CREDITS if fail=>Err(ErrorInfo{code:codes::QUOTA_FORBIDDEN.into(),message:"must-not-forward-failed-body".into(),details:Some(json!({"http_status":403,"credential":"private-test"}))}),
                _=>panic!("unexpected detail read"),
            }
        }).unwrap();
        assert_eq!(calls.get(), expected_requests);
        let summary = row.rate_limit_reset_credits.unwrap();
        assert_eq!(summary.available_count, balance);
        assert!(summary.details_snapshot_at.is_none());
        assert_eq!(summary.details_error.is_some(), fail);
        if let Some(error) = summary.details_error {
            assert_eq!(error.code, codes::QUOTA_FORBIDDEN);
            let wire = serde_json::to_string(&error).unwrap();
            assert!(wire.contains("403"));
            assert!(
                !wire.contains("private-test") && !wire.contains("must-not-forward-failed-body")
            );
        }
    }
}
