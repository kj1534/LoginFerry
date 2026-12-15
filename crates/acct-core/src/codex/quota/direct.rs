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
        headless::{same_alias, Headless},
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
        for (alias, home) in headless.registered_slots()? {
            if !selected(filter, &alias) || (filter.is_empty() && !home.join("auth.json").is_file())
            {
                continue;
            }
            let credentials = read_bytes(&home.join("auth.json"), true).and_then(|raw| {
                let raw =
                    raw.ok_or_else(|| CoreError::CredentialInvalid("No Codex login".into()))?;
                Ok((parse_auth(&raw)?, raw))
            });
            targets.push(Target {
                alias,
                scope: AccountScope::Headless,
                home,
                credentials,
            });
        }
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
                    let auth: Value =
                        decode_json(raw, "authentication").map_err(|e| e.error_info())?;
                    let token = auth["tokens"]["access_token"]
                        .as_str()
                        .ok_or_else(|| mismatch().error_info())?;
                    let result = get(url, id, token, remaining)?;
                    for (key, expected) in
                        [("account_id", &id.account_id), ("user_id", &id.user_id)]
                    {
                        if !result[key].is_null() && result[key].as_str() != Some(expected) {
                            return Err(mismatch().error_info());
                        }
                    }
                    Ok(result)
                };
                if let Err(error) = read_usage(&mut row, request) {
                    row.error = Some(error);
                }
            }
        }
        row
    }))
}

fn read_usage(
    row: &mut CodexQuotaEntry,
    request: impl Fn(&str) -> Result<Value, ErrorInfo>,
) -> Result<(), ErrorInfo> {
    let usage = request(USAGE)?;
    let rate = &usage["rate_limit"];
    let now = Utc::now();
    let ordinary = rate["allowed"].as_bool();
    let limits = json!({"plan_type":usage["plan_type"], "primary":rate["primary_window"],"secondary":rate["secondary_window"]});
    let quota = normalize(&limits, ordinary, now)
        .or_else(|| {
            (ordinary == Some(false)).then(|| Limits {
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
    row.rate_limit_reset_credits = reset_credits(&usage);
    // Credit detail is optional. Never request a redemption or reserve capacity.
    if let Some(summary) = row.rate_limit_reset_credits.as_mut() {
        if summary.available_count > 0 && summary.credits.is_none() {
            if let Some(details) = request(CREDITS)
                .ok()
                .and_then(|v| credit_summary(&v))
                .filter(|v| v.available_count == summary.available_count)
            {
                summary.credits = details.credits;
            }
        }
    }
    Ok(())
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
