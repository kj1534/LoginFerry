pub(crate) mod direct;

use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    thread,
    time::{Duration, Instant, SystemTime},
};

use acct_protocol::{
    AccountScope, CodexQuotaEntry, CodexQuotaSource, CodexQuotaWindows, QuotaWindow, ResetCredit,
    ResetCreditExpiryStatus, ResetCreditStatus, ResetCreditType, ResetCredits,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

use super::{
    identity::{parse_auth, Identity},
    isolated_env,
};
use crate::{
    process::{command_for, executable, find_program, spawn_background_evidenced, SpawnFailure},
    vault::{read_bytes, reject_reparse_or_symlink},
    CoreError,
};

pub(crate) const FILE_AUTH: &str = r#"cli_auth_credentials_store="file""#;
const MAX_LINE: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QuotaOptions {
    pub binary: Option<PathBuf>,
    pub offline: bool,
    pub timeout_secs: u64,
}

impl Default for QuotaOptions {
    fn default() -> Self {
        Self {
            binary: None,
            offline: false,
            timeout_secs: 15,
        }
    }
}

pub fn resolve_codex(binary: Option<&Path>) -> Result<PathBuf, CoreError> {
    if let Some(binary) = binary {
        if executable(binary) {
            return Ok(std::path::absolute(binary)?);
        }
        return Err(CoreError::CommandFailed(
            "The specified Codex executable is unavailable".into(),
        ));
    }
    find_program(Path::new("codex"))
        .ok_or_else(|| CoreError::CommandFailed("Codex executable was not found on PATH".into()))
}

// Machine-readable local launch boundary. A cached quota row can still
// include this actual before-dispatch failure without burning its grant.
fn not_started(reason: impl std::fmt::Display) -> CoreError {
    CoreError::ProviderNotStarted(format!(
        "Codex native quota process was not started: {reason}"
    ))
}
pub(crate) fn definitely_not_dispatched(row: &CodexQuotaEntry) -> bool {
    row.error.as_ref().is_some_and(|error| {
        error.code == "PREFLIGHT_BLOCKED"
            && error
                .details
                .as_ref()
                .and_then(Value::as_object)
                .is_some_and(|fields| {
                    fields.len() == 1
                        && fields.get("provider_not_started") == Some(&Value::Bool(true))
                })
    })
}

pub(super) fn confirmed_live_rpc(row: &CodexQuotaEntry) -> bool {
    row.source == CodexQuotaSource::LiveRpc && row.error.is_none() && row.fallback_reason.is_none()
}

fn entry(
    alias: &str,
    scope: AccountScope,
    home: &Path,
    identity: Option<&Identity>,
    source: CodexQuotaSource,
) -> CodexQuotaEntry {
    CodexQuotaEntry {
        alias: alias.into(),
        quota_identity: None,
        scope,
        codex_home: crate::journal::home_string(home),
        email: identity.map(|id| id.email.clone()),
        plan: identity
            .map(|id| id.plan.clone())
            .filter(|plan| !plan.is_empty()),
        source,
        snapshot_at: None,
        ordinary_usage_allowed: None,
        rate_limit_reset_credits: None,
        windows: CodexQuotaWindows::default(),
        fallback_reason: None,
        error: None,
    }
}

pub(crate) fn query_managed(
    paths: &crate::paths::Paths,
    alias: &str,
    scope: AccountScope,
    home: &Path,
    options: &QuotaOptions,
) -> CodexQuotaEntry {
    query_managed_checked(paths, alias, scope, home, options, None)
}

pub(crate) fn query_managed_checked(
    paths: &crate::paths::Paths,
    alias: &str,
    scope: AccountScope,
    home: &Path,
    options: &QuotaOptions,
    expected_owner: Option<&str>,
) -> CodexQuotaEntry {
    if options.offline {
        return query(alias, scope, home, options);
    }
    // Resolve the executable before any grant fence. A definitively
    // unavailable binary made no provider call; return only cached evidence
    // with the real failure reason instead of requiring fresh OAuth.
    let mut resolved = options.clone();
    match resolve_codex(options.binary.as_deref()) {
        Ok(binary) => resolved.binary = Some(binary),
        Err(error) => {
            resolved.offline = true;
            let mut cached = query(alias, scope, home, &resolved);
            cached.fallback_reason = Some(error.to_string());
            if cached.error.is_some() {
                cached.error = Some(error.error_info());
            }
            return cached;
        }
    }
    let options = &resolved;
    let result = match scope {
        AccountScope::Headless => super::headless::Headless::from_paths(paths).and_then(|h| {
            h.query_native_checked_with(alias, home, expected_owner, |actual| {
                query(alias, scope, actual, options)
            })
        }),
        AccountScope::Desktop => super::service::Service::from_paths(paths).and_then(|s| {
            s.query_native_with(alias, home, |actual| query(alias, scope, actual, options))
        }),
    };
    result.unwrap_or_else(|error| {
        let mut result = entry(alias, scope, home, None, CodexQuotaSource::RolloutCache);
        result.error = Some(error.error_info());
        result
    })
}

pub(super) fn query(
    alias: &str,
    scope: AccountScope,
    home: &Path,
    options: &QuotaOptions,
) -> CodexQuotaEntry {
    let now = Utc::now();
    let identity = read_bytes(&home.join("auth.json"), true)
        .ok()
        .flatten()
        .and_then(|raw| parse_auth(&raw).ok());
    let mut entry = entry(
        alias,
        scope,
        home,
        identity.as_ref(),
        CodexQuotaSource::RolloutCache,
    );
    let live_error = if options.offline {
        None
    } else {
        let live = resolve_codex(options.binary.as_deref())
            .map_err(not_started)
            .and_then(|binary| read_live(&binary, scope, home, options.timeout_secs))
            .and_then(|result| {
                let limits = result
                    .pointer("/rateLimitsByLimitId/codex")
                    .filter(|value| value.is_object())
                    .unwrap_or(&result["rateLimits"]);
                if let Some(account) = result
                    .get("accountId")
                    .or_else(|| result.get("account_id"))
                    .filter(|v| !v.is_null())
                {
                    if identity
                        .as_ref()
                        .is_none_or(|id| account.as_str() != Some(id.account_id.as_str()))
                    {
                        return Err(CoreError::CredentialInvalid(
                            "Codex quota response did not match the selected workspace".into(),
                        ));
                    }
                }
                let resets = reset_credits(&result);
                let quota = normalize(limits, flag(&result), now)
                    .or_else(|| {
                        resets.as_ref().map(|_| Limits {
                            plan: None,
                            ordinary: flag(&result),
                            windows: Default::default(),
                        })
                    })
                    .ok_or_else(|| {
                        CoreError::CommandFailed("Codex returned no supported quota windows".into())
                    })?;
                entry.rate_limit_reset_credits = resets;
                Ok(quota)
            });
        match live {
            Ok(quota) => {
                apply(&mut entry, quota, CodexQuotaSource::LiveRpc, now);
                return entry;
            }
            Err(error) => Some(error),
        }
    };
    entry.fallback_reason = Some(
        live_error
            .as_ref()
            .map_or_else(|| "Offline mode requested".into(), ToString::to_string),
    );
    if let Some((at, quota)) = latest_rollout(home, now, options.timeout_secs) {
        apply(&mut entry, quota, CodexQuotaSource::RolloutCache, at);
        if let Some(error) = live_error.as_ref() {
            let info = error.error_info();
            if info
                .details
                .as_ref()
                .and_then(|value| value.get("provider_not_started"))
                == Some(&Value::Bool(true))
            {
                entry.error = Some(info);
            }
        }
    } else {
        entry.error = Some(
            live_error
                .unwrap_or_else(|| {
                    CoreError::CommandFailed(
                        "No quota snapshot found in local Codex rollouts".into(),
                    )
                })
                .error_info(),
        );
    }
    entry
}

// Count and rows have different semantics in both the native RPC and HTTPS
// contracts. Preserve every provider display row, including unfamiliar statuses.
// Never forward opaque redemption IDs, or invent titles or expiration dates.
fn reset_credits(result: &Value) -> Option<ResetCredits> {
    let summary = field(result, "rateLimitResetCredits", "rate_limit_reset_credits");
    credit_summary(summary)
}
fn reset_credit_time(raw: &Value) -> Option<String> {
    raw.as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .or_else(|| {
            DateTime::parse_from_rfc3339(raw.as_str()?)
                .ok()
                .map(|d| d.to_utc())
        })
        .map(timestamp)
}
fn credit_summary(summary: &Value) -> Option<ResetCredits> {
    let available_count = field(summary, "availableCount", "available_count").as_u64()?;
    let text = |value: &Value| {
        value
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let credits = summary["credits"].as_array().map(|rows| {
        rows.iter()
            .filter(|row| row.is_object())
            .map(|row| {
                let expiration = row.get("expiresAt").or_else(|| row.get("expires_at"));
                let expires_at = expiration.and_then(reset_credit_time);
                let expiry_status = if expires_at.is_some() {
                    None
                } else {
                    Some(match expiration {
                        Some(Value::Null) => ResetCreditExpiryStatus::Never,
                        Some(_) => ResetCreditExpiryStatus::Invalid,
                        None => ResetCreditExpiryStatus::NotProvided,
                    })
                };
                ResetCredit {
                    name: text(&row["title"]).unwrap_or_default(),
                    expires_at,
                    expiry_status,
                    reset_type: field(row, "resetType", "reset_type").as_str().map(|t| {
                        if matches!(t, "codexRateLimits" | "codex_rate_limits") {
                            ResetCreditType::CodexRateLimits
                        } else {
                            ResetCreditType::Unknown
                        }
                    }),
                    status: row["status"].as_str().map(|s| match s {
                        "available" => ResetCreditStatus::Available,
                        "redeeming" => ResetCreditStatus::Redeeming,
                        "redeemed" => ResetCreditStatus::Redeemed,
                        _ => ResetCreditStatus::Unknown,
                    }),
                    granted_at: reset_credit_time(field(row, "grantedAt", "granted_at")),
                    description: text(&row["description"]),
                }
            })
            .collect()
    });
    Some(ResetCredits {
        available_count,
        credits,
        total_earned_count: field(summary, "totalEarnedCount", "total_earned_count").as_u64(),
        ..Default::default()
    })
}

fn apply(entry: &mut CodexQuotaEntry, quota: Limits, source: CodexQuotaSource, at: DateTime<Utc>) {
    entry.source = source;
    entry.snapshot_at = Some(timestamp(at));
    entry.plan = quota.plan.or(entry.plan.take());
    entry.ordinary_usage_allowed = quota.ordinary;
    entry.windows = quota.windows;
}

fn read_live(
    binary: &Path,
    scope: AccountScope,
    home: &Path,
    timeout_secs: u64,
) -> Result<Value, CoreError> {
    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut command = command_for(binary.as_os_str());
    if scope == AccountScope::Headless {
        command.args(["-c", FILE_AUTH]);
    }
    command
        .args(["app-server", "--listen", "stdio://"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    isolated_env(&mut command, home);
    let mut child = spawn_background_evidenced(&mut command).map_err(|error| match error {
        SpawnFailure::NotStarted(error) => not_started(error),
        SpawnFailure::Unknown(error) => CoreError::RecoveryRequired(format!(
            "Codex app-server process creation was not confirmed: {error}"
        )),
    })?;
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(RpcOutput {
        stdout,
        started,
        timeout,
    });
    let mut exchange = |mut stdin: std::process::ChildStdin| {
        send(
            &mut stdin,
            &json!({"id":1,"method":"initialize","params":{"clientInfo":{"name":"acct","version":env!("CARGO_PKG_VERSION")}}}),
        )?;
        reply(&mut reader, 1)?;
        send(&mut stdin, &json!({"method":"initialized"}))?;
        send(
            &mut stdin,
            &json!({"id":2,"method":"account/rateLimits/read"}),
        )?;
        reply(&mut reader, 2)
    };
    let result = exchange(stdin);
    drop(reader);
    // Closing the request input is the normal stdio shutdown. A positive
    // RPC followed by forcibly killing a still-working provider is not a
    // confirmed credential writeback. Reap naturally and verify its owned
    // process group/Job; if not possible, retain the original grant fence.
    if result.is_ok() {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait()? {
                child.finish().map_err(|error| CoreError::RecoveryRequired(format!("Codex returned quota but its owned process tree did not finish naturally: {error}")))?;
                if !status.success() || !child.positive_completion() {
                    return Err(CoreError::RecoveryRequired("Codex returned quota but its native process tree did not confirm successful completion; authorization writeback is unconfirmed".into()));
                }
                return result;
            }
            if Instant::now() >= deadline {
                child.stop()?;
                return Err(CoreError::RecoveryRequired("Codex returned quota but required forced shutdown; the original authorization outcome is unconfirmed".into()));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    child.stop()?;
    result
}

struct RpcOutput {
    stdout: std::process::ChildStdout,
    started: Instant,
    timeout: Duration,
}

impl Read for RpcOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let remaining = self.timeout.saturating_sub(self.started.elapsed());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if let Some(count) = crate::process::read_ready(&mut self.stdout, buf)? {
                return Ok(count);
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }
}

fn send(out: &mut impl Write, value: &Value) -> Result<(), CoreError> {
    writeln!(out, "{value}")
        .and_then(|()| out.flush())
        .map_err(|_| CoreError::CommandFailed("Codex app-server closed its input".into()))
}

fn reply(reader: &mut impl BufRead, id: i64) -> Result<Value, CoreError> {
    let mut line = Vec::new();
    loop {
        match read_line(reader, &mut line) {
            Ok(true) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(CoreError::CommandFailed(
                    "Codex app-server timed out".into(),
                ))
            }
            _ => {
                return Err(CoreError::CommandFailed(
                    "Codex app-server exited before returning quota".into(),
                ))
            }
        }
        let Ok(mut value) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        if value.get("method").is_some() || value["id"] != id {
            continue;
        }
        let result = value["result"].take();
        if !result.is_null() && value["error"].is_null() {
            return Ok(result);
        }
        let rpc_error = value["error"].to_string();
        if rpc_error.contains("invalid_grant") || rpc_error.contains("refresh_token_reused") {
            return Err(CoreError::CredentialInvalid(
                "Codex app-server reported invalid credentials".into(),
            ));
        }
        let error = if id == 1 {
            "Codex app-server initialization failed"
        } else {
            "Codex app-server quota request failed"
        };
        return Err(CoreError::CommandFailed(error.into()));
    }
}

fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    let len = reader.take(MAX_LINE + 1).read_until(b'\n', line)?;
    if len as u64 > MAX_LINE {
        // Discard an oversized line so later rollout events still get processed.
        if !line.ends_with(b"\n") {
            reader.skip_until(b'\n')?;
        }
        line.clear();
    }
    Ok(len != 0)
}

struct Limits {
    plan: Option<String>,
    ordinary: Option<bool>,
    windows: CodexQuotaWindows,
}

fn field<'a>(value: &'a Value, camel: &str, snake: &str) -> &'a Value {
    value
        .get(camel)
        .filter(|value| !value.is_null())
        .unwrap_or(&value[snake])
}

fn flag(value: &Value) -> Option<bool> {
    field(value, "ordinaryUsageAllowed", "ordinary_usage_allowed").as_bool()
}

fn normalize(value: &Value, ordinary: Option<bool>, now: DateTime<Utc>) -> Option<Limits> {
    let duration = |window: &Value| {
        field(window, "windowDurationMins", "window_minutes")
            .as_i64()
            .and_then(|m| m.checked_mul(60))
            .or_else(|| window["limit_window_seconds"].as_i64())
    };
    let find = |slot: &str, minutes: i64| {
        let default = &value[slot];
        std::iter::once(default)
            .chain(value.as_object()?.values())
            .filter(|candidate| duration(candidate) == Some(minutes * 60))
            .find_map(|candidate| window(candidate, now))
            .or_else(|| {
                (field(default, "windowDurationMins", "window_minutes").is_null()
                    && default["limit_window_seconds"].is_null())
                .then(|| window(default, now))
                .flatten()
            })
    };
    let windows = CodexQuotaWindows {
        five_hour: find("primary", 300),
        seven_day: find("secondary", 10080),
    };
    if windows.five_hour.is_none() && windows.seven_day.is_none() {
        return None;
    }
    Some(Limits {
        plan: field(value, "planType", "plan_type")
            .as_str()
            .filter(|plan| !plan.is_empty())
            .map(|plan| crate::redact::redact_text(plan, &[])),
        ordinary: ordinary.or_else(|| flag(value)),
        windows,
    })
}

fn timestamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn window(value: &Value, now: DateTime<Utc>) -> Option<QuotaWindow> {
    let used = field(value, "usedPercent", "used_percent").as_f64()?;
    // Malformed percentages are unknown, not evidence of a fully reset window.
    // In particular negative used values must never arm an automatic warmup.
    if !used.is_finite() || !(0.0..=100.0).contains(&used) {
        return None;
    }
    // Distinguish a genuinely absent reset (e.g. an unused window) from an
    // invalid supplied timestamp. The latter cannot certify a reset event.
    let mut reset = None;
    for key in ["resetsAt", "resets_at", "reset_at"] {
        if let Some(raw) = value.get(key).filter(|v| !v.is_null()) {
            let epoch = raw.as_i64().filter(|epoch| *epoch >= 0)?;
            let at = DateTime::from_timestamp(epoch, 0)?;
            if reset.is_some_and(|known| known != at) {
                return None;
            }
            reset = Some(at);
        }
    }
    if let Some(raw) = value.get("reset_after_seconds").filter(|v| !v.is_null()) {
        let seconds = raw.as_i64().filter(|seconds| *seconds >= 0)?;
        let relative = now.checked_add_signed(chrono::Duration::try_seconds(seconds)?)?;
        // Relative and absolute provider values may differ by sampling latency.
        // An explicit contradictory boundary is not an absent boundary.
        if reset.is_some_and(|at| at.timestamp().abs_diff(relative.timestamp()) > 60) {
            return None;
        }
        reset = reset.or(Some(relative));
    }
    Some(QuotaWindow {
        remaining_pct: 100.0 - used,
        reset_at: reset.map(timestamp),
        reset_in_secs: reset.map(|at| (at - now).num_seconds().max(0) as u64),
    })
}

fn latest_rollout(
    home: &Path,
    now: DateTime<Utc>,
    timeout_secs: u64,
) -> Option<(DateTime<Utc>, Limits)> {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let mut directories = vec![home.join("sessions")];
    let mut files = Vec::new();
    while let Some(dir) = directories.pop() {
        if start.elapsed() >= timeout {
            break;
        }
        if reject_reparse_or_symlink(&dir).is_err() {
            continue;
        }
        let Ok(children) = fs::read_dir(dir) else {
            continue;
        };
        for child in children.flatten() {
            if start.elapsed() >= timeout {
                break;
            }
            let Ok(kind) = child.file_type() else {
                continue;
            };
            let path = child.path();
            if kind.is_dir() {
                directories.push(path);
            } else if kind.is_file()
                && child
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("rollout-") && name.ends_with(".jsonl"))
            {
                let modified = child
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                files.push((modified, path));
            }
        }
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    let mut latest = None;
    for (i, (_, path)) in files.into_iter().enumerate() {
        if (latest.is_some() && i >= 20) || (i > 0 && start.elapsed() >= timeout) {
            break;
        }
        if reject_reparse_or_symlink(&path).is_err() {
            continue;
        }
        let Ok(file) = File::open(path) else {
            continue;
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        while start.elapsed() < timeout && read_line(&mut reader, &mut line).unwrap_or(false) {
            let Ok(event) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            let payload = &event["payload"];
            let limits = &payload["rate_limits"];
            let id = &limits["limit_id"];
            if event["type"] != "event_msg"
                || payload["type"] != "token_count"
                || (!id.is_null() && id != "codex")
            {
                continue;
            }
            let Some(at) = event["timestamp"]
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                .map(|dt| dt.to_utc())
            else {
                continue;
            };
            if latest.as_ref().is_none_or(|(known, _)| at > *known) {
                if let Some(quota) = normalize(limits, None, now) {
                    latest = Some((at, quota));
                }
            }
        }
    }
    latest
}

#[test]
fn reset_card_count_is_authoritative_and_distinct_from_workspace_credits() {
    let rpc = json!({
        "credits": {"hasCredits":true},
        "rateLimitResetCredits":{"availableCount":3,"credits":[
            {"id":"private-redemption-id","title":"Full reset","status":"available","expiresAt":1800000000},
            {"title":"used","status":"redeemed","expiresAt":null}
        ]}
    });
    let summary = reset_credits(&rpc).unwrap();
    assert_eq!(summary.available_count, 3);
    let rows = summary.credits.as_ref().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].expires_at.as_deref(), Some("2027-01-15T08:00:00Z"));
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("private-redemption-id"));
    assert!(reset_credits(&json!({"credits":{"hasCredits":true}})).is_none());
    let count =
        reset_credits(&json!({"rateLimitResetCredits":{"availableCount":1, "credits":null}}))
            .unwrap();
    assert_eq!(count.available_count, 1);
    assert_eq!(count.credits, None);
    let empty = reset_credits(&json!({"rateLimitResetCredits":{"availableCount":0, "credits":[]}}))
        .unwrap();
    assert_eq!(empty.credits, Some(vec![]));
}

#[test]
fn reset_card_contract_keeps_known_metadata_unknown_rows_and_explicit_null() {
    let summary=reset_credits(&json!({"rateLimitResetCredits":{"availableCount":2,"credits":[
        {"id":"opaque-redemption-id","title":"Full reset (Weekly + 5 hr)","description":"Ready to redeem","resetType":"codexRateLimits","status":"available","grantedAt":1800000000,"expiresAt":1800086400},
        {"id":"unknown-id","resetType":"unknown","status":"unknown","expiresAt":null},
        {"resetType":"new-type","status":"redeeming","expiresAt":"2026-12-25T10:00:00+08:00"},
        {"title":"Other","status":"redeemed","expires_at":1800000000},
        {"title":null,"status":"available"},
        {"expiresAt":"malformed"}
    ]}})).unwrap();
    assert_eq!(summary.available_count, 2);
    let cards = summary.credits.as_ref().unwrap();
    assert_eq!(cards.len(), 6);
    assert_eq!(cards[0].reset_type, Some(ResetCreditType::CodexRateLimits));
    assert_eq!(cards[0].status, Some(ResetCreditStatus::Available));
    assert_eq!(cards[0].granted_at.as_deref(), Some("2027-01-15T08:00:00Z"));
    assert_eq!(cards[0].expires_at.as_deref(), Some("2027-01-16T08:00:00Z"));
    assert_eq!(cards[0].description.as_deref(), Some("Ready to redeem"));
    assert_eq!(cards[1].reset_type, Some(ResetCreditType::Unknown));
    assert_eq!(cards[1].status, Some(ResetCreditStatus::Unknown));
    assert_eq!(cards[1].expiry_status, Some(ResetCreditExpiryStatus::Never));
    assert!(cards[1].name.is_empty());
    assert_eq!(cards[2].status, Some(ResetCreditStatus::Redeeming));
    assert_eq!(cards[2].expires_at.as_deref(), Some("2026-12-25T02:00:00Z"));
    assert_eq!(cards[3].status, Some(ResetCreditStatus::Redeemed));
    assert_eq!(cards[3].expires_at.as_deref(), Some("2027-01-15T08:00:00Z"));
    assert_eq!(
        cards[4].expiry_status,
        Some(ResetCreditExpiryStatus::NotProvided)
    );
    assert_eq!(
        cards[5].expiry_status,
        Some(ResetCreditExpiryStatus::Invalid)
    );
    let json = serde_json::to_string(&summary).unwrap();
    assert!(!json.contains("opaque-redemption-id") && !json.contains("unknown-id"));
}
