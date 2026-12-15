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
    ResetCredits,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

use super::{
    identity::{parse_auth, Identity},
    isolated_env,
};
use crate::{
    process::{background, command_for, executable, find_program, stop_tree},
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

fn entry(
    alias: &str,
    scope: AccountScope,
    home: &Path,
    identity: Option<&Identity>,
    source: CodexQuotaSource,
) -> CodexQuotaEntry {
    CodexQuotaEntry {
        alias: alias.into(),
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

pub fn query(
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
            .and_then(|binary| read_live(&binary, scope, home, options.timeout_secs))
            .and_then(|result| {
                let limits = result
                    .pointer("/rateLimitsByLimitId/codex")
                    .filter(|value| value.is_object())
                    .unwrap_or(&result["rateLimits"]);
                let quota = normalize(limits, flag(&result), now).ok_or_else(|| {
                    CoreError::CommandFailed("Codex returned no supported quota windows".into())
                })?;
                entry.rate_limit_reset_credits = reset_credits(&result);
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

// The service may cap detail rows. Use the supplied count and never forward redemption IDs.
fn reset_credits(result: &Value) -> Option<ResetCredits> {
    let summary = field(result, "rateLimitResetCredits", "rate_limit_reset_credits");
    credit_summary(summary)
}

fn credit_summary(summary: &Value) -> Option<ResetCredits> {
    let available_count = field(summary, "availableCount", "available_count").as_u64()?;
    let credits = summary["credits"].as_array().map(|rows| {
        rows.iter()
            .filter(|row| row["status"] == "available")
            .take(available_count as usize)
            .map(|row| ResetCredit {
                name: row["title"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Codex reset")
                    .to_owned(),
                expires_at: row["expiresAt"]
                    .as_i64()
                    .and_then(|s| DateTime::from_timestamp(s, 0))
                    .or_else(|| {
                        DateTime::parse_from_rfc3339(row["expires_at"].as_str()?)
                            .ok()
                            .map(|d| d.to_utc())
                    })
                    .map(timestamp),
            })
            .collect()
    });
    Some(ResetCredits {
        available_count,
        credits,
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
    background(&mut command);
    let mut child = command.spawn().map_err(|err| {
        CoreError::CommandFailed(format!("Could not start Codex app-server. {err}"))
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
    stop_tree(&mut child);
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
    let reset = field(value, "resetsAt", "resets_at")
        .as_i64()
        .or_else(|| value["reset_at"].as_i64())
        .and_then(|epoch| DateTime::from_timestamp(epoch, 0))
        .or_else(|| {
            now.checked_add_signed(chrono::Duration::try_seconds(
                value["reset_after_seconds"].as_i64()?,
            )?)
        });
    Some(QuotaWindow {
        remaining_pct: (100.0 - used).clamp(0.0, 100.0),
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
    assert_eq!(rows.len(), 1);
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
