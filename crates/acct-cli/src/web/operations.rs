//! Browser actions accept opaque identifiers from this session only.
use std::time::{Duration, Instant};

use super::{decode, limited, opaque, Empty, Request, Response};
use acct_core::{
    app::{self, mobile, QuotaMode, QuotaScope, QuotaTarget},
    paths::Paths,
    redact::redact_text,
};
use acct_protocol::{AccountEntry, AccountProvider, AccountScope, QuotaWindow};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    id: String,
    ticket: String,
}

struct Ticket {
    id: String,
    code: String,
    expires: Instant,
    selection: mobile::Selection,
    provider: AccountProvider,
}

#[derive(Default)]
pub(super) struct Operations {
    rows: Vec<(String, AccountEntry)>,
    pending: Option<Ticket>,
    next_query: Option<Instant>,
}

fn stale() -> Response {
    Response::error("409 Conflict", "stale")
}
fn unavailable() -> Response {
    Response::error("503 Service Unavailable", "quota_failed")
}

// The Web session holds no provider-wide lock. Each authenticated, selected
// provider action takes its own guard immediately before touching that
// provider and releases it on return (never hold it across user confirmation).
fn provider_gate(
    paths: &Paths,
    provider: AccountProvider,
) -> Result<crate::ManagedGuard, Response> {
    use acct_protocol::maintenance_cli::CliTool;
    crate::managed_gate(
        paths,
        match provider {
            AccountProvider::Codex => CliTool::Codex,
            AccountProvider::Agy => CliTool::Agy,
        },
    )
    .map_err(|_| Response::error("409 Conflict", "provider_gate"))
}

impl Operations {
    pub fn handle(&mut self, paths: &Paths, request: Request) -> Result<Value, Response> {
        match request.route.as_str() {
            "/api/status" => {
                let _: Empty = decode(&request.body)?;
                self.status(paths)
            }
            "/api/quota" => {
                let Row { id } = decode(&request.body)?;
                let now = Instant::now();
                if self.next_query.is_some_and(|time| time > now) {
                    return Err(limited());
                }
                self.next_query = Some(now + Duration::from_secs(2));
                quota(paths, self.account(&id)?)
            }
            "/api/prepare" => {
                self.pending = None;
                let Row { id } = decode(&request.body)?;
                let entry = self.account(&id)?;
                let provider = entry.provider;
                let _managed = provider_gate(paths, provider)?;
                let selection = mobile::Selection::prepare(paths, entry)
                    .map_err(|_| Response::error("409 Conflict", "blocked"))?;
                let code = opaque::<16>()?;
                let reply = json!({"ticket":code,"seconds":30});
                self.pending = Some(Ticket {
                    id,
                    code,
                    expires: Instant::now() + Duration::from_secs(30),
                    selection,
                    provider,
                });
                Ok(reply)
            }
            "/api/switch" => {
                let pending = self.pending.take().ok_or_else(stale)?;
                let confirm: Confirm = decode(&request.body)?;
                if confirm.id != pending.id
                    || confirm.ticket != pending.code
                    || Instant::now() >= pending.expires
                {
                    return Err(stale());
                }
                self.rows.clear();
                // A one-time ticket has been consumed, but no provider
                // action starts unless its originally bound gate is acquired.
                let _managed = provider_gate(paths, pending.provider)?;
                pending
                    .selection
                    .commit(paths)
                    .map_err(|_| Response::error("409 Conflict", "switch_unconfirmed"))?;
                Ok(json!({"switched":true}))
            }
            _ => Err(Response::error("404 Not Found", "not_found")),
        }
    }

    fn account(&self, id: &str) -> Result<&AccountEntry, Response> {
        self.rows
            .iter()
            .find(|(key, _)| key == id)
            .map(|(_, entry)| entry)
            .ok_or_else(stale)
    }

    fn status(&mut self, paths: &Paths) -> Result<Value, Response> {
        self.pending = None;
        self.rows.clear();
        let mut rows = Vec::new();
        let mut failed = Vec::new();
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            let Ok(entries) = mobile::accounts(paths, provider) else {
                failed.push(provider);
                continue;
            };
            for entry in entries {
                let id = opaque::<16>()?;
                let name = display_name(&entry, rows.len() + 1);
                rows.push(
                    json!({"name":name,"id":id,"provider":provider,"scope":entry.scope,
                    "active":entry.active,"project":is_project(&entry)}),
                );
                self.rows.push((id, entry));
            }
        }
        Ok(json!({"accounts":rows,"failed":failed}))
    }
}

fn display_name(entry: &AccountEntry, index: usize) -> String {
    if entry.active && entry.provider == AccountProvider::Agy && entry.alias == "active" {
        return "当前登录".into();
    }
    let alias = redact_text(&entry.alias, &[]);
    if alias.contains('@')
        || alias.contains(['\\', '/'])
        || alias.chars().any(char::is_control)
        || alias.trim().is_empty()
    {
        return format!(
            "账号 {index} · {}",
            alias
                .chars()
                .filter(|c| c.is_alphanumeric())
                .take(2)
                .collect::<String>()
                + "•••"
        );
    }
    alias.chars().take(96).collect()
}

fn is_project(entry: &AccountEntry) -> bool {
    entry.provider == AccountProvider::Agy
        && matches!(entry.auth_method.as_deref(), Some("business" | "gcp"))
}

// Only numeric values, times and known enums cross the temporary phone
// session. Never forward provider free text, raw errors or a credit identifier.
fn mobile_reset_summary(value: &acct_protocol::ResetCredits) -> Value {
    use acct_protocol::{error_codes as code, ResetCreditExpiryStatus as Expiry};
    let time = |s: Option<&str>| {
        s.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.timestamp())
    };
    let details = value.credits.as_ref().map(|rows| rows.iter().take(32).map(|row| {
        json!({"kind":row.reset_type,"status":row.status,"granted":time(row.granted_at.as_deref()),
            "expires":time(row.expires_at.as_deref()),"no_expiry":row.expiry_status==Some(Expiry::Never),
            "invalid_expiry":row.expiry_status==Some(Expiry::Invalid)})
    }).collect::<Vec<_>>());
    let problem = value.details_error.as_ref().map(|e| {
        let category = match e.code.as_str() {
            code::CREDENTIAL_INVALID => "登录已失效或无法核对身份",
            code::QUOTA_FORBIDDEN => "服务端拒绝读取",
            code::QUOTA_RATE_LIMITED => "请求受到限流",
            code::QUOTA_TIMEOUT => "请求超时",
            code::QUOTA_NETWORK => "连接失败",
            _ => "无法读取有效明细",
        };
        let status = e
            .details
            .as_ref()
            .and_then(|v| v["http_status"].as_u64())
            .filter(|n| (100..=599).contains(n));
        status.map_or_else(
            || category.to_owned(),
            |n| format!("{category}（HTTP {n}）"),
        )
    });
    json!({"available":value.available_count,"earned":value.total_earned_count,"rows":details,
        "row_count":value.credits.as_ref().map(Vec::len),"detail_checked":time(value.details_snapshot_at.as_deref()),"problem":problem})
}

fn quota(paths: &Paths, entry: &AccountEntry) -> Result<Value, Response> {
    if is_project(entry) {
        return Err(Response::error("409 Conflict", "project_billing"));
    }
    let _managed = provider_gate(paths, entry.provider)?;
    if !mobile::accounts(paths, entry.provider)
        .map_err(|_| stale())?
        .contains(entry)
    {
        return Err(stale());
    }
    if entry.provider == AccountProvider::Agy && entry.active {
        return Err(Response::error("409 Conflict", "shared_login_quota_unsafe"));
    }
    let (target, scope) = match (entry.provider, entry.scope) {
        (AccountProvider::Codex, Some(AccountScope::Desktop)) => {
            (QuotaTarget::Codex, QuotaScope::Desktop)
        }
        (AccountProvider::Codex, Some(AccountScope::Headless)) => {
            (QuotaTarget::Codex, QuotaScope::Headless)
        }
        (AccountProvider::Agy, None) => (QuotaTarget::Agy, QuotaScope::All),
        _ => return Err(stale()),
    };
    let (data, _, _, _) = app::quota_in_mode(
        paths,
        target,
        std::slice::from_ref(&entry.alias),
        scope,
        QuotaMode::Direct,
        12,
        &[],
    )
    .map_err(|_| unavailable())?;
    let mut windows = Vec::new();
    let mut add = |name: &str, window: Option<QuotaWindow>| {
        if let Some(window) = window {
            let reset = window
                .reset_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp());
            windows.push(json!({"name":name,"remaining":window.remaining_pct.clamp(0.0,100.0),"reset":reset}));
        }
    };
    let mut reset = None;
    if entry.provider == AccountProvider::Codex {
        let mut matched = data
            .codex
            .into_iter()
            .filter(|r| r.alias == entry.alias && Some(r.scope) == entry.scope);
        let row = matched.next().ok_or_else(unavailable)?;
        if matched.next().is_some()
            || row.error.is_some()
            || entry.quota_identity.as_deref().is_none_or(str::is_empty)
            || entry.quota_identity != row.quota_identity
        {
            return Err(unavailable());
        }
        reset = row
            .rate_limit_reset_credits
            .as_ref()
            .map(mobile_reset_summary);
        add("5 小时", row.windows.five_hour);
        add("7 天", row.windows.seven_day);
    }
    if let Some(row) = data.agy.into_iter().find(|r| r.alias == entry.alias) {
        if row.error.as_ref().is_some_and(|error| {
            error.code == "PREFLIGHT_BLOCKED"
                && error.details.as_ref().and_then(|d| d["reason"].as_str())
                    == Some("shared_login_quota_unsafe")
        }) {
            return Err(Response::error("409 Conflict", "shared_login_quota_unsafe"));
        }
        if row.billing_note.is_some() && row.error.is_none() {
            return Err(Response::error("409 Conflict", "project_billing"));
        }
        if row.error.is_some()
            || entry.quota_identity.as_deref().is_none_or(str::is_empty)
            || row.quota_identity != entry.quota_identity
            || row.active != entry.active
        {
            return Err(unavailable());
        }
        add("Gemini 5 小时", row.buckets.gemini_5h);
        add("Gemini 本周", row.buckets.gemini_weekly);
        add("其他模型 5 小时", row.buckets.third_party_5h);
        add("其他模型本周", row.buckets.third_party_weekly);
    }
    if windows.is_empty() && reset.is_none() {
        return Err(unavailable());
    }
    Ok(json!({"windows":windows, "is_codex":entry.provider==AccountProvider::Codex, "reset":reset}))
}

#[cfg(test)]
mod reset_tests {
    use super::*;
    #[test]
    fn quota_and_prepare_block_before_any_provider_access_when_selected_gate_is_held() {
        use acct_protocol::maintenance_cli::CliTool;
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
        for (tool, provider, scope) in [
            (
                CliTool::Codex,
                AccountProvider::Codex,
                Some(AccountScope::Headless),
            ),
            (CliTool::Agy, AccountProvider::Agy, None),
        ] {
            let entry:AccountEntry=serde_json::from_value(json!({
                "provider":provider,"scope":scope,"alias":"synthetic-not-a-real-account","active":false
            })).unwrap();
            let mut operations = Operations::default();
            operations.rows.push(("fixture".into(), entry));
            let held = crate::fixture_gate(&paths, tool, true).unwrap();
            for route in ["/api/quota", "/api/prepare"] {
                let response = operations
                    .handle(
                        &paths,
                        Request {
                            route: route.into(),
                            token: String::new(),
                            body: br#"{"id":"fixture"}"#.to_vec(),
                        },
                    )
                    .expect_err("provider gate must block before any account read");
                let mut wire = Vec::new();
                response.write(&mut wire).unwrap();
                let wire = String::from_utf8(wire).unwrap();
                assert!(wire.contains("409 Conflict") && wire.contains("provider_gate"));
            }
            assert!(
                !paths.data_dir.exists(),
                "blocked calls must not access provider storage"
            );
            drop(held);
        }
    }

    #[test]
    fn mobile_reset_summary_distinguishes_missing_rows_and_omits_provider_text_and_ids() {
        let value = serde_json::from_value::<acct_protocol::ResetCredits>(json!({
            "available_count":2,"credits":[{"name":"PRIVATE-TITLE", "description":"PRIVATE-DESC","expires_at":null,
                "expiry_status":"never","status":"available","reset_type":"codex_rate_limits","granted_at":"2026-12-16T00:00:00Z"}],
            "details_error":{"code":"QUOTA_RATE_LIMITED","message":"PRIVATE-ERROR","details":{"http_status":429,"private":"PRIVATE-METADATA"}}
        })).unwrap();
        let r = mobile_reset_summary(&value);
        assert_eq!(r["available"], 2);
        assert_eq!(r["rows"][0]["no_expiry"], true);
        assert_eq!(r["rows"][0]["status"], "available");
        assert!(r["rows"][0]["granted"].is_i64());
        assert!(r["problem"].as_str().unwrap().contains("429"));
        assert!(!r.to_string().contains("PRIVATE"));
        let unknown = mobile_reset_summary(&acct_protocol::ResetCredits::default());
        assert!(unknown["rows"].is_null() && unknown["row_count"].is_null());
        let empty = mobile_reset_summary(&acct_protocol::ResetCredits {
            credits: Some(vec![]),
            ..Default::default()
        });
        assert_eq!(empty["rows"], json!([]));
        assert_eq!(empty["row_count"], 0);
    }
}
