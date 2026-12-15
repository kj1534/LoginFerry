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
                let selection = mobile::Selection::prepare(paths, entry)
                    .map_err(|_| Response::error("409 Conflict", "blocked"))?;
                let code = opaque::<16>()?;
                let reply = json!({"ticket":code,"seconds":30});
                self.pending = Some(Ticket {
                    id,
                    code,
                    expires: Instant::now() + Duration::from_secs(30),
                    selection,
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

fn quota(paths: &Paths, entry: &AccountEntry) -> Result<Value, Response> {
    if is_project(entry) {
        return Err(Response::error("409 Conflict", "project_billing"));
    }
    if !mobile::accounts(paths, entry.provider)
        .map_err(|_| stale())?
        .contains(entry)
    {
        return Err(stale());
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
    if let Some(row) = data
        .codex
        .into_iter()
        .find(|r| r.alias == entry.alias && Some(r.scope) == entry.scope && r.error.is_none())
    {
        add("5 小时", row.windows.five_hour);
        add("7 天", row.windows.seven_day);
    }
    if let Some(row) = data
        .agy
        .into_iter()
        .find(|r| r.alias == entry.alias && r.error.is_none() && r.billing_note.is_none())
    {
        add("Gemini 5 小时", row.buckets.gemini_5h);
        add("Gemini 本周", row.buckets.gemini_weekly);
        add("其他模型 5 小时", row.buckets.third_party_5h);
        add("其他模型本周", row.buckets.third_party_weekly);
    }
    if windows.is_empty() {
        return Err(unavailable());
    }
    Ok(json!({"windows":windows}))
}
