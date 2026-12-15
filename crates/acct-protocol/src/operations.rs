use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{CodexQuotaWindows, ErrorInfo};

pub const AGY_ACTION_ALLOWED_HOSTS: &[&str] = &[
    "accounts.google.com",
    "support.google.com",
    "antigravity.google.com",
    "myaccount.google.com",
];

const AGY_ACTION_CREDENTIAL_PARAMS: &[&str] = &[
    "accesstoken",
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "clientsecret",
    "code",
    "cookie",
    "credential",
    "idtoken",
    "key",
    "password",
    "proxyauthorization",
    "rapt",
    "refreshtoken",
    "secret",
    "session",
    "sessionid",
    "setcookie",
    "state",
    "token",
    "xapikey",
    "xgoogapikey",
];

/// Validate and normalize-check an AGY account action URL under one shared policy.
pub fn parse_safe_agy_action_url(value: &str) -> Option<Url> {
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https")
        || rest.split(['/', '?', '#']).next()?.contains(['@', '\\'])
    {
        return None;
    }
    let url = Url::parse(value).ok()?;
    let host_ok = url.scheme() == "https"
        && matches!(url.port(), None | Some(443))
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|host| AGY_ACTION_ALLOWED_HOSTS.contains(&host));
    if !host_ok
        || has_sensitive_url_tokens(value)
        || has_sensitive_url_tokens(url.path())
        || [url.query(), url.fragment()]
            .into_iter()
            .flatten()
            .any(has_sensitive_action_params)
    {
        return None;
    }
    Some(url)
}

pub fn safe_agy_action_url(value: &str) -> Option<String> {
    parse_safe_agy_action_url(value).map(|url| url.into())
}

fn has_sensitive_url_tokens(text: &str) -> bool {
    let mut decoded = text.replace('+', " ");
    for _ in 0..=4 {
        if contains_token_shape(&decoded) {
            return true;
        }
        let Some(next) = decode_percent_once(&decoded) else {
            return false;
        };
        decoded = next;
    }
    contains_token_shape(&decoded) || decode_percent_once(&decoded).is_some()
}

fn has_sensitive_action_params(text: &str) -> bool {
    let mut decoded = text.replace('+', " ");
    for _ in 0..=4 {
        if contains_sensitive_param_or_token(&decoded) {
            return true;
        }
        let Some(next) = decode_percent_once(&decoded) else {
            return false;
        };
        decoded = next;
    }
    contains_sensitive_param_or_token(&decoded) || decode_percent_once(&decoded).is_some()
}

fn contains_token_shape(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["ya29.", "1//", "sk-", "ghp_", "bearer "]
        .iter()
        .any(|marker| lower.contains(marker))
        || (lower.contains("eyj")
            && text
                .split(['=', '&', '#', '/', '?', ';', ' '])
                .any(|seg| seg.starts_with("eyJ") && seg.matches('.').count() >= 2))
}

fn contains_sensitive_param_or_token(text: &str) -> bool {
    if contains_token_shape(text) {
        return true;
    }
    text.split(['?', '&', '#', ';', '/']).any(|part| {
        let key = part.split_once('=').map_or(part, |(k, _)| k).trim();
        let normalized: String = key
            .bytes()
            .filter(|byte| !matches!(byte, b'_' | b'-'))
            .map(|byte| byte.to_ascii_lowercase() as char)
            .collect();
        AGY_ACTION_CREDENTIAL_PARAMS
            .iter()
            .any(|param| normalized == *param)
    })
}

fn decode_percent_once(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountProvider {
    Codex,
    Agy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountScope {
    Desktop,
    Headless,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub provider: AccountProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_hint: Option<String>,
    #[serde(default)]
    pub interrupted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusData {
    /// Present in the lightweight desktop overview, including when there are no accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<Vec<AccountEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_version: Option<String>,
    pub providers: StatusProviders,
    pub recovery_required: bool,
    pub pending_transactions: Vec<PendingTransaction>,
    pub services: Vec<ServiceHealth>,
    pub processes: Vec<ProcessHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusProviders {
    pub codex: CodexStatus,
    pub agy: AgyStatus,
    pub magpie: MagpieStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexStatus {
    pub active: Option<String>,
    pub headless_slots: Vec<HeadlessSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessSlot {
    pub alias: String,
    pub codex_home: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyStatus {
    pub active: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linger_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieStatus {
    pub configured: Option<bool>,
    pub gateway: Option<String>,
    pub error: Option<ErrorInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<MagpieGatewayRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieGatewayRef {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTransaction {
    pub provider: AccountProvider,
    pub id: String,
    pub stage: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealth {
    pub name: String,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHealth {
    pub name: String,
    pub running: bool,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorData {
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub check: DoctorCheckKind,
    pub status: CheckStatus,
    pub message: String,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckKind {
    CodexBinary,
    CodexVersion,
    AgyBinary,
    AgyVersion,
    HeadlessCodexConfig,
    DesktopSqliteSchema,
    PiMagpieConfig,
    LegacyConflicts,
    PendingTransactions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WarmupData {
    pub results: Vec<WarmupResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WarmupResult {
    pub alias: String,
    pub windows: CodexQuotaWindows,
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsListData {
    pub bindings: Vec<JobBinding>,
}

fn default_job_provider() -> AccountProvider {
    AccountProvider::Codex
}

#[derive(Deserialize)]
struct RawJobBinding {
    job_id: String,
    #[serde(default = "default_job_provider")]
    provider: AccountProvider,
    alias: String,
    #[serde(default)]
    home_dir: String,
    #[serde(default)]
    codex_home: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    credential_id: Option<String>,
    created_at: String,
    #[serde(default)]
    resume_command: Option<String>,
    #[serde(default)]
    restart_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RawJobBinding")]
pub struct JobBinding {
    pub job_id: String,
    pub provider: AccountProvider,
    pub alias: String,
    pub home_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_hint: Option<String>,
}

impl From<RawJobBinding> for JobBinding {
    fn from(raw: RawJobBinding) -> Self {
        let home_dir = if raw.home_dir.is_empty() {
            raw.codex_home.unwrap_or_default()
        } else {
            raw.home_dir
        };
        Self {
            job_id: raw.job_id,
            provider: raw.provider,
            alias: raw.alias,
            home_dir,
            sub: raw.sub,
            credential_id: raw.credential_id,
            created_at: raw.created_at,
            resume_command: raw.resume_command,
            restart_hint: raw.restart_hint,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountsData {
    List(AccountsListData),
    Action(AccountActionData),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsListData {
    pub accounts: Vec<AccountEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub provider: AccountProvider,
    pub alias: String,
    pub scope: Option<AccountScope>,
    pub codex_home: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountActionData {
    pub action: AccountAction,
    pub provider: AccountProvider,
    pub alias: String,
    pub scope: Option<AccountScope>,
    pub previous_alias: Option<String>,
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_email: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountAction {
    Login,
    Save,
    Import,
    Verify,
    Rename,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchData {
    pub dry_run: bool,
    pub provider: AccountProvider,
    pub target_alias: String,
    pub scope: Option<SwitchScope>,
    pub state_backend: Option<StateBackend>,
    pub actions: Vec<String>,
    pub rollback_available: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwitchScope {
    Desktop,
    HeadlessDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateBackend {
    Sqlite,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverData {
    pub provider: AccountProvider,
    pub recovered: bool,
    pub status: String,
    pub message: String,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceData {
    pub action: ServiceAction,
    pub service: ServiceHealth,
    pub version: Option<String>,
    pub logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Status,
    Start,
    Stop,
    Restart,
    Logs,
    Upgrade,
    EnableLinger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleBackend {
    Schtasks,
    SystemdUser,
    Crontab,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleWarmupData {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub jitter_mins: u32,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<ScheduleBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_mins: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron: Option<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub accounts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeupAccountStatus {
    pub provider: AccountProvider,
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AccountScope>,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_in_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobResumePlan {
    pub job_id: String,
    pub provider: AccountProvider,
    pub alias: String,
    pub home_dir: String,
    pub created_at: String,
    pub slot_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_reset_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_secs: Option<u64>,
    pub resume_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternative_alias: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WakeupPlanData {
    pub jobs: Vec<JobResumePlan>,
    pub accounts: Vec<WakeupAccountStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_reset_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSaveData {
    pub saved: bool,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyRetrySettings {
    pub enabled: bool,
    pub timeout_secs: u64,
}

impl Default for AgyRetrySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_secs: 180,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFile {
    pub name: String,
    pub bytes: u64,
    pub modified_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupListData {
    pub directory: String,
    pub files: Vec<BackupFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupData {
    pub name: String,
    pub provider: AccountProvider,
    pub created_at: String,
    pub accounts: usize,
    pub skipped: usize,
    pub restored: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopResumePlan {
    pub target_alias: String,
    pub candidates: Vec<DesktopResumeCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<DesktopResumeSkipped>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopResumeSkipped {
    pub thread_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopResumeCandidate {
    pub thread_id: String,
    pub turn_id: String,
    pub cwd: String,
    pub interrupted_at: String,
    pub reason: String,
    /// Binds this choice to the observed login change and exact interrupted turn.
    pub confirmation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopResumeData {
    pub thread_id: String,
    pub turn_id: String,
    /// False means the process was launched but no new turn has been observed.
    pub confirmed: bool,
}
