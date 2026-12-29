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
    /// Present only for explicitly negotiated provider-isolated overview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub independent_providers: Option<crate::IndependentProviderEvidence>,
    pub recovery_required: bool,
    pub pending_transactions: Vec<PendingTransaction>,
    pub services: Vec<ServiceHealth>,
    pub processes: Vec<ProcessHealth>,
    /// Coarse, freshly observed CLI activity; older peers omit it (unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::maintenance_cli::CliActivitySnapshot>,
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
    /// When present, AGY login and roster are unknown, not empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
}

/// The opt-in overview accepts only credential-related AGY failures.
pub fn agy_status_error(code: &str) -> Option<ErrorInfo> {
    use crate::error_codes as codes;
    let message = match code {
        codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE => {
            "Windows logon session cannot access AGY Credential Manager (os error 1312)"
        }
        codes::CREDENTIAL_INVALID => "AGY credentials could not be validated",
        codes::PREFLIGHT_BLOCKED => "AGY credential storage is inconsistent or unavailable",
        _ => return None,
    };
    Some(ErrorInfo {
        code: code.to_owned(),
        message: message.to_owned(),
        details: None,
    })
}

#[cfg(test)]
mod agy_status_tests {
    use super::*;

    #[test]
    fn provider_errors_are_optional_and_only_known_credential_codes_are_accepted() {
        let old: AgyStatus = serde_json::from_value(serde_json::json!({"active":"saved"})).unwrap();
        assert!(old.error.is_none());
        assert!(serde_json::to_value(old).unwrap().get("error").is_none());
        assert!(agy_status_error("UNRECOGNIZED").is_none());
        let error =
            agy_status_error(crate::error_codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE).unwrap();
        let status = AgyStatus {
            active: None,
            linger_enabled: None,
            error: Some(error.clone()),
        };
        let decoded: AgyStatus =
            serde_json::from_value(serde_json::to_value(status).unwrap()).unwrap();
        assert!(decoded.active.is_none());
        assert_eq!(decoded.error, Some(error));
    }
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
    codex_owner: Option<String>,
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
    /// Stable Codex account owner at the first verified job dispatch.
    /// Missing on legacy bindings; do not infer it from a later login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_owner: Option<String>,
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
            codex_owner: raw.codex_owner,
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

/// Relationship of the live shared login to the target machine's saved account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginSaveState {
    Unsaved,
    Saved,
    Changed,
    AccountOnly,
    PendingReauth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub provider: AccountProvider,
    pub alias: String,
    /// Stable local identity for binding a persisted quota observation. Not a credential digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_identity: Option<String>,
    /// Stable, verified target of an exact saved-account reauthorization. Not a quota observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_identity: Option<String>,
    /// A newly authorized saved grant has not yet been applied to the shared login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_pending: Option<bool>,
    /// Omitted when the source is ambiguous, not the shared live login, or predates this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_save_state: Option<LoginSaveState>,
    /// Short-lived host/profile-scoped version precondition; not an authorization or a reusable grant fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_save_binding: Option<String>,
    pub scope: Option<AccountScope>,
    pub codex_home: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Optional local user-provided note for the exact project ID; not a cloud display-name lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedLoginIntent {
    New,
    Reauthorize(String),
    /// Explicit AGY billing/route selection. None requires a new alias; Some
    /// must equal the existing AGY credential identity (not an OAuth secret).
    Agy {
        billing: AgyLoginBilling,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_identity: Option<String>,
    },
    /// Establish a distinct AGY GCP credential slot, same verified account/project,
    /// explicitly different region. The requested alias is always new.
    AgyRegion {
        billing: AgyLoginBilling,
        source_identity: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyLoginBilling {
    Subscription,
    Gcp {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        location: Option<String>,
    },
}

impl AgyLoginBilling {
    /// Safe explicit identifiers for the native interactive route. This only
    /// validates the intent, not whether a GCP project or entitlement exists.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Subscription => true,
            Self::Gcp {
                project_id,
                location,
            } => {
                valid_agy_project_id(project_id)
                    && location.as_deref().is_none_or(|value| {
                        ["global", "us", "eu"]
                            .iter()
                            .any(|allowed| value.eq_ignore_ascii_case(allowed))
                    })
            }
        }
    }

    /// Compare confirmed native billing metadata to the exact selected route.
    /// A missing auth method/project/location must never be guessed.
    pub fn matches(
        &self,
        auth_method: Option<&str>,
        project_id: Option<&str>,
        location: Option<&str>,
    ) -> bool {
        self.is_valid()
            && match self {
                Self::Subscription => auth_method == Some("consumer") && project_id.is_none(),
                Self::Gcp {
                    project_id: expected,
                    location: region,
                } => {
                    matches!(auth_method, Some("gcp" | "business"))
                        && project_id == Some(expected.as_str())
                        && region.as_deref().is_none_or(|wanted| {
                            location.is_some_and(|actual| actual.eq_ignore_ascii_case(wanted))
                        })
                }
            }
    }
}

pub fn valid_agy_project_id(project_id: &str) -> bool {
    (1..=128).contains(&project_id.len())
        && project_id.as_bytes()[0].is_ascii_alphanumeric()
        && project_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
/// Human note stored locally, not sent to the cloud. Limit byte size and reject control characters.
pub fn valid_agy_project_note(note: &str) -> bool {
    !note.is_empty()
        && note.len() <= 256
        && note.trim() == note
        && !note.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyLoginReceipt {
    pub attempt: String,
    pub alias: String,
    pub credential_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identity: Option<String>,
    pub auth_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub saved_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyLoginReceiptData {
    pub attempt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<AgyLoginReceipt>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyProjectNoteData {
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
}

/// Structural UUID check for an expected AGY credential identity. Exact
/// equality with the currently registered native identity is required separately.
pub fn valid_agy_credential_identity(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountActionData {
    pub action: AccountAction,
    pub provider: AccountProvider,
    pub alias: String,
    pub scope: Option<AccountScope>,
    pub previous_alias: Option<String>,
    pub verified: Option<bool>,
    /// Stable identity of a Codex account written by this native login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_identity: Option<String>,
    /// Exact account aliases saved by an import. Older CLIs omit this receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_aliases: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_email: Option<String>,
}

/// One-time duplicate grant diagnostic. Proofs are challenge-specific and
/// must not be logged, stored, or used as account identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexGrantAuditData {
    pub slots: Vec<CodexGrantAuditSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexGrantAuditSlot {
    pub alias: String,
    pub scope: AccountScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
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
fn is_false(value: &bool) -> bool {
    !*value
}

/// A reviewed headless Codex target. Only stable owner and canonical-home
/// digests cross the request; neither authorization data nor raw paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmupTargetExpectation {
    pub alias: String,
    pub owner: String,
    pub home_sha256: String,
}

pub const MAX_WARMUP_TARGETS_JSON_BYTES: usize = 16 * 1024;

pub fn valid_warmup_target_expectations(targets: &[WarmupTargetExpectation]) -> bool {
    let digest = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    !targets.is_empty()
        && targets.len() <= 256
        && targets.iter().enumerate().all(|(i, t)| {
            !t.alias.is_empty()
                && t.alias.len() <= 120
                && !t.alias.starts_with('-')
                && t.alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && !matches!(
                    t.alias.to_ascii_lowercase().as_str(),
                    "." | ".." | "active" | "default"
                )
                && digest(&t.owner)
                && digest(&t.home_sha256)
                && !targets[..i]
                    .iter()
                    .any(|other| other.alias.eq_ignore_ascii_case(&t.alias))
        })
}

pub fn parse_warmup_target_expectations(json: &str) -> Option<Vec<WarmupTargetExpectation>> {
    if json.len() > MAX_WARMUP_TARGETS_JSON_BYTES {
        return None;
    }
    let targets: Vec<_> = serde_json::from_str(json).ok()?;
    valid_warmup_target_expectations(&targets).then_some(targets)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleWarmupData {
    /// Non-secret scheduler identity for compare-and-set enrollment; absent on older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler_id: Option<String>,
    /// Present after this host explicitly joins a single-authority warmup group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<WarmupFleet>,
    /// The native trigger checks previously observed 5-hour reset events.
    #[serde(default, skip_serializing_if = "is_false")]
    pub after_reset: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmupFleet {
    pub instance: String,
    pub authority: String,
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
    /// Per-grant AGY result, absent from older clients and aggregate-only providers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<BackupItemDetail>,
    /// Exact Codex desktop/isolated slot outcomes (new readers only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codex_details: Vec<CodexBackupItemDetail>,
}

impl BackupData {
    pub fn codex_restore_partial(&self) -> bool {
        self.provider == AccountProvider::Codex
            && self.codex_details.iter().any(|item| {
                matches!(
                    item.decision,
                    CodexBackupItemDecision::Unknown | CodexBackupItemDecision::Unexecuted
                )
            })
    }
    /// Confirm that a restore receipt addresses the reviewed archive rows.
    /// A new or differently classified target may never be reported as a
    /// confirmed restored item from an older preview. This is display/admission
    /// binding, not a replacement for a future CLI lock-held preview CAS.
    pub fn codex_matches_preview(&self, checked: &Self) -> bool {
        use CodexBackupItemDecision as D;
        if !checked.codex_report_valid(true)
            || !self.codex_report_valid(false)
            || self.name != checked.name
            || self.created_at != checked.created_at
            || self.accounts != checked.accounts
        {
            return false;
        }
        self.codex_details
            .iter()
            .zip(&checked.codex_details)
            .all(|(actual, preview)| {
                actual.index == preview.index
                    && actual.scope == preview.scope
                    && actual.alias == preview.alias
                    && match actual.decision {
                        D::Restored => {
                            preview.decision == D::WouldRestore && actual.reason == preview.reason
                        }
                        D::Unknown => preview.decision == D::WouldRestore,
                        _ => true,
                    }
            })
    }
    /// Validate the complete Codex report, not merely aggregate counts. An old
    /// response with no detail cannot authorize a new restore in a new GUI.
    pub fn codex_report_valid(&self, preview: bool) -> bool {
        use CodexBackupItemDecision as D;
        use CodexBackupItemReason as R;
        if self.provider != AccountProvider::Codex
            || self.codex_details.len() != self.accounts
            || self.skipped > self.accounts
            || !self.details.is_empty()
        {
            return false;
        }
        if !self.codex_details.iter().enumerate().all(|(i, item)| {
            item.index == i + 1
                && match item.decision {
                    D::WouldRestore => {
                        preview && matches!(item.reason, R::MissingSlot | R::RemovedSlotVerified)
                    }
                    D::Restored => {
                        !preview && matches!(item.reason, R::MissingSlot | R::RemovedSlotVerified)
                    }
                    D::Skipped => item.reason == R::AlreadyPresent,
                    D::Conflict => matches!(
                        item.reason,
                        R::AliasConflict
                            | R::DirectoryUnverified
                            | R::RemovedGrantChanged
                            | R::DuplicateIdentity
                            | R::SharedGrant
                            | R::ArchiveGrantConflict
                            | R::InvalidCredential
                            | R::TargetUnavailable
                    ),
                    D::Unknown => !preview && item.reason == R::WriteUnconfirmed,
                    D::Unexecuted => {
                        !preview
                            && matches!(
                                item.reason,
                                R::EarlierWriteUnconfirmed
                                    | R::EarlierTargetBlocked
                                    | R::TargetUnavailable
                                    | R::ActiveProcess
                                    | R::TargetChanged
                            )
                    }
                }
        }) {
            return false;
        }
        let count = self
            .codex_details
            .iter()
            .filter(|item| {
                if preview {
                    item.decision == D::WouldRestore
                } else {
                    item.decision == D::Restored
                }
            })
            .count();
        (if preview {
            self.restored == 0
        } else {
            self.restored == count
        }) && self.skipped.checked_add(count) == Some(self.accounts)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexBackupItemDetail {
    pub index: usize,
    /// Display alias only; potentially identifying aliases are withheld.
    pub alias: String,
    pub scope: AccountScope,
    pub decision: CodexBackupItemDecision,
    pub reason: CodexBackupItemReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexBackupItemDecision {
    WouldRestore,
    Restored,
    Skipped,
    Conflict,
    Unexecuted,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexBackupItemReason {
    MissingSlot,
    RemovedSlotVerified,
    AlreadyPresent,
    AliasConflict,
    DirectoryUnverified,
    RemovedGrantChanged,
    DuplicateIdentity,
    SharedGrant,
    ArchiveGrantConflict,
    InvalidCredential,
    TargetUnavailable,
    ActiveProcess,
    TargetChanged,
    WriteUnconfirmed,
    EarlierWriteUnconfirmed,
    EarlierTargetBlocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupItemDetail {
    /// One-based position in the authenticated archive, including redacted aliases.
    pub index: usize,
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub decision: BackupItemDecision,
    pub reason: BackupItemReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupItemDecision {
    WouldRestore,
    Restored,
    Skipped,
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupItemReason {
    MissingSlot,
    AlternateGrant,
    IndependentUnverifiedSlot,
    DuplicateGrant,
    PendingRotation,
    GrantIdentityConflict,
    GrantRouteConflict,
    UnverifiedIdentityConflict,
    AliasConflict,
    IdentityMismatch,
    InvalidCredential,
    AccountStateConflict,
    RevokedRoute,
    RoutePreferenceConflict,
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
    /// True only after the exact new follow-up turn is observed. False is
    /// not proof that a native process was launched.
    pub confirmed: bool,
    /// New device-side supervision evidence. Older responses may omit it;
    /// callers must not infer a successful launch from that absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_state: Option<crate::DesktopResumeDispatchState>,
    /// False: this operation cannot positively prove old grant reuse, even
    /// if the standalone native process exits or its follow-up becomes visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_release_eligible: Option<bool>,
}

#[cfg(test)]
mod agy_login_billing_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_billing_selection_and_credential_shape_are_explicit_and_legacy_wire_stays_stable() {
        let sub = AgyLoginBilling::Subscription;
        assert!(sub.is_valid());
        assert!(sub.matches(Some("consumer"), None, None));
        assert!(!sub.matches(None, None, None));
        assert!(!sub.matches(Some("consumer"), Some(""), None));
        assert!(!sub.matches(Some("business"), None, None));
        let gcp = AgyLoginBilling::Gcp {
            project_id: "test-project".into(),
            location: Some("EU".into()),
        };
        assert!(gcp.is_valid());
        assert!(gcp.matches(Some("gcp"), Some("test-project"), Some("eu")));
        assert!(gcp.matches(Some("business"), Some("test-project"), Some("EU")));
        assert!(!gcp.matches(Some("gcp"), Some("TEST-project"), Some("eu")));
        assert!(!gcp.matches(Some("gcp"), Some("test-project"), None));
        assert!(!gcp.matches(Some("gcp"), Some("test-project"), Some("us")));
        assert!(!gcp.matches(Some("consumer"), Some("test-project"), Some("eu")));
        assert!(!gcp.matches(None, Some("test-project"), Some("eu")));
        for name in [
            "",
            "--test",
            "unsafe project",
            "project/dir",
            "project|command",
            "项目",
        ] {
            assert!(!AgyLoginBilling::Gcp {
                project_id: name.into(),
                location: None
            }
            .is_valid());
        }
        assert!(!AgyLoginBilling::Gcp {
            project_id: "test-project".into(),
            location: Some(String::new())
        }
        .is_valid());
        for invalid in [
            "",
            "1234567812344321abcd1234567890ab",
            "12345678-1234-4321-abcd-1234567890ag",
            "1234567-81234-4321-abcd-1234567890ab",
        ] {
            assert!(!valid_agy_credential_identity(invalid));
        }
        let id = "12345678-1234-4321-abcd-1234567890ab";
        assert!(valid_agy_credential_identity(id));
        assert_eq!(
            serde_json::to_value(SharedLoginIntent::New).unwrap(),
            json!("new")
        );
        assert_eq!(
            serde_json::to_value(SharedLoginIntent::Reauthorize("owner".into())).unwrap(),
            json!({"reauthorize":"owner"})
        );
        let new = SharedLoginIntent::Agy {
            billing: sub,
            expected_identity: None,
        };
        assert_eq!(
            serde_json::to_value(&new).unwrap(),
            json!({"agy":{"billing":"subscription"}})
        );
        assert_eq!(
            serde_json::from_value::<SharedLoginIntent>(json!({"agy":{"billing":"subscription"}}))
                .unwrap(),
            new
        );
        let reauth = SharedLoginIntent::Agy {
            billing: gcp,
            expected_identity: Some(id.into()),
        };
        assert_eq!(
            serde_json::from_value::<SharedLoginIntent>(serde_json::to_value(&reauth).unwrap())
                .unwrap(),
            reauth
        );
    }
}
