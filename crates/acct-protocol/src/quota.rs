use serde::{Deserialize, Serialize};
use serde_json::Number;

use crate::{AccountScope, ErrorInfo};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QuotaData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_error: Option<ErrorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_error: Option<ErrorInfo>,
    pub codex: Vec<CodexQuotaEntry>,
    pub agy: Vec<AgyQuotaEntry>,
    pub magpie: Option<MagpieQuotaData>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub magpie_gateways: Vec<MagpieQuotaData>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexQuotaSource {
    LiveRpc,
    LiveHttp,
    RolloutCache,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodexQuotaEntry {
    pub alias: String,
    pub scope: AccountScope,
    pub codex_home: String,
    pub email: Option<String>,
    pub plan: Option<String>,
    pub source: CodexQuotaSource,
    pub snapshot_at: Option<String>,
    pub ordinary_usage_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_reset_credits: Option<ResetCredits>,
    pub windows: CodexQuotaWindows,
    pub fallback_reason: Option<String>,
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResetCredits {
    pub available_count: u64,
    pub credits: Option<Vec<ResetCredit>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetCredit {
    pub name: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CodexQuotaWindows {
    #[serde(rename = "5h")]
    pub five_hour: Option<QuotaWindow>,
    #[serde(rename = "7d")]
    pub seven_day: Option<QuotaWindow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub remaining_pct: f64,
    pub reset_at: Option<String>,
    pub reset_in_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyQuotaSource {
    AgyUsageCli,
    ProjectBilling,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgyQuotaEntry {
    pub alias: String,
    pub active: bool,
    pub source: AgyQuotaSource,
    pub agy_version: Option<String>,
    pub snapshot_at: Option<String>,
    pub buckets: AgyQuotaBuckets,
    pub error: Option<ErrorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_note: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgyQuotaBuckets {
    pub gemini_5h: Option<QuotaWindow>,
    pub gemini_weekly: Option<QuotaWindow>,
    pub third_party_5h: Option<QuotaWindow>,
    pub third_party_weekly: Option<QuotaWindow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieQuotaData {
    pub gateway: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_name: Option<String>,
    pub models: Vec<String>,
    pub quotas: Vec<MagpieProviderQuota>,
    pub annotations: Vec<MagpieAnnotation>,
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieProviderQuota {
    pub provider: String,
    pub name: String,
    pub kind: String,
    pub plan: Option<String>,
    pub read_at: Option<String>,
    pub windows: Vec<MagpieWindow>,
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieWindow {
    pub name: String,
    pub used: Option<Number>,
    pub remaining: Option<Number>,
    pub limit: Option<Number>,
    pub unit: String,
    pub display: String,
    pub resets_at: Option<String>,
    pub aside: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagpieAnnotation {
    pub model: String,
    pub multiplier: String,
    pub promo_until: Option<String>,
    pub note: Option<String>,
    pub source: MagpieAnnotationSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MagpieAnnotationSource {
    Annotated,
}
