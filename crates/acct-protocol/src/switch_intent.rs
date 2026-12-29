//! Exact target-device Codex switch preparation and one-use receipt.
//! These are local intent references, not authentication credentials.
use crate::{AccountProvider, StateBackend, SwitchData, SwitchScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchIntentRequest {
    pub scope: SwitchScope,
    pub target_alias: String,
    pub source_owner: Option<String>,
    pub state_backend: Option<StateBackend>,
    pub apply_saved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchIntentAccount {
    pub alias: String,
    pub owner: String,
    pub home: String,
    pub saved: bool,
    pub reauth_pending: bool,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchIntentBinding {
    pub request: SwitchIntentRequest,
    // None is admissible only for a verified absent headless default.
    pub current: Option<SwitchIntentAccount>,
    pub target: SwitchIntentAccount,
    pub effective_backend: Option<StateBackend>,
    pub effective_source_owner: Option<String>,
    pub context_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchIntentReceipt {
    pub confirmation: String,
    pub expires_at: u64,
    pub binding: SwitchIntentBinding,
    pub result: SwitchData,
    pub committed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchIntentState {
    Prepared,
    Expired,
    Consumed,
    Committed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchIntentInspection {
    pub confirmation: String,
    pub state: SwitchIntentState,
    pub receipt: Option<SwitchIntentReceipt>,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_switch_confirmation(value: &str) -> bool {
    hex(value, 48)
}

pub fn valid_switch_intent_request(request: &SwitchIntentRequest) -> bool {
    let alias = &request.target_alias;
    if alias.is_empty()
        || alias.len() > 256
        || alias.trim() != alias
        || alias.starts_with('-')
        || alias.chars().any(char::is_control)
        || request
            .source_owner
            .as_deref()
            .is_some_and(|owner| owner != "signed-out" && !hex(owner, 64))
    {
        return false;
    }
    request.scope == SwitchScope::Desktop
        || (!request.apply_saved
            && request.source_owner.is_none()
            && request.state_backend.is_none())
}

pub fn valid_switch_intent_binding(binding: &SwitchIntentBinding) -> bool {
    let request = &binding.request;
    let row = |value: &SwitchIntentAccount| {
        !value.alias.is_empty()
            && !value.alias.chars().any(char::is_control)
            && !value.home.is_empty()
            && !value.home.chars().any(char::is_control)
            && hex(&value.owner, 64)
            && value
                .email
                .as_deref()
                .is_none_or(|email| !email.chars().any(char::is_control))
            && (!value.reauth_pending || value.saved)
    };
    if !valid_switch_intent_request(request)
        || !hex(&binding.context_id, 64)
        || !row(&binding.target)
        || !binding.target.saved
        || binding.target.alias != request.target_alias
        || binding
            .current
            .as_ref()
            .is_some_and(|current| !row(current))
    {
        return false;
    }
    match request.scope {
        SwitchScope::Desktop => {
            let Some(current) = &binding.current else {
                return false;
            };
            let Some(source) = &binding.effective_source_owner else {
                return false;
            };
            current.home == binding.target.home
                && binding.effective_backend.is_some()
                && request
                    .state_backend
                    .is_none_or(|backend| Some(backend) == binding.effective_backend)
                && (source == "signed-out" || hex(source, 64))
                && request
                    .source_owner
                    .as_ref()
                    .is_none_or(|owner| owner == source)
                && if request.apply_saved {
                    current.owner == binding.target.owner && binding.target.reauth_pending
                } else {
                    current.owner != binding.target.owner
                }
        }
        SwitchScope::HeadlessDefault => {
            binding.effective_backend.is_none()
                && binding.effective_source_owner.is_none()
                && !binding.target.reauth_pending
                && binding.current.as_ref().is_none_or(|current| {
                    current.saved
                        && !current.reauth_pending
                        && current.alias != binding.target.alias
                        && current.home != binding.target.home
                })
        }
    }
}

pub fn valid_switch_intent_receipt(receipt: &SwitchIntentReceipt) -> bool {
    valid_switch_confirmation(&receipt.confirmation)
        && receipt.expires_at > 0
        && valid_switch_intent_binding(&receipt.binding)
        && receipt.result.provider == AccountProvider::Codex
        && receipt.result.scope == Some(receipt.binding.request.scope)
        && receipt.result.target_alias == receipt.binding.target.alias
        && receipt.result.state_backend == receipt.binding.effective_backend
        && receipt.result.dry_run != receipt.committed
}

pub fn valid_switch_intent_inspection(value: &SwitchIntentInspection) -> bool {
    valid_switch_confirmation(&value.confirmation)
        && match value.state {
            SwitchIntentState::Prepared | SwitchIntentState::Committed => {
                value.receipt.as_ref().is_some_and(|r| {
                    valid_switch_intent_receipt(r)
                        && r.confirmation == value.confirmation
                        && r.committed == (value.state == SwitchIntentState::Committed)
                })
            }
            SwitchIntentState::Expired
            | SwitchIntentState::Consumed
            | SwitchIntentState::Unknown => value.receipt.is_none(),
        }
}
