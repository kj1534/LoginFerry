//! Exact, device-side AGY shared-login switch intent. Never infer a billing
//! subtype from an email or a project ID; no native credential is returned.
use crate::{AccountProvider, AgyCredentialSource, SwitchData, SwitchIntentState};
use serde::{Deserialize, Serialize};

/// The guarded switch confirmed credentials but cannot confirm the planned reload.
pub const AGY_SWITCH_WARNING_RELOAD_INCOMPLETE: &str = "Credentials were switched, but the previously reviewed Antigravity language servers did not all reload. Inspect the original desktop; task recovery is not guaranteed";
/// A new process or other post-commit process evidence was not confirmed.
pub const AGY_SWITCH_WARNING_PROCESS_UNCONFIRMED: &str = "Credentials were switched, but the original provider process state changed or the language server reload could not be confirmed after the preview. Inspect Antigravity and AGY before continuing; task recovery is not guaranteed";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgySwitchIntentRequest {
    pub target_alias: String,
    pub credential_id: String,
    pub force_stop_external: bool,
    pub reload_desktop_servers: bool,
    pub apply_saved: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyIntentAuthMethod {
    Consumer,
    Gcp,
    Business,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyIntentLicense {
    Payg,
    Enterprise,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyIntentRoute {
    pub method: AgyIntentAuthMethod,
    pub project_id: Option<String>,
    pub location: Option<String>,
    pub license: AgyIntentLicense,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgySwitchIntentAccount {
    pub alias: String,
    pub credential_id: Option<String>,
    pub owner: String,
    pub email: Option<String>,
    pub saved: bool,
    pub reauth_pending: bool,
    pub route: AgyIntentRoute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyIntentLayout {
    WindowsKeyring,
    WindowsFileOnly,
    LinuxLegacy,
    LinuxUnified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyIntentSourcePresence {
    pub source: AgyCredentialSource,
    pub present: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyIntentProcessPlan {
    pub external_pids: Vec<u32>,
    pub desktop_pids: Vec<u32>,
    pub language_server_pids: Vec<u32>,
    pub restart_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgySwitchIntentBinding {
    pub request: AgySwitchIntentRequest,
    pub current: Option<AgySwitchIntentAccount>,
    pub target: AgySwitchIntentAccount,
    pub layout: AgyIntentLayout,
    pub sources: Vec<AgyIntentSourcePresence>,
    pub processes: AgyIntentProcessPlan,
    pub shared_home: String,
    pub context_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgySwitchIntentReceipt {
    pub confirmation: String,
    pub expires_at: u64,
    pub binding: AgySwitchIntentBinding,
    pub result: SwitchData,
    pub committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgySwitchIntentInspection {
    pub confirmation: String,
    pub state: SwitchIntentState,
    pub receipt: Option<AgySwitchIntentReceipt>,
}

fn text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.starts_with('-')
        && !value.chars().any(char::is_control)
}
fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_agy_switch_intent_request(r: &AgySwitchIntentRequest) -> bool {
    text(&r.target_alias) && crate::valid_agy_credential_identity(&r.credential_id)
}

fn valid_route(route: &AgyIntentRoute, target: bool) -> bool {
    use AgyIntentAuthMethod::*;
    if route
        .location
        .as_deref()
        .is_some_and(|loc| !["global", "us", "eu"].contains(&loc))
        || route
            .project_id
            .as_deref()
            .is_some_and(|id| !crate::valid_agy_project_id(id))
    {
        return false;
    }
    match route.method {
        Consumer => {
            route.project_id.is_none()
                && route.location.is_none()
                && route.license == AgyIntentLicense::Unknown
        }
        Gcp | Business => route.project_id.is_some(),
        Unknown => !target,
    }
}

fn valid_account(row: &AgySwitchIntentAccount, target: bool) -> bool {
    text(&row.alias)
        && hex(&row.owner)
        && row.email.as_deref().is_none_or(text)
        && row.saved == row.credential_id.is_some()
        && row
            .credential_id
            .as_deref()
            .is_none_or(crate::valid_agy_credential_identity)
        && (row.saved || !row.reauth_pending)
        && (!target || row.saved)
        && valid_route(&row.route, target)
}

pub fn valid_agy_switch_intent_binding(value: &AgySwitchIntentBinding) -> bool {
    let r = &value.request;
    if !valid_agy_switch_intent_request(r)
        || !hex(&value.context_id)
        || value.shared_home.is_empty()
        || value.shared_home.len() > 4096
        || value.shared_home.chars().any(char::is_control)
        || !valid_account(&value.target, true)
        || value.target.alias != r.target_alias
        || value.target.credential_id.as_deref() != Some(r.credential_id.as_str())
        || value
            .current
            .as_ref()
            .is_some_and(|n| !valid_account(n, false))
    {
        return false;
    }
    let same_slot = value
        .current
        .as_ref()
        .and_then(|c| c.credential_id.as_deref())
        == Some(r.credential_id.as_str());
    if r.apply_saved != same_slot
        || value.target.reauth_pending != r.apply_saved
        || (r.apply_saved
            && !value
                .current
                .as_ref()
                .is_some_and(|row| row.reauth_pending && row.owner == value.target.owner))
        || (!r.force_stop_external && !value.processes.external_pids.is_empty())
        || (!r.reload_desktop_servers
            && (!value.processes.desktop_pids.is_empty()
                || !value.processes.language_server_pids.is_empty()))
    {
        return false;
    }
    use AgyCredentialSource::*;
    let allowed: &[AgyCredentialSource] = match value.layout {
        AgyIntentLayout::WindowsKeyring => &[CredentialManager, UnifiedCli, UnifiedDesktop],
        AgyIntentLayout::WindowsFileOnly => &[UnifiedCli, UnifiedDesktop],
        AgyIntentLayout::LinuxLegacy | AgyIntentLayout::LinuxUnified => {
            &[LegacyCli, LegacyDesktop, UnifiedCli, UnifiedDesktop]
        }
    };
    if allowed.len() != value.sources.len()
        || !allowed.iter().all(|source| {
            value
                .sources
                .iter()
                .filter(|entry| entry.source == *source)
                .count()
                == 1
        })
    {
        return false;
    }
    // All selected active source presence is observed. File-only intentionally
    // excludes WCM: its absence/presence is unobserved, not fabricated. The
    // older three-source FileOnly confirmation is no longer valid to submit.
    let present = |source| {
        value
            .sources
            .iter()
            .any(|entry| entry.source == source && entry.present)
    };
    let current_present = match value.layout {
        AgyIntentLayout::WindowsKeyring => {
            present(CredentialManager) || present(UnifiedCli) || present(UnifiedDesktop)
        }
        AgyIntentLayout::WindowsFileOnly => present(UnifiedCli) || present(UnifiedDesktop),
        AgyIntentLayout::LinuxLegacy => {
            if present(LegacyDesktop) || present(UnifiedCli) || present(UnifiedDesktop) {
                return false;
            }
            present(LegacyCli)
        }
        AgyIntentLayout::LinuxUnified => {
            if present(LegacyCli)
                || present(LegacyDesktop)
                || present(UnifiedDesktop)
                || !present(UnifiedCli)
            {
                return false;
            }
            present(UnifiedCli)
        }
    };
    if current_present != value.current.is_some() {
        return false;
    }
    let mut pids = std::collections::BTreeSet::new();
    if !value
        .processes
        .external_pids
        .iter()
        .chain(&value.processes.desktop_pids)
        .chain(&value.processes.language_server_pids)
        .all(|pid| *pid > 1 && pids.insert(*pid))
    {
        return false;
    }
    match value.layout {
        AgyIntentLayout::WindowsFileOnly => {
            pids.is_empty() && !value.processes.restart_daemon && !r.reload_desktop_servers
        }
        AgyIntentLayout::WindowsKeyring => !value.processes.restart_daemon,
        AgyIntentLayout::LinuxLegacy | AgyIntentLayout::LinuxUnified => {
            !r.reload_desktop_servers
                && value.processes.desktop_pids.is_empty()
                && value.processes.language_server_pids.is_empty()
        }
    }
}

pub fn valid_agy_switch_intent_receipt(value: &AgySwitchIntentReceipt) -> bool {
    crate::valid_switch_confirmation(&value.confirmation)
        && value.expires_at > 0
        && valid_agy_switch_intent_binding(&value.binding)
        && value.result.provider == AccountProvider::Agy
        && value.result.scope.is_none()
        && value.result.state_backend.is_none()
        && value.result.dry_run != value.committed
        && value.result.target_alias == value.binding.target.alias
}

/// Read-only compatibility for a ledger/terminal receipt written by an older
/// client that inspected WCM in file-only mode. Never use this to authorize a
/// prepare or submit. Keep the original receipt unchanged.
pub fn valid_agy_switch_intent_history_receipt(value: &AgySwitchIntentReceipt) -> bool {
    if valid_agy_switch_intent_receipt(value) {
        return true;
    }
    if value.binding.layout != AgyIntentLayout::WindowsFileOnly
        || value.binding.sources.len() != 3
        || value
            .binding
            .sources
            .iter()
            .filter(|s| s.source == AgyCredentialSource::CredentialManager)
            .count()
            != 1
    {
        return false;
    }
    let mut historical = value.clone();
    historical
        .binding
        .sources
        .retain(|s| s.source != AgyCredentialSource::CredentialManager);
    valid_agy_switch_intent_receipt(&historical)
}

pub fn valid_agy_switch_intent_inspection(value: &AgySwitchIntentInspection) -> bool {
    crate::valid_switch_confirmation(&value.confirmation)
        && match value.state {
            SwitchIntentState::Prepared | SwitchIntentState::Committed => {
                value.receipt.as_ref().is_some_and(|r| {
                    (if value.state == SwitchIntentState::Committed {
                        valid_agy_switch_intent_history_receipt(r)
                    } else {
                        valid_agy_switch_intent_receipt(r)
                    }) && r.confirmation == value.confirmation
                        && r.committed == (value.state == SwitchIntentState::Committed)
                })
            }
            SwitchIntentState::Expired
            | SwitchIntentState::Consumed
            | SwitchIntentState::Unknown => value.receipt.is_none(),
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SLOT: &str = "00000000-0000-4000-8000-000000000001";
    fn binding() -> AgySwitchIntentBinding {
        AgySwitchIntentBinding {
            request: AgySwitchIntentRequest {
                target_alias: "project".into(),
                credential_id: SLOT.into(),
                force_stop_external: false,
                reload_desktop_servers: false,
                apply_saved: false,
            },
            current: None,
            target: AgySwitchIntentAccount {
                alias: "project".into(),
                credential_id: Some(SLOT.into()),
                owner: "a".repeat(64),
                email: Some("synthetic@example.invalid".into()),
                saved: true,
                reauth_pending: false,
                route: AgyIntentRoute {
                    method: AgyIntentAuthMethod::Gcp,
                    project_id: Some("synthetic-proj".into()),
                    location: Some("eu".into()),
                    license: AgyIntentLicense::Unknown,
                },
            },
            layout: AgyIntentLayout::WindowsFileOnly,
            sources: [
                AgyCredentialSource::UnifiedCli,
                AgyCredentialSource::UnifiedDesktop,
            ]
            .into_iter()
            .map(|source| AgyIntentSourcePresence {
                source,
                present: false,
            })
            .collect(),
            processes: AgyIntentProcessPlan::default(),
            shared_home: "C:\\Synthetic\\.gemini".into(),
            context_id: "b".repeat(64),
        }
    }

    #[test]
    fn billing_subtype_is_not_inferred_from_project_and_same_subject_different_slot_is_valid() {
        let mut b = binding();
        assert!(valid_agy_switch_intent_binding(&b));
        let encoded = serde_json::to_value(&b).unwrap();
        assert_eq!(encoded["target"]["route"]["license"], "unknown");
        let mut original = b.target.clone();
        original.credential_id = Some("00000000-0000-4000-8000-000000000002".into());
        original.alias = "consumer".into();
        original.route = AgyIntentRoute {
            method: AgyIntentAuthMethod::Consumer,
            project_id: None,
            location: None,
            license: AgyIntentLicense::Unknown,
        };
        b.current = Some(original);
        b.sources[1].present = true;
        assert!(valid_agy_switch_intent_binding(&b));
        b.target.route.project_id = None;
        assert!(!valid_agy_switch_intent_binding(&b));
    }

    #[test]
    fn pending_reauthorization_requires_exact_current_owner_slot_and_explicit_apply() {
        let mut b = binding();
        b.current = Some(b.target.clone());
        b.sources[1].present = true;
        assert!(!valid_agy_switch_intent_binding(&b));
        b.request.apply_saved = true;
        assert!(!valid_agy_switch_intent_binding(&b));
        b.target.reauth_pending = true;
        b.current.as_mut().unwrap().reauth_pending = true;
        assert!(valid_agy_switch_intent_binding(&b));
        b.current.as_mut().unwrap().owner = "c".repeat(64);
        assert!(!valid_agy_switch_intent_binding(&b));
    }

    #[test]
    fn process_permission_cannot_widen_across_layouts_or_roles() {
        let mut b = binding();
        b.processes.external_pids = vec![99];
        b.request.force_stop_external = true;
        assert!(!valid_agy_switch_intent_binding(&b)); // file-only requires all writers idle
        b.layout = AgyIntentLayout::WindowsKeyring;
        b.sources.push(AgyIntentSourcePresence {
            source: AgyCredentialSource::CredentialManager,
            present: false,
        });
        assert!(valid_agy_switch_intent_binding(&b));
        b.processes.desktop_pids = vec![100];
        b.processes.language_server_pids = vec![101];
        assert!(!valid_agy_switch_intent_binding(&b));
        b.request.reload_desktop_servers = true;
        assert!(valid_agy_switch_intent_binding(&b));
        b.processes.language_server_pids = vec![99];
        assert!(!valid_agy_switch_intent_binding(&b));
        b.processes.language_server_pids = vec![1];
        assert!(!valid_agy_switch_intent_binding(&b));
    }

    #[test]
    fn file_only_never_accepts_old_three_source_review() {
        let mut b = binding();
        assert!(valid_agy_switch_intent_binding(&b));
        b.sources.push(AgyIntentSourcePresence {
            source: AgyCredentialSource::CredentialManager,
            present: false,
        });
        assert!(!valid_agy_switch_intent_binding(&b));
        b.sources[2].present = true;
        assert!(!valid_agy_switch_intent_binding(&b));
    }

    #[test]
    fn incomplete_or_duplicate_sources_and_unknown_target_are_rejected() {
        let b = binding();
        let mut bad = b.clone();
        bad.sources.pop();
        assert!(!valid_agy_switch_intent_binding(&bad));
        let mut bad = b.clone();
        bad.sources[1] = bad.sources[0].clone();
        assert!(!valid_agy_switch_intent_binding(&bad));
        let mut bad = b.clone();
        bad.target.route.method = AgyIntentAuthMethod::Unknown;
        assert!(!valid_agy_switch_intent_binding(&bad));
        let mut bad = b;
        bad.target.route.location = Some("other".into());
        assert!(!valid_agy_switch_intent_binding(&bad));
    }
}
