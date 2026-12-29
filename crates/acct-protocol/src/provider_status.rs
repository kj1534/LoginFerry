//! Opt-in provider-isolated status and read-only recovery evidence.
//! Closed enums cannot accidentally carry a credential or native stderr.
use crate::{error_codes as codes, AccountProvider, ErrorInfo, StatusData};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadKnowledge {
    Known,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderReadProblem {
    InvalidCredential,
    StorageConflict,
    SessionUnavailable,
    InvalidPathOrConfig,
    PermissionDenied,
    Busy,
    RecoveryPending,
    ReadUnavailable,
}

pub fn provider_read_problem_error(
    provider: AccountProvider,
    problem: ProviderReadProblem,
) -> ErrorInfo {
    use ProviderReadProblem::*;
    let (code, reason) = match problem {
        InvalidCredential => (codes::CREDENTIAL_INVALID, "Credentials could not be validated; verify the selected login on this device"),
        StorageConflict => (codes::PREFLIGHT_BLOCKED, "Credential stores or login modes disagree; inspect the storage mode and sources"),
        SessionUnavailable => (codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE, "The Windows login session cannot access the credential store; use the original interactive user session"),
        InvalidPathOrConfig => (codes::INVALID_CONFIG, "The selected provider's path or configuration cannot be read; check the configured location and format"),
        PermissionDenied => (codes::IO_ERROR, "The selected provider's files could not be read with the current user permissions"),
        Busy => (codes::PREFLIGHT_BLOCKED, "The selected provider's state is busy or changing; wait for the current operation and read it again"),
        RecoveryPending => (codes::RECOVERY_REQUIRED, "The selected provider has a pending operation; inspect recovery before changing login"),
        ReadUnavailable => (codes::IO_ERROR, "The selected provider's state could not be confirmed; inspect the device before a change"),
    };
    let name = match provider {
        AccountProvider::Codex => "Codex",
        AccountProvider::Agy => "AGY",
    };
    ErrorInfo {
        code: code.into(),
        message: format!("{name}: {reason}"),
        details: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    Clear,
    Pending,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryScope {
    Shared,
    Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySourceKind {
    TransactionJournal,
    NativeFence,
    IsolatedRun,
    IsolatedHandoff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryReason {
    Absent,
    MarkerPresent,
    LegacyUnfenced,
    OwnedFence,
    PartialFence,
    ForeignFence,
    ScopeMismatch,
    Busy,
    Unreadable,
    WrongPlatform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAdvice {
    None,
    ReviewTransaction,
    UseOriginalContext,
    WaitAndRead,
    InspectEvidence,
    RecoverStoppedRun,
    ReviewHandoff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySource {
    pub scope: RecoveryScope,
    pub kind: RecoverySourceKind,
    pub state: RecoveryState,
    pub reason: RecoveryReason,
    pub advice: RecoveryAdvice,
    pub marker_count: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryInspection {
    pub provider: AccountProvider,
    pub sources: Vec<RecoverySource>,
    /// Digest of the original managed scope and the actual journal/fence
    /// marker generation. Absent means an exact reviewed apply is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_binding: Option<String>,
}

impl RecoveryInspection {
    pub fn shared_state(&self) -> RecoveryState {
        let mut state = RecoveryState::Clear;
        let mut seen = false;
        for source in self
            .sources
            .iter()
            .filter(|x| x.scope == RecoveryScope::Shared)
        {
            seen = true;
            match source.state {
                RecoveryState::Unknown => return RecoveryState::Unknown,
                RecoveryState::Pending => state = RecoveryState::Pending,
                RecoveryState::Clear => {}
            }
        }
        if seen {
            state
        } else {
            RecoveryState::Unknown
        }
    }
    fn scope_reviewable(&self) -> bool {
        self.shared_state() == RecoveryState::Pending
            && self.sources.iter().any(|source| {
                source.scope == RecoveryScope::Shared
                    && source.kind == RecoverySourceKind::NativeFence
                    && source.state == RecoveryState::Pending
                    && source.reason == RecoveryReason::OwnedFence
            })
            && self
                .sources
                .iter()
                .filter(|x| x.scope == RecoveryScope::Shared)
                .all(|source| {
                    matches!(
                        source.advice,
                        RecoveryAdvice::None | RecoveryAdvice::ReviewTransaction
                    )
                })
    }
    pub fn can_review_shared_recovery(&self) -> bool {
        valid_recovery_inspection(self)
            && self.scope_reviewable()
            && self
                .review_binding
                .as_deref()
                .is_some_and(valid_recovery_review_binding)
    }
}

pub fn valid_recovery_review_binding(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryApplyReceipt {
    pub review_binding: String,
    pub result: crate::RecoverData,
}

pub fn valid_recovery_apply_receipt(
    value: &RecoveryApplyReceipt,
    provider: AccountProvider,
    binding: &str,
) -> bool {
    valid_recovery_review_binding(binding)
        && value.review_binding == binding
        && value.result.provider == provider
        && match &value.result.details {
            None => true,
            Some(details) if provider == AccountProvider::Agy && value.result.recovered => {
                details.as_object().is_some_and(|fields| fields.len() == 1)
                    && details
                        .get("interrupted_pids")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|pids| {
                            pids.len() <= 4096
                                && pids.iter().all(|pid| {
                                    pid.as_u64()
                                        .is_some_and(|pid| pid > 0 && pid <= u32::MAX as u64)
                                })
                        })
            }
            Some(_) => false,
        }
        && match (provider, value.result.recovered) {
            (_, true) => value.result.status == "recovered",
            (AccountProvider::Codex, false) => value.result.status == "clear",
            (AccountProvider::Agy, false) => value.result.status == "clean",
        }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderOverviewEvidence {
    pub roster: ReadKnowledge,
    pub roster_problem: Option<ProviderReadProblem>,
    pub processes: ReadKnowledge,
    pub process_problem: Option<ProviderReadProblem>,
    pub recovery: RecoveryInspection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentProviderEvidence {
    pub version: u32,
    pub codex: ProviderOverviewEvidence,
    pub agy: ProviderOverviewEvidence,
    pub magpie: ReadKnowledge,
}

impl IndependentProviderEvidence {
    pub fn provider(&self, provider: AccountProvider) -> &ProviderOverviewEvidence {
        match provider {
            AccountProvider::Codex => &self.codex,
            AccountProvider::Agy => &self.agy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInspectData {
    pub cli_version: String,
    pub independent_providers: u32,
    pub codex_switch_intent: u32,
    #[serde(default)]
    pub codex_resume_lease: u32,
    #[serde(default)]
    pub agy_switch_intent: u32,
    pub recovery_inspection: u32,
}

pub fn valid_recovery_inspection(value: &RecoveryInspection) -> bool {
    use RecoveryScope::*;
    use RecoverySourceKind::*;
    let mut kinds = Vec::new();
    for source in &value.sources {
        let valid_scope = match source.kind {
            TransactionJournal | NativeFence => source.scope == Shared,
            IsolatedRun | IsolatedHandoff => {
                value.provider == AccountProvider::Agy && source.scope == Isolated
            }
        };
        if !valid_scope || kinds.contains(&source.kind) {
            return false;
        }
        kinds.push(source.kind);
        let valid = match (source.state, source.reason, source.advice, source.kind) {
            (RecoveryState::Clear, RecoveryReason::Absent, RecoveryAdvice::None, _) => {
                source.marker_count == Some(0)
            }
            (
                RecoveryState::Pending,
                RecoveryReason::MarkerPresent,
                RecoveryAdvice::ReviewTransaction,
                TransactionJournal,
            )
            | (
                RecoveryState::Pending,
                RecoveryReason::LegacyUnfenced,
                RecoveryAdvice::UseOriginalContext,
                TransactionJournal,
            )
            | (
                RecoveryState::Pending,
                RecoveryReason::OwnedFence,
                RecoveryAdvice::ReviewTransaction,
                NativeFence,
            )
            | (
                RecoveryState::Pending,
                RecoveryReason::PartialFence,
                RecoveryAdvice::InspectEvidence,
                NativeFence,
            )
            | (
                RecoveryState::Pending,
                RecoveryReason::MarkerPresent,
                RecoveryAdvice::RecoverStoppedRun,
                IsolatedRun,
            )
            | (
                RecoveryState::Pending,
                RecoveryReason::MarkerPresent,
                RecoveryAdvice::ReviewHandoff,
                IsolatedHandoff,
            ) => source.marker_count.is_some_and(|count| count > 0),
            (
                RecoveryState::Pending,
                RecoveryReason::ForeignFence,
                RecoveryAdvice::UseOriginalContext,
                NativeFence,
            ) => source.marker_count.is_none(),
            (
                RecoveryState::Unknown,
                RecoveryReason::Unreadable,
                RecoveryAdvice::InspectEvidence,
                _,
            )
            | (
                RecoveryState::Unknown,
                RecoveryReason::Busy,
                RecoveryAdvice::WaitAndRead,
                NativeFence,
            )
            | (
                RecoveryState::Unknown,
                RecoveryReason::ScopeMismatch,
                RecoveryAdvice::UseOriginalContext,
                NativeFence,
            )
            | (
                RecoveryState::Unknown,
                RecoveryReason::WrongPlatform,
                RecoveryAdvice::UseOriginalContext,
                TransactionJournal,
            ) => true,
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    let Some(journal) = value.sources.iter().find(|s| s.kind == TransactionJournal) else {
        return false;
    };
    let Some(fence) = value.sources.iter().find(|s| s.kind == NativeFence) else {
        return false;
    };
    // Independently valid rows cannot imply the original journal's scope
    // when there is no fence at this exact resource.
    if journal.state == RecoveryState::Pending
        && (fence.state == RecoveryState::Clear)
            != (journal.reason == RecoveryReason::LegacyUnfenced)
    {
        return false;
    }
    (value.provider != AccountProvider::Agy
        || (kinds.contains(&IsolatedRun) && kinds.contains(&IsolatedHandoff)))
        && value.review_binding.as_deref().is_none_or(|binding| {
            valid_recovery_review_binding(binding) && value.scope_reviewable()
        })
}

pub fn valid_independent_overview(status: &StatusData) -> bool {
    use crate::AccountScope;
    let Some(evidence) = &status.independent_providers else {
        return false;
    };
    let Some(accounts) = &status.accounts else {
        return false;
    };
    if evidence.version != 1 || status.cli_version.as_deref().is_none_or(str::is_empty) {
        return false;
    }
    let mut recovery_required = false;
    for provider in [AccountProvider::Codex, AccountProvider::Agy] {
        let e = evidence.provider(provider);
        if e.recovery.provider != provider
            || !valid_recovery_inspection(&e.recovery)
            || (e.roster == ReadKnowledge::Known) != e.roster_problem.is_none()
            || (e.processes == ReadKnowledge::Known) != e.process_problem.is_none()
        {
            return false;
        }
        let rows: Vec<_> = accounts
            .iter()
            .filter(|row| row.provider == provider)
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        let mut active = std::collections::BTreeSet::new();
        if !rows.iter().all(|row| {
            let scope = match (provider, row.scope) {
                (AccountProvider::Codex, Some(AccountScope::Desktop)) => 1,
                (AccountProvider::Codex, Some(AccountScope::Headless)) => 2,
                (AccountProvider::Agy, None) => 0,
                _ => return false,
            };
            !row.alias.trim().is_empty()
                && !row.alias.chars().any(char::is_control)
                && seen.insert((scope, row.alias.as_str()))
                && (!row.active || active.insert(scope))
        }) {
            return false;
        }
        let current = |scope| {
            rows.iter()
                .find(|row| row.scope == scope && row.active)
                .map(|row| row.alias.as_str())
        };
        match provider {
            AccountProvider::Codex => {
                if status.providers.codex.active.as_deref() != current(Some(AccountScope::Desktop))
                {
                    return false;
                }
                if e.roster == ReadKnowledge::Unknown
                    && (!rows.is_empty() || !status.providers.codex.headless_slots.is_empty())
                {
                    return false;
                }
            }
            AccountProvider::Agy => {
                if status.providers.agy.active.as_deref() != current(None)
                    || (e.roster == ReadKnowledge::Unknown && !rows.is_empty())
                {
                    return false;
                }
                match (e.roster_problem, &status.providers.agy.error) {
                    (None, None) => {}
                    (Some(problem), Some(error)) => {
                        let canonical = match problem {
                            ProviderReadProblem::InvalidCredential => {
                                crate::agy_status_error(codes::CREDENTIAL_INVALID)
                            }
                            ProviderReadProblem::SessionUnavailable => {
                                crate::agy_status_error(codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE)
                            }
                            ProviderReadProblem::StorageConflict => {
                                crate::agy_status_error_with_details(
                                    codes::PREFLIGHT_BLOCKED,
                                    error.details.as_ref(),
                                )
                            }
                            _ => None,
                        };
                        if canonical.as_ref() != Some(error)
                            && provider_read_problem_error(AccountProvider::Agy, problem) != *error
                        {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
        let mut process_names = status
            .processes
            .iter()
            .filter(|p| {
                if provider == AccountProvider::Codex {
                    p.name == "codex"
                } else {
                    p.name != "codex"
                }
            })
            .collect::<Vec<_>>();
        process_names.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<_> = process_names.iter().map(|p| p.name.as_str()).collect();
        if process_names.iter().any(|p| p.running == p.pids.is_empty()) {
            return false;
        }
        match e.processes {
            ReadKnowledge::Unknown if !names.is_empty() => return false,
            ReadKnowledge::Known => {
                let exact = match provider {
                    AccountProvider::Codex => names == ["codex"],
                    AccountProvider::Agy => {
                        names == ["agy", "antigravity-cli-daemon.service"]
                            || names == ["agy", "antigravity-desktop", "language_server"]
                    }
                };
                if !exact {
                    return false;
                }
            }
            _ => {}
        }
        recovery_required |= e.recovery.shared_state() != RecoveryState::Clear;
    }
    if status.recovery_required != recovery_required {
        return false;
    }
    let mut journal_providers = Vec::new();
    for provider in [AccountProvider::Codex, AccountProvider::Agy] {
        if evidence
            .provider(provider)
            .recovery
            .sources
            .iter()
            .any(|source| {
                source.kind == RecoverySourceKind::TransactionJournal
                    && source.state == RecoveryState::Pending
            })
        {
            journal_providers.push(provider);
        }
    }
    if status.pending_transactions.len() != journal_providers.len() {
        return false;
    }
    let mut seen_journals = Vec::new();
    for pending in &status.pending_transactions {
        let id = match pending.provider {
            AccountProvider::Codex => "codex-transaction-journal",
            AccountProvider::Agy => "agy-transaction.json",
        };
        if pending.id != id
            || pending.stage != "pending"
            || !journal_providers.contains(&pending.provider)
            || seen_journals.contains(&pending.provider)
        {
            return false;
        }
        seen_journals.push(pending.provider);
    }
    let magpie = &status.providers.magpie;
    match evidence.magpie {
        ReadKnowledge::Known => match magpie.configured {
            Some(true) => magpie.error.is_none() && !magpie.gateways.is_empty()
                && magpie.gateway.as_ref() == magpie.gateways.first().map(|g| &g.url),
            Some(false) => magpie.error.is_none() && magpie.gateways.is_empty() && magpie.gateway.is_none(),
            None => false,
        },
        ReadKnowledge::Unknown => magpie.configured.is_none() && magpie.gateway.is_none()
            && magpie.gateways.is_empty()
            && magpie.error.as_ref().is_some_and(|e|
                e.details.is_none()
                    && matches!(e.code.as_str(), codes::INVALID_CONFIG | codes::INVALID_ARGS | codes::IO_ERROR
                        | codes::PREFLIGHT_BLOCKED | codes::CREDENTIAL_INVALID | codes::INTERNAL_ERROR
                        | codes::RECOVERY_REQUIRED | codes::COMMAND_FAILED | codes::NOT_IMPLEMENTED)
                    && e.message == "Magpie configuration could not be read; check its configured sources and permissions"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProcessHealth, StatusProviders};

    fn clear_recovery(provider: AccountProvider) -> RecoveryInspection {
        let mut sources = vec![
            RecoverySource {
                scope: RecoveryScope::Shared,
                kind: RecoverySourceKind::TransactionJournal,
                state: RecoveryState::Clear,
                reason: RecoveryReason::Absent,
                advice: RecoveryAdvice::None,
                marker_count: Some(0),
            },
            RecoverySource {
                scope: RecoveryScope::Shared,
                kind: RecoverySourceKind::NativeFence,
                state: RecoveryState::Clear,
                reason: RecoveryReason::Absent,
                advice: RecoveryAdvice::None,
                marker_count: Some(0),
            },
        ];
        if provider == AccountProvider::Agy {
            for kind in [
                RecoverySourceKind::IsolatedRun,
                RecoverySourceKind::IsolatedHandoff,
            ] {
                sources.push(RecoverySource {
                    scope: RecoveryScope::Isolated,
                    kind,
                    state: RecoveryState::Clear,
                    reason: RecoveryReason::Absent,
                    advice: RecoveryAdvice::None,
                    marker_count: Some(0),
                });
            }
        }
        RecoveryInspection {
            provider,
            sources,
            review_binding: None,
        }
    }

    fn healthy(provider: AccountProvider) -> ProviderOverviewEvidence {
        ProviderOverviewEvidence {
            roster: ReadKnowledge::Known,
            roster_problem: None,
            processes: ReadKnowledge::Known,
            process_problem: None,
            recovery: clear_recovery(provider),
        }
    }

    fn fixture() -> StatusData {
        let mut providers = StatusProviders::default();
        providers.magpie.configured = Some(false);
        StatusData {
            accounts: Some(Vec::new()),
            cli_version: Some("0.4.0".into()),
            providers,
            independent_providers: Some(IndependentProviderEvidence {
                version: 1,
                codex: healthy(AccountProvider::Codex),
                agy: healthy(AccountProvider::Agy),
                magpie: ReadKnowledge::Known,
            }),
            processes: ["codex", "agy", "antigravity-cli-daemon.service"]
                .into_iter()
                .map(|name| ProcessHealth {
                    name: name.into(),
                    running: false,
                    pids: vec![],
                })
                .collect(),
            ..StatusData::default()
        }
    }

    #[test]
    fn old_status_payload_is_backward_compatible_but_not_independent() {
        let old = StatusData::default();
        let value = serde_json::to_value(old).unwrap();
        assert!(value.get("independent_providers").is_none());
        let old: StatusData = serde_json::from_value(value).unwrap();
        assert!(!valid_independent_overview(&old));
        assert!(valid_independent_overview(&fixture()));
    }

    #[test]
    fn known_process_evidence_cannot_be_manufactured_from_empty_process_rows() {
        let mut status = fixture();
        status.processes.retain(|p| p.name != "codex");
        assert!(!valid_independent_overview(&status));
        let codex = &mut status.independent_providers.as_mut().unwrap().codex;
        codex.processes = ReadKnowledge::Unknown;
        codex.process_problem = Some(ProviderReadProblem::ReadUnavailable);
        assert!(valid_independent_overview(&status));
    }

    #[test]
    fn recovery_reason_and_advice_cannot_misrepresent_foreign_or_wrong_platform() {
        let mut status = fixture();
        let codex = &mut status.independent_providers.as_mut().unwrap().codex;
        codex.recovery.sources[1] = RecoverySource {
            scope: RecoveryScope::Shared,
            kind: RecoverySourceKind::NativeFence,
            state: RecoveryState::Pending,
            reason: RecoveryReason::ForeignFence,
            advice: RecoveryAdvice::ReviewTransaction,
            marker_count: None,
        };
        status.recovery_required = true;
        assert!(!valid_independent_overview(&status));
        let codex = &mut status.independent_providers.as_mut().unwrap().codex;
        codex.recovery.sources[1].advice = RecoveryAdvice::UseOriginalContext;
        assert!(!codex.recovery.can_review_shared_recovery());
        assert!(valid_independent_overview(&status));
    }

    #[test]
    fn separately_valid_journal_and_clear_fence_cannot_claim_original_scope() {
        let mut status = fixture();
        let codex = &mut status.independent_providers.as_mut().unwrap().codex;
        codex.recovery.sources[0] = RecoverySource {
            scope: RecoveryScope::Shared,
            kind: RecoverySourceKind::TransactionJournal,
            state: RecoveryState::Pending,
            reason: RecoveryReason::MarkerPresent,
            advice: RecoveryAdvice::ReviewTransaction,
            marker_count: Some(1),
        };
        status.recovery_required = true;
        assert!(!codex.recovery.can_review_shared_recovery());
        assert!(!valid_independent_overview(&status));
        let codex = &mut status.independent_providers.as_mut().unwrap().codex;
        codex.recovery.sources[0].reason = RecoveryReason::LegacyUnfenced;
        codex.recovery.sources[0].advice = RecoveryAdvice::UseOriginalContext;
        assert!(!codex.recovery.can_review_shared_recovery());
        assert!(!valid_independent_overview(&status));
        status.pending_transactions.push(crate::PendingTransaction {
            provider: AccountProvider::Codex,
            id: "codex-transaction-journal".into(),
            stage: "pending".into(),
        });
        assert!(valid_independent_overview(&status));
        status.pending_transactions[0].id = "synthetic-contradicted-journal".into();
        assert!(!valid_independent_overview(&status));
    }

    #[test]
    fn canonical_errors_must_match_the_observed_problem_and_fixed_magpie_codes() {
        let mut status = fixture();
        let agy = &mut status.independent_providers.as_mut().unwrap().agy;
        agy.roster = ReadKnowledge::Unknown;
        agy.roster_problem = Some(ProviderReadProblem::Busy);
        status.providers.agy.error = crate::agy_status_error(codes::CREDENTIAL_INVALID);
        assert!(!valid_independent_overview(&status));
        status.providers.agy.error = Some(provider_read_problem_error(
            AccountProvider::Agy,
            ProviderReadProblem::Busy,
        ));
        assert!(valid_independent_overview(&status));
        status.independent_providers.as_mut().unwrap().magpie = ReadKnowledge::Unknown;
        status.providers.magpie.configured = None;
        status.providers.magpie.error = Some(ErrorInfo {
            code: "SYNTHETIC_PRIVATE_CODE".into(),
            message: "Magpie configuration could not be read; check its configured sources and permissions".into(),
            details: None,
        });
        assert!(!valid_independent_overview(&status));
        status.providers.magpie.error.as_mut().unwrap().code = codes::IO_ERROR.into();
        assert!(valid_independent_overview(&status));
    }

    #[test]
    fn exact_recovery_requires_scope_and_generation_and_echoes_the_review() {
        let mut value = clear_recovery(AccountProvider::Codex);
        value.sources[1] = RecoverySource {
            scope: RecoveryScope::Shared,
            kind: RecoverySourceKind::NativeFence,
            state: RecoveryState::Pending,
            reason: RecoveryReason::OwnedFence,
            advice: RecoveryAdvice::ReviewTransaction,
            marker_count: Some(1),
        };
        assert!(valid_recovery_inspection(&value));
        assert!(!value.can_review_shared_recovery());
        let binding = "b".repeat(64);
        value.review_binding = Some(binding.clone());
        assert!(value.can_review_shared_recovery());
        let receipt = RecoveryApplyReceipt {
            review_binding: binding.clone(),
            result: crate::RecoverData {
                provider: AccountProvider::Codex,
                recovered: false,
                status: "clear".into(),
                message: "fixture".into(),
                details: None,
            },
        };
        assert!(valid_recovery_apply_receipt(
            &receipt,
            AccountProvider::Codex,
            &binding
        ));
        assert!(!valid_recovery_apply_receipt(
            &receipt,
            AccountProvider::Agy,
            &binding
        ));
        assert!(!valid_recovery_apply_receipt(
            &receipt,
            AccountProvider::Codex,
            &"c".repeat(64)
        ));
        value.sources[1].reason = RecoveryReason::ForeignFence;
        value.sources[1].advice = RecoveryAdvice::UseOriginalContext;
        value.sources[1].marker_count = None;
        assert!(!valid_recovery_inspection(&value));
    }

    #[test]
    fn linux_recovered_interrupted_processes_are_safe_typed_details() {
        let binding = "a".repeat(64);
        let mut receipt = RecoveryApplyReceipt {
            review_binding: binding.clone(),
            result: crate::RecoverData {
                provider: AccountProvider::Agy,
                recovered: true,
                status: "recovered".into(),
                message: "fixture".into(),
                details: Some(serde_json::json!({"interrupted_pids": [7, 11]})),
            },
        };
        assert!(valid_recovery_apply_receipt(
            &receipt,
            AccountProvider::Agy,
            &binding
        ));
        for wrong in [
            serde_json::json!({"interrupted_pids": [0]}),
            serde_json::json!({"interrupted_pids": ["synthetic"]}),
            serde_json::json!({"interrupted_pids": [], "raw": "synthetic"}),
        ] {
            receipt.result.details = Some(wrong);
            assert!(!valid_recovery_apply_receipt(
                &receipt,
                AccountProvider::Agy,
                &binding
            ));
        }
    }

    #[test]
    fn unavailable_provider_is_not_logged_out_and_agy_error_must_be_fixed() {
        let mut status = fixture();
        let agy = &mut status.independent_providers.as_mut().unwrap().agy;
        agy.roster = ReadKnowledge::Unknown;
        agy.roster_problem = Some(ProviderReadProblem::SessionUnavailable);
        status.providers.agy.error = Some(provider_read_problem_error(
            AccountProvider::Agy,
            ProviderReadProblem::SessionUnavailable,
        ));
        assert!(valid_independent_overview(&status));
        status.providers.agy.active = Some("not-observed".into());
        assert!(!valid_independent_overview(&status));
        status.providers.agy.active = None;
        status.providers.agy.error.as_mut().unwrap().message = "synthetic raw canary".into();
        assert!(!valid_independent_overview(&status));
    }
}
