//! Fleet aggregation for the desktop UI: one snapshot over every enabled managed node.
//!
//! Nodes are queried concurrently with a bounded thread pool. A slow, offline or partially
//! failing node only marks its own fields as errors; the rest of the fleet still returns.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use acct_protocol::{
    error_codes, AccountEntry, AccountProvider, AccountScope, AccountsData, AccountsListData,
    DoctorData, Envelope, ErrorInfo, ExitCode, HostInfo, HostRelation, MagpieQuotaData,
    ProviderReadProblem, QuotaData, ReadKnowledge, RecoveryState, StatusData,
};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use url::{Host, Url};

use crate::{
    client::{
        valid_scoped_rows, AcctClient, AcctResponse, QuotaScope, QuotaTarget, QUOTA_TIMEOUT_SECS,
    },
    discovery::{self, DeviceConnectivity, DeviceState},
    evidence::{self, fixed_error},
    parallel_map, redact, ManagedNode, NodeTarget, Transport, TransportError,
};

pub use crate::evidence::{CallCertainty, CallEvidence, CallSource, CallStage};

/// Default number of nodes queried at the same time.
pub const DEFAULT_CONCURRENCY: usize = 4;

/// Result of one `acct` call on one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeCallOutcome<T> {
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
    pub exit_code: Option<i32>,
    pub evidence: Vec<CallEvidence>,
}

impl<T> NodeCallOutcome<T> {
    /// Failure without dispatch evidence is conservative, never proof of no side effect.
    pub fn failure(message: impl Into<String>) -> Self {
        Self::derived_failure(message, CallCertainty::Uncertain, CallStage::Aggregate)
    }

    pub fn not_requested(message: impl Into<String>) -> Self {
        Self::derived_failure(
            message,
            CallCertainty::NotRequested,
            CallStage::NotRequested,
        )
    }

    pub fn not_dispatched(message: impl Into<String>, stage: CallStage) -> Self {
        Self::derived_failure(message, CallCertainty::NotDispatched, stage)
    }

    fn derived_failure(
        message: impl Into<String>,
        certainty: CallCertainty,
        stage: CallStage,
    ) -> Self {
        let message = redact::redact_text(&message.into(), &[]);
        Self {
            ok: false,
            data: None,
            error: Some(message.clone()),
            exit_code: None,
            evidence: vec![CallEvidence::derived(
                certainty,
                stage,
                None,
                Some(fixed_error("CALL_NOT_CONFIRMED", &message)),
            )],
        }
    }

    pub fn from_transport_error(error: TransportError) -> Self {
        let message = redact::redact_text(&error.to_string(), &[]);
        let mut evidence = error.evidence().to_vec();
        if evidence.is_empty() {
            let route = matches!(
                error.root_cause(),
                TransportError::UnsupportedTarget | TransportError::InvalidTarget(_)
            );
            evidence.push(CallEvidence::failed_attempt(None, &error, route));
        }
        let exit_code = evidence.last().and_then(|proof| proof.exit_code);
        Self {
            ok: false,
            data: None,
            error: Some(message),
            exit_code,
            evidence,
        }
    }

    pub fn from_response(response: AcctResponse<T>) -> Self {
        let ok = response.ok();
        let mut error = response.error_message();
        let AcctResponse {
            envelope,
            exit_code,
            stderr,
            evidence,
        } = response;
        let data = envelope.data;
        if !ok && error.is_none() {
            error = Some(if stderr.trim().is_empty() {
                if exit_code == Some(ExitCode::PartialFailure as i32) {
                    "acct reported a partial failure".into()
                } else {
                    "acct reported a failure".into()
                }
            } else {
                redact::redact_text(&stderr, &[])
            });
        }
        Self {
            ok,
            data,
            error,
            exit_code,
            evidence,
        }
    }

    fn reject_boundary(&mut self) {
        let error = host_boundary_error();
        self.ok = false;
        self.data = None;
        self.error = Some(error.message.clone());
        // A composite boundary rejection has no single process exit status.
        self.exit_code = None;
        self.evidence.push(CallEvidence::derived(
            CallCertainty::Uncertain,
            CallStage::Boundary,
            None,
            Some(error),
        ));
    }
}

fn host_boundary_error() -> ErrorInfo {
    fixed_error("HOST_CONTEXT_CHANGED", "The responses describe different device execution contexts; refresh the device before using these results")
}

// Only validated actual responses contribute a host. Two weak legacy reports
// may remain readable, but comparing matching labels never upgrades them.
fn common_host<'a>(
    proofs: impl IntoIterator<Item = &'a CallEvidence>,
) -> Result<Option<HostInfo>, ()> {
    let actual = proofs
        .into_iter()
        .filter(|proof| proof.source == CallSource::Actual)
        .collect::<Vec<_>>();
    let common = actual.iter().find_map(|proof| {
        (proof.stage == CallStage::Response)
            .then_some(proof.host.as_ref())
            .flatten()
    });
    if let Some(common) = common {
        // A malformed payload cannot establish a new baseline, but a
        // conflicting reported context must not be silently ignored.
        if actual
            .iter()
            .filter_map(|proof| proof.host.as_ref())
            .any(|host| common.relation(host) == HostRelation::Changed)
        {
            return Err(());
        }
    }
    Ok(common.cloned())
}

fn extend_unique(into: &mut Vec<CallEvidence>, evidence: &[CallEvidence]) {
    // Derived roster projections inherit the same actual receipts. Do not
    // present those copies as additional remote calls.
    for proof in evidence {
        if !into.contains(proof) {
            into.push(proof.clone());
        }
    }
}

/// Local observation of one provider roster, not a whole-device status check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProviderReadState {
    pub checked_at: Option<String>,
    pub error: Option<ErrorInfo>,
    pub evidence: Vec<CallEvidence>,
}

#[derive(Debug, Clone)]
pub struct ProviderRoster {
    pub node: ManagedNode,
    pub provider: AccountProvider,
    pub host: Option<HostInfo>,
    pub checked_at: String,
    pub rows: Option<Vec<AccountEntry>>,
    pub error: Option<ErrorInfo>,
    pub evidence: Vec<CallEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMergeError {
    BoundaryChanged,
    MissingBaseline,
}

fn scoped_problem(error: Option<&ErrorInfo>) -> ProviderReadProblem {
    match error.map(|e| e.code.as_str()) {
        Some(error_codes::CREDENTIAL_INVALID) => ProviderReadProblem::InvalidCredential,
        Some(error_codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE) => {
            ProviderReadProblem::SessionUnavailable
        }
        Some(error_codes::INVALID_CONFIG) => ProviderReadProblem::InvalidPathOrConfig,
        Some(error_codes::RECOVERY_REQUIRED) => ProviderReadProblem::RecoveryPending,
        // A generic preflight code does not prove which store or lock failed.
        Some(error_codes::PREFLIGHT_BLOCKED)
            if error
                .and_then(|e| e.details.as_ref())
                .is_some_and(|details| details.get("agy_conflicts").is_some()) =>
        {
            ProviderReadProblem::StorageConflict
        }
        _ => ProviderReadProblem::ReadUnavailable,
    }
}

fn marker_error(
    provider: AccountProvider,
    problem: ProviderReadProblem,
    detail: Option<&ErrorInfo>,
) -> ErrorInfo {
    let fallback = acct_protocol::provider_read_problem_error(provider, problem);
    if provider == AccountProvider::Agy
        && matches!(
            problem,
            ProviderReadProblem::StorageConflict
                | ProviderReadProblem::SessionUnavailable
                | ProviderReadProblem::InvalidCredential
        )
    {
        if let Some(error) = detail
            .filter(|error| error.code == fallback.code)
            .and_then(|e| acct_protocol::agy_status_error_with_details(&e.code, e.details.as_ref()))
        {
            return error;
        }
    }
    fallback
}

fn scoped_read_error(provider: AccountProvider, error: Option<&ErrorInfo>) -> ErrorInfo {
    marker_error(provider, scoped_problem(error), error)
}

fn roster_marker_error(status: &StatusData, provider: AccountProvider) -> Option<ErrorInfo> {
    let Some(marker) = status.independent_providers.as_ref() else {
        return Some(marker_error(
            provider,
            ProviderReadProblem::ReadUnavailable,
            None,
        ));
    };
    let read = marker.provider(provider);
    if read.roster == ReadKnowledge::Known {
        return None;
    }
    Some(marker_error(
        provider,
        read.roster_problem
            .unwrap_or(ProviderReadProblem::ReadUnavailable),
        (provider == AccountProvider::Agy)
            .then_some(status.providers.agy.error.as_ref())
            .flatten(),
    ))
}

fn disk_roster_label(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Codex => "accounts list codex disk-only",
        AccountProvider::Agy => "accounts list agy disk-only",
    }
}

fn scoped_boundary_error(error: &TransportError) -> ErrorInfo {
    // The transport classifies SSH trust failures before generic string
    // redaction. Preserve only the fixed typed reason, never remote stderr.
    for proof in error.evidence() {
        match proof.error.as_ref().map(|error| error.code.as_str()) {
            Some("SSH_HOST_KEY_UNVERIFIED") => {
                return fixed_error(
                    "SSH_HOST_KEY_UNVERIFIED",
                    "SSH server host key could not be verified",
                )
            }
            Some("SSH_AUTH_UNVERIFIED") => {
                return fixed_error(
                    "SSH_AUTH_UNVERIFIED",
                    "SSH authentication could not be confirmed",
                )
            }
            _ => {}
        }
    }
    let (code, message) = match error.root_cause() {
        TransportError::Timeout(_) => (
            "DEVICE_REFRESH_TIMEOUT",
            "Device connection or response timed out",
        ),
        TransportError::CommandFailed {
            exit_code, stderr, ..
        } => evidence::ssh_boundary_error(*exit_code, stderr).unwrap_or((
            "DEVICE_REFRESH_UNCONFIRMED",
            "Device command failed before a valid host response",
        )),
        TransportError::Protocol { .. } => (
            "DEVICE_RESPONSE_UNVERIFIED",
            "The device response could not be validated",
        ),
        _ => (
            "DEVICE_REFRESH_UNCONFIRMED",
            "Device connection or response could not be confirmed",
        ),
    };
    ErrorInfo {
        code: code.into(),
        message: message.into(),
        details: None,
    }
}

/// Everything the desktop app needs to render one node.
#[derive(Debug, Clone, Serialize)]
pub struct NodeSnapshot {
    pub node: ManagedNode,
    /// True when the device answered, including devices without acct.
    pub reachable: bool,
    pub connectivity: DeviceConnectivity,
    pub host: Option<HostInfo>,
    pub status: NodeCallOutcome<StatusData>,
    pub quota: NodeCallOutcome<QuotaData>,
    pub accounts: NodeCallOutcome<AccountsData>,
    pub doctor: NodeCallOutcome<DoctorData>,
    pub codex_read: ProviderReadState,
    pub agy_read: ProviderReadState,
}

impl NodeSnapshot {
    pub fn provider_read(&self, provider: AccountProvider) -> &ProviderReadState {
        match provider {
            AccountProvider::Codex => &self.codex_read,
            AccountProvider::Agy => &self.agy_read,
        }
    }
    pub fn provider_error(&self, provider: AccountProvider) -> Option<&ErrorInfo> {
        self.provider_read(provider).error.as_ref().or_else(|| {
            let status = self.status.data.as_ref();
            if provider == AccountProvider::Agy {
                if let Some(error) = status.and_then(|s| s.providers.agy.error.as_ref()) {
                    return Some(error);
                }
            }
            let known = status
                .and_then(|s| s.independent_providers.as_ref())
                .is_some_and(|marker| marker.provider(provider).roster == ReadKnowledge::Known);
            if known {
                return None;
            }
            static CODEX_UNKNOWN: std::sync::OnceLock<ErrorInfo> = std::sync::OnceLock::new();
            static AGY_UNKNOWN: std::sync::OnceLock<ErrorInfo> = std::sync::OnceLock::new();
            let cell = match provider {
                AccountProvider::Codex => &CODEX_UNKNOWN,
                AccountProvider::Agy => &AGY_UNKNOWN,
            };
            Some(
                cell.get_or_init(|| {
                    marker_error(provider, ProviderReadProblem::ReadUnavailable, None)
                }),
            )
        })
    }
    /// Merge only the requested account roster. The previous complete node/host
    /// remains the boundary; never translate a different host into the old node.
    /// A failed provider read makes only that provider unknown. Quota/cache
    /// reconciliation is left to the desktop's identity-bound history manager.
    pub fn merge_provider_roster(
        &mut self,
        result: ProviderRoster,
    ) -> Result<(), ProviderMergeError> {
        // Without a valid envelope from this exact host, even an otherwise
        // provider-specific request cannot prove that the device is unchanged.
        let label = disk_roster_label(result.provider);
        let valid_receipt = result
            .evidence
            .iter()
            .filter(|proof| {
                proof.source == CallSource::Actual
                    && proof.stage == CallStage::Response
                    && proof.command.as_deref() == Some(label)
            })
            .collect::<Vec<_>>();
        let actual_context = common_host(&result.evidence);
        let expected = if result.rows.is_some() && result.error.is_none() {
            CallCertainty::ConfirmedSuccess
        } else {
            CallCertainty::ConfirmedFailure
        };
        if self.node != result.node
            || result
                .evidence
                .iter()
                .filter(|proof| proof.source == CallSource::Actual)
                .count()
                != 1
            || valid_receipt.len() != 1
            || valid_receipt[0].certainty != expected
            || !valid_receipt[0]
                .host
                .as_ref()
                .zip(result.host.as_ref())
                .is_some_and(|(receipt, claimed)| {
                    receipt.relation(claimed) == HostRelation::Confirmed
                })
            || !actual_context
                .ok()
                .flatten()
                .as_ref()
                .zip(result.host.as_ref())
                .is_some_and(|(receipt, claimed)| {
                    receipt.relation(claimed) == HostRelation::Confirmed
                })
            || !self
                .host
                .as_ref()
                .zip(result.host.as_ref())
                .is_some_and(|(previous, actual)| {
                    previous.relation(actual) == HostRelation::Confirmed
                })
        {
            self.retain_rejected_roster(&result, host_boundary_error());
            return Err(ProviderMergeError::BoundaryChanged);
        }
        if !self.reachable
            || self.connectivity.state != DeviceState::Ready
            || !self.status.ok
            || !self.accounts.ok
            || self.host.is_none()
            || !self
                .status
                .data
                .as_ref()
                .is_some_and(acct_protocol::valid_independent_overview)
            || !self.status.evidence.iter().any(|proof| {
                proof.source == CallSource::Actual
                    && proof.stage == CallStage::Response
                    && proof.certainty == CallCertainty::ConfirmedSuccess
                    && proof.command.as_deref() == Some("status independent overview")
                    && proof
                        .host
                        .as_ref()
                        .zip(self.host.as_ref())
                        .is_some_and(|(receipt, host)| {
                            receipt.relation(host) == HostRelation::Confirmed
                        })
            })
            || !matches!(self.accounts.data.as_ref(), Some(AccountsData::List(_)))
        {
            self.retain_rejected_roster(&result, fixed_error("PROVIDER_BASELINE_MISSING", "The previous device roster is not usable; refresh the full device before merging"));
            return Err(ProviderMergeError::MissingBaseline);
        }
        let Some(status) = self.status.data.as_mut() else {
            return Err(ProviderMergeError::MissingBaseline);
        };
        let Some(AccountsData::List(list)) = self.accounts.data.as_mut() else {
            return Err(ProviderMergeError::MissingBaseline);
        };
        let ProviderRoster {
            provider,
            host,
            checked_at,
            rows,
            error,
            mut evidence,
            ..
        } = result;
        let problem = if rows
            .as_ref()
            .zip(host.as_ref())
            .is_some_and(|(rows, host)| valid_scoped_rows(provider, host, rows))
            && error.is_none()
        {
            None
        } else {
            Some(scoped_problem(error.as_ref()))
        };
        let (rows, error) = match (rows, error) {
            (Some(rows), None)
                if host
                    .as_ref()
                    .is_some_and(|host| valid_scoped_rows(provider, host, &rows)) =>
            {
                (rows, None)
            }
            (_, error) => (
                Vec::new(),
                Some(scoped_read_error(provider, error.as_ref())),
            ),
        };
        let active = rows
            .iter()
            .find(|row| {
                row.active
                    && match provider {
                        AccountProvider::Agy => row.scope.is_none(),
                        AccountProvider::Codex => row.scope == Some(AccountScope::Desktop),
                    }
            })
            .map(|row| row.alias.clone());
        let replace = |previous: &mut Vec<AccountEntry>, replacement: &[AccountEntry]| {
            let at = previous
                .iter()
                .position(|row| row.provider == provider)
                .unwrap_or(previous.len());
            previous.retain(|row| row.provider != provider);
            let at = at.min(previous.len());
            previous.splice(at..at, replacement.iter().cloned());
        };
        replace(&mut list.accounts, &rows);
        if let Some(embedded) = status.accounts.as_mut() {
            replace(embedded, &rows);
        }
        if let Some(error) = &error {
            evidence.push(CallEvidence::derived(
                CallCertainty::Uncertain,
                CallStage::Decode,
                Some(label),
                Some(error.clone()),
            ));
        }
        let marker = status
            .independent_providers
            .as_mut()
            .expect("valid baseline marker");
        let target_marker = match provider {
            AccountProvider::Codex => &mut marker.codex,
            AccountProvider::Agy => &mut marker.agy,
        };
        target_marker.roster = if problem.is_none() {
            ReadKnowledge::Known
        } else {
            ReadKnowledge::Unknown
        };
        target_marker.roster_problem = problem;
        // The scoped read knows nothing new about processes or recovery.
        let observation = ProviderReadState {
            checked_at: problem.is_none().then_some(checked_at),
            error: error.clone(),
            evidence,
        };
        match provider {
            AccountProvider::Agy => {
                status.providers.agy.active = active;
                status.providers.agy.error = error;
                self.agy_read = observation;
            }
            AccountProvider::Codex => {
                status.providers.codex.active = active;
                status.providers.codex.headless_slots = rows
                    .iter()
                    .filter_map(|row| {
                        (row.scope == Some(AccountScope::Headless))
                            .then_some(row.codex_home.as_ref())
                            .flatten()
                            .map(|home| acct_protocol::HeadlessSlot {
                                alias: row.alias.clone(),
                                codex_home: home.clone(),
                            })
                    })
                    .collect();
                self.codex_read = observation;
            }
        }
        // Both displayed aggregates are now projections of independent calls,
        // not newly received whole-device responses. Retain the latest scoped
        // provider receipts and original status call (if any).
        let mut combined = self
            .status
            .evidence
            .iter()
            .filter(|proof| {
                proof.source == CallSource::Actual
                    && proof.command.as_deref() == Some("status independent overview")
            })
            .cloned()
            .collect::<Vec<_>>();
        extend_unique(&mut combined, &self.codex_read.evidence);
        extend_unique(&mut combined, &self.agy_read.evidence);
        combined.push(CallEvidence::derived(
            if self.codex_read.error.is_none() && self.agy_read.error.is_none() {
                CallCertainty::ConfirmedSuccess
            } else {
                CallCertainty::Partial
            },
            CallStage::Aggregate,
            Some("accounts"),
            None,
        ));
        self.status.evidence = combined.clone();
        self.accounts.evidence = combined;
        Ok(())
    }
    fn retain_rejected_roster(&mut self, result: &ProviderRoster, error: ErrorInfo) {
        let read = match result.provider {
            AccountProvider::Codex => &mut self.codex_read,
            AccountProvider::Agy => &mut self.agy_read,
        };
        // Keep the previous accepted observation and the most recent
        // rejected attempt. No unlimited accumulation or adoption as current.
        if let Some(index) = read.evidence.iter().position(|proof| {
            proof.source == CallSource::Derived && proof.stage == CallStage::Boundary
        }) {
            read.evidence.truncate(index);
        }
        read.evidence.push(CallEvidence::derived(
            CallCertainty::Uncertain,
            CallStage::Boundary,
            Some(disk_roster_label(result.provider)),
            Some(error),
        ));
        read.evidence.extend_from_slice(&result.evidence);
    }

    pub fn from_connectivity(node: &ManagedNode, connectivity: DeviceConnectivity) -> Self {
        let message = connectivity
            .summary
            .as_deref()
            .unwrap_or("Additional details were not requested");
        Self {
            node: node.clone(),
            reachable: connectivity.state != DeviceState::Unreachable,
            host: None,
            status: NodeCallOutcome::not_requested(message),
            quota: NodeCallOutcome::not_requested(message),
            accounts: NodeCallOutcome::not_requested(message),
            doctor: NodeCallOutcome::not_requested(message),
            codex_read: ProviderReadState {
                error: Some(marker_error(
                    AccountProvider::Codex,
                    ProviderReadProblem::ReadUnavailable,
                    None,
                )),
                ..Default::default()
            },
            agy_read: ProviderReadState {
                error: Some(marker_error(
                    AccountProvider::Agy,
                    ProviderReadProblem::ReadUnavailable,
                    None,
                )),
                ..Default::default()
            },
            connectivity,
        }
    }
}

/// Fleet-wide counters for the overview strip.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FleetSummary {
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub pending_recovery_nodes: usize,
    pub codex_slots_count: usize,
    pub agy_accounts_count: usize,
}

/// One pass over the fleet.
#[derive(Debug, Clone, Serialize)]
pub struct FleetSnapshot {
    pub nodes: Vec<NodeSnapshot>,
    pub summary: FleetSummary,
    pub generated_at: String,
    #[serde(default)]
    pub magpie_gateways: Vec<FleetMagpieGateway>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetMagpieGateway {
    pub key: String,
    pub gateway: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_name: Option<String>,
    pub loopback: bool,
    pub node_ids: Vec<String>,
    pub queried_node_id: Option<String>,
    pub data: MagpieQuotaData,
    pub evidence: Vec<CallEvidence>,
}

/// Query every enabled managed node.
pub struct FleetService<'a, T: Transport + ?Sized> {
    transport: &'a T,
    concurrency: usize,
    quota_timeout_secs: u64,
    local_config: Option<PathBuf>,
    local_acct_bin: Option<PathBuf>,
}

impl<'a, T: Transport + ?Sized> FleetService<'a, T> {
    pub fn new(transport: &'a T) -> Self {
        Self {
            transport,
            concurrency: DEFAULT_CONCURRENCY,
            quota_timeout_secs: QUOTA_TIMEOUT_SECS,
            local_config: None,
            local_acct_bin: None,
        }
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.clamp(1, 16);
        self
    }

    /// Budget for `acct quota` on every node, from the desktop preferences.
    pub fn with_quota_timeout(mut self, timeout_secs: u64) -> Self {
        self.quota_timeout_secs = timeout_secs.max(1);
        self
    }

    /// Magpie annotations file to pass as `--config`, only for this machine.
    ///
    /// Remote nodes cannot see a local path, so the option is dropped for them.
    pub fn with_local_config(mut self, config: Option<PathBuf>) -> Self {
        self.local_config = config.filter(|path| !path.as_os_str().is_empty());
        self
    }

    pub fn with_local_acct_bin(mut self, path: Option<PathBuf>) -> Self {
        self.local_acct_bin = path;
        self
    }

    fn client(&self, node: &ManagedNode) -> AcctClient<'_, T> {
        let config = match node.target {
            NodeTarget::Local => self.local_config.clone(),
            _ => None,
        };
        AcctClient::for_node(self.transport, node).with_config(config)
    }

    fn query_status(&self, node: &ManagedNode) -> NodeStatus {
        let client = self.client(node);
        let result = call(|| client.overview_independent());
        let (connectivity, can_query) = match &result {
            Ok(response) if response.ok() => (DeviceConnectivity::ready(), true),
            Ok(response) => (
                DeviceConnectivity::failed(DeviceState::AcctError,
                    &TransportError::protocol(response.error_message().unwrap_or_else(|| "Provider-isolated status is unavailable; update or inspect the device".into()), "")),
                false,
            ),
            Err(error) if matches!(node.target, NodeTarget::Ssh { .. }) && discovery::ssh_connection_failed(error) => (
                DeviceConnectivity::failed(DeviceState::Unreachable, error), false,
            ),
            Err(error) => {
                // Only the existing read-only device/CLI connectivity probe
                // is allowed here. Never retry legacy status or list commands.
                let probe = call(|| Ok(discovery::probe_connectivity(self.transport, node, self.local_acct_bin.as_deref())));
                let connectivity = match probe {
                    Ok(Some(connectivity)) if connectivity.state != DeviceState::Ready => connectivity,
                    Ok(Some(_)) => DeviceConnectivity::failed(DeviceState::AcctError, error),
                    _ if error.evidence().iter().any(|proof| proof.received_at.is_some()) =>
                        DeviceConnectivity::failed(DeviceState::AcctError, error),
                    _ => DeviceConnectivity::failed(DeviceState::Unreachable, error),
                };
                (connectivity, false)
            }
        };
        NodeStatus {
            result,
            connectivity,
            can_query,
        }
    }

    fn query_details<'n>(&self, node: &'n ManagedNode, status: NodeStatus) -> NodeDetails<'n> {
        let accounts = Self::query_accounts(&status);
        NodeDetails {
            node,
            status,
            accounts,
        }
    }

    fn query_accounts(status: &NodeStatus) -> CallResult<AccountsData> {
        if !status.can_query {
            return Err(status.skipped());
        }
        if let Ok(response) = &status.result {
            if response.ok() {
                if let Some(data) = response.envelope.data.as_ref() {
                    if let Some(accounts) = &data.accounts {
                        let partial = [AccountProvider::Codex, AccountProvider::Agy]
                            .into_iter()
                            .any(|provider| roster_marker_error(data, provider).is_some());
                        let mut evidence = response.evidence.clone();
                        evidence.push(CallEvidence::derived(
                            if partial {
                                CallCertainty::Partial
                            } else {
                                CallCertainty::ConfirmedSuccess
                            },
                            CallStage::Aggregate,
                            Some("accounts list"),
                            None,
                        ));
                        return Ok(AcctResponse {
                            envelope: Envelope::success(
                                "accounts",
                                response.envelope.host.clone(),
                                response.envelope.generated_at.clone(),
                                AccountsData::List(AccountsListData {
                                    accounts: accounts.clone(),
                                }),
                            ),
                            exit_code: response.exit_code,
                            stderr: String::new(),
                            evidence,
                        });
                    }
                }
            }
        }
        Err(status.skipped())
    }

    /// Exactly one scoped account-list RPC. No status/overview, other provider,
    /// quota, doctor, connectivity probe or fallback is executed.
    pub fn query_provider_roster(
        &self,
        node: &ManagedNode,
        provider: AccountProvider,
    ) -> ProviderRoster {
        let response = call(|| self.client(node).accounts_list_disk(provider));
        let checked_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut evidence = match &response {
            Ok(response) => response.evidence.clone(),
            Err(error) if error.evidence().is_empty() => vec![CallEvidence::failed_attempt(
                Some(disk_roster_label(provider).into()),
                error,
                false,
            )],
            Err(error) => error.evidence().to_vec(),
        };
        let (host, rows, error) = match response {
            Ok(response) => {
                let host = Some(response.envelope.host.clone());
                if response.ok() {
                    match response.envelope.data {
                        Some(AccountsData::List(list))
                            if valid_scoped_rows(
                                provider,
                                &response.envelope.host,
                                &list.accounts,
                            ) =>
                        {
                            (host, Some(list.accounts), None)
                        }
                        _ => (host, None, Some(scoped_read_error(provider, None))),
                    }
                } else {
                    (
                        host,
                        None,
                        Some(scoped_read_error(
                            provider,
                            response.envelope.error.as_ref(),
                        )),
                    )
                }
            }
            Err(error) => (None, None, Some(scoped_boundary_error(&error))),
        };
        if let Some(error) = &error {
            if host.is_some() && rows.is_none() {
                evidence.push(CallEvidence::derived(
                    CallCertainty::Uncertain,
                    CallStage::Decode,
                    Some(disk_roster_label(provider)),
                    Some(error.clone()),
                ));
            }
        }
        ProviderRoster {
            node: node.clone(),
            provider,
            host,
            checked_at,
            rows,
            error,
            evidence,
        }
    }

    /// A roster edit needs the device state immediately. Leave quota and secondary details for refresh.
    pub fn inspect_node(&self, node: &ManagedNode) -> NodeSnapshot {
        self.query_node_state(node)
    }

    fn quota(&self, node: &ManagedNode, target: QuotaTarget) -> CallResult<QuotaData> {
        call(|| {
            self.client(node)
                .with_timeout(self.quota_timeout_secs)
                .desktop_quota(target, &[], QuotaScope::All, false)
        })
    }

    /// One explicit quota request. Do not refresh the roster, status or diagnostics.
    pub fn query_quota(
        &self,
        node: &ManagedNode,
        target: QuotaTarget,
        aliases: &[String],
        scope: QuotaScope,
        offline: bool,
    ) -> NodeCallOutcome<QuotaData> {
        outcome(call(|| {
            self.client(node)
                .with_timeout(self.quota_timeout_secs)
                .desktop_quota(target, aliases, scope, offline)
        }))
    }

    /// Query only the selected configured Magpie gateways, without widening to all
    /// gateways when an older CLI does not understand the filter.
    pub fn query_magpie_gateways(
        &self,
        node: &ManagedNode,
        gateways: &[String],
    ) -> NodeCallOutcome<QuotaData> {
        if gateways.is_empty() || gateways.iter().any(|url| url.trim().is_empty()) {
            return NodeCallOutcome::not_dispatched(
                "至少选择一个已配置的 Magpie 网关",
                CallStage::Route,
            );
        }
        outcome(self.quota_gateways(node, gateways))
    }

    /// Version checks can start provider binaries. Only run them on request.
    pub fn query_doctor(&self, node: &ManagedNode) -> NodeCallOutcome<DoctorData> {
        outcome(call(|| self.client(node).doctor()))
    }

    fn quota_gateways(&self, node: &ManagedNode, gateways: &[String]) -> CallResult<QuotaData> {
        call(|| {
            self.client(node)
                .with_timeout(self.quota_timeout_secs)
                .quota_gateways(gateways)
        })
    }

    fn quota_all(&self, node: &ManagedNode) -> (NodeCallOutcome<QuotaData>, Option<HostInfo>) {
        let quota = self.quota(node, QuotaTarget::All);
        let host = response_host(&quota).cloned();
        (outcome(quota), host)
    }

    fn quota_for_node(
        &self,
        detail: &NodeDetails<'_>,
        gateway_count: usize,
        primary_gateways: &[String],
    ) -> (NodeCallOutcome<QuotaData>, Option<HostInfo>) {
        if !detail.status.can_query {
            return (outcome(Err(detail.status.skipped())), None);
        }
        if gateway_count == primary_gateways.len() {
            return self.quota_all_for_detail(detail);
        }
        let magpie = match detail.magpie_eligibility() {
            Ok(true) if !primary_gateways.is_empty() => {
                Some(self.quota_gateways(detail.node, primary_gateways))
            }
            Ok(_) => None,
            Err(error) => Some(Err(quota_not_dispatched(
                "quota magpie",
                error,
                detail.status.evidence(),
            ))),
        };
        self.provider_quotas(detail, magpie)
    }

    fn quota_all_for_detail(
        &self,
        detail: &NodeDetails<'_>,
    ) -> (NodeCallOutcome<QuotaData>, Option<HostInfo>) {
        if !detail.status.can_query {
            return (outcome(Err(detail.status.skipped())), None);
        }
        // Only the exact independently known roster and clear shared recovery
        // for BOTH providers plus known Magpie may authorize an all read.
        if matches!(
            detail.provider_eligibility(AccountProvider::Codex),
            Ok(true)
        ) && matches!(detail.provider_eligibility(AccountProvider::Agy), Ok(true))
            && detail.magpie_eligibility().is_ok()
        {
            return self.quota_all(detail.node);
        }
        let magpie = match detail.magpie_eligibility() {
            Ok(true) => Some(self.quota(detail.node, QuotaTarget::Magpie)),
            Ok(false) => None,
            Err(error) => Some(Err(quota_not_dispatched(
                "quota magpie",
                error,
                detail.status.evidence(),
            ))),
        };
        self.provider_quotas(detail, magpie)
    }

    fn provider_quotas(
        &self,
        detail: &NodeDetails<'_>,
        magpie: Option<CallResult<QuotaData>>,
    ) -> (NodeCallOutcome<QuotaData>, Option<HostInfo>) {
        let select = |provider, target, label| match detail.provider_eligibility(provider) {
            Ok(true) => Some(self.quota(detail.node, target)),
            Ok(false) => None,
            Err(error) => Some(Err(quota_not_dispatched(
                label,
                error,
                detail.status.evidence(),
            ))),
        };
        let (codex, agy) = std::thread::scope(|scope| {
            let agy = scope.spawn(|| select(AccountProvider::Agy, QuotaTarget::Agy, "quota agy"));
            let codex = select(AccountProvider::Codex, QuotaTarget::Codex, "quota codex");
            (codex, agy.join().expect("AGY quota worker"))
        });
        let quota = merge_provider_quotas(codex, agy, magpie);
        let host = common_host(&quota.evidence).ok().flatten();
        (quota, host)
    }

    /// Refresh connectivity and accounts without running diagnostics or quota RPCs.
    pub fn query_node_state(&self, node: &ManagedNode) -> NodeSnapshot {
        self.query_details(node, self.query_status(node)).finish(
            NodeCallOutcome::not_requested("Quota was not requested"),
            None,
        )
    }

    /// Query one node, whatever its persisted enabled flag.
    pub fn query_node(&self, node: &ManagedNode) -> NodeSnapshot {
        let detail = self.query_details(node, self.query_status(node));
        let (quota, host) = self.quota_all_for_detail(&detail);
        detail.finish(quota, host)
    }

    pub fn query(&self, nodes: &[ManagedNode]) -> FleetSnapshot {
        let enabled = nodes.iter().filter(|node| node.enabled).collect::<Vec<_>>();
        let details = parallel_map(&enabled, self.concurrency, |node| {
            self.query_details(node, self.query_status(node))
        });
        let mut gateways = Vec::new();
        for (index, detail) in details.iter().enumerate() {
            let Some(status) = detail.status() else {
                continue;
            };
            let magpie = &status.providers.magpie;
            if magpie.gateways.is_empty() {
                if let Some(url) = &magpie.gateway {
                    register_gateway(&mut gateways, index, &detail.node.id, url, None);
                }
            } else {
                for gateway in &magpie.gateways {
                    register_gateway(
                        &mut gateways,
                        index,
                        &detail.node.id,
                        &gateway.url,
                        gateway.name.as_deref(),
                    );
                }
            }
        }
        let status_counts = gateway_counts(&gateways, enabled.len());
        let mut primary_gateways = vec![Vec::new(); enabled.len()];
        for gateway in &mut gateways {
            if let Some(&local) = gateway
                .members
                .iter()
                .find(|&&index| enabled[index].target == NodeTarget::Local)
            {
                gateway.primary = local;
            }
            primary_gateways[gateway.primary].push(gateway.url.clone());
        }
        let jobs: Vec<_> = details.into_iter().enumerate().collect();
        let quotas = parallel_map(&jobs, self.concurrency, |(index, detail)| {
            self.quota_for_node(detail, status_counts[*index], &primary_gateways[*index])
        });
        let nodes: Vec<_> = jobs
            .into_iter()
            .zip(quotas)
            .map(|((_, detail), (quota, host))| detail.finish(quota, host))
            .collect();

        // Older or failing status calls can leave the gateway visible only in quota.
        for (index, node) in nodes.iter().enumerate() {
            if let Some(quota) = &node.quota.data {
                for data in magpie_results(quota) {
                    register_gateway(
                        &mut gateways,
                        index,
                        &node.node.id,
                        &data.gateway,
                        data.gateway_name.as_deref(),
                    );
                }
            }
        }
        let uncertain = |evidence: &[CallEvidence]| {
            evidence.iter().any(|proof| {
                proof.certainty == CallCertainty::Uncertain
                    && (proof.source == CallSource::Actual
                        || (proof.source == CallSource::Derived
                            && proof.stage == CallStage::Boundary))
            })
        };
        let magpie_gateways = gateways
            .into_iter()
            .map(|mut gateway| {
                gateway.members.sort_unstable();
                let mut source = gateway.primary;
                let mut data = gateway.result(&nodes[source].quota);
                let mut evidence = nodes[source].quota.evidence.clone();
                if data.error.is_some() {
                    for &index in &gateway.members {
                        if index == gateway.primary || nodes[index].host.is_none() {
                            continue;
                        }
                        let node = &nodes[index];
                        // A discovered gateway never grants permission to
                        // query a node whose Magpie configuration is unknown.
                        if !node.status.data.as_ref().is_some_and(|status|
                            status.providers.magpie.configured == Some(true)
                                && status.independent_providers.as_ref().is_some_and(|marker| marker.magpie == ReadKnowledge::Known))
                        {
                            continue;
                        }
                        if let Some(existing) = gateway
                            .data(&node.quota)
                            .filter(|data| data.error.is_none())
                        {
                            source = index;
                            evidence.extend_from_slice(&node.quota.evidence);
                            data = existing.clone();
                        } else {
                            // The only fallback is a separately selected,
                            // GET-only exact gateway on a known member. No
                            // unfiltered query or all-provider fallback.
                            let result = self.quota_gateways(&node.node, std::slice::from_ref(&gateway.url));
                            if let Err(error) = &result {
                                if gateway_filter_rejected(error) {
                                    evidence.extend_from_slice(error.evidence());
                                    let issue = if uncertain(&evidence) {
                                        fixed_error("UNCERTAIN_GATEWAY_REQUEST", "An unfiltered retry would repeat an unresolved gateway request")
                                    } else {
                                        fixed_error("GATEWAY_FILTER_UNAVAILABLE", "This member rejected the gateway filter; no broader request was sent")
                                    };
                                    evidence.push(CallEvidence::derived(CallCertainty::NotDispatched, CallStage::Aggregate, Some("quota magpie"), Some(issue)));
                                    continue;
                                }
                            }
                            let quota = checked_gateway_quota(node, outcome(result));
                            source = index;
                            evidence.extend_from_slice(&quota.evidence);
                            data = gateway.result(&quota);
                        }
                        if data.error.is_none() {
                            break;
                        }
                    }
                }
                FleetMagpieGateway {
                    key: gateway.key,
                    gateway: gateway.url,
                    gateway_name: gateway.name.or_else(|| data.gateway_name.clone()),
                    loopback: gateway.loopback,
                    node_ids: gateway
                        .members
                        .into_iter()
                        .map(|index| enabled[index].id.clone())
                        .collect(),
                    queried_node_id: Some(enabled[source].id.clone()),
                    data,
                    evidence,
                }
            })
            .collect();
        let summary = summarize(&nodes);
        FleetSnapshot {
            nodes,
            summary,
            generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            magpie_gateways,
        }
    }
}

type CallResult<T> = Result<AcctResponse<T>, TransportError>;

struct NodeStatus {
    result: CallResult<StatusData>,
    connectivity: DeviceConnectivity,
    can_query: bool,
}

impl NodeStatus {
    fn evidence(&self) -> Vec<CallEvidence> {
        match &self.result {
            Ok(response) => response.evidence.clone(),
            Err(error) => error.evidence().to_vec(),
        }
    }

    fn skipped(&self) -> TransportError {
        let message = self
            .connectivity
            .summary
            .as_deref()
            .unwrap_or("Additional details were not dispatched");
        let mut evidence = self.evidence();
        evidence.push(CallEvidence::derived(
            CallCertainty::NotDispatched,
            CallStage::Route,
            None,
            Some(fixed_error("DEPENDENCY_UNAVAILABLE", message)),
        ));
        TransportError::protocol(message, "").with_evidence(evidence)
    }
}

fn quota_not_dispatched(
    label: &str,
    error: ErrorInfo,
    mut evidence: Vec<CallEvidence>,
) -> TransportError {
    let transport_error = TransportError::protocol(&error.message, "");
    evidence.push(CallEvidence::derived(
        CallCertainty::NotDispatched,
        CallStage::Route,
        Some(label),
        Some(error),
    ));
    transport_error.with_evidence(evidence)
}

fn gateway_filter_rejected(error: &TransportError) -> bool {
    error.evidence().last().is_some_and(|proof| {
        proof.certainty == CallCertainty::NotDispatched
            && proof.stage == CallStage::Response
            && proof.command.as_deref() == Some("quota magpie")
    })
}

struct NodeDetails<'a> {
    node: &'a ManagedNode,
    status: NodeStatus,
    accounts: CallResult<AccountsData>,
}

impl NodeDetails<'_> {
    fn status(&self) -> Option<&StatusData> {
        self.status
            .result
            .as_ref()
            .ok()
            .filter(|response| response.ok())?
            .envelope
            .data
            .as_ref()
    }

    fn provider_eligibility(&self, provider: AccountProvider) -> Result<bool, ErrorInfo> {
        let status = self
            .status()
            .ok_or_else(|| marker_error(provider, ProviderReadProblem::ReadUnavailable, None))?;
        if let Some(error) = roster_marker_error(status, provider) {
            return Err(error);
        }
        let marker = status
            .independent_providers
            .as_ref()
            .expect("known roster marker")
            .provider(provider);
        match marker.recovery.shared_state() {
            RecoveryState::Clear => {}
            RecoveryState::Pending => {
                return Err(marker_error(
                    provider,
                    ProviderReadProblem::RecoveryPending,
                    None,
                ))
            }
            RecoveryState::Unknown => {
                return Err(fixed_error(
                    "RECOVERY_STATE_UNKNOWN",
                    "Shared recovery state is unconfirmed; inspect recovery before automatic quota",
                ))
            }
        }
        let registered = status
            .accounts
            .as_ref()
            .is_some_and(|rows| rows.iter().any(|row| row.provider == provider));
        Ok(registered
            || match provider {
                AccountProvider::Codex => {
                    status.providers.codex.active.is_some()
                        || !status.providers.codex.headless_slots.is_empty()
                }
                AccountProvider::Agy => status.providers.agy.active.is_some(),
            })
    }

    fn magpie_eligibility(&self) -> Result<bool, ErrorInfo> {
        let status = self.status().ok_or_else(|| {
            fixed_error(
                "MAGPIE_STATUS_UNKNOWN",
                "Magpie configuration could not be confirmed",
            )
        })?;
        if status
            .independent_providers
            .as_ref()
            .is_none_or(|marker| marker.magpie != ReadKnowledge::Known)
        {
            return Err(fixed_error(
                "MAGPIE_STATUS_UNKNOWN",
                "Magpie configuration could not be confirmed",
            ));
        }
        status.providers.magpie.configured.ok_or_else(|| {
            fixed_error(
                "MAGPIE_STATUS_UNKNOWN",
                "Magpie configuration could not be confirmed",
            )
        })
    }

    fn finish(
        self,
        mut quota: NodeCallOutcome<QuotaData>,
        _quota_host: Option<HostInfo>,
    ) -> NodeSnapshot {
        let mut connectivity = self.status.connectivity;
        let mut status = outcome(self.status.result);
        let mut accounts = outcome(self.accounts);
        let relation = common_host(
            status
                .evidence
                .iter()
                .chain(&accounts.evidence)
                .chain(&quota.evidence),
        );
        let host = match relation {
            Ok(host) => host,
            Err(()) => {
                // The gateway projection must carry the conflicting actual
                // contexts too, not just the derived boundary rejection.
                let mut context = status.evidence.clone();
                extend_unique(&mut context, &accounts.evidence);
                extend_unique(&mut context, &quota.evidence);
                quota.evidence = context;
                status.reject_boundary();
                accounts.reject_boundary();
                quota.reject_boundary();
                connectivity = DeviceConnectivity::failed(
                    DeviceState::AcctError,
                    &TransportError::protocol(host_boundary_error().message, ""),
                );
                None
            }
        };
        if host.is_some() && connectivity.state == DeviceState::Unreachable {
            connectivity.state = DeviceState::AcctError;
        }
        let ready =
            status.ok && accounts.ok && host.is_some() && connectivity.state == DeviceState::Ready;
        let mut roster_evidence = status.evidence.clone();
        extend_unique(&mut roster_evidence, &accounts.evidence);
        let read = |provider| {
            let error = if ready {
                status
                    .data
                    .as_ref()
                    .and_then(|status| roster_marker_error(status, provider))
            } else {
                Some(marker_error(
                    provider,
                    ProviderReadProblem::ReadUnavailable,
                    None,
                ))
            };
            let mut evidence = roster_evidence.clone();
            if let Some(error) = &error {
                evidence.push(CallEvidence::derived(
                    CallCertainty::Uncertain,
                    CallStage::Aggregate,
                    Some(disk_roster_label(provider)),
                    Some(error.clone()),
                ));
            }
            ProviderReadState {
                checked_at: (ready && error.is_none()).then(evidence::now),
                error,
                evidence,
            }
        };
        let agy_read = read(AccountProvider::Agy);
        let codex_read = read(AccountProvider::Codex);
        NodeSnapshot {
            node: self.node.clone(),
            reachable: connectivity.state != DeviceState::Unreachable,
            connectivity,
            host,
            status,
            quota,
            accounts,
            codex_read,
            agy_read,
            doctor: NodeCallOutcome {
                ok: true,
                data: None,
                error: None,
                exit_code: None,
                evidence: vec![CallEvidence::derived(
                    CallCertainty::NotRequested,
                    CallStage::NotRequested,
                    Some("doctor"),
                    None,
                )],
            },
        }
    }
}

fn checked_gateway_quota(
    node: &NodeSnapshot,
    mut quota: NodeCallOutcome<QuotaData>,
) -> NodeCallOutcome<QuotaData> {
    match common_host(&quota.evidence) {
        Ok(Some(host))
            if node
                .host
                .as_ref()
                .is_some_and(|expected| expected.relation(&host) != HostRelation::Changed) => {}
        Ok(None) if quota.data.is_none() => {}
        _ => {
            // Retain the accepted device baseline as well as the new,
            // conflicting receipt, since the failed query may be projected
            // into a separate gateway row.
            if let Some(expected) = &node.host {
                for proof in node
                    .status
                    .evidence
                    .iter()
                    .chain(&node.accounts.evidence)
                    .chain(&node.quota.evidence)
                {
                    if proof.source == CallSource::Actual
                        && proof.stage == CallStage::Response
                        && proof
                            .host
                            .as_ref()
                            .is_some_and(|host| expected.relation(host) != HostRelation::Changed)
                    {
                        extend_unique(&mut quota.evidence, std::slice::from_ref(proof));
                    }
                }
            }
            quota.reject_boundary();
        }
    }
    quota
}

fn no_matching_codex_accounts(result: &CallResult<QuotaData>) -> bool {
    result.as_ref().is_ok_and(|response| {
        response.exit_code == Some(ExitCode::ConfigOrArgError as i32)
            && response.envelope.error.as_ref().is_some_and(|error| {
                error.code == error_codes::INVALID_ARGS
                    && error.message == "No Codex accounts matched the requested scope"
            })
    })
}

fn merge_provider_quotas(
    codex: Option<CallResult<QuotaData>>,
    agy: Option<CallResult<QuotaData>>,
    magpie: Option<CallResult<QuotaData>>,
) -> NodeCallOutcome<QuotaData> {
    // Keep the structured error before converting the envelope to a display string.
    let failure = |call: &CallResult<QuotaData>| match call {
        Ok(response) if response.envelope.data.is_none() => response.envelope.error.clone(),
        Err(error) => error
            .evidence()
            .last()
            .and_then(|proof| proof.error.clone())
            .or_else(|| {
                Some(ErrorInfo {
                    code: error_codes::COMMAND_FAILED.into(),
                    message: redact::redact_text(&error.to_string(), &[]),
                    details: None,
                })
            }),
        _ => None,
    };
    let no_matching = codex.as_ref().is_some_and(no_matching_codex_accounts);
    let codex_error = if no_matching {
        None
    } else {
        codex.as_ref().and_then(failure)
    };
    let agy_error = agy.as_ref().and_then(failure);
    let magpie_error = magpie.as_ref().and_then(failure);
    let mut codex = codex.map(outcome);
    if no_matching {
        if let Some(call) = &mut codex {
            // The provider reported an empty selection, not a missing response.
            // Retain its actual failure and record the aggregate interpretation.
            call.ok = true;
            call.error = None;
            call.exit_code = None;
            call.evidence.push(CallEvidence::derived(
                CallCertainty::NotDispatched,
                CallStage::Aggregate,
                Some("quota codex"),
                None,
            ));
        }
    }
    let agy = agy.map(outcome);
    let magpie = magpie.map(outcome);
    let calls = || {
        [
            codex.as_ref().filter(|_| !no_matching),
            agy.as_ref(),
            magpie.as_ref(),
        ]
        .into_iter()
        .flatten()
    };
    let ok = calls().all(|call| call.ok);
    let partial = ExitCode::PartialFailure as i32;
    let exit_code = if ok {
        Some(ExitCode::Success as i32)
    } else if calls().any(|call| call.ok || call.exit_code == Some(partial)) {
        Some(partial)
    } else {
        calls().filter_map(|call| call.exit_code).max()
    };
    let errors: Vec<_> = calls().filter_map(|call| call.error.as_deref()).collect();
    let has_data = calls().any(|call| call.data.is_some());
    let error = (!errors.is_empty()).then(|| errors.join("\n"));
    let mut evidence = Vec::new();
    for call in [codex.as_ref(), agy.as_ref(), magpie.as_ref()]
        .into_iter()
        .flatten()
    {
        for proof in &call.evidence {
            if proof.source == CallSource::Actual
                && proof.command.as_deref() == Some("status independent overview")
            {
                extend_unique(&mut evidence, std::slice::from_ref(proof));
            } else {
                evidence.push(proof.clone());
            }
        }
    }
    if codex.is_none() {
        evidence.push(CallEvidence::derived(
            CallCertainty::NotRequested,
            CallStage::NotRequested,
            Some("quota codex"),
            None,
        ));
    }
    if agy.is_none() {
        evidence.push(CallEvidence::derived(
            CallCertainty::NotRequested,
            CallStage::NotRequested,
            Some("quota agy"),
            None,
        ));
    }
    if magpie.is_none() {
        evidence.push(CallEvidence::derived(
            CallCertainty::NotRequested,
            CallStage::NotRequested,
            Some("quota magpie"),
            None,
        ));
    }
    if common_host(&evidence).is_err() {
        let mut rejected = NodeCallOutcome {
            ok: false,
            data: None,
            error: None,
            exit_code: None,
            evidence,
        };
        rejected.reject_boundary();
        return rejected;
    }
    let dispatched = evidence.iter().any(|proof| {
        proof.source == CallSource::Actual
            && proof
                .command
                .as_deref()
                .is_some_and(|command| command == "quota" || command.starts_with("quota "))
    });
    let exit_code = dispatched.then_some(exit_code).flatten();
    let certainty = if !dispatched {
        if ok {
            CallCertainty::NotRequested
        } else {
            CallCertainty::NotDispatched
        }
    } else if ok {
        CallCertainty::ConfirmedSuccess
    } else if has_data || exit_code == Some(partial) {
        CallCertainty::Partial
    } else if evidence
        .iter()
        .any(|proof| proof.certainty == CallCertainty::Uncertain)
    {
        CallCertainty::Uncertain
    } else {
        CallCertainty::ConfirmedFailure
    };
    evidence.push(CallEvidence::derived(
        certainty,
        CallStage::Aggregate,
        Some("quota"),
        None,
    ));
    NodeCallOutcome {
        ok,
        error,
        exit_code,
        evidence,
        data: has_data.then(|| {
            let mut data = magpie.and_then(|call| call.data).unwrap_or_default();
            if let Some(error) = magpie_error {
                data.magpie = Some(MagpieQuotaData {
                    error: Some(error),
                    ..Default::default()
                });
            }
            let codex = codex.and_then(|call| call.data).unwrap_or_default();
            let agy = agy.and_then(|call| call.data).unwrap_or_default();
            data.codex = codex.codex;
            data.codex_error = codex.codex_error.or(codex_error);
            data.agy = agy.agy;
            data.agy_error = agy.agy_error.or(agy_error);
            data
        }),
    }
}

/// Canonical identity for a parsed HTTP(S) gateway URL.
pub fn normalize_gateway_url(mut url: Url) -> String {
    url.set_query(None);
    url.set_fragment(None);
    url.as_str().trim_end_matches('/').into()
}

pub fn is_loopback_gateway(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

struct GatewayQuery {
    key: String,
    url: String,
    name: Option<String>,
    loopback: bool,
    members: Vec<usize>,
    primary: usize,
}

fn gateway_counts(gateways: &[GatewayQuery], node_count: usize) -> Vec<usize> {
    let mut counts = vec![0; node_count];
    for gateway in gateways {
        for &index in &gateway.members {
            counts[index] += 1;
        }
    }
    counts
}

fn register_gateway(
    gateways: &mut Vec<GatewayQuery>,
    index: usize,
    node_id: &str,
    url: &str,
    name: Option<&str>,
) {
    let Ok(url) = Url::parse(url) else {
        return;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return;
    }
    let loopback = is_loopback_gateway(&url);
    let url = normalize_gateway_url(url);
    let key = if loopback {
        format!("{node_id}::{url}")
    } else {
        url.clone()
    };
    if let Some(gateway) = gateways.iter_mut().find(|gateway| gateway.key == key) {
        if !gateway.members.contains(&index) {
            gateway.members.push(index);
        }
        if gateway.name.is_none() {
            gateway.name = name.map(str::to_owned);
        }
    } else {
        gateways.push(GatewayQuery {
            key,
            url,
            name: name.map(str::to_owned),
            loopback,
            members: vec![index],
            primary: index,
        });
    }
}

fn magpie_results(quota: &QuotaData) -> &[MagpieQuotaData] {
    if quota.magpie_gateways.is_empty() {
        quota.magpie.as_slice()
    } else {
        &quota.magpie_gateways
    }
}

impl GatewayQuery {
    fn data<'a>(&self, quota: &'a NodeCallOutcome<QuotaData>) -> Option<&'a MagpieQuotaData> {
        magpie_results(quota.data.as_ref()?).iter().find(|data| {
            Url::parse(&data.gateway).is_ok_and(|url| normalize_gateway_url(url) == self.url)
        })
    }

    fn result(&self, quota: &NodeCallOutcome<QuotaData>) -> MagpieQuotaData {
        self.data(quota).cloned().unwrap_or_else(|| {
            let error = quota
                .data
                .as_ref()
                .and_then(|data| data.magpie.as_ref())
                .filter(|data| data.gateway.is_empty())
                .and_then(|data| data.error.clone())
                .unwrap_or_else(|| ErrorInfo {
                    code: error_codes::COMMAND_FAILED.into(),
                    message: quota
                        .error
                        .clone()
                        .unwrap_or_else(|| "Magpie gateway quota was not returned".into()),
                    details: None,
                });
            MagpieQuotaData {
                gateway: self.url.clone(),
                gateway_name: self.name.clone(),
                error: Some(error),
                ..MagpieQuotaData::default()
            }
        })
    }
}

fn call<T>(operation: impl FnOnce() -> Result<T, TransportError>) -> Result<T, TransportError> {
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        Err(TransportError::protocol(
            "node call stopped unexpectedly",
            "",
        ))
    })
}

fn response_host<T>(result: &Result<AcctResponse<T>, TransportError>) -> Option<&HostInfo> {
    result.as_ref().ok().map(|response| &response.envelope.host)
}

fn outcome<T>(result: Result<AcctResponse<T>, TransportError>) -> NodeCallOutcome<T> {
    match result {
        Ok(response) => NodeCallOutcome::from_response(response),
        Err(error) => NodeCallOutcome::from_transport_error(error),
    }
}

fn summarize(nodes: &[NodeSnapshot]) -> FleetSummary {
    let mut summary = FleetSummary {
        total_nodes: nodes.len(),
        ..FleetSummary::default()
    };
    for node in nodes {
        if node.reachable {
            summary.online_nodes += 1;
        }
        if let Some(status) = &node.status.data {
            if status.recovery_required || !status.pending_transactions.is_empty() {
                summary.pending_recovery_nodes += 1;
            }
            summary.codex_slots_count += status.providers.codex.headless_slots.len();
        }
        if let Some(AccountsData::List(list)) = &node.accounts.data {
            summary.agy_accounts_count += list
                .accounts
                .iter()
                .filter(|account| account.provider == AccountProvider::Agy)
                .count();
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::test_support::{output, request_args, MockTransport};
    use crate::{process, NodeTarget};

    fn envelope(command: &str, ok: bool, data: Value, error: Option<Value>) -> String {
        json!({
            "schema_version": 1,
            "ok": ok,
            "command": command,
            "host": { "hostname": "fixture", "os": "linux", "arch": "x86_64",
                "evidence": {"acct_version":"0.4.0", "instance_context":"a".repeat(64), "principal_context":"b".repeat(64)} },
            "generated_at": "2026-12-10T06:00:00Z",
            "data": data,
            "warnings": [],
            "error": error,
        }).to_string()
    }

    fn node(id: &str, target: NodeTarget) -> ManagedNode {
        ManagedNode::new(id, id, target)
    }

    fn wsl_ubuntu() -> NodeTarget {
        NodeTarget::Wsl {
            distribution: "Ubuntu".into(),
            user: None,
        }
    }

    #[test]
    fn missing_acct_on_wsl_keeps_the_device_online_and_skips_secondary_calls() {
        let transport = MockTransport::static_output(127, "", "acct: not found")
            .with_script_handler(|_, script| {
                assert!(script.starts_with("acct_bin='acct'\n"));
                Ok(output(0, "ACCT_PROBE os=wsl\nACCT_PROBE acctPath=\n"))
            });
        let service = FleetService::new(&transport)
            .with_local_acct_bin(Some(PathBuf::from("local-only-acct.exe")));
        let node = node("wsl", wsl_ubuntu());
        let snapshot = service.query_node(&node);
        assert!(snapshot.reachable);
        assert!(snapshot.host.is_none());
        assert_eq!(snapshot.connectivity.state, DeviceState::MissingAcct);
        assert_eq!(transport.calls().len(), 1);
        assert_eq!(transport.scripts().len(), 1);
        let inspected = service.inspect_node(&node);
        assert_eq!(inspected.connectivity, snapshot.connectivity);
    }

    #[test]
    fn configured_remote_acct_errors_skip_every_provider_query() {
        const ACCT_PATH: &str = "/opt/fixture's directory/acct";
        for (target, os) in [(wsl_ubuntu(), "wsl"), (ssh_office(), "linux")] {
            let assignment = format!("acct_bin={}\n", process::shell_quote(ACCT_PATH));
            let prefix = if target == wsl_ubuntu() {
                assignment
            } else {
                process::posix_remote_script(&assignment)
                    .strip_suffix("')\"")
                    .unwrap()
                    .to_owned()
            };
            let transport = MockTransport::new(move |target, request| {
                assert_eq!(
                    request.acct_bin.as_deref(),
                    Some(std::path::Path::new(ACCT_PATH))
                );
                let command = request.args[1].to_str().unwrap();
                let data = match command {
                    "status" if target == &wsl_ubuntu() => return Err(TransportError::Timeout(30)),
                    "status" => return Ok(output(0, "invalid status protocol")),
                    "accounts" => json!({"accounts": []}),
                    "doctor" => json!({"checks": []}),
                    "quota" => json!({"codex": [], "agy": []}),
                    _ => unreachable!(),
                };
                Ok(output(0, &envelope(command, true, data, None)))
            })
            .with_script_handler(move |_, script| {
                let path = if script.starts_with(&prefix) {
                    ACCT_PATH
                } else {
                    ""
                };
                Ok(output(
                    0,
                    &format!("ACCT_PROBE os={os}\nACCT_PROBE acctPath={path}\n"),
                ))
            });
            let mut node = node(os, target);
            node.acct_bin = Some(ACCT_PATH.into());
            let snapshot = FleetService::new(&transport).query_node(&node);
            assert_eq!(snapshot.connectivity.state, DeviceState::AcctError);
            assert!(snapshot.reachable && !snapshot.status.ok);
            assert!(!snapshot.quota.ok && !snapshot.accounts.ok && snapshot.doctor.data.is_none());
            assert!(snapshot.provider_error(AccountProvider::Codex).is_some());
            assert!(snapshot.provider_error(AccountProvider::Agy).is_some());
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn an_ssh_connection_failure_preserves_the_reason_and_stops_refresh() {
        let transport = MockTransport::new(|_, _| {
            let mut output = output(255, "");
            output.stderr = b"ssh: connect to host fixture port 22: Connection refused".to_vec();
            Err(TransportError::command_failed(
                "SSH connection failed",
                &output,
            ))
        });
        let snapshot = FleetService::new(&transport).query(&[node("ssh", ssh_office())]);
        let node = &snapshot.nodes[0];
        assert!(!node.reachable);
        assert_eq!(node.connectivity.state, DeviceState::Unreachable);
        assert!(node
            .connectivity
            .summary
            .as_deref()
            .unwrap()
            .contains("Connection refused"));
        assert_eq!(
            node.connectivity
                .technical_details
                .as_ref()
                .unwrap()
                .exit_code,
            Some(255)
        );
        assert_eq!(transport.calls().len(), 1);
        assert!(transport.scripts().is_empty());
    }

    #[test]
    fn individual_refresh_uses_one_independent_overview_before_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => {
                    assert_eq!(
                        args,
                        ["--json", "status", "--overview", "--independent-providers"]
                    );
                    status_data(false)
                }
                "quota" => {
                    assert_eq!(args[2], "all");
                    json!({"codex":[], "agy":[]})
                }
                _ => panic!("unexpected provider command"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let snapshot = FleetService::new(&transport).query_node(&node("local", NodeTarget::Local));
        assert!(
            snapshot.status.ok
                && snapshot.quota.ok
                && snapshot.accounts.ok
                && snapshot.doctor.data.is_none()
        );
        let calls = transport.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(request_args(&calls[0].1)[1], "status");
        assert_eq!(request_args(&calls[1].1)[1], "quota");
    }

    fn context_envelope(command: &str, data: Value, instance: Option<char>) -> String {
        let mut document: Value =
            serde_json::from_str(&envelope(command, true, data, None)).unwrap();
        if let Some(instance) = instance {
            document["host"]["evidence"] = json!({
                "acct_version": "0.4.0",
                "instance_context": instance.to_string().repeat(64),
                "principal_context": "b".repeat(64)
            });
        } else {
            document["host"].as_object_mut().unwrap().remove("evidence");
        }
        document.to_string()
    }

    #[test]
    fn same_labels_different_instances_reject_full_and_split_merges_keep_each_receipt() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let (data, instance) = match args[1].as_str() {
                "status" => (status_data(false), 'a'),
                "quota" => (json!({"codex": [], "agy": []}), 'c'),
                _ => panic!("unexpected call"),
            };
            Ok(output(0, &context_envelope(&args[1], data, Some(instance))))
        });
        let snap = FleetService::new(&transport).query_node(&node("fixture", NodeTarget::Local));
        assert!(snap.reachable && snap.host.is_none());
        assert_eq!(snap.connectivity.state, DeviceState::AcctError);
        assert!(
            snap.status.data.is_none() && snap.quota.data.is_none() && snap.accounts.data.is_none()
        );
        assert!(snap
            .status
            .evidence
            .iter()
            .any(|p| p.stage == CallStage::Boundary));
        let status = snap
            .status
            .evidence
            .iter()
            .find_map(|p| p.host.as_ref())
            .unwrap();
        // The boundary-refused quota aggregate inherits the original status
        // receipt as evidence too. Select the actual quota call, not whichever
        // host happens to be first in that evidence vector.
        let quota = snap
            .quota
            .evidence
            .iter()
            .find(|proof| {
                proof.source == CallSource::Actual && proof.command.as_deref() == Some("quota all")
            })
            .and_then(|proof| proof.host.as_ref())
            .unwrap();
        assert_eq!(status.hostname, quota.hostname);
        assert_eq!(
            status
                .evidence
                .as_ref()
                .unwrap()
                .instance_context
                .as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(
            quota.evidence.as_ref().unwrap().instance_context.as_deref(),
            Some("c".repeat(64).as_str())
        );
        assert_eq!(status.relation(quota), HostRelation::Changed);
        assert!(
            snap.quota
                .evidence
                .iter()
                .any(|proof| proof.source == CallSource::Actual
                    && proof.host.as_ref() == Some(status))
        );
        assert!(
            snap.quota
                .evidence
                .iter()
                .any(|proof| proof.source == CallSource::Derived
                    && proof.stage == CallStage::Boundary)
        );
        assert_eq!(transport.calls().len(), 2);

        let query = |target, instance| {
            let transport = MockTransport::static_output(
                0,
                &context_envelope("quota", json!({"codex": [], "agy": []}), instance),
                "",
            );
            AcctClient::for_node(&transport, &node("fixture", NodeTarget::Local)).quota(
                target,
                &[],
                QuotaScope::All,
                false,
            )
        };
        let split = merge_provider_quotas(
            Some(query(QuotaTarget::Codex, Some('a'))),
            Some(query(QuotaTarget::Agy, Some('c'))),
            None,
        );
        assert!(!split.ok && split.data.is_none());
        assert_eq!(
            split
                .evidence
                .iter()
                .filter(|p| p.source == CallSource::Actual)
                .count(),
            2
        );
        assert!(split
            .evidence
            .iter()
            .any(|p| p.stage == CallStage::Boundary));
        let legacy = merge_provider_quotas(
            Some(query(QuotaTarget::Codex, None)),
            Some(query(QuotaTarget::Agy, None)),
            None,
        );
        assert!(legacy.ok && legacy.data.is_some());
        let host = common_host(&legacy.evidence).unwrap().unwrap();
        assert_eq!(host.relation(&host), HostRelation::Weak);
    }

    #[test]
    fn scoped_boundary_rejection_keeps_previous_provider_and_receipt() {
        let node = node("fixture", NodeTarget::Local);
        let baseline = MockTransport::new(|_, _| {
            let mut data = status_data(false);
            set_roster(&mut data, json!([]));
            Ok(output(0, &context_envelope("status", data, Some('a'))))
        });
        let mut snapshot = FleetService::new(&baseline).query_node_state(&node);
        let prior = snapshot.agy_read.clone();
        let codex = snapshot.codex_read.clone();
        let changed = MockTransport::new(|_, _| {
            Ok(output(
                0,
                &context_envelope("accounts", json!({"accounts":[]}), Some('c')),
            ))
        });
        let result = FleetService::new(&changed).query_provider_roster(&node, AccountProvider::Agy);
        assert_eq!(
            snapshot.merge_provider_roster(result),
            Err(ProviderMergeError::BoundaryChanged)
        );
        assert_eq!(snapshot.codex_read, codex);
        assert_eq!(snapshot.agy_read.checked_at, prior.checked_at);
        assert_eq!(snapshot.agy_read.error, prior.error);
        assert!(snapshot.accounts.ok && snapshot.status.ok);
        assert!(snapshot
            .agy_read
            .evidence
            .iter()
            .any(|proof| proof.stage == CallStage::Boundary));
        assert!(snapshot
            .agy_read
            .evidence
            .iter()
            .any(|proof| proof.host.as_ref().is_some_and(|host| host
                .relation(snapshot.host.as_ref().unwrap())
                == HostRelation::Changed)));
    }

    #[test]
    fn state_with_an_inline_roster_takes_one_call_and_skips_doctor_and_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            assert_eq!(
                args,
                ["--json", "status", "--overview", "--independent-providers"]
            );
            let mut data = status_data(false);
            set_roster(&mut data, json!([]));
            Ok(output(0, &envelope("status", true, data, None)))
        });
        let snapshot =
            FleetService::new(&transport).query_node_state(&node("local", NodeTarget::Local));
        assert_eq!(transport.calls().len(), 1);
        assert_eq!(snapshot.status.evidence.len(), 1);
        assert_eq!(
            snapshot
                .accounts
                .evidence
                .iter()
                .filter(|proof| proof.source == CallSource::Actual)
                .count(),
            1
        );
        assert_eq!(snapshot.accounts.evidence[0], snapshot.status.evidence[0]);
        assert!(snapshot.accounts.evidence.iter().any(
            |proof| proof.source == CallSource::Derived && proof.stage == CallStage::Aggregate
        ));
        assert!(snapshot
            .quota
            .evidence
            .iter()
            .all(|proof| proof.certainty == CallCertainty::NotRequested));
        assert!(snapshot
            .doctor
            .evidence
            .iter()
            .all(|proof| proof.certainty == CallCertainty::NotRequested));
        assert!(snapshot.status.ok && snapshot.accounts.ok && snapshot.doctor.ok);
        assert!(snapshot.doctor.data.is_none() && snapshot.quota.data.is_none());
        assert_eq!(
            snapshot
                .status
                .data
                .as_ref()
                .unwrap()
                .cli_version
                .as_deref(),
            Some("0.4.0")
        );
        assert!(
            matches!(snapshot.accounts.data, Some(AccountsData::List(list)) if list.accounts.is_empty())
        );
        assert!(snapshot
            .status
            .data
            .as_ref()
            .unwrap()
            .accounts
            .as_ref()
            .unwrap()
            .is_empty());
    }

    fn provider_error_status() -> Value {
        let mut data = status_data(false);
        data["independent_providers"]["agy"]["roster"] = json!("unknown");
        data["independent_providers"]["agy"]["roster_problem"] = json!("session_unavailable");
        data["providers"]["agy"]["error"] = json!(acct_protocol::agy_status_error(
            error_codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE
        )
        .unwrap());
        data["providers"]["magpie"] =
            json!({"configured":false,"gateway":null,"gateways":[],"error":null});
        set_roster(
            &mut data,
            json!([{
                "provider":"codex", "alias":"primary", "scope":"desktop", "codex_home":null,
                "email":"fixture@example.test", "active":true
            }]),
        );
        data
    }

    #[test]
    fn scoped_agy_roster_is_one_rpc_and_merges_only_agy_on_exact_host() {
        let local = node("local", NodeTarget::Local);
        let baseline_transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "status", "--overview", "--independent-providers"]
            );
            let mut data = status_data(false);
            set_roster(
                &mut data,
                json!([
                    {"provider":"codex","alias":"primary","scope":"desktop","codex_home":"/home/codex","active":true,"email":"codex@example.test"},
                    {"provider":"agy","alias":"old","scope":null,"codex_home":null,"active":true,"email":"agy@example.test"}
                ]),
            );
            Ok(output(0, &envelope("status", true, data, None)))
        });
        let mut snap = FleetService::new(&baseline_transport).query_node_state(&local);
        assert_eq!(
            snap.status
                .data
                .as_ref()
                .unwrap()
                .accounts
                .as_ref()
                .unwrap()
                .len(),
            2
        );
        let old_marker = snap
            .status
            .data
            .as_ref()
            .unwrap()
            .independent_providers
            .clone()
            .unwrap();
        let old_codex = snap.status.data.as_ref().unwrap().providers.codex.clone();
        let old_codex_read = snap.codex_read.clone();
        let old_magpie = snap.status.data.as_ref().unwrap().providers.magpie.clone();
        let transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            Ok(output(
                0,
                &envelope(
                    "accounts",
                    true,
                    json!({"accounts":[{"provider":"agy","alias":"fresh","scope":null,"codex_home":null,"active":true,"email":"agy@example.test"}]}),
                    None,
                ),
            ))
        });
        let roster =
            FleetService::new(&transport).query_provider_roster(&local, AccountProvider::Agy);
        assert_eq!(transport.calls().len(), 1);
        snap.merge_provider_roster(roster).unwrap();
        let status = snap.status.data.as_ref().unwrap();
        assert_eq!(status.providers.agy.active.as_deref(), Some("fresh"));
        assert_eq!(status.providers.codex, old_codex);
        assert_eq!(status.providers.magpie, old_magpie);
        let marker = status.independent_providers.as_ref().unwrap();
        assert_eq!(marker.codex, old_marker.codex);
        assert_eq!(marker.agy.processes, old_marker.agy.processes);
        assert_eq!(marker.agy.recovery, old_marker.agy.recovery);
        assert_eq!(snap.codex_read, old_codex_read);
        assert!(snap.agy_read.checked_at.is_some() && snap.agy_read.error.is_none());
        assert!(
            matches!(snap.accounts.data.as_ref(),Some(AccountsData::List(list)) if list.accounts.len()==2 && list.accounts.iter().any(|row|row.provider==AccountProvider::Codex&&row.alias=="primary") && list.accounts.iter().any(|row|row.provider==AccountProvider::Agy&&row.alias=="fresh"))
        );
        let fail = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            Ok(output(
                2,
                &envelope(
                    "accounts",
                    false,
                    Value::Null,
                    Some(
                        json!({"code":"PREFLIGHT_BLOCKED","message":"private raw provider diagnostic","details":{"agy_conflicts":[{"left":"unified_cli","right":"unified_desktop","reasons":["region_mismatch"]}],"raw":"never expose"}}),
                    ),
                ),
            ))
        });
        snap.merge_provider_roster(
            FleetService::new(&fail).query_provider_roster(&local, AccountProvider::Agy),
        )
        .unwrap();
        let error = snap.provider_error(AccountProvider::Agy).unwrap();
        assert_eq!(error.code, "PREFLIGHT_BLOCKED");
        assert!(error
            .details
            .as_ref()
            .unwrap()
            .get("agy_conflicts")
            .is_some());
        assert!(!format!("{error:?}").contains("private raw"));
        assert!(error.details.as_ref().unwrap().get("raw").is_none());
        assert_eq!(snap.codex_read, old_codex_read);
        let marker = snap
            .status
            .data
            .as_ref()
            .unwrap()
            .independent_providers
            .as_ref()
            .unwrap();
        assert_eq!(marker.agy.roster, ReadKnowledge::Unknown);
        assert_eq!(
            marker.agy.roster_problem,
            Some(ProviderReadProblem::StorageConflict)
        );
        assert_eq!(marker.agy.processes, old_marker.agy.processes);
        assert_eq!(marker.agy.recovery, old_marker.agy.recovery);
        assert!(snap.agy_read.checked_at.is_none());
        assert!(acct_protocol::valid_independent_overview(
            snap.status.data.as_ref().unwrap()
        ));
        assert_eq!(
            snap.status.data.as_ref().unwrap().providers.codex,
            old_codex
        );
        assert!(
            snap.accounts.ok
                && matches!(&snap.accounts.data,Some(AccountsData::List(list)) if list.accounts.len()==1&&list.accounts[0].provider==AccountProvider::Codex)
        );
    }

    #[test]
    fn scoped_alias_validation_uses_actual_host_and_provider_semantics() {
        let host = HostInfo {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            evidence: None,
        };
        let mut rows: Vec<AccountEntry> = serde_json::from_value(json!([
            {"provider":"codex","alias":"Case","scope":"headless","codex_home":"/fixture/Case","active":false},
            {"provider":"codex","alias":"case","scope":"headless","codex_home":"/fixture/case","active":false}
        ])).unwrap();
        assert!(valid_scoped_rows(AccountProvider::Codex, &host, &rows));
        let mut windows = host.clone();
        windows.os = "windows".into();
        assert!(!valid_scoped_rows(AccountProvider::Codex, &windows, &rows));
        for row in &mut rows {
            row.provider = AccountProvider::Agy;
            row.scope = None;
            row.codex_home = None;
        }
        assert!(!valid_scoped_rows(AccountProvider::Agy, &host, &rows));
    }
    #[test]
    fn scoped_unverified_ssh_response_is_not_provider_local_failure() {
        let local = node("local", NodeTarget::Local);
        let baseline = MockTransport::new(|_, _| {
            let mut data = status_data(false);
            set_roster(&mut data, json!([]));
            Ok(output(0, &envelope("status", true, data, None)))
        });
        let mut snap = FleetService::new(&baseline).query_node_state(&local);
        let failed = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            Err(TransportError::CommandFailed {
                message: "fixture".into(),
                exit_code: Some(255),
                stdout: "synthetic-private".into(),
                stderr: "Host key verification failed".into(),
            })
        });
        let roster = FleetService::new(&failed).query_provider_roster(&local, AccountProvider::Agy);
        assert!(roster.host.is_none() && roster.rows.is_none());
        assert_eq!(
            roster.error.as_ref().unwrap().code,
            "SSH_HOST_KEY_UNVERIFIED"
        );
        assert!(!format!("{:?}", roster.error).contains("synthetic-private"));
        assert_eq!(roster.evidence.len(), 1);
        let proof = &roster.evidence[0];
        assert_eq!(
            proof.error.as_ref().unwrap().code,
            "SSH_HOST_KEY_UNVERIFIED"
        );
        assert_eq!(proof.certainty, CallCertainty::Uncertain);
        assert_eq!(
            proof.command.as_deref(),
            Some("accounts list agy disk-only")
        );
        assert_eq!(proof.exit_code, Some(255));
        assert!(!serde_json::to_string(&roster.evidence)
            .unwrap()
            .contains("synthetic-private"));
        assert_eq!(
            snap.merge_provider_roster(roster),
            Err(ProviderMergeError::BoundaryChanged)
        );
        assert_eq!(failed.calls().len(), 1);
    }

    #[test]
    fn ssh_trust_reason_survives_actual_transport_redaction_without_duplicate_receipt() {
        let transport = MockTransport::new(|_, _| {
            let output = crate::ExecOutput {
                exit_code: Some(255),
                stdout: b"synthetic-private".to_vec(),
                stderr: b"Host key verification failed\nAuthorization: Bearer fixture-canary"
                    .to_vec(),
            };
            Err(TransportError::command_failed(
                "SSH connection failed",
                &output,
            ))
        });
        let roster = FleetService::new(&transport)
            .query_provider_roster(&node("ssh", ssh_office()), AccountProvider::Agy);
        assert_eq!(
            roster.error.as_ref().unwrap().code,
            "SSH_HOST_KEY_UNVERIFIED"
        );
        assert_eq!(roster.evidence.len(), 1);
        let proof = &roster.evidence[0];
        assert_eq!(
            proof.command.as_deref(),
            Some("accounts list agy disk-only")
        );
        assert_eq!(
            proof.error.as_ref().unwrap().code,
            "SSH_HOST_KEY_UNVERIFIED"
        );
        assert_eq!(proof.certainty, CallCertainty::Uncertain);
        let safe = serde_json::to_string(&roster.evidence).unwrap();
        assert!(!safe.contains("synthetic-private") && !safe.contains("fixture-canary"));
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn scoped_roster_rejects_foreign_host_and_mixed_provider_data() {
        let local = node("local", NodeTarget::Local);
        let baseline = MockTransport::new(|_, _| {
            let mut data = status_data(false);
            set_roster(&mut data, json!([]));
            Ok(output(0, &envelope("status", true, data, None)))
        });
        let mut snap = FleetService::new(&baseline).query_node_state(&local);
        let mixed = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            Ok(output(
                0,
                &envelope(
                    "accounts",
                    true,
                    json!({"accounts":[{"provider":"codex","alias":"wrong","scope":"desktop","codex_home":null,"active":true,"email":null}]}),
                    None,
                ),
            ))
        });
        let roster = FleetService::new(&mixed).query_provider_roster(&local, AccountProvider::Agy);
        assert!(roster.rows.is_none() && roster.host.is_none() && roster.error.is_some());
        assert!(roster
            .evidence
            .iter()
            .any(|proof| proof.source == CallSource::Actual
                && proof.stage == CallStage::Decode
                && proof.certainty == CallCertainty::Uncertain));
        assert_eq!(
            snap.merge_provider_roster(roster),
            Err(ProviderMergeError::BoundaryChanged)
        );
        assert!(snap.provider_error(AccountProvider::Agy).is_none());
        assert!(snap.provider_error(AccountProvider::Codex).is_none());
        assert_eq!(mixed.calls().len(), 1);
    }

    #[test]
    fn provider_errors_keep_codex_ready_and_skip_agy_quota_in_state_and_full_refresh() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => {
                    assert_eq!(
                        args,
                        ["--json", "status", "--overview", "--independent-providers"]
                    );
                    provider_error_status()
                }
                "quota" => {
                    assert_eq!(args[2], "codex");
                    json!({"codex": [], "agy": []})
                }
                other => panic!("unexpected call: {other}"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let service = FleetService::new(&transport);
        let local = node("local", NodeTarget::Local);
        let state = service.query_node_state(&local);
        assert_eq!(state.connectivity.state, DeviceState::Ready);
        assert!(state.status.ok && state.accounts.ok);
        let error = state.status.data.unwrap().providers.agy.error.unwrap();
        assert!(error.message.contains("1312") && error.details.is_none());
        assert!(!error.message.contains("private-native-error"));
        assert!(
            matches!(state.accounts.data, Some(AccountsData::List(list)) if list.accounts.len() == 1 && list.accounts[0].provider == AccountProvider::Codex)
        );
        assert_eq!(transport.calls().len(), 1);
        let full = service.query_node(&local);
        assert_eq!(full.connectivity.state, DeviceState::Ready);
        assert!(!full.quota.ok);
        assert_eq!(
            full.quota.data.unwrap().agy_error.unwrap().code,
            "AGY_CREDENTIAL_SESSION_UNAVAILABLE"
        );
        let fleet = service.query(&[local]);
        assert_eq!(fleet.nodes[0].connectivity.state, DeviceState::Ready);
        assert_eq!(transport.calls().len(), 5);
    }

    #[test]
    fn unknown_codex_keeps_healthy_agy_ready_without_codex_or_all_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => {
                    let mut status = status_data(false);
                    status["independent_providers"]["codex"]["roster"] = json!("unknown");
                    status["independent_providers"]["codex"]["roster_problem"] =
                        json!("invalid_credential");
                    status["providers"]["magpie"] =
                        json!({"configured":false,"gateway":null,"gateways":[],"error":null});
                    set_roster(
                        &mut status,
                        json!([{"provider":"agy","alias":"active","scope":null,"active":true}]),
                    );
                    status
                }
                "quota" => {
                    assert_eq!(args[2], "agy");
                    json!({"codex":[],"agy":[]})
                }
                _ => panic!("unknown Codex cannot trigger a secondary query"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let endpoint = node("fixture", NodeTarget::Local);
        let snapshot = FleetService::new(&transport).query_node(&endpoint);
        assert!(snapshot.status.ok && snapshot.accounts.ok && snapshot.host.is_some());
        assert_eq!(snapshot.connectivity.state, DeviceState::Ready);
        assert_eq!(
            snapshot
                .provider_error(AccountProvider::Codex)
                .unwrap()
                .code,
            error_codes::CREDENTIAL_INVALID
        );
        assert!(snapshot.codex_read.checked_at.is_none());
        assert!(
            snapshot.provider_error(AccountProvider::Agy).is_none()
                && snapshot.agy_read.checked_at.is_some()
        );
        assert!(!snapshot.quota.ok);
        assert_eq!(
            snapshot
                .quota
                .data
                .as_ref()
                .unwrap()
                .codex_error
                .as_ref()
                .unwrap()
                .code,
            error_codes::CREDENTIAL_INVALID
        );
        assert!(snapshot
            .quota
            .evidence
            .iter()
            .any(|proof| proof.command.as_deref() == Some("quota codex")
                && proof.source == CallSource::Derived
                && proof.certainty == CallCertainty::NotDispatched));
        assert_eq!(transport.calls().len(), 2);
    }

    #[test]
    fn known_empty_and_unknown_rosters_do_not_dispatch_automatic_quota() {
        for unknown in [false, true] {
            let transport = MockTransport::new(move |_, request| {
                assert_eq!(
                    request_args(request),
                    ["--json", "status", "--overview", "--independent-providers"]
                );
                let mut status = status_data(false);
                set_roster(&mut status, json!([]));
                status["providers"]["magpie"] =
                    json!({"configured":false,"gateway":null,"gateways":[],"error":null});
                if unknown {
                    status["independent_providers"]["codex"]["roster"] = json!("unknown");
                    status["independent_providers"]["codex"]["roster_problem"] =
                        json!("invalid_credential");
                    status["independent_providers"]["agy"]["roster"] = json!("unknown");
                    status["independent_providers"]["agy"]["roster_problem"] =
                        json!("session_unavailable");
                    status["providers"]["agy"]["error"] = json!(acct_protocol::agy_status_error(
                        error_codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE
                    )
                    .unwrap());
                }
                Ok(output(0, &envelope("status", true, status, None)))
            });
            let snapshot =
                FleetService::new(&transport).query_node(&node("fixture", NodeTarget::Local));
            assert!(snapshot.status.ok && snapshot.accounts.ok);
            assert_eq!(
                snapshot.provider_error(AccountProvider::Codex).is_some(),
                unknown
            );
            assert_eq!(
                snapshot.provider_error(AccountProvider::Agy).is_some(),
                unknown
            );
            assert!(snapshot.quota.exit_code.is_none());
            assert!(snapshot
                .quota
                .evidence
                .iter()
                .all(|proof| proof.source == CallSource::Derived
                    || proof.command.as_deref() == Some("status independent overview")));
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn pending_shared_recovery_and_unknown_magpie_never_block_other_healthy_provider() {
        for pending in [false, true] {
            let transport = MockTransport::new(move |_, request| {
                let args = request_args(request);
                let data = match args[1].as_str() {
                    "status" => {
                        let mut status = status_data(pending);
                        status["independent_providers"]["magpie"] = json!("unknown");
                        status["providers"]["magpie"] = json!({"configured":null,"gateway":null,"gateways":[],
                            "error":{"code":"INVALID_CONFIG","message":"Magpie configuration could not be read; check its configured sources and permissions","details":null}});
                        status
                    }
                    "quota" => {
                        assert!(args[2] == "agy" || (!pending && args[2] == "codex"));
                        json!({"codex":[],"agy":[]})
                    }
                    _ => panic!("unexpected provider read"),
                };
                Ok(output(0, &envelope(&args[1], true, data, None)))
            });
            let endpoint = node("fixture", NodeTarget::Local);
            let snap = FleetService::new(&transport).query_node(&endpoint);
            assert!(snap.status.ok && snap.accounts.ok);
            assert!(snap.provider_error(AccountProvider::Codex).is_none());
            assert!(snap.provider_error(AccountProvider::Agy).is_none());
            let marker = snap
                .status
                .data
                .as_ref()
                .unwrap()
                .independent_providers
                .as_ref()
                .unwrap();
            assert_eq!(marker.magpie, ReadKnowledge::Unknown);
            assert_eq!(
                marker.codex.recovery.shared_state(),
                if pending {
                    RecoveryState::Pending
                } else {
                    RecoveryState::Clear
                }
            );
            assert!(snap
                .quota
                .evidence
                .iter()
                .any(|proof| proof.command.as_deref() == Some("quota magpie")
                    && proof.certainty == CallCertainty::NotDispatched));
            assert_eq!(transport.calls().len(), if pending { 2 } else { 3 });
            if pending {
                assert_eq!(
                    snap.quota
                        .data
                        .as_ref()
                        .unwrap()
                        .codex_error
                        .as_ref()
                        .unwrap()
                        .code,
                    error_codes::RECOVERY_REQUIRED
                );
                assert!(snap
                    .quota
                    .evidence
                    .iter()
                    .any(|proof| proof.command.as_deref() == Some("quota codex")
                        && proof.certainty == CallCertainty::NotDispatched));
            }
        }
    }

    #[test]
    fn scoped_disk_repair_changes_only_roster_not_process_or_recovery_knowledge() {
        let baseline = MockTransport::new(|_, _| {
            let mut status = provider_error_status();
            status["independent_providers"]["agy"]["processes"] = json!("unknown");
            status["independent_providers"]["agy"]["process_problem"] = json!("read_unavailable");
            status["processes"] = json!([{"name":"codex","running":false,"pids":[]}]);
            status["independent_providers"]["agy"]["recovery"]["sources"][0] = json!({
                "scope":"shared","kind":"transaction_journal","state":"unknown","reason":"unreadable",
                "advice":"inspect_evidence","marker_count":null});
            status["recovery_required"] = json!(true);
            Ok(output(0, &envelope("status", true, status, None)))
        });
        let endpoint = node("fixture", NodeTarget::Local);
        let mut snapshot = FleetService::new(&baseline).query_node_state(&endpoint);
        let old = snapshot
            .status
            .data
            .as_ref()
            .unwrap()
            .independent_providers
            .clone()
            .unwrap();
        let old_codex = snapshot.codex_read.clone();
        let transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            Ok(output(
                0,
                &envelope(
                    "accounts",
                    true,
                    json!({"accounts":[{"provider":"agy","alias":"new","scope":null,"active":true}]}),
                    None,
                ),
            ))
        });
        let result =
            FleetService::new(&transport).query_provider_roster(&endpoint, AccountProvider::Agy);
        snapshot.merge_provider_roster(result).unwrap();
        let status = snapshot.status.data.as_ref().unwrap();
        let marker = status.independent_providers.as_ref().unwrap();
        assert_eq!(marker.agy.roster, ReadKnowledge::Known);
        assert!(marker.agy.roster_problem.is_none());
        assert_eq!(marker.agy.processes, old.agy.processes);
        assert_eq!(marker.agy.process_problem, old.agy.process_problem);
        assert_eq!(marker.agy.recovery, old.agy.recovery);
        assert_eq!(marker.codex, old.codex);
        assert_eq!(snapshot.codex_read, old_codex);
        assert!(status.recovery_required);
        assert_eq!(status.providers.agy.active.as_deref(), Some("new"));
        assert!(acct_protocol::valid_independent_overview(status));
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn old_cli_rejected_independent_option_never_runs_legacy_provider_queries() {
        for malformed in [false, true] {
            let transport = MockTransport::new(move |_, request| {
                assert_eq!(request_args(request), ["--json", "status", "--overview", "--independent-providers"]);
                if malformed {
                    return Ok(output(0, "old non-envelope reply"));
                }
                let mut reply: Value = serde_json::from_str(&envelope("status", false, Value::Null,
                    Some(json!({"code":"INVALID_ARGS","message":"Unknown command or argument. Use --help for usage","details":null})))).unwrap();
                reply["host"].as_object_mut().unwrap().remove("evidence");
                Ok(output(2, &reply.to_string()))
            }).with_script_handler(|_, _| Ok(output(0, "ACCT_PROBE os=wsl\nACCT_PROBE acctPath=/fixture/acct\nACCT_PROBE acctVersion=acct 0.3.0\n")));
            let snapshot = FleetService::new(&transport).query_node(&node("old", wsl_ubuntu()));
            assert!(snapshot.reachable && snapshot.connectivity.state == DeviceState::AcctError);
            assert!(!snapshot.status.ok && !snapshot.accounts.ok && !snapshot.quota.ok);
            assert!(snapshot.provider_error(AccountProvider::Codex).is_some());
            assert!(snapshot.provider_error(AccountProvider::Agy).is_some());
            assert!(
                snapshot.codex_read.checked_at.is_none() && snapshot.agy_read.checked_at.is_none()
            );
            assert_eq!(transport.calls().len(), 1);
            assert_eq!(transport.scripts().len(), 1);
        }
    }

    #[test]
    fn invalid_independent_marker_legacy_success_or_weak_host_never_authorizes_quota() {
        for invalid in 0..5 {
            let mut data = status_data(false);
            match invalid {
                0 => {
                    data.as_object_mut()
                        .unwrap()
                        .remove("independent_providers");
                }
                1 => {
                    data["independent_providers"]["codex"]["roster"] = json!("unknown");
                    data["independent_providers"]["codex"]["roster_problem"] =
                        json!("read_unavailable");
                }
                2 => {
                    data["processes"] = json!([]);
                }
                3 => {
                    data["providers"]["agy"]["error"] =
                        json!({"code":"UNKNOWN","message":"private-native-error","details":null});
                }
                _ => {}
            }
            let mut wire: Value =
                serde_json::from_str(&envelope("status", true, data, None)).unwrap();
            if invalid == 4 {
                wire["host"].as_object_mut().unwrap().remove("evidence");
            }
            let transport = MockTransport::static_output(0, &wire.to_string(), "");
            let snapshot = FleetService::new(&transport).query_node(&node("fixture", wsl_ubuntu()));
            assert!(snapshot.connectivity.state == DeviceState::AcctError);
            assert!(!snapshot.status.ok && !snapshot.accounts.ok && !snapshot.quota.ok);
            assert!(snapshot.status.data.is_none() && snapshot.accounts.data.is_none());
            assert!(
                snapshot.provider_error(AccountProvider::Codex).is_some()
                    && snapshot.provider_error(AccountProvider::Agy).is_some()
            );
            assert!(!serde_json::to_string(&snapshot)
                .unwrap()
                .contains("private-native-error"));
            assert_eq!(transport.calls().len(), 1);
        }
        // Legacy explicit status is still strict; it is not the fleet opt-in.
        let mut old = provider_error_status();
        old.as_object_mut().unwrap().remove("independent_providers");
        let transport = MockTransport::static_output(0, &envelope("status", true, old, None), "");
        let result = AcctClient::for_node(&transport, &node("local", NodeTarget::Local))
            .status()
            .unwrap_err();
        assert_eq!(
            result.to_string(),
            crate::client::INVALID_AGY_PROVIDER_ERROR
        );
    }

    #[test]
    fn failed_old_overview_does_not_block_an_explicit_single_direct_quota_contract() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            assert!(args[1] == "status" || args[1] == "quota");
            if args[1] == "status" {
                assert_eq!(
                    args,
                    ["--json", "status", "--overview", "--independent-providers"]
                );
            } else {
                assert_eq!(
                    &args[1..7],
                    ["quota", "codex", "--account", "saved", "--scope", "desktop"]
                );
                assert!(args.iter().any(|arg| arg == "--direct"));
            }
            Ok(output(
                2,
                &envelope(
                    &args[1],
                    false,
                    Value::Null,
                    Some(json!({
                        "code":"INVALID_ARGS","message":"Unknown command or argument. Use --help for usage","details":null
                    })),
                ),
            ))
        });
        let service = FleetService::new(&transport);
        let endpoint = node("fixture", NodeTarget::Local);
        let snapshot = service.query_node(&endpoint);
        assert!(!snapshot.status.ok && !snapshot.quota.ok);
        assert_eq!(transport.calls().len(), 1);
        let quota = service.query_quota(
            &endpoint,
            QuotaTarget::Codex,
            &["saved".into()],
            QuotaScope::Desktop,
            false,
        );
        assert!(
            !quota.ok
                && quota
                    .evidence
                    .iter()
                    .any(|proof| proof.certainty == CallCertainty::NotDispatched)
        );
        assert_eq!(transport.calls().len(), 2);
    }

    #[test]
    fn explicit_direct_quota_reads_selected_accounts_in_one_transport_call() {
        for target in [QuotaTarget::Codex, QuotaTarget::Agy] {
            let transport = MockTransport::new(|_, request| {
                // This fixture fails on any redundant status, doctor, version,
                // account-list or native fallback request.
                let args = request_args(request);
                assert_eq!(args[1], "quota");
                assert!(args.iter().any(|arg| arg == "--direct"));
                Ok(output(
                    0,
                    &envelope(
                        "quota",
                        true,
                        json!({
                            "codex": [], "agy": [], "magpie": null
                        }),
                        None,
                    ),
                ))
            });
            let service = FleetService::new(&transport);
            let aliases = ["first".into(), "second".into()];
            let result = service.query_quota(
                &node("local", NodeTarget::Local),
                target,
                &aliases,
                QuotaScope::All,
                false,
            );
            assert!(result.ok);
            let requests = transport.requests();
            assert_eq!(requests.len(), 1);
            let args = request_args(&requests[0].1);
            assert_eq!(&args[3..7], ["--account", "first", "--account", "second"]);
        }
    }

    #[test]
    fn state_refresh_never_runs_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => status_data(false),
                "accounts" => json!({"accounts": []}),
                "doctor" => json!({"checks": []}),
                other => panic!("unexpected state call: {other}"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let snapshot =
            FleetService::new(&transport).query_node_state(&node("local", NodeTarget::Local));
        assert!(snapshot.status.ok && snapshot.accounts.ok && snapshot.doctor.ok);
        assert!(!snapshot.quota.ok);
        assert_eq!(transport.calls().len(), 1);
        assert!(snapshot.doctor.data.is_none());
    }

    fn ssh_office() -> NodeTarget {
        NodeTarget::Ssh {
            host: "office".into(),
            user: None,
        }
    }

    fn fixture_marker(provider: &str, pending: bool) -> Value {
        let source = |scope: &str, kind: &str| {
            json!({
                "scope":scope,"kind":kind,"state":"clear","reason":"absent","advice":"none","marker_count":0
            })
        };
        let mut sources = vec![
            source("shared", "transaction_journal"),
            source("shared", "native_fence"),
        ];
        if pending {
            sources[0] = json!({"scope":"shared","kind":"transaction_journal","state":"pending",
                "reason":"marker_present","advice":"review_transaction","marker_count":1});
            sources[1] = json!({"scope":"shared","kind":"native_fence","state":"pending",
                "reason":"owned_fence","advice":"review_transaction","marker_count":1});
        }
        if provider == "agy" {
            sources.push(source("isolated", "isolated_run"));
            sources.push(source("isolated", "isolated_handoff"));
        }
        json!({"roster":"known","roster_problem":null,"processes":"known","process_problem":null,
            "recovery":{"provider":provider,"sources":sources,"review_binding": pending.then(|| "c".repeat(64))}})
    }

    fn set_roster(status: &mut Value, accounts: Value) {
        // Fixture-only: reproduce the actual independent overview projection.
        // Invalid-wire tests must edit the resulting fixture explicitly.
        let rows = accounts.as_array().expect("fixture roster is a list");
        let active = |provider: &str, scope: Option<&str>| {
            rows.iter()
                .find(|row| {
                    row["provider"] == provider
                        && row["active"] == true
                        && row["scope"].as_str() == scope
                })
                .map(|row| row["alias"].clone())
                .unwrap_or(Value::Null)
        };
        status["providers"]["codex"]["active"] = active("codex", Some("desktop"));
        status["providers"]["agy"]["active"] = active("agy", None);
        status["providers"]["codex"]["headless_slots"] = json!(rows
            .iter()
            .filter(|row| row["provider"] == "codex" && row["scope"] == "headless")
            .map(|row| json!({"alias":row["alias"],"codex_home":row["codex_home"]}))
            .collect::<Vec<_>>());
        status["accounts"] = accounts;
    }

    fn status_data(pending: bool) -> Value {
        let mut status = json!({
            "cli_version": "0.4.0",
            "providers": {
                "codex": { "active": null, "headless_slots": [] },
                "agy": { "active": null },
                "magpie": { "configured": true, "gateway": "http://gw:3425/v1",
                    "gateways":[{"url":"http://gw:3425/v1"}], "error": null }
            },
            "independent_providers": {"version":1,
                "codex":fixture_marker("codex", pending), "agy":fixture_marker("agy", false), "magpie":"known"},
            "recovery_required": pending,
            "pending_transactions": if pending { json!([{ "provider": "codex", "id": "codex-transaction-journal", "stage": "pending" }]) } else { json!([]) },
            "services": [],
            "processes": [
                {"name":"codex","running":false,"pids":[]},
                {"name":"agy","running":false,"pids":[]},
                {"name":"antigravity-cli-daemon.service","running":false,"pids":[]}
            ]
        });
        set_roster(
            &mut status,
            json!([
                {"provider":"codex","alias":"primary","scope":"desktop","codex_home":null,"active":true},
                {"provider":"codex","alias":"primary","scope":"headless","codex_home":"/home/a","active":true},
                {"provider":"agy","alias":"active","scope":null,"codex_home":null,"active":true}
            ]),
        );
        status
    }

    fn magpie_status(url: &str, omit_name: bool) -> Value {
        let mut data = status_data(false);
        let gateway = if omit_name {
            json!({"url":url})
        } else {
            json!({"url":url,"name":"Office"})
        };
        data["providers"]["magpie"] =
            json!({"configured": true, "gateway": url, "error": null, "gateways":[gateway]});
        data
    }

    fn magpie_data(url: &str, model: &str, error: Option<Value>) -> Value {
        json!({"gateway": url, "models": [model], "quotas": [], "annotations": [], "error": error})
    }

    fn quota_calls(transport: &MockTransport) -> Vec<(String, String)> {
        let requests = transport.requests();
        let first_quota = requests
            .iter()
            .position(|(_, request)| request_args(request)[1] == "quota")
            .unwrap();
        assert!(requests[first_quota..]
            .iter()
            .all(|(_, request)| request_args(request)[1] == "quota"));
        let mut calls: Vec<_> = requests[first_quota..]
            .iter()
            .map(|(target, request)| (target.endpoint(), request_args(request)[2].clone()))
            .collect();
        calls.sort();
        calls
    }

    #[test]
    fn shared_gateway_is_queried_once_and_prefers_local_over_managed_order() {
        let url = "http://10.1.0.50:3425/v1";
        let transport = MockTransport::new(move |target, request| {
            let args = request_args(request);
            let local = *target == NodeTarget::Local;
            let data = match args[1].as_str() {
                "status" if local => magpie_status(url, false),
                "status" => magpie_status("HTTP://10.1.0.50:3425/v1/?source=wsl#fragment", true),
                "quota" if args[2] == "all" => {
                    assert!(local);
                    let magpie = magpie_data(url, "local-model", None);
                    json!({"codex": [], "agy": [], "magpie": magpie, "magpie_gateways": [magpie]})
                }
                "quota" if args[2] == "codex" || args[2] == "agy" => {
                    assert!(!local);
                    json!({"codex": [], "agy": []})
                }
                "accounts" => json!({"accounts": []}),
                "doctor" => json!({"checks": []}),
                _ => panic!("unexpected call: {args:?}"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let nodes = [node("wsl", wsl_ubuntu()), node("local", NodeTarget::Local)];
        let snapshot = FleetService::new(&transport).query(&nodes);
        let calls = quota_calls(&transport);
        assert_eq!(
            calls,
            [
                (NodeTarget::Local.endpoint(), "all".into()),
                (wsl_ubuntu().endpoint(), "agy".into()),
                (wsl_ubuntu().endpoint(), "codex".into()),
            ]
        );
        assert!(snapshot.nodes[0].quota.ok);
        assert_eq!(snapshot.magpie_gateways.len(), 1);
        let gateway = &snapshot.magpie_gateways[0];
        assert_eq!(gateway.key, url);
        assert_eq!(gateway.gateway_name.as_deref(), Some("Office"));
        assert!(!gateway.loopback);
        assert_eq!(gateway.node_ids, ["wsl", "local"]);
        assert_eq!(gateway.queried_node_id.as_deref(), Some("local"));
        assert_eq!(gateway.data.models, ["local-model"]);
    }

    #[test]
    fn provider_quotas_preserve_healthy_agy_and_report_independent_failures() {
        let url = "https://gateway.example/v1";
        let no_codex = "No Codex accounts matched the requested scope";
        for (active_codex, codex_error, agy_error, expected) in [
            (false, None, None, ExitCode::Success),
            (true, Some(no_codex), None, ExitCode::Success),
            (
                true,
                Some("Invalid Codex scope"),
                None,
                ExitCode::PartialFailure,
            ),
            (
                true,
                Some("Invalid Codex scope"),
                Some("AGY quota failed"),
                ExitCode::ConfigOrArgError,
            ),
        ] {
            let transport = MockTransport::new(move |target, request| {
                let args = request_args(request);
                let local = *target == NodeTarget::Local;
                let data = match args[1].as_str() {
                    "status" => {
                        let mut status = magpie_status(url, false);
                        if !local {
                            let mut accounts = vec![
                                json!({"provider":"agy","alias":"work","scope":null,"active":true}),
                            ];
                            if active_codex {
                                accounts.push(json!({"provider":"codex","alias":"primary","scope":"headless","codex_home":"/home/a","active":true}));
                            }
                            set_roster(&mut status, json!(accounts));
                        }
                        status
                    }
                    "accounts" => {
                        json!({"accounts": [{"provider":"agy","alias":"work","active":true}]})
                    }
                    "doctor" => json!({"checks": []}),
                    "quota" => {
                        let error = match (local, args[2].as_str()) {
                            (true, "all") => {
                                return Ok(output(
                                    0,
                                    &envelope(
                                        "quota",
                                        true,
                                        json!({
                                            "codex": [], "agy": [], "magpie": magpie_data(url, "local-model", None)
                                        }),
                                        None,
                                    ),
                                ));
                            }
                            (false, "codex") => {
                                codex_error.map(|message| (2, error_codes::INVALID_ARGS, message))
                            }
                            (false, "agy") => {
                                agy_error.map(|message| (1, error_codes::COMMAND_FAILED, message))
                            }
                            _ => panic!("unexpected call: {args:?}"),
                        };
                        if let Some((code, error, message)) = error {
                            return Ok(output(
                                code,
                                &envelope(
                                    "quota",
                                    false,
                                    Value::Null,
                                    Some(json!({"code":error,"message":message})),
                                ),
                            ));
                        }
                        assert_eq!(args[2], "agy");
                        json!({"codex": [], "agy": [{"alias":"work","source":"agy_usage_cli","active":true,"buckets":{}}]})
                    }
                    _ => panic!("unexpected call: {args:?}"),
                };
                Ok(output(0, &envelope(&args[1], true, data, None)))
            });
            let nodes = [node("local", NodeTarget::Local), node("wsl", wsl_ubuntu())];
            let snapshot = FleetService::new(&transport).query(&nodes);
            let quota = &snapshot.nodes[1].quota;
            assert_eq!(quota.exit_code, Some(expected as i32));
            assert_eq!(quota.ok, expected == ExitCode::Success);
            assert_eq!(
                quota_calls(&transport)
                    .iter()
                    .any(|(_, target)| target == "codex"),
                active_codex,
            );
            if agy_error.is_none() {
                let data = quota.data.as_ref().unwrap();
                assert_eq!(data.agy[0].alias, "work");
                assert_eq!(
                    data.codex_error
                        .as_ref()
                        .map(|error| error.message.as_str()),
                    codex_error.filter(|message| *message != no_codex)
                );
            }
            let errors: Vec<_> = [
                codex_error.filter(|message| *message != no_codex),
                agy_error,
            ]
            .into_iter()
            .flatten()
            .collect();
            assert_eq!(quota.error.is_none(), errors.is_empty());
            for error in errors {
                assert!(quota.error.as_ref().unwrap().contains(error));
            }
        }
    }

    #[test]
    fn mixed_gateway_membership_queries_each_primary_without_broad_fallback() {
        let shared = "https://shared.example/v1";
        let exclusive = "https://exclusive.example/v1";
        for legacy in [false, true] {
            let transport = MockTransport::new(move |target, request| {
                let args = request_args(request);
                let local = *target == NodeTarget::Local;
                let data = match args[1].as_str() {
                    "status" => {
                        let mut status = magpie_status(shared, false);
                        if !local {
                            status["providers"]["magpie"]["gateways"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!({"url": exclusive}));
                        }
                        status
                    }
                    "accounts" => json!({"accounts": []}),
                    "doctor" => json!({"checks": []}),
                    "quota" if args[2] == "all" => {
                        assert!(
                            local,
                            "a rejected selected-gateway filter must not broaden to all"
                        );
                        let gateways = vec![magpie_data(shared, "shared-model", None)];
                        json!({"codex": [], "agy": [], "magpie": gateways[0], "magpie_gateways": gateways})
                    }
                    "quota" if args[2] == "magpie" => {
                        assert!(!local);
                        assert_eq!(&args[args.len() - 2..], ["--gateway", exclusive]);
                        if legacy {
                            return Ok(output(
                                2,
                                &envelope(
                                    "quota",
                                    false,
                                    Value::Null,
                                    Some(json!({
                                        "code": error_codes::INVALID_ARGS,
                                        "message": "Unknown command or argument. Use --help for usage"
                                    })),
                                ),
                            ));
                        }
                        let magpie = magpie_data(exclusive, "exclusive-model", None);
                        json!({"codex": [], "agy": [], "magpie": magpie, "magpie_gateways": [magpie]})
                    }
                    "quota" if !local => json!({"codex": [], "agy": []}),
                    _ => panic!("unexpected call: {args:?}"),
                };
                Ok(output(0, &envelope(&args[1], true, data, None)))
            });
            let nodes = [node("local", NodeTarget::Local), node("wsl", wsl_ubuntu())];
            let snapshot = FleetService::new(&transport).query(&nodes);
            let local = NodeTarget::Local.endpoint();
            let wsl = wsl_ubuntu().endpoint();
            let mut expected = vec![
                (local, "all".into()),
                (wsl.clone(), "magpie".into()),
                (wsl.clone(), "codex".into()),
                (wsl, "agy".into()),
            ];
            expected.sort();
            assert_eq!(quota_calls(&transport), expected);
            assert!(snapshot.nodes[0].quota.ok);
            assert_eq!(snapshot.nodes[1].quota.ok, !legacy);
            assert_eq!(snapshot.magpie_gateways.len(), 2);
            assert_eq!(snapshot.magpie_gateways[0].gateway, shared);
            assert_eq!(snapshot.magpie_gateways[0].data.models, ["shared-model"]);
            let target = &snapshot.magpie_gateways[1];
            assert_eq!(target.gateway, exclusive);
            assert_eq!(target.queried_node_id.as_deref(), Some("wsl"));
            if legacy {
                assert!(target.data.error.is_some());
                assert!(target
                    .evidence
                    .iter()
                    .any(|proof| proof.certainty == CallCertainty::NotDispatched));
            } else {
                assert_eq!(target.data.models, ["exclusive-model"]);
            }
        }
    }

    #[test]
    fn conflicting_host_context_disallows_unfiltered_gateway_fallback() {
        let url = "https://shared.example/v1";
        let transport = MockTransport::new(move |target, request| {
            let args = request_args(request);
            let local = *target == NodeTarget::Local;
            let (data, context) = match args[1].as_str() {
                "status" => (magpie_status(url, false), 'a'),
                "accounts" => (json!({"accounts":[]}), 'a'),
                "quota" if local && args[2] == "all" => (
                    json!({"codex":[],"agy":[],"magpie":magpie_data(url, "wrong-context", None)}),
                    'c',
                ),
                "quota" if !local && matches!(args[2].as_str(), "codex" | "agy") => {
                    (json!({"codex":[],"agy":[]}), 'a')
                }
                "quota" if !local && args[2] == "magpie" => {
                    assert!(
                        args.windows(2)
                            .any(|pair| pair[0] == "--gateway" && pair[1] == url),
                        "boundary uncertainty must not widen to an unfiltered gateway read"
                    );
                    let mut rejected = output(2, "");
                    rejected.stderr = b"error: unexpected argument '--gateway' found".to_vec();
                    return Ok(rejected);
                }
                _ => panic!("unexpected call"),
            };
            Ok(output(0, &context_envelope(&args[1], data, Some(context))))
        });
        let snapshot = FleetService::new(&transport).query(&[
            node("local", NodeTarget::Local),
            node("legacy", ssh_office()),
        ]);
        assert_eq!(snapshot.magpie_gateways.len(), 1);
        let gateway = &snapshot.magpie_gateways[0];
        assert!(gateway.data.error.is_some());
        assert_eq!(gateway.queried_node_id.as_deref(), Some("local"));
        assert!(gateway
            .evidence
            .iter()
            .any(|proof| proof.certainty == CallCertainty::Uncertain
                && proof.source == CallSource::Derived
                && proof.stage == CallStage::Boundary));
        let contexts = gateway
            .evidence
            .iter()
            .filter(|proof| proof.source == CallSource::Actual)
            .filter_map(|proof| {
                proof
                    .host
                    .as_ref()?
                    .evidence
                    .as_ref()?
                    .instance_context
                    .as_deref()
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert!(contexts.contains("a".repeat(64).as_str()));
        assert!(contexts.contains("c".repeat(64).as_str()));
        assert!(gateway.evidence.iter().any(|proof| proof
            .error
            .as_ref()
            .is_some_and(|error| error.code == "UNCERTAIN_GATEWAY_REQUEST")));
        let alternate_magpie = transport
            .requests()
            .into_iter()
            .filter(|(target, request)| {
                let args = request_args(request);
                *target != NodeTarget::Local && args[1] == "quota" && args[2] == "magpie"
            })
            .collect::<Vec<_>>();
        assert_eq!(alternate_magpie.len(), 1);
        assert!(request_args(&alternate_magpie[0].1).contains(&"--gateway".to_string()));
    }

    #[test]
    fn uncertain_magpie_read_allows_exact_get_but_not_unfiltered_replay() {
        let urls = ["https://gateway.example/v1", "https://second.example/v1"];
        let transport = MockTransport::new(move |target, request| {
            let args = request_args(request);
            let (code, data) = match args[1].as_str() {
                "status" => {
                    let mut status = magpie_status("HTTPS://GATEWAY.EXAMPLE:443/v1/", false);
                    status["providers"]["magpie"]["gateways"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"url": urls[1]}));
                    (0, status)
                }
                "quota" if args[2] == "all" => {
                    assert_eq!(target, &NodeTarget::Local);
                    let error = json!({"code":"COMMAND_FAILED", "message":"quota unavailable"});
                    let failed = urls.map(|url| magpie_data(url, "primary", Some(error.clone())));
                    (
                        5,
                        json!({"codex": [], "agy": [], "magpie": failed[0], "magpie_gateways": failed}),
                    )
                }
                "quota" if args[2] == "magpie" => {
                    let gateway = args.windows(2).find(|pair| pair[0] == "--gateway");
                    if *target == wsl_ubuntu() {
                        assert!(gateway.is_some());
                        return Err(TransportError::Timeout(30));
                    }
                    assert_eq!(target, &ssh_office());
                    if gateway.is_some() {
                        let mut rejected = output(2, "");
                        rejected.stderr = b"error: unexpected argument '--gateway' found".to_vec();
                        return Ok(rejected);
                    }
                    let recovered = urls.map(|url| magpie_data(url, "fallback", None));
                    (
                        0,
                        json!({"codex": [], "agy": [], "magpie": recovered[0], "magpie_gateways": recovered}),
                    )
                }
                "quota" => (0, json!({"codex": [], "agy": []})),
                "accounts" => (0, json!({"accounts": []})),
                _ => (0, json!({"checks": []})),
            };
            Ok(output(code, &envelope(&args[1], code == 0, data, None)))
        });
        let nodes = [
            node("wsl", wsl_ubuntu()),
            node("ssh", ssh_office()),
            node("local", NodeTarget::Local),
        ];
        let snapshot = FleetService::new(&transport).query(&nodes);
        let fallback_calls: Vec<_> = transport
            .requests()
            .into_iter()
            .filter_map(|(target, request)| {
                let args = request_args(&request);
                (args[1] == "quota" && args[2] == "magpie").then(|| {
                    let gateway = args
                        .windows(2)
                        .find(|pair| pair[0] == "--gateway")
                        .map(|pair| pair[1].clone());
                    (target, gateway)
                })
            })
            .collect();
        assert_eq!(
            fallback_calls,
            [
                (wsl_ubuntu(), Some(urls[0].into())),
                (ssh_office(), Some(urls[0].into())),
                (wsl_ubuntu(), Some(urls[1].into())),
                (ssh_office(), Some(urls[1].into())),
            ]
        );
        assert_eq!(snapshot.magpie_gateways.len(), urls.len());
        for (gateway, url) in snapshot.magpie_gateways.iter().zip(urls) {
            assert_eq!(gateway.key, url);
            assert_eq!(gateway.node_ids, ["wsl", "ssh", "local"]);
            assert_eq!(gateway.queried_node_id.as_deref(), Some("wsl"));
            assert!(gateway.data.error.is_some());
            assert!(gateway
                .evidence
                .iter()
                .any(|proof| proof.certainty == CallCertainty::Uncertain));
            assert!(gateway.evidence.iter().any(|proof| proof
                .error
                .as_ref()
                .is_some_and(|error| error.code == "UNCERTAIN_GATEWAY_REQUEST")));
        }
    }

    #[test]
    fn loopback_gateways_keep_node_specific_keys() {
        let gateway_url = |target: &NodeTarget| match target {
            NodeTarget::Local | NodeTarget::Wsl { .. } => "http://127.0.0.1:3425/v1",
            NodeTarget::Ssh { .. } => "http://localhost:3425/v1",
        };
        let transport = MockTransport::new(move |target, request| {
            let args = request_args(request);
            let url = gateway_url(target);
            let data = match args[1].as_str() {
                "status" => magpie_status(url, false),
                "quota" => {
                    assert_eq!(args[2], "all");
                    json!({"codex": [], "agy": [], "magpie": magpie_data(url, "fixture", None)})
                }
                "accounts" => json!({"accounts": []}),
                _ => json!({"checks": []}),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let nodes = [
            node("local", NodeTarget::Local),
            node("wsl", wsl_ubuntu()),
            node("ssh", ssh_office()),
        ];
        let snapshot = FleetService::new(&transport).query(&nodes);
        assert_eq!(quota_calls(&transport).len(), 3);
        assert_eq!(snapshot.magpie_gateways.len(), 3);
        for (gateway, node) in snapshot.magpie_gateways.iter().zip(nodes) {
            assert!(gateway.loopback);
            assert_eq!(gateway.node_ids.as_slice(), std::slice::from_ref(&node.id));
            assert_eq!(gateway.queried_node_id.as_deref(), Some(node.id.as_str()));
            assert_eq!(
                gateway.key,
                format!("{}::{}", node.id, gateway_url(&node.target))
            );
            assert!(gateway.data.error.is_none());
        }
        for url in ["http://127.8.9.10/v1", "http://[::1]/v1"] {
            assert!(is_loopback_gateway(&Url::parse(url).unwrap()));
        }
    }

    #[test]
    fn split_quota_without_success_prioritizes_blocked_over_configuration_errors() {
        let failed = |code: i32, name: &str| {
            let transport = MockTransport::static_output(
                code,
                &envelope(
                    "quota",
                    false,
                    Value::Null,
                    Some(json!({"code":name,"message":"fixture"})),
                ),
                "",
            );
            AcctClient::for_node(&transport, &node("one", NodeTarget::Local)).quota(
                QuotaTarget::All,
                &[],
                QuotaScope::All,
                false,
            )
        };
        let result = merge_provider_quotas(
            Some(failed(2, "INVALID_CONFIG")),
            Some(failed(3, "RECOVERY_REQUIRED")),
            None,
        );
        assert_eq!(result.exit_code, Some(3));
        assert!(!result.ok);
    }

    #[test]
    fn failing_status_envelope_is_reachable_but_not_ready() {
        let transport = MockTransport::static_output(
            2,
            &envelope(
                "status",
                false,
                Value::Null,
                Some(json!({"code":"INVALID_CONFIG","message":"bad config"})),
            ),
            "",
        );
        let snapshot =
            FleetService::new(&transport).inspect_node(&node("fixture", NodeTarget::Local));
        assert!(snapshot.reachable);
        assert_eq!(snapshot.connectivity.state, DeviceState::AcctError);
        assert!(!snapshot.status.ok);
        assert_eq!(snapshot.status.exit_code, Some(2));
    }

    #[test]
    fn failed_independent_status_never_guesses_gateway_or_provider_health() {
        let transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "status", "--overview", "--independent-providers"]
            );
            Err(TransportError::Timeout(30))
        })
        .with_script_handler(|_, _| {
            Ok(output(
                0,
                "ACCT_PROBE os=wsl\nACCT_PROBE acctPath=/fixture/acct\n",
            ))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        assert!(snapshot.nodes[0].reachable && !snapshot.nodes[0].status.ok);
        assert!(snapshot.nodes[0]
            .provider_error(AccountProvider::Codex)
            .is_some());
        assert!(snapshot.nodes[0]
            .provider_error(AccountProvider::Agy)
            .is_some());
        assert!(snapshot.magpie_gateways.is_empty());
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn aggregates_nodes_and_isolates_per_node_and_per_field_failures() {
        let transport = MockTransport::new(|target, request| {
            let args = request_args(request);
            let command = args.get(1).cloned().unwrap_or_default();
            match (target, command.as_str()) {
                // Healthy node: quota is a partial failure that still carries data.
                (NodeTarget::Wsl { .. }, "status") => {
                    let mut status = status_data(true);
                    let mut accounts = status["accounts"].as_array().unwrap().clone();
                    accounts.push(
                        json!({"provider":"agy","alias":"spare","scope":null,"active":false}),
                    );
                    set_roster(&mut status, json!(accounts));
                    Ok(output(
                        ExitCode::Success as i32,
                        &envelope("status", true, status, None),
                    ))
                }
                (NodeTarget::Wsl { .. }, "quota") => {
                    assert!(
                        matches!(args[2].as_str(), "agy" | "magpie"),
                        "pending shared Codex must never be queried"
                    );
                    Ok(output(
                        ExitCode::PartialFailure as i32,
                        &envelope(
                            "quota",
                            true,
                            json!({ "codex": [], "agy": [], "magpie": null }),
                            None,
                        ),
                    ))
                }
                (NodeTarget::Wsl { .. }, "accounts") => Ok(output(
                    ExitCode::Success as i32,
                    &envelope(
                        "accounts",
                        true,
                        json!({ "accounts": [
                            { "provider": "codex", "alias": "primary", "scope": "headless", "codex_home": "/home/a", "email": null, "active": true },
                            { "provider": "agy", "alias": "active", "scope": null, "codex_home": null, "email": "a@example.com", "active": true },
                            { "provider": "agy", "alias": "spare", "scope": null, "codex_home": null, "email": "b@example.com", "active": false }
                        ] }),
                        None,
                    ),
                )),
                // One field fails on an otherwise healthy node.
                (NodeTarget::Wsl { .. }, "doctor") => Ok(output(
                    ExitCode::GeneralError as i32,
                    &envelope(
                        "doctor",
                        false,
                        json!(null),
                        Some(
                            json!({ "code": "COMMAND_FAILED", "message": "codex missing", "details": null }),
                        ),
                    ),
                )),
                // Offline node: every call fails at the transport level.
                (NodeTarget::Ssh { .. }, _) => Err(TransportError::Timeout(30)),
                (target, command) => panic!("unexpected call {command} on {target:?}"),
            }
        });

        let mut disabled = node(
            "old",
            NodeTarget::Ssh {
                host: "old".into(),
                user: None,
            },
        );
        disabled.enabled = false;
        let nodes = [
            node("wsl-ubuntu", wsl_ubuntu()),
            node("ssh-office", ssh_office()),
            disabled,
        ];
        let snapshot = FleetService::new(&transport).query(&nodes);

        assert_eq!(snapshot.nodes.len(), 2, "disabled nodes are skipped");
        let ubuntu = &snapshot.nodes[0];
        assert_eq!(ubuntu.node.id, "wsl-ubuntu");
        assert!(ubuntu.reachable);
        assert_eq!(
            ubuntu.host.as_ref().map(|host| host.hostname.as_str()),
            Some("fixture")
        );
        assert!(ubuntu.status.ok);
        assert_eq!(ubuntu.status.exit_code, Some(0));
        assert!(!ubuntu.quota.ok);
        assert_eq!(ubuntu.quota.exit_code, Some(5));
        assert!(ubuntu.quota.data.is_some());
        assert!(ubuntu.accounts.ok);
        assert!(ubuntu.doctor.ok && ubuntu.doctor.data.is_none());
        let diagnostic = FleetService::new(&transport).query_doctor(&ubuntu.node);
        assert!(!diagnostic.ok);
        assert_eq!(
            diagnostic.error.as_deref(),
            Some("COMMAND_FAILED: codex missing")
        );

        let office = &snapshot.nodes[1];
        assert_eq!(office.node.id, "ssh-office");
        assert!(!office.reachable);
        assert!(office.host.is_none());
        for outcome in [
            &office.status.error,
            &office.quota.error,
            &office.accounts.error,
        ] {
            assert_eq!(outcome.as_deref(), Some("command timed out after 30s"));
        }

        assert_eq!(
            snapshot.summary,
            FleetSummary {
                total_nodes: 2,
                online_nodes: 1,
                pending_recovery_nodes: 1,
                codex_slots_count: 1,
                agy_accounts_count: 2,
            }
        );
        assert!(!snapshot.generated_at.is_empty());
    }

    #[test]
    fn bounded_concurrency_still_returns_every_node_in_order() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let command = args.get(1).cloned().unwrap_or_default();
            let body = match command.as_str() {
                "status" => envelope("status", true, status_data(false), None),
                "quota" => envelope(
                    "quota",
                    true,
                    json!({ "codex": [], "agy": [], "magpie": null }),
                    None,
                ),
                "accounts" => envelope("accounts", true, json!({ "accounts": [] }), None),
                _ => envelope("doctor", true, json!({ "checks": [] }), None),
            };
            Ok(output(0, &body))
        });
        let nodes = (0..5)
            .map(|index| node(&format!("node-{index}"), wsl_ubuntu()))
            .collect::<Vec<_>>();
        let snapshot = FleetService::new(&transport)
            .with_concurrency(2)
            .query(&nodes);
        assert_eq!(
            snapshot
                .nodes
                .iter()
                .map(|node| node.node.id.as_str())
                .collect::<Vec<_>>(),
            ["node-0", "node-1", "node-2", "node-3", "node-4"]
        );
        assert_eq!(snapshot.summary.total_nodes, 5);
        assert_eq!(snapshot.summary.online_nodes, 5);
        assert_eq!(snapshot.summary.codex_slots_count, 5);
    }

    #[test]
    fn an_unparsable_reply_marks_only_that_field() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            Ok(match args.get(1).map(String::as_str) {
                Some("status") => output(0, &envelope("status", true, status_data(false), None)),
                Some("quota") => output(1, "boom"),
                Some("accounts") => output(
                    0,
                    &envelope("accounts", true, json!({ "accounts": [] }), None),
                ),
                _ => output(0, &envelope("doctor", true, json!({ "checks": [] }), None)),
            })
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        let node = &snapshot.nodes[0];
        assert!(node.reachable);
        assert!(node.status.ok);
        assert!(!node.quota.ok);
        assert!(node
            .quota
            .error
            .as_deref()
            .unwrap()
            .contains("no JSON envelope"));
        assert!(node.accounts.ok);
        assert!(node.doctor.ok);
        assert_eq!(
            node.quota.exit_code,
            Some(1),
            "actual process exit retained"
        );
        assert!(node.quota.data.is_none());
        assert!(node
            .quota
            .evidence
            .iter()
            .any(|proof| proof.source == CallSource::Actual
                && proof.stage == CallStage::Decode
                && proof.certainty == CallCertainty::Uncertain
                && proof.exit_code == Some(1)));
    }

    #[test]
    fn applies_the_quota_timeout_and_the_local_annotations_file() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let body = match args.get(1).map(String::as_str) {
                Some("status") => envelope("status", true, status_data(false), None),
                Some("quota") => envelope(
                    "quota",
                    true,
                    json!({ "codex": [], "agy": [], "magpie": null }),
                    None,
                ),
                Some("accounts") => envelope("accounts", true, json!({ "accounts": [] }), None),
                _ => envelope("doctor", true, json!({ "checks": [] }), None),
            };
            Ok(output(0, &body))
        });
        let config = PathBuf::from(r"C:\annotations.toml");
        let nodes = [
            node("local", NodeTarget::Local),
            node("wsl-ubuntu", wsl_ubuntu()),
        ];
        let snapshot = FleetService::new(&transport)
            .with_quota_timeout(45)
            .with_local_config(Some(config.clone()))
            .query(&nodes);
        assert_eq!(snapshot.nodes.len(), 2);

        for (target, request) in transport.requests() {
            let args = request_args(&request);
            let is_local = target == NodeTarget::Local;
            let has_config = args
                .windows(2)
                .any(|pair| pair[0] == "--config" && pair[1] == config.to_string_lossy().as_ref());
            assert_eq!(
                has_config, is_local,
                "only the local machine can see the annotations file: {args:?}"
            );
            let command = args
                .iter()
                .find(|arg| matches!(arg.as_str(), "status" | "quota" | "accounts" | "doctor"))
                .cloned()
                .unwrap_or_default();
            if command == "quota" {
                assert_eq!(request.timeout_secs, Some(45));
                assert!(args
                    .windows(2)
                    .any(|pair| pair[0] == "--timeout-secs" && pair[1] == "30"));
            } else {
                assert_ne!(
                    request.timeout_secs,
                    Some(45),
                    "only quota takes the override"
                );
            }
        }
    }

    #[test]
    fn empty_fleets_produce_zeroed_summaries() {
        let transport = MockTransport::new(|_, _| Ok(output(0, "{}")));
        let snapshot = FleetService::new(&transport).query(&[]);
        assert!(snapshot.nodes.is_empty());
        assert_eq!(snapshot.summary, FleetSummary::default());
    }

    #[test]
    fn panic_before_verified_overview_stops_all_secondary_provider_queries() {
        let transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "status", "--overview", "--independent-providers"]
            );
            panic!("status fixture");
        })
        .with_script_handler(|_, _| {
            Ok(output(
                0,
                "ACCT_PROBE os=wsl\nACCT_PROBE acctPath=/fixture/acct\n",
            ))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        let node = &snapshot.nodes[0];
        assert!(!node.status.ok && !node.quota.ok && !node.accounts.ok);
        assert!(node.reachable && node.doctor.data.is_none());
        assert!(node.provider_error(AccountProvider::Codex).is_some());
        assert!(node.provider_error(AccountProvider::Agy).is_some());
        assert_eq!(snapshot.summary.agy_accounts_count, 0);
        assert_eq!(snapshot.summary.online_nodes, 1);
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn fence_only_pending_blocks_codex_without_inventing_legacy_journal() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => {
                    let mut status = status_data(true);
                    // The fence can precede journal creation or outlive the journal.
                    status["independent_providers"]["codex"]["recovery"]["sources"][0] =
                        fixture_marker("codex", false)["recovery"]["sources"][0].clone();
                    status["pending_transactions"] = json!([]);
                    status
                }
                "quota" => {
                    assert!(matches!(args[2].as_str(), "agy" | "magpie"));
                    json!({"codex":[],"agy":[],"magpie":null})
                }
                _ => panic!("unexpected provider read"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let snapshot =
            FleetService::new(&transport).query_node(&node("fixture", NodeTarget::Local));
        assert!(snapshot.status.ok && snapshot.accounts.ok);
        let status = snapshot.status.data.as_ref().unwrap();
        assert!(status.recovery_required);
        assert!(status.pending_transactions.is_empty());
        let marker = status.independent_providers.as_ref().unwrap();
        assert_eq!(marker.codex.recovery.shared_state(), RecoveryState::Pending);
        assert!(marker.codex.recovery.can_review_shared_recovery());
        assert!(snapshot
            .quota
            .evidence
            .iter()
            .any(|proof| proof.command.as_deref() == Some("quota codex")
                && proof.certainty == CallCertainty::NotDispatched));
        assert_eq!(transport.calls().len(), 3);
    }

    #[test]
    fn contradictory_legacy_journal_projection_never_authorizes_provider_reads() {
        let wrong_projections = [
            (true, json!([])),
            (
                false,
                json!([{"provider":"codex","id":"codex-transaction-journal","stage":"pending"}]),
            ),
            (
                true,
                json!([{"provider":"agy","id":"agy-transaction.json","stage":"pending"}]),
            ),
            (
                true,
                json!([{"provider":"codex","id":"codex-transaction-journal","stage":"pending"},
                {"provider":"codex","id":"codex-transaction-journal","stage":"pending"}]),
            ),
            (
                true,
                json!([{"provider":"codex","id":"wrong-marker","stage":"pending"}]),
            ),
            (
                true,
                json!([{"provider":"codex","id":"codex-transaction-journal","stage":"apply"}]),
            ),
        ];
        for (pending, projection) in wrong_projections {
            let transport = MockTransport::new(move |_, request| {
                assert_eq!(
                    request_args(request),
                    ["--json", "status", "--overview", "--independent-providers"]
                );
                let mut status = status_data(pending);
                status["pending_transactions"] = projection.clone();
                Ok(output(0, &envelope("status", true, status, None)))
            });
            let snapshot =
                FleetService::new(&transport).query_node(&node("fixture", NodeTarget::Local));
            assert!(!snapshot.status.ok);
            assert!(snapshot.provider_error(AccountProvider::Codex).is_some());
            assert!(snapshot.provider_error(AccountProvider::Agy).is_some());
            assert!(snapshot.quota.data.is_none());
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn contradictory_recovery_flag_does_not_authorize_a_provider_read() {
        let transport = MockTransport::new(|_, request| {
            assert_eq!(
                request_args(request),
                ["--json", "status", "--overview", "--independent-providers"]
            );
            let mut status = status_data(true);
            status["recovery_required"] = json!(false);
            Ok(output(0, &envelope("status", true, status, None)))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        assert!(!snapshot.nodes[0].status.ok);
        assert!(snapshot.nodes[0]
            .provider_error(AccountProvider::Codex)
            .is_some());
        assert!(snapshot.nodes[0]
            .provider_error(AccountProvider::Agy)
            .is_some());
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn failures_without_data_report_a_reason() {
        let outcome: NodeCallOutcome<StatusData> =
            NodeCallOutcome::failure("node is offline".to_string());
        assert!(!outcome.ok);
        assert_eq!(outcome.error.as_deref(), Some("node is offline"));

        let transport = MockTransport::static_output(
            1,
            &envelope(
                "status",
                false,
                Value::Null,
                Some(json!({"code":"IO_ERROR","message":"cannot read","details":null})),
            ),
            "ignored when an error is present",
        );
        let response = AcctClient::for_node(&transport, &node("fixture", NodeTarget::Local))
            .status()
            .unwrap();
        let outcome: NodeCallOutcome<StatusData> = NodeCallOutcome::from_response(response);
        assert!(!outcome.ok);
        assert_eq!(outcome.error.as_deref(), Some("IO_ERROR: cannot read"));
        assert_eq!(outcome.exit_code, Some(1));
        assert_eq!(outcome.evidence.len(), 1);
        assert_eq!(outcome.evidence[0].source, CallSource::Actual);
        assert_eq!(
            outcome.evidence[0].certainty,
            CallCertainty::ConfirmedFailure
        );
        assert_eq!(outcome.evidence[0].error.as_ref().unwrap().code, "IO_ERROR");
    }
}
