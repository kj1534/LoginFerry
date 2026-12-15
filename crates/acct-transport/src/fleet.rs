//! Fleet aggregation for the desktop UI: one snapshot over every enabled managed node.
//!
//! Nodes are queried concurrently with a bounded thread pool. A slow, offline or partially
//! failing node only marks its own fields as errors; the rest of the fleet still returns.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use acct_protocol::{
    error_codes, AccountProvider, AccountsData, AccountsListData, DoctorData, Envelope, ErrorInfo,
    ExitCode, HostInfo, MagpieQuotaData, QuotaData, StatusData,
};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use url::{Host, Url};

use crate::{
    client::{AcctClient, AcctResponse, QuotaScope, QuotaTarget, QUOTA_TIMEOUT_SECS},
    discovery::{self, DeviceConnectivity, DeviceState},
    parallel_map, redact, ManagedNode, NodeTarget, Transport, TransportError,
};

/// Default number of nodes queried at the same time.
pub const DEFAULT_CONCURRENCY: usize = 4;

/// Result of one `acct` call on one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeCallOutcome<T> {
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
    pub exit_code: Option<i32>,
}

impl<T> NodeCallOutcome<T> {
    /// Mark the call as failed without any data.
    pub fn failure(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(redact::redact_text(&message.into(), &[])),
            exit_code: None,
        }
    }

    pub fn from_response(response: AcctResponse<T>) -> Self {
        let ok = response.ok();
        let mut error = response.error_message();
        let AcctResponse {
            envelope,
            exit_code,
            stderr,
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
        }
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
}

impl NodeSnapshot {
    pub fn from_connectivity(node: &ManagedNode, connectivity: DeviceConnectivity) -> Self {
        let message = connectivity
            .summary
            .as_deref()
            .unwrap_or("Additional details were not requested");
        Self {
            node: node.clone(),
            reachable: connectivity.state != DeviceState::Unreachable,
            host: None,
            status: NodeCallOutcome::failure(message),
            quota: NodeCallOutcome::failure(message),
            accounts: NodeCallOutcome::failure(message),
            doctor: NodeCallOutcome::failure(message),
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
        let result = call(|| client.overview());
        let (connectivity, can_query) = match &result {
            Ok(response) if response.ok() => (DeviceConnectivity::ready(), true),
            Ok(response) => (
                DeviceConnectivity::failed(
                    DeviceState::AcctError,
                    &TransportError::protocol(
                        response
                            .error_message()
                            .unwrap_or_else(|| "acct status failed".into()),
                        &response.stderr,
                    ),
                ),
                true,
            ),
            Err(error)
                if matches!(node.target, NodeTarget::Ssh { .. })
                    && discovery::ssh_connection_failed(error) =>
            {
                (
                    DeviceConnectivity::failed(DeviceState::Unreachable, error),
                    false,
                )
            }
            Err(error) => {
                let probe = call(|| {
                    Ok(discovery::probe_connectivity(
                        self.transport,
                        node,
                        self.local_acct_bin.as_deref(),
                    ))
                });
                match probe {
                    Ok(Some(connectivity)) if connectivity.state != DeviceState::Ready => {
                        (connectivity, false)
                    }
                    Ok(Some(_)) => (
                        DeviceConnectivity::failed(DeviceState::AcctError, error),
                        true,
                    ),
                    _ => (
                        DeviceConnectivity::failed(DeviceState::Unreachable, error),
                        true,
                    ),
                }
            }
        };
        NodeStatus {
            result,
            connectivity,
            can_query,
        }
    }

    fn query_details<'n>(&self, node: &'n ManagedNode, mut status: NodeStatus) -> NodeDetails<'n> {
        let accounts = self.query_accounts(node, &mut status);
        NodeDetails {
            node,
            status,
            accounts,
        }
    }

    fn query_accounts(
        &self,
        node: &ManagedNode,
        status: &mut NodeStatus,
    ) -> CallResult<AccountsData> {
        if !status.can_query {
            return Err(status.skipped());
        }
        if let Ok(response) = &mut status.result {
            if response.ok() {
                if let Some(accounts) = response
                    .envelope
                    .data
                    .as_mut()
                    .and_then(|d| d.accounts.take())
                {
                    return Ok(AcctResponse {
                        envelope: Envelope::success(
                            "accounts",
                            response.envelope.host.clone(),
                            response.envelope.generated_at.clone(),
                            AccountsData::List(AccountsListData { accounts }),
                        ),
                        exit_code: response.exit_code,
                        stderr: String::new(),
                    });
                }
            }
        }
        // An older remote can still supply a roster independently of its status call.
        call(|| self.client(node).accounts_list(None))
    }

    /// A roster edit needs the device state immediately. Leave quota and secondary details for refresh.
    pub fn inspect_node(&self, node: &ManagedNode) -> NodeSnapshot {
        let status = self.query_status(node);
        let skipped = status.skipped();
        NodeDetails {
            node,
            accounts: Err(status.skipped()),
            status,
        }
        .finish(outcome(Err(skipped)), None)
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

    /// Version checks can start provider binaries. Only run them on request.
    pub fn query_doctor(&self, node: &ManagedNode) -> NodeCallOutcome<DoctorData> {
        outcome(call(|| self.client(node).doctor()))
    }

    fn quota_gateways(
        &self,
        node: &ManagedNode,
        gateways: &[String],
    ) -> Option<CallResult<QuotaData>> {
        call(|| {
            self.client(node)
                .with_timeout(self.quota_timeout_secs)
                .quota_gateways(gateways)
        })
        .transpose()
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
            return self.quota_all(detail.node);
        }
        let magpie = if primary_gateways.is_empty() {
            None
        } else {
            let Some(result) = self.quota_gateways(detail.node, primary_gateways) else {
                return self.quota_all(detail.node);
            };
            Some(result)
        };
        let (codex, agy) = std::thread::scope(|scope| {
            let agy = scope.spawn(|| self.quota(detail.node, QuotaTarget::Agy));
            let codex = (!detail.no_codex_accounts())
                .then(|| self.quota(detail.node, QuotaTarget::Codex))
                .filter(|result| !no_matching_codex_accounts(result));
            (codex, agy.join().expect("AGY quota worker"))
        });
        let host = codex
            .as_ref()
            .and_then(response_host)
            .or_else(|| response_host(&agy))
            .or_else(|| magpie.as_ref().and_then(response_host))
            .cloned();
        (merge_provider_quotas(codex, agy, magpie), host)
    }

    /// Refresh connectivity and accounts without running diagnostics or quota RPCs.
    /// The client retains its previous quota snapshot, including its original timestamp.
    pub fn query_node_state(&self, node: &ManagedNode) -> NodeSnapshot {
        self.query_details(node, self.query_status(node))
            .finish(NodeCallOutcome::failure("Quota was not requested"), None)
    }

    /// Query one node, whatever its persisted `enabled` flag.
    pub fn query_node(&self, node: &ManagedNode) -> NodeSnapshot {
        let mut status = self.query_status(node);
        let (accounts, quota, host) = std::thread::scope(|scope| {
            let can_query = status.can_query;
            let quota = scope.spawn(move || can_query.then(|| self.quota_all(node)));
            let accounts = self.query_accounts(node, &mut status);
            let (quota, host) = quota
                .join()
                .expect("quota worker")
                .unwrap_or_else(|| (outcome(Err(status.skipped())), None));
            (accounts, quota, host)
        });
        NodeDetails {
            node,
            status,
            accounts,
        }
        .finish(quota, host)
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
        let retry_counts = gateway_counts(&gateways, nodes.len());
        // An unfiltered retry on an older CLI can supply results for multiple gateways.
        let mut unfiltered_retries = vec![None; nodes.len()];
        let magpie_gateways = gateways
            .into_iter()
            .map(|mut gateway| {
                gateway.members.sort_unstable();
                let mut source = gateway.primary;
                let mut data = gateway.result(&nodes[source].quota);
                if data.error.is_some() {
                    for &index in &gateway.members {
                        if index == gateway.primary || nodes[index].host.is_none() {
                            continue;
                        }
                        source = index;
                        let node = &nodes[index];
                        data = match gateway.data(&node.quota) {
                            Some(data) if data.error.is_none() => data.clone(),
                            _ => {
                                let unfiltered = &mut unfiltered_retries[index];
                                let targeted = if retry_counts[index] > 1 && unfiltered.is_none() {
                                    self.quota_gateways(
                                        &node.node,
                                        std::slice::from_ref(&gateway.url),
                                    )
                                } else {
                                    None
                                };
                                match targeted {
                                    Some(result) => gateway.result(&outcome(result)),
                                    None => gateway.result(unfiltered.get_or_insert_with(|| {
                                        outcome(self.quota(&node.node, QuotaTarget::Magpie))
                                    })),
                                }
                            }
                        };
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
    fn skipped(&self) -> TransportError {
        TransportError::protocol(
            self.connectivity
                .summary
                .as_deref()
                .unwrap_or("Additional details were not requested"),
            "",
        )
    }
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

    fn no_codex_accounts(&self) -> bool {
        self.status().is_some_and(|status| status.providers.codex.active.is_none() && status.providers.codex.headless_slots.is_empty())
            && self.accounts.as_ref().is_ok_and(|response| {
                response.ok() && matches!(&response.envelope.data, Some(AccountsData::List(list))
                    if list.accounts.iter().all(|account| account.provider != AccountProvider::Codex))
            })
    }

    fn finish(
        self,
        quota: NodeCallOutcome<QuotaData>,
        quota_host: Option<HostInfo>,
    ) -> NodeSnapshot {
        let host = response_host(&self.status.result)
            .cloned()
            .or(quota_host)
            .or_else(|| response_host(&self.accounts).cloned());
        let mut connectivity = self.status.connectivity;
        if host.is_some() && connectivity.state == DeviceState::Unreachable {
            connectivity.state = DeviceState::AcctError;
        }
        NodeSnapshot {
            node: self.node.clone(),
            reachable: connectivity.state != DeviceState::Unreachable,
            connectivity,
            host,
            status: outcome(self.status.result),
            quota,
            accounts: outcome(self.accounts),
            doctor: NodeCallOutcome {
                ok: true,
                data: None,
                error: None,
                exit_code: None,
            },
        }
    }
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
    agy: CallResult<QuotaData>,
    magpie: Option<CallResult<QuotaData>>,
) -> NodeCallOutcome<QuotaData> {
    // Keep the structured error before converting the envelope to a display string.
    let failure = |call: &CallResult<QuotaData>| match call {
        Ok(response) if response.envelope.data.is_none() => response.envelope.error.clone(),
        Err(error) => Some(ErrorInfo {
            code: error_codes::COMMAND_FAILED.into(),
            message: redact::redact_text(&error.to_string(), &[]),
            details: None,
        }),
        _ => None,
    };
    let codex_error = codex.as_ref().and_then(failure);
    let agy_error = failure(&agy);
    let magpie_error = magpie.as_ref().and_then(failure);
    let codex = codex.map(outcome);
    let agy = outcome(agy);
    let magpie = magpie.map(outcome);
    let calls = || {
        [codex.as_ref(), Some(&agy), magpie.as_ref()]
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
    NodeCallOutcome {
        ok,
        error,
        exit_code,
        data: has_data.then(|| {
            let mut data = magpie.and_then(|call| call.data).unwrap_or_default();
            if let Some(error) = magpie_error {
                data.magpie = Some(MagpieQuotaData {
                    error: Some(error),
                    ..Default::default()
                });
            }
            let codex = codex.and_then(|call| call.data).unwrap_or_default();
            let agy = agy.data.unwrap_or_default();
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
        Err(error) => NodeCallOutcome::failure(error.to_string()),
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
            "host": { "hostname": "fixture", "os": "linux", "arch": "x86_64" },
            "generated_at": "2026-12-10T06:00:00Z",
            "data": data,
            "warnings": [],
            "error": error,
        })
        .to_string()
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
    fn configured_remote_acct_errors_keep_secondary_queries_enabled() {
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
            assert!(snapshot.quota.ok && snapshot.accounts.ok && snapshot.doctor.ok);
            assert_eq!(transport.calls().len(), 3);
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
    fn individual_refresh_overlaps_quota_and_legacy_accounts() {
        let rendezvous = std::sync::Mutex::new(0);
        let arrived = std::sync::Condvar::new();
        let transport = MockTransport::new(move |_, request| {
            let args = request_args(request);
            if args[1] != "status" {
                let mut count = rendezvous.lock().unwrap();
                *count += 1;
                arrived.notify_all();
                let (count, _) = arrived
                    .wait_timeout_while(count, std::time::Duration::from_secs(3), |count| {
                        *count < 2
                    })
                    .unwrap();
                assert_eq!(*count, 2);
            }
            let data = match args[1].as_str() {
                "status" => status_data(false),
                "quota" => json!({"codex": [], "agy": []}),
                "accounts" => json!({"accounts": []}),
                "doctor" => json!({"checks": []}),
                _ => unreachable!(),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let snapshot = FleetService::new(&transport).query_node(&node("local", NodeTarget::Local));
        assert!(snapshot.quota.ok && snapshot.accounts.ok && snapshot.doctor.ok);
    }

    #[test]
    fn state_with_an_inline_roster_takes_one_call_and_skips_doctor_and_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            assert_eq!(args, ["--json", "status", "--overview"]);
            let mut data = status_data(false);
            data["accounts"] = json!([]);
            data["cli_version"] = json!("0.2.0");
            Ok(output(0, &envelope("status", true, data, None)))
        });
        let snapshot =
            FleetService::new(&transport).query_node_state(&node("local", NodeTarget::Local));
        assert_eq!(transport.calls().len(), 1);
        assert!(snapshot.status.ok && snapshot.accounts.ok && snapshot.doctor.ok);
        assert!(snapshot.doctor.data.is_none() && snapshot.quota.data.is_none());
        assert_eq!(
            snapshot.status.data.unwrap().cli_version.as_deref(),
            Some("0.2.0")
        );
        assert!(
            matches!(snapshot.accounts.data, Some(AccountsData::List(list)) if list.accounts.is_empty())
        );
    }

    #[test]
    fn legacy_overview_retries_status_but_never_starts_native_quota() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            if args
                .iter()
                .any(|arg| arg == "--overview" || arg == "--direct")
            {
                return Ok(output(
                    2,
                    &envelope(
                        &args[1],
                        false,
                        Value::Null,
                        Some(json!({
                            "code": "INVALID_ARGS", "message":"Unknown command or argument. Use --help for usage", "details":null
                        })),
                    ),
                ));
            }
            let data = match args[1].as_str() {
                "status" => status_data(false),
                "accounts" => json!({"accounts":[]}),
                _ => panic!("unexpected fallback"),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let service = FleetService::new(&transport);
        let node = node("office", ssh_office());
        let snapshot = service.query_node_state(&node);
        assert!(snapshot.status.ok && snapshot.accounts.ok);
        assert_eq!(transport.calls().len(), 3);
        let quota = service.query_quota(
            &node,
            QuotaTarget::Codex,
            &["saved".into()],
            QuotaScope::Desktop,
            false,
        );
        assert!(quota.error.unwrap().contains("请更新"));
        assert_eq!(transport.calls().len(), 4);
        let args = request_args(&transport.requests()[3].1);
        assert_eq!(
            &args[1..7],
            ["quota", "codex", "--account", "saved", "--scope", "desktop"]
        );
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
        assert_eq!(transport.calls().len(), 2);
        assert!(snapshot.doctor.data.is_none());
    }

    fn ssh_office() -> NodeTarget {
        NodeTarget::Ssh {
            host: "office".into(),
            user: None,
        }
    }

    fn status_data(pending: bool) -> Value {
        json!({
            "providers": {
                "codex": { "active": "primary", "headless_slots": [{ "alias": "primary", "codex_home": "/home/a" }] },
                "agy": { "active": "active" },
                "magpie": { "configured": true, "gateway": "http://gw:3425/v1", "error": null }
            },
            "recovery_required": pending,
            "pending_transactions": if pending { json!([{ "provider": "codex", "id": "t1", "stage": "apply" }]) } else { json!([]) },
            "services": [],
            "processes": []
        })
    }

    fn magpie_status(url: &str, legacy: bool) -> Value {
        let mut data = status_data(false);
        data["providers"]["magpie"] = json!({"configured": true, "gateway": url, "error": null});
        if !legacy {
            data["providers"]["magpie"]["gateways"] = json!([{"url": url, "name": "Office"}]);
        }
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
                        status["providers"]["codex"]["active"] = Value::Null;
                        if !local && !active_codex {
                            status["providers"]["codex"] =
                                json!({"active": null, "headless_slots": []});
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
                                ))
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
    fn mixed_gateway_membership_queries_each_primary_and_supports_older_clis() {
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
                        let gateways = if local {
                            vec![magpie_data(shared, "shared-model", None)]
                        } else {
                            assert!(legacy);
                            vec![
                                magpie_data(shared, "duplicate", None),
                                magpie_data(exclusive, "exclusive-model", None),
                            ]
                        };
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
                    "quota" if !legacy && !local => json!({"codex": [], "agy": []}),
                    _ => panic!("unexpected call: {args:?}"),
                };
                Ok(output(0, &envelope(&args[1], true, data, None)))
            });
            let nodes = [node("local", NodeTarget::Local), node("wsl", wsl_ubuntu())];
            let snapshot = FleetService::new(&transport).query(&nodes);
            let local = NodeTarget::Local.endpoint();
            let wsl = wsl_ubuntu().endpoint();
            let mut expected = vec![(local, "all".into()), (wsl.clone(), "magpie".into())];
            if legacy {
                expected.push((wsl, "all".into()));
            } else {
                expected.extend([(wsl.clone(), "codex".into()), (wsl, "agy".into())]);
            }
            expected.sort();
            assert_eq!(quota_calls(&transport), expected);
            assert!(snapshot.nodes.iter().all(|node| node.quota.ok));
            assert_eq!(
                snapshot
                    .magpie_gateways
                    .iter()
                    .map(|gateway| (
                        gateway.gateway.as_str(),
                        gateway.queried_node_id.as_deref(),
                        gateway.data.models[0].as_str(),
                    ))
                    .collect::<Vec<_>>(),
                [
                    (shared, Some("local"), "shared-model"),
                    (exclusive, Some("wsl"), "exclusive-model")
                ],
            );
        }
    }

    #[test]
    fn failed_magpie_query_falls_back_in_managed_order() {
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
                (ssh_office(), None),
                (wsl_ubuntu(), Some(urls[1].into())),
            ]
        );
        assert_eq!(snapshot.magpie_gateways.len(), urls.len());
        for (gateway, url) in snapshot.magpie_gateways.iter().zip(urls) {
            assert_eq!(gateway.key, url);
            assert_eq!(gateway.node_ids, ["wsl", "ssh", "local"]);
            assert_eq!(gateway.queried_node_id.as_deref(), Some("ssh"));
            assert!(gateway.data.error.is_none());
            assert_eq!(gateway.data.models, ["fallback"]);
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
            failed(3, "RECOVERY_REQUIRED"),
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
    fn collects_legacy_quota_even_when_status_fails() {
        let url = "https://legacy.example/v1";
        let transport = MockTransport::new(move |_, request| {
            let args = request_args(request);
            let data = match args[1].as_str() {
                "status" => return Err(TransportError::Timeout(30)),
                "quota" => json!({"codex": [], "agy": [], "magpie": magpie_data(url, "old", None)}),
                "accounts" => json!({"accounts": []}),
                _ => json!({"checks": []}),
            };
            Ok(output(0, &envelope(&args[1], true, data, None)))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        assert!(!snapshot.nodes[0].status.ok);
        assert_eq!(
            quota_calls(&transport),
            [(wsl_ubuntu().endpoint(), "all".into())]
        );
        let gateway = &snapshot.magpie_gateways[0];
        assert_eq!(gateway.node_ids, ["one"]);
        assert_eq!(gateway.queried_node_id.as_deref(), Some("one"));
        assert_eq!(gateway.data.models, ["old"]);
    }

    #[test]
    fn aggregates_nodes_and_isolates_per_node_and_per_field_failures() {
        let transport = MockTransport::new(|target, request| {
            let args = request_args(request);
            let command = args.get(1).cloned().unwrap_or_default();
            match (target, command.as_str()) {
                // Healthy node: quota is a partial failure that still carries data.
                (NodeTarget::Wsl { .. }, "status") => Ok(output(
                    ExitCode::Success as i32,
                    &envelope("status", true, status_data(true), None),
                )),
                (NodeTarget::Wsl { .. }, "quota") => Ok(output(
                    ExitCode::PartialFailure as i32,
                    &envelope(
                        "quota",
                        true,
                        json!({ "codex": [], "agy": [], "magpie": null }),
                        None,
                    ),
                )),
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
        assert_eq!(node.quota.exit_code, None, "transport-level failure");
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
    fn a_call_panic_or_wrong_account_variant_only_fails_that_field() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            let command = args[1].as_str();
            let data = match command {
                "status" => panic!("status fixture"),
                "quota" => json!({ "codex": [], "agy": [], "magpie": null }),
                "accounts" => json!({"action": "save", "provider": "agy", "alias": "fixture"}),
                _ => json!({ "checks": [] }),
            };
            Ok(output(0, &envelope(command, true, data, None)))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        let node = &snapshot.nodes[0];
        assert!(!node.status.ok);
        assert!(node.reachable && node.quota.ok && node.doctor.ok);
        assert!(!node.accounts.ok);
        assert!(node
            .accounts
            .error
            .as_deref()
            .unwrap()
            .contains("account action"));
        assert_eq!(snapshot.summary.agy_accounts_count, 0);
        assert_eq!(snapshot.summary.online_nodes, 1);
    }

    #[test]
    fn counts_a_pending_transaction_even_when_the_flag_is_false() {
        let transport = MockTransport::new(|_, request| {
            let args = request_args(request);
            if args[1] != "status" {
                return Ok(output(1, "failure"));
            }
            let mut status = status_data(true);
            status["recovery_required"] = json!(false);
            Ok(output(0, &envelope("status", true, status, None)))
        });
        let snapshot = FleetService::new(&transport).query(&[node("one", wsl_ubuntu())]);
        assert_eq!(snapshot.summary.pending_recovery_nodes, 1);
    }

    #[test]
    fn failures_without_data_report_a_reason() {
        let outcome: NodeCallOutcome<StatusData> =
            NodeCallOutcome::failure("node is offline".to_string());
        assert!(!outcome.ok);
        assert_eq!(outcome.error.as_deref(), Some("node is offline"));

        let response = AcctResponse {
            envelope: acct_protocol::Envelope::failure(
                "status",
                HostInfo {
                    hostname: "fixture".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                },
                "2026-12-10T06:00:00Z",
                acct_protocol::ErrorInfo {
                    code: "IO_ERROR".into(),
                    message: "cannot read".into(),
                    details: None,
                },
                None,
            ),
            exit_code: Some(1),
            stderr: "ignored when an error is present".into(),
        };
        let outcome: NodeCallOutcome<StatusData> = NodeCallOutcome::from_response(response);
        assert!(!outcome.ok);
        assert_eq!(outcome.error.as_deref(), Some("IO_ERROR: cannot read"));
        assert_eq!(outcome.exit_code, Some(1));
    }
}
