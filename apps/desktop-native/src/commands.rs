//! 原生桌面同步应用服务。
//!
//! 桌面壳不含业务逻辑：查额、诊断、预热、切号、恢复、服务控制、账号槽位操作与终端、
//! Chrome 打开全部委托给 `acct-transport`；这里只负责参数搬运、结果映射成前端契约，
//! 以及把桌面端自己的操作记录写入 `operations.jsonl`。
//!
//! 每个命令都有一个同名 `*_with` 函数承载真正的编排逻辑，命令本体只补上存储定位与
//! 参数绑定，调用线程由原生桌面 worker 管理，因此单元测试可以用 [`MockTransport`](crate::test_support::MockTransport)
//! 直接验证委托关系，无需任何真实设备或 `acct` 可执行文件。

pub(crate) mod agy_switch_intent;
pub mod automation;
pub(crate) mod batch_switch;
pub mod maintenance;
mod peer_host;
pub(crate) mod switch_intent;
mod tool_maintenance;
pub(crate) use peer_host::{
    agent_local_binding, agent_local_discover, agent_local_identity, agent_local_init,
    agent_local_inspection, agent_local_join, agent_local_open_terminal, agent_local_resume,
    agent_local_rotate, host_attach_ssh, host_cancel_enrollment, host_check_existing, host_init,
    host_invite, host_open_terminal, host_overview, host_reconcile_rotation,
    host_reconfigure_unpaired, host_release_enrollment, host_resume_ssh, host_review_ssh,
    host_revoke, host_rotate_ssh, host_ssh_lifecycle, HostAttachOutcome, HostAttachResult,
    HostEnrollmentAnchor, HostRotationOutcome, HostSshTarget, LocalAgentReview,
    SshEnrollmentReview,
};
pub(crate) use tool_maintenance::{
    agy_credential_layout, cli_review_ready, inspect_cli_tools, upgrade_cli_tool, ToolInspection,
};

use std::path::{Path, PathBuf};

use acct_protocol::{
    AccountAction, AccountProvider, AccountScope, AccountsData, AgyLoginReceiptData,
    AgyProjectNoteData, DoctorData, JobResumePlan, JobsListData, QuotaData, RecoverData,
    ScheduleWarmupData, ServiceAction, ServiceData, StateBackend, SwitchData, SwitchScope,
    WakeupPlanData, WarmupData,
};
use acct_transport::{
    chrome::{self, ChromeOpenRequest, ChromeOpenResult, ChromeProfileInfo},
    client::{
        provider_name, service_action_name, switch_scope_name, AcctClient, AcctResponse,
        QuotaScope, QuotaTarget,
    },
    discovery::{self, DeviceState, DiscoveryCandidate, ProbeCandidateResult},
    fleet::{
        CallCertainty, CallEvidence, CallStage, FleetService, FleetSnapshot, NodeCallOutcome,
        NodeSnapshot, DEFAULT_CONCURRENCY,
    },
    install::{self, InstallAcctError, InstallAcctRequest, InstallAcctResult},
    process,
    redact::redact_text,
    terminal::{self, TerminalAction},
    LocalTransport, ManagedNode, MultiTransport, NodeTarget, SshTransport, Transport,
    TransportError, WslTransport,
};
use serde::{Deserialize, Serialize};

use crate::store::{
    DesktopPreferences, DesktopStore, MagpieAnnotationsState, OperationRecord, StoreError,
};

/* ------------------------------------------------------------------ */
/* 请求体                                                              */
/* ------------------------------------------------------------------ */

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchCodexRequest {
    pub node_id: String,
    pub alias: String,
    pub scope: Option<SwitchScope>,
    pub source_owner: Option<String>,
    pub state_backend: Option<StateBackend>,
    pub dry_run: bool,
    #[serde(default)]
    pub expected_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchAgyRequest {
    pub node_id: String,
    pub alias: String,
    pub force_stop_external: bool,
    pub dry_run: bool,
    #[serde(default)]
    pub expected_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmupRequest {
    #[serde(default)]
    pub explicit_manual: bool,
    pub node_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleWarmupEnableRequest {
    pub node_id: String,
    #[serde(default)]
    pub after_reset: bool,
    pub interval_mins: Option<u32>,
    #[serde(default)]
    pub jitter_mins: u32,
    pub cron: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub all: bool,
    /// The exact user-reviewed headless roster (empty/missing is rejected).
    pub expected_targets: Vec<acct_protocol::WarmupTargetExpectation>,
}

pub(crate) fn warmup_target_expectation(
    entry: &acct_protocol::AccountEntry,
) -> Option<acct_protocol::WarmupTargetExpectation> {
    use sha2::{Digest, Sha256};
    if entry.provider != AccountProvider::Codex || entry.scope != Some(AccountScope::Headless) {
        return None;
    }
    let home = entry
        .codex_home
        .as_deref()
        .filter(|home| !home.trim().is_empty() && !home.chars().any(char::is_control))?;
    let target = acct_protocol::WarmupTargetExpectation {
        alias: entry.alias.clone(),
        owner: entry.reauth_identity.clone()?,
        home_sha256: format!("{:x}", Sha256::digest(home.as_bytes())),
    };
    acct_protocol::valid_warmup_target_expectations(std::slice::from_ref(&target)).then_some(target)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAgyRequest {
    pub node_id: String,
    pub action: ServiceAction,
    pub lines: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceCodexRequest {
    pub node_id: String,
    pub action: ServiceAction,
    pub state_backend: Option<StateBackend>,
    #[serde(default)]
    pub expected_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSaveRequest {
    #[serde(default)]
    pub login_intent: Option<acct_protocol::SharedLoginIntent>,
    #[serde(default)]
    pub agy_attempt: Option<String>,
    #[serde(default)]
    pub expected_login: Option<String>,
    pub node_id: String,
    pub provider: AccountProvider,
    pub alias: String,
    pub scope: Option<AccountScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountImportRequest {
    pub node_id: String,
    pub provider: AccountProvider,
    pub path: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountVerifyRequest {
    pub node_id: String,
    pub provider: AccountProvider,
    pub alias: String,
    /// 同名桌面槽位与无头槽位并存时显式选择一侧。
    #[serde(default)]
    pub scope: Option<AccountScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRenameRequest {
    pub node_id: String,
    pub provider: AccountProvider,
    pub old_alias: String,
    pub new_alias: String,
    /// 同名桌面槽位与无头槽位并存时显式选择一侧。
    #[serde(default)]
    pub scope: Option<AccountScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRemoveRequest {
    pub node_id: String,
    pub provider: AccountProvider,
    pub alias: String,
    /// 同名桌面槽位与无头槽位并存时显式选择一侧。
    #[serde(default)]
    pub scope: Option<AccountScope>,
}

/// `provider` 与 `alias` 同时存在时打开登录终端，否则打开普通交互式 shell。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalOpenRequest {
    #[serde(default)]
    pub login_intent: Option<acct_protocol::SharedLoginIntent>,
    #[serde(default)]
    pub agy_attempt: Option<String>,
    pub node_id: String,
    pub provider: Option<AccountProvider>,
    pub alias: Option<String>,
    pub scope: Option<AccountScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagpieAnnotationsSaveRequest {
    pub text: String,
    #[serde(default)]
    pub expected_path: Option<String>,
}

/// 本机 `acct` 自动探测结果；只反映自动找到的默认 `acct`，不包含偏好里手工指定的路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalAcctProbe {
    pub found: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub error: Option<String>,
}

/* ------------------------------------------------------------------ */
/* 公共编排层                                                          */
/* ------------------------------------------------------------------ */

/// 把外部错误文本统一脱敏后交给前端。
fn error_text(error: impl std::fmt::Display) -> String {
    redact_text(&error.to_string(), &[])
}

fn store_error(error: StoreError) -> String {
    error_text(error)
}

fn open_store() -> Result<DesktopStore, String> {
    DesktopStore::new().map_err(store_error)
}

/// 偏好里的本机 `acct` 路径注入 `LocalTransport`，SSH/WSL 走各自的默认程序。
fn transport_for(preferences: &DesktopPreferences) -> MultiTransport {
    MultiTransport::new(
        LocalTransport::new(preferences.local_acct_bin_path()),
        WslTransport::new(),
        SshTransport::new(),
    )
}

fn find_node(store: &DesktopStore, node_id: &str) -> Result<ManagedNode, String> {
    store
        .nodes()
        .map_err(store_error)?
        .into_iter()
        .find(|node| node.id == node_id)
        .ok_or_else(|| error_text(format!("未知节点：{node_id}")))
}

/// `AcctResponse` → 前端契约：保留退出码与脱敏后的错误描述。
fn outcome<T>(result: Result<AcctResponse<T>, TransportError>) -> NodeCallOutcome<T> {
    match result {
        Ok(response) => NodeCallOutcome::from_response(response),
        Err(error) => NodeCallOutcome::from_transport_error(error),
    }
}

/// Only typed certainty/stage and a bounded machine code are rendered here.
/// Provider diagnostics and stderr remain in memory, not copied to UI/logs.
pub(crate) fn call_failure<T>(result: &NodeCallOutcome<T>) -> String {
    let evidence = result.evidence.last();
    let certainty = evidence
        .map(|e| e.certainty)
        .unwrap_or(CallCertainty::Uncertain);
    let boundary = evidence.is_some_and(|e| e.stage == CallStage::Boundary);
    let advice = match certainty {
        CallCertainty::NotRequested => "本次未查询或执行。",
        CallCertainty::NotDispatched => "请求未发送，请核对设备、账号或配置后再操作。",
        CallCertainty::Partial => {
            "设备仅确认部分结果。请重新读取实际状态，不要重复执行已完成部分。"
        }
        CallCertainty::ConfirmedFailure => {
            "设备返回失败。请先核对当前状态及错误原因，再决定是否重试。"
        }
        CallCertainty::ConfirmedSuccess | CallCertainty::Uncertain if boundary => {
            "设备身份、版本或回执与本次选择不一致。操作可能已执行，请先重新读取，勿重复操作。"
        }
        _ => "未收到可确认的执行结果。操作可能已执行，请先重新读取，勿重复操作。",
    };
    let error = result
        .evidence
        .iter()
        .rev()
        .filter_map(|e| e.error.as_ref())
        .find(|e| known_error_code(&e.code) != "UNCLASSIFIED");
    // Older local adapters may only return a classified prefix. This is
    // display guidance, never evidence that they actually dispatched.
    let legacy = result
        .error
        .as_deref()
        .and_then(|text| text.split_once(':'))
        .filter(|(code, _)| known_error_code(code) != "UNCLASSIFIED");
    let classification = error
        .map(|e| (known_error_code(&e.code), e.message.as_str()))
        .or_else(|| legacy.map(|(code, message)| (known_error_code(code), message.trim())));
    match classification {
        Some((code, message)) => match safe_failure_reason(code, message) {
            Some(reason) => format!("{code}: {reason} {advice}"),
            None => format!("{code}: {advice}"),
        },
        None => advice.to_owned(),
    }
}

/// Codes are a closed set, not arbitrary uppercase text from a peer.
pub(crate) fn known_error_code(code: &str) -> &'static str {
    use acct_protocol::error_codes as c;
    match code {
        c::PREFLIGHT_BLOCKED => c::PREFLIGHT_BLOCKED,
        c::RECOVERY_REQUIRED => c::RECOVERY_REQUIRED,
        c::CREDENTIAL_INVALID => c::CREDENTIAL_INVALID,
        c::INVALID_ARGS => c::INVALID_ARGS,
        c::INVALID_CONFIG => c::INVALID_CONFIG,
        c::NOT_IMPLEMENTED => c::NOT_IMPLEMENTED,
        c::LOGIN_NO_CREDENTIAL => c::LOGIN_NO_CREDENTIAL,
        c::LOGIN_SAVE_FAILED => c::LOGIN_SAVE_FAILED,
        c::LOGIN_PROVIDER_EXIT => c::LOGIN_PROVIDER_EXIT,
        c::LOGIN_PROVIDER_START_FAILED => c::LOGIN_PROVIDER_START_FAILED,
        c::AGY_CREDENTIAL_SESSION_UNAVAILABLE => c::AGY_CREDENTIAL_SESSION_UNAVAILABLE,
        c::IO_ERROR => c::IO_ERROR,
        c::COMMAND_FAILED => c::COMMAND_FAILED,
        c::INTERNAL_ERROR => c::INTERNAL_ERROR,
        c::PARTIAL_FAILURE => c::PARTIAL_FAILURE,
        c::QUOTA_FORBIDDEN => c::QUOTA_FORBIDDEN,
        c::QUOTA_RATE_LIMITED => c::QUOTA_RATE_LIMITED,
        c::QUOTA_TIMEOUT => c::QUOTA_TIMEOUT,
        c::QUOTA_NETWORK => c::QUOTA_NETWORK,
        c::QUOTA_RESPONSE => c::QUOTA_RESPONSE,
        "CODEX_BACKUP_RESTORE_PARTIAL" => "CODEX_BACKUP_RESTORE_PARTIAL",
        "TRANSPORT_TIMEOUT" => "TRANSPORT_TIMEOUT",
        "TRANSPORT_ROUTE_UNAVAILABLE" => "TRANSPORT_ROUTE_UNAVAILABLE",
        "TRANSPORT_RESPONSE_UNVERIFIED" => "TRANSPORT_RESPONSE_UNVERIFIED",
        "TRANSPORT_UNCONFIRMED" => "TRANSPORT_UNCONFIRMED",
        "SSH_HOST_KEY_UNVERIFIED" => "SSH_HOST_KEY_UNVERIFIED",
        "SSH_AUTH_UNVERIFIED" => "SSH_AUTH_UNVERIFIED",
        "UNSUPPORTED_ARGUMENT" => "UNSUPPORTED_ARGUMENT",
        "HOST_CONTEXT_CHANGED" => "HOST_CONTEXT_CHANGED",
        _ => "UNCLASSIFIED",
    }
}

/// Preserve only fixed locally understood guidance for a known typed error.
pub(crate) fn safe_failure_reason(code: &str, message: &str) -> Option<&'static str> {
    match (code, message) {
        ("PREFLIGHT_BLOCKED", "Codex processes are still running. Close them before switching accounts") =>
            Some("Codex 进程仍在运行。请退出 Codex 后重新预检。"),
        ("PREFLIGHT_BLOCKED", "Codex processes appeared again after stopping") =>
            Some("Codex 进程重新出现，请核对并退出后再操作。"),
        ("COMMAND_FAILED", "Could not find a Codex desktop launcher" | "Could not find Codex.app") =>
            Some("未找到 Codex 桌面启动程序，请核对是否已安装。"),
        ("IO_ERROR", _) => Some("设备读写失败，请检查目录权限与连接。"),
        ("AGY_CREDENTIAL_SESSION_UNAVAILABLE", _) => Some("此 Windows 登录会话无法访问 AGY 凭据管理器（1312）。请使用交互式 Windows 会话，或确认已配置的纯文件模式。"),
        ("INVALID_ARGS", "A multi-account AGY import cannot have a single alias") =>
            Some("多账号导入不支持统一别名；请保留各账号名称后重新导入。"),
        ("TRANSPORT_TIMEOUT", _) => Some("设备连接或执行超时，请核对网络及设备状态。"),
        ("TRANSPORT_ROUTE_UNAVAILABLE", _) => Some("无法连接所选设备，请核对设备地址及程序设置。"),
        ("SSH_HOST_KEY_UNVERIFIED", _) => Some("SSH 主机密钥未通过验证，请核对可信主机身份。"),
        ("SSH_AUTH_UNVERIFIED", _) => Some("SSH 登录未通过验证，请核对用户名及认证配置。"),
        ("HOST_CONTEXT_CHANGED", _) => Some("设备身份或版本已变化，请重新读取设备状态。"),
        _ => None,
    }
}

fn unsupported_requested_flag<T>(result: &NodeCallOutcome<T>) -> bool {
    result.evidence.iter().any(|e| {
        e.source == acct_transport::fleet::CallSource::Actual
            && e.certainty == CallCertainty::NotDispatched
            && e.stage == CallStage::Response
            && e.error.as_ref().is_some_and(|error| {
                error.code == "UNSUPPORTED_ARGUMENT"
                    || (error.code == "INVALID_ARGS"
                        && error.message == "Unknown command or argument. Use --help for usage")
            })
    })
}

/// Same trusted route's reported context, including every actual response.
/// Missing host on a failed transport is not evidence of a different host.
pub(crate) fn quota_context_changed(
    expected: Option<&acct_protocol::HostInfo>,
    evidence: &[CallEvidence],
) -> bool {
    use acct_protocol::HostRelation;
    use acct_transport::fleet::CallSource;
    let actual = evidence.iter().filter(|e| e.source == CallSource::Actual);
    let mut baseline = expected;
    for item in actual {
        if let Some(host) = item.host.as_ref() {
            if baseline.is_some_and(|old| old.relation(host) == HostRelation::Changed) {
                return true;
            }
            baseline = Some(host);
        }
    }
    false
}

pub(crate) fn reject_quota_context(result: &mut NodeCallOutcome<QuotaData>) {
    result.ok = false;
    result.data = None;
    result.error = Some("设备身份或版本在额度查询时发生变化；请刷新设备后重新查询。".into());
    derived_evidence(
        &mut result.evidence,
        CallCertainty::Uncertain,
        CallStage::Boundary,
    );
}

/// Merge actual observations without rewriting their source, timestamps or
/// outcome. Bound retained history; the new response itself is never truncated.
pub(crate) fn merge_evidence(previous: &mut Vec<CallEvidence>, newer: Vec<CallEvidence>) {
    const RETAINED: usize = 64;
    let keep = RETAINED.saturating_sub(newer.len());
    if previous.len() > keep {
        previous.drain(..previous.len() - keep);
    }
    previous.extend(newer);
}

pub(crate) fn derived_evidence(
    evidence: &mut Vec<CallEvidence>,
    certainty: CallCertainty,
    stage: CallStage,
) {
    evidence.push(CallEvidence::derived(certainty, stage, None, None));
}

/// 写一条时间线记录。
///
/// 时间线是审计辅助，不是操作结果：落盘失败只打印警告，绝不把已经生效的 CLI 结果
/// 变成一个 IPC `Err`。
fn record<T>(
    store: &DesktopStore,
    action: &str,
    node: &ManagedNode,
    dry_run: bool,
    result: &NodeCallOutcome<T>,
    summary: String,
) {
    append_operation(
        store,
        OperationRecord::new(
            action,
            Some(node),
            dry_run,
            result.ok,
            summary,
            (!result.ok).then(|| call_failure(result)),
        ),
    );
}

/// 时间线落盘失败不得影响调用结果，只留一条警告。
fn append_operation(store: &DesktopStore, record: OperationRecord) {
    if let Err(error) = store.append_operation(&record) {
        eprintln!("acct-desktop: 无法写入操作时间线：{}", store_error(error));
    }
}

fn dry_run_suffix(dry_run: bool) -> &'static str {
    if dry_run {
        "（预演）"
    } else {
        ""
    }
}

/* ---------------------------- 节点与发现 ---------------------------- */

pub fn list_nodes_with(store: &DesktopStore) -> Result<Vec<ManagedNode>, String> {
    store.nodes().map_err(store_error)
}

pub fn upsert_node_with(
    store: &DesktopStore,
    node: ManagedNode,
) -> Result<Vec<ManagedNode>, String> {
    validate_node(&node)?;
    store
        .edit_nodes(|nodes| {
            if nodes
                .iter()
                .any(|other| other.id != node.id && same_endpoint(other, &node))
            {
                return Err("此连接和用途已在设备列表中。".into());
            }
            match nodes.iter_mut().find(|existing| existing.id == node.id) {
                Some(existing) => *existing = node,
                None => nodes.push(node),
            }
            Ok(())
        })
        .map_err(store_error)
}

fn same_endpoint(left: &ManagedNode, right: &ManagedNode) -> bool {
    left.target
        .endpoint()
        .eq_ignore_ascii_case(&right.target.endpoint())
        && (left.os_hint.as_deref() == Some("wsl-windows"))
            == (right.os_hint.as_deref() == Some("wsl-windows"))
}

fn validate_node(node: &ManagedNode) -> Result<(), String> {
    if node.os_hint.as_deref() == Some("wsl-windows")
        && !matches!(node.target, NodeTarget::Ssh { .. })
    {
        return Err("通过 WSL 管理 Windows 只适用于 SSH 连接。".into());
    }
    if node.id.trim().is_empty() {
        return Err("节点 id 不能为空".into());
    }
    if node.name.trim().is_empty() {
        return Err("节点名称不能为空".into());
    }
    if node.id.trim() != node.id
        || node.id.chars().any(char::is_control)
        || node.name.chars().any(char::is_control)
        || node
            .acct_bin
            .as_deref()
            .is_some_and(|bin| bin.chars().any(char::is_control))
    {
        return Err("节点标识、名称或程序路径无效".into());
    }
    node.target.validate().map_err(error_text)
}

#[derive(Debug, Serialize)]
pub struct UpsertNodeResult {
    pub nodes: Vec<ManagedNode>,
    pub snapshot: Option<NodeSnapshot>,
    /// 连接检查未通过时返回实际探测结果，供同一个表单安装或重试。设备尚未写入。
    pub rejected_probe: Option<ProbeCandidateResult>,
}

fn importable(probe: &ProbeCandidateResult) -> bool {
    probe.ok
        && probe.acct_available
        && probe
            .connectivity
            .as_ref()
            .is_some_and(|c| c.state == DeviceState::Ready)
        && probe
            .harnesses
            .iter()
            .any(|tool| matches!(tool.as_str(), "codex" | "agy"))
}

fn upsert_node_and_inspect<T: Transport + ?Sized>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    transport: &T,
    mut node: ManagedNode,
) -> Result<UpsertNodeResult, String> {
    validate_node(&node)?;
    let nodes = store.nodes().map_err(store_error)?;
    // 单纯改名、改组或停用只改本机设置。新连接即使从停用状态添加，也要通过检查。
    let same_connection = nodes.iter().any(|old| {
        old.id == node.id
            && old.target == node.target
            && old.acct_bin == node.acct_bin
            && old.os_hint == node.os_hint
            && (old.enabled || !node.enabled)
    });
    if !same_connection {
        let probe = discovery::probe_node(
            transport,
            &node,
            preferences.local_acct_bin_path().as_deref(),
        );
        if !importable(&probe) {
            return Ok(UpsertNodeResult {
                nodes,
                snapshot: None,
                rejected_probe: Some(probe),
            });
        }
        apply_discovery_hints(&mut node, &probe);
    }
    let nodes = upsert_node_with(store, node)?;
    Ok(UpsertNodeResult {
        nodes,
        snapshot: None,
        rejected_probe: None,
    })
}

// 扫描与用户点击“添加”之间，设备上的程序可能被移走。只接收端点，重新探测路径与可用性。
fn import_checked_nodes<T: Transport + ?Sized>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    transport: &T,
    candidates: Vec<ProbeCandidateResult>,
) -> Result<Vec<ManagedNode>, String> {
    let candidates = candidates
        .into_iter()
        .map(|item| item.candidate)
        .collect::<Vec<_>>();
    let checked = probe_nodes_with(
        transport,
        &candidates,
        preferences.local_acct_bin_path().as_deref(),
    );
    if let Some(failed) = checked.iter().find(|item| !importable(item)) {
        return Err(format!(
            "{} 未通过连接检查，请重新检查后再添加。",
            failed.candidate.name
        ));
    }
    import_discovered_nodes_with(store, &checked)
}

pub fn delete_node_with(store: &DesktopStore, node_id: &str) -> Result<Vec<ManagedNode>, String> {
    store
        .edit_nodes(|nodes| {
            let before = nodes.len();
            nodes.retain(|node| node.id != node_id);
            if nodes.len() == before {
                return Err(error_text(format!("未知节点：{node_id}")));
            }
            Ok(())
        })
        .map_err(store_error)
}

pub fn discover_nodes_with() -> Result<Vec<DiscoveryCandidate>, String> {
    discovery::discover_candidates().map_err(error_text)
}

pub fn probe_nodes_with<T: Transport + ?Sized>(
    transport: &T,
    candidates: &[DiscoveryCandidate],
    local_acct_bin: Option<&Path>,
) -> Vec<ProbeCandidateResult> {
    discovery::probe_candidates(transport, candidates, local_acct_bin)
}

/// `acct --version` 只读一次，超时即放弃版本回显。
const LOCAL_ACCT_VERSION_TIMEOUT_SECS: u64 = 5;

/// 读取 `<path> --version` 的第一行并脱敏；失败、超时或空输出返回 `None`。
fn read_acct_version(path: &Path) -> Option<String> {
    let mut command = process::hidden_command(path);
    command.arg("--version");
    let output = process::run(command, LOCAL_ACCT_VERSION_TIMEOUT_SECS).ok()?;
    if !output.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    Some(redact_text(version, &[]))
}

/// 自动探测本机 `acct`，并回显路径与 `--version`；版本读取失败只丢掉版本。
pub fn detect_local_acct_with(
    transport: &LocalTransport,
    read_version: impl Fn(&Path) -> Option<String>,
) -> LocalAcctProbe {
    match transport.resolve(None) {
        Ok(path) => LocalAcctProbe {
            found: true,
            path: Some(redact_text(&path.to_string_lossy(), &[])),
            version: read_version(&path),
            error: None,
        },
        Err(error) => LocalAcctProbe {
            found: false,
            path: None,
            version: None,
            error: Some(error_text(error)),
        },
    }
}

/// 导入探测成功且已装好 `acct` 的候选设备；按端点去重，重复导入不会产生副本。
pub fn import_discovered_nodes_with(
    store: &DesktopStore,
    results: &[ProbeCandidateResult],
) -> Result<Vec<ManagedNode>, String> {
    store
        .edit_nodes(|nodes| {
            for result in results
                .iter()
                .filter(|result| result.ok && result.acct_available)
            {
                let candidate = &result.candidate;
                let mut node = ManagedNode::new(
                    candidate.id.clone(),
                    candidate.name.clone(),
                    candidate.target.clone(),
                );
                apply_discovery_hints(&mut node, result);
                validate_node(&node)?;
                if nodes.iter().any(|existing| same_endpoint(existing, &node)) {
                    continue;
                }
                if nodes.iter().any(|existing| existing.id == node.id) {
                    return Err(format!("节点 id 已被占用：{}", node.id));
                }
                nodes.push(node);
            }
            Ok(())
        })
        .map_err(store_error)
}

fn apply_discovery_hints(node: &mut ManagedNode, result: &ProbeCandidateResult) {
    if node.target != NodeTarget::Local && node.acct_bin_path().is_none() {
        node.acct_bin = result
            .acct_bin_hint
            .clone()
            .filter(|bin| !bin.trim().is_empty());
    }
    node.os_hint = match result.os.as_deref() {
        Some("windows") => Some("windows".into()),
        Some("wsl-windows") => Some("wsl-windows".into()),
        Some("linux" | "wsl") => Some("linux".into()),
        _ => None,
    };
}

/* ------------------------ 多端刷新与操作 ------------------------ */

fn merge_codex_fallback(
    existing: Vec<acct_protocol::CodexQuotaEntry>,
    fallback: Vec<acct_protocol::CodexQuotaEntry>,
) -> Vec<acct_protocol::CodexQuotaEntry> {
    if existing.is_empty() {
        return fallback;
    }
    let slot_key = |entry: &acct_protocol::CodexQuotaEntry| {
        (entry.scope, entry.codex_home.clone(), entry.alias.clone())
    };
    let mut merged = existing
        .into_iter()
        .map(|entry| {
            if entry.error.is_none() {
                return entry;
            }
            let key = slot_key(&entry);
            fallback
                .iter()
                .find(|candidate| candidate.error.is_none() && slot_key(candidate) == key)
                .cloned()
                .unwrap_or(entry)
        })
        .collect::<Vec<_>>();
    for candidate in fallback {
        if candidate.error.is_none()
            && !merged
                .iter()
                .any(|entry| slot_key(entry) == slot_key(&candidate))
        {
            merged.push(candidate);
        }
    }
    merged
}

/// 在线查额失败、条目为空或存在条目级错误时，补一次只查 Codex 的 `--offline` 回落。
///
/// 回落只补齐缺失或出错的 Codex 槽位，保留成功的实时条目，原有 `agy`、`magpie` 数据与错误保持不变。
fn apply_offline_fallback<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    snapshot: &mut NodeSnapshot,
) {
    if !preferences.offline_codex_fallback
        || !crate::quota_history::provider_ready(snapshot, AccountProvider::Codex)
        || matches!(
            snapshot.connectivity.state,
            DeviceState::MissingAcct | DeviceState::Unreachable
        )
        || snapshot.quota.evidence.iter().any(|e| {
            e.source == acct_transport::fleet::CallSource::Derived
                && e.stage == CallStage::Boundary
                && e.certainty == CallCertainty::Uncertain
        })
        || no_codex_accounts(snapshot)
        || !codex_needs_offline(&snapshot.quota)
    {
        return;
    }
    let client = AcctClient::for_node(transport, &snapshot.node)
        .with_timeout(preferences.quota_timeout_secs());
    let offline = outcome(client.quota(QuotaTarget::Codex, &[], QuotaScope::All, true));
    merge_evidence(&mut snapshot.quota.evidence, offline.evidence.clone());
    if quota_context_changed(snapshot.host.as_ref(), &snapshot.quota.evidence) {
        reject_quota_context(&mut snapshot.quota);
        return;
    }
    derived_evidence(
        &mut snapshot.quota.evidence,
        CallCertainty::Uncertain,
        CallStage::Aggregate,
    );
    let Some(codex) = offline
        .data
        .map(|data| data.codex)
        .filter(|codex| codex.iter().any(|entry| entry.error.is_none()))
    else {
        return;
    };
    match snapshot.quota.data.as_mut() {
        Some(data) => {
            let existing = std::mem::take(&mut data.codex);
            data.codex = merge_codex_fallback(existing, codex);
        }
        None => {
            snapshot.quota.data = Some(QuotaData {
                codex,
                ..QuotaData::default()
            });
        }
    }
}

fn no_codex_accounts(snapshot: &NodeSnapshot) -> bool {
    snapshot.status.data.as_ref().is_some_and(|status| {
        status.providers.codex.active.is_none() && status.providers.codex.headless_slots.is_empty()
    }) && matches!(&snapshot.accounts.data, Some(AccountsData::List(list))
        if list.accounts.iter().all(|account| account.provider != AccountProvider::Codex))
}

/// 只在 Codex 结果缺失或失败时回落，其他 provider 的错误不触发第二次查询。
fn codex_needs_offline(quota: &NodeCallOutcome<QuotaData>) -> bool {
    let Some(data) = &quota.data else {
        return true;
    };
    data.codex.is_empty() || data.codex.iter().any(|entry| entry.error.is_some())
}

fn fleet_service<'a, T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &'a T,
) -> FleetService<'a, T> {
    let config = preferences.magpie_annotations_override();
    FleetService::new(transport)
        .with_quota_timeout(preferences.quota_timeout_secs())
        .with_local_acct_bin(preferences.local_acct_bin_path())
        .with_local_config(config)
}

pub fn fleet_refresh_with<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    nodes: &[ManagedNode],
) -> FleetSnapshot {
    let mut snapshot = fleet_service(preferences, transport).query(nodes);
    if preferences.offline_codex_fallback {
        for batch in snapshot.nodes.chunks_mut(DEFAULT_CONCURRENCY) {
            std::thread::scope(|scope| {
                for node in batch {
                    scope.spawn(|| apply_offline_fallback(preferences, transport, node));
                }
            });
        }
    }
    snapshot
}

pub fn refresh_node_with<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    node: &ManagedNode,
) -> NodeSnapshot {
    // 手动刷新不看启用状态：用户显式点了这台机器，就应该拿到它的实时结果。
    let mut snapshot = fleet_service(preferences, transport).query_node(node);
    apply_offline_fallback(preferences, transport, &mut snapshot);
    snapshot
}

/// 每次仅查询选中的一行或已配置的指定网关，不接受目录或可执行路径。
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum QuotaQuery {
    Codex { alias: String, scope: AccountScope },
    Agy { alias: String },
    Magpie,
    MagpieGateways { gateways: Vec<String> },
}

pub fn query_quota_with<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    node: &ManagedNode,
    query: QuotaQuery,
) -> NodeCallOutcome<QuotaData> {
    let (target, aliases, scope) = match query {
        QuotaQuery::Codex { alias, scope } => (
            QuotaTarget::Codex,
            vec![alias],
            match scope {
                AccountScope::Desktop => QuotaScope::Desktop,
                AccountScope::Headless => QuotaScope::Headless,
            },
        ),
        QuotaQuery::Agy { alias } => (QuotaTarget::Agy, vec![alias], QuotaScope::All),
        QuotaQuery::Magpie => (QuotaTarget::Magpie, Vec::new(), QuotaScope::All),
        QuotaQuery::MagpieGateways { gateways } => {
            let mut result =
                fleet_service(preferences, transport).query_magpie_gateways(node, &gateways);
            if unsupported_requested_flag(&result) {
                result.error = Some("该设备的 acct 不支持按网关查额，请更新 CLI。".into());
            }
            return result;
        }
    };
    query_quota_targets(preferences, transport, node, target, &aliases, scope)
}

fn query_quota_targets<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    node: &ManagedNode,
    target: QuotaTarget,
    aliases: &[String],
    scope: QuotaScope,
) -> NodeCallOutcome<QuotaData> {
    let service = fleet_service(preferences, transport);
    let mut response = service.query_quota(node, target, aliases, scope, false);
    if matches!(target, QuotaTarget::Codex | QuotaTarget::Agy)
        && unsupported_requested_flag(&response)
    {
        response.error = Some("此设备上的 acct 不支持直接查额，请更新 acct。".into());
        return response;
    }
    // 只有隔离槽有独立的本机历史。共用登录中的其他别名不能借用当前账号的记录。
    if target == QuotaTarget::Codex
        && scope == QuotaScope::Headless
        && preferences.offline_codex_fallback
    {
        let transient: Vec<_> = response
            .data
            .iter()
            .filter(|data| data.codex_error.is_none())
            .flat_map(|data| &data.codex)
            .filter(|entry| {
                aliases.contains(&entry.alias)
                    && response.data.as_ref().is_some_and(|data| {
                        data.codex
                            .iter()
                            .filter(|other| {
                                other.alias == entry.alias && other.scope == entry.scope
                            })
                            .count()
                            == 1
                    })
                    && entry.scope == AccountScope::Headless
                    && entry.error.as_ref().is_some_and(|e| {
                        matches!(e.code.as_str(), "QUOTA_TIMEOUT" | "QUOTA_NETWORK")
                    })
            })
            .cloned()
            .collect();
        if !transient.is_empty() {
            let failed_aliases = transient
                .iter()
                .map(|entry| entry.alias.clone())
                .collect::<Vec<_>>();
            let cached = service.query_quota(node, target, &failed_aliases, scope, true);
            merge_evidence(&mut response.evidence, cached.evidence.clone());
            if quota_context_changed(None, &response.evidence) {
                reject_quota_context(&mut response);
                return response;
            }
            derived_evidence(
                &mut response.evidence,
                CallCertainty::Uncertain,
                CallStage::Aggregate,
            );
            if let Some(offline) = cached.data.filter(|data| data.codex_error.is_none()) {
                let matching: Vec<_> = offline
                    .codex
                    .iter()
                    .filter(|entry| {
                        offline
                            .codex
                            .iter()
                            .filter(|other| {
                                other.alias == entry.alias && other.scope == entry.scope
                            })
                            .count()
                            == 1
                            && transient.iter().any(|failed| {
                                entry.alias == failed.alias
                                    && entry.scope == failed.scope
                                    && entry.codex_home == failed.codex_home
                                    && entry.error.is_none()
                                    && entry.source == acct_protocol::CodexQuotaSource::RolloutCache
                                    && (entry.email.is_none()
                                        || failed.email.is_none()
                                        || entry.email == failed.email)
                            })
                    })
                    .cloned()
                    .collect();
                if let Some(data) = response.data.as_mut() {
                    data.codex = merge_codex_fallback(std::mem::take(&mut data.codex), matching);
                }
            }
        }
    }
    response
}

/// Only explicit, homogeneous groups. Never turn an empty selection into a provider-wide query.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum QuotaBatchQuery {
    Codex {
        aliases: Vec<String>,
        scope: AccountScope,
    },
    Agy {
        aliases: Vec<String>,
    },
}

#[derive(Debug, Serialize)]
pub struct QuotaBatchRow {
    pub alias: String,
    pub outcome: NodeCallOutcome<QuotaData>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuotaBatchResult {
    Rows { rows: Vec<QuotaBatchRow> },
    RequiresSingle,
}

fn project_quota_row(
    response: &NodeCallOutcome<QuotaData>,
    target: QuotaTarget,
    scope: QuotaScope,
    alias: &str,
) -> NodeCallOutcome<QuotaData> {
    let Some(data) = &response.data else {
        return response.clone();
    };
    let provider_error = if target == QuotaTarget::Codex {
        data.codex_error.as_ref()
    } else {
        data.agy_error.as_ref()
    };
    if let Some(error) = provider_error {
        let mut result = NodeCallOutcome::failure(format!("{}: quota provider failed", error.code));
        result.evidence = response.evidence.clone();
        result.evidence.push(CallEvidence::derived(
            CallCertainty::ConfirmedFailure,
            CallStage::Aggregate,
            None,
            Some(error.clone()),
        ));
        return result;
    }
    let mut selected = QuotaData::default();
    let (count, usable) = if target == QuotaTarget::Codex {
        selected.codex_error = data.codex_error.clone();
        selected.codex = data
            .codex
            .iter()
            .filter(|row| {
                row.alias == alias
                    && matches!(
                        (scope, row.scope),
                        (QuotaScope::Headless, AccountScope::Headless)
                            | (QuotaScope::Desktop, AccountScope::Desktop)
                    )
            })
            .cloned()
            .collect();
        (
            selected.codex.len(),
            selected.codex_error.is_none() && selected.codex.iter().all(|row| row.error.is_none()),
        )
    } else {
        selected.agy_error = data.agy_error.clone();
        selected.agy = data
            .agy
            .iter()
            .filter(|row| row.alias == alias)
            .cloned()
            .collect();
        (
            selected.agy.len(),
            selected.agy_error.is_none() && selected.agy.iter().all(|row| row.error.is_none()),
        )
    };
    if count != 1 {
        let mut result =
            NodeCallOutcome::failure("QUOTA_RESPONSE: Missing or ambiguous selected quota row");
        result.evidence = response.evidence.clone();
        derived_evidence(
            &mut result.evidence,
            CallCertainty::Uncertain,
            CallStage::Boundary,
        );
        return result;
    }
    // A partial exit applies to the process; an exact error-free row can still be successful.
    // Other failed process exits do not certify successful live observations.
    let ok = usable && (response.ok || response.exit_code == Some(5));
    let mut evidence = response.evidence.clone();
    derived_evidence(
        &mut evidence,
        if ok {
            CallCertainty::ConfirmedSuccess
        } else {
            CallCertainty::Uncertain
        },
        CallStage::Aggregate,
    );
    NodeCallOutcome {
        evidence,
        ok,
        data: Some(selected),
        error: if ok { None } else { response.error.clone() },
        exit_code: if ok { Some(0) } else { response.exit_code },
    }
}

pub fn query_quota_batch_with<T: Transport + ?Sized>(
    preferences: &DesktopPreferences,
    transport: &T,
    node: &ManagedNode,
    query: QuotaBatchQuery,
) -> Result<QuotaBatchResult, String> {
    let (target, aliases, scope, limit) = match query {
        QuotaBatchQuery::Codex { aliases, scope } => (
            QuotaTarget::Codex,
            aliases,
            match scope {
                AccountScope::Desktop => QuotaScope::Desktop,
                AccountScope::Headless => QuotaScope::Headless,
            },
            4,
        ),
        QuotaBatchQuery::Agy { aliases } => (QuotaTarget::Agy, aliases, QuotaScope::All, 2),
    };
    if aliases.len() < 2
        || aliases.len() > limit
        || aliases.iter().enumerate().any(|(i, alias)| {
            alias.trim().is_empty()
                || alias.starts_with('-')
                || alias.chars().any(char::is_control)
                || aliases[..i]
                    .iter()
                    .any(|other| other.eq_ignore_ascii_case(alias))
        })
    {
        return Err("Invalid quota batch selection".into());
    }
    // AGY version and sequential usage each have their own timeout. Do not shrink the
    // row budget or let the outer timeout cut off a group when a short timeout was configured.
    if target == QuotaTarget::Agy {
        let outer = preferences.quota_timeout_secs();
        let per_call = outer.saturating_sub(10).clamp(1, 30);
        if outer < (aliases.len() as u64 + 1) * per_call + 3 + 10 {
            return Ok(QuotaBatchResult::RequiresSingle);
        }
    }
    let response = query_quota_targets(preferences, transport, node, target, &aliases, scope);
    let rows = aliases
        .iter()
        .map(|alias| QuotaBatchRow {
            alias: alias.clone(),
            outcome: project_quota_row(&response, target, scope, alias),
        })
        .collect();
    Ok(QuotaBatchResult::Rows { rows })
}

/// A device action is bound to the node and local program configuration seen by the user.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CheckedDevice {
    pub node: ManagedNode,
    local_acct_bin: Option<PathBuf>,
}
impl CheckedDevice {
    pub(crate) fn new(node: &ManagedNode, preferences: &DesktopPreferences) -> Self {
        Self {
            node: node.clone(),
            local_acct_bin: matches!(node.target, NodeTarget::Local)
                .then(|| preferences.local_acct_bin_path())
                .flatten(),
        }
    }

    fn resolve(&self, store: &DesktopStore) -> Result<ManagedNode, String> {
        let node = checked_node(store, &self.node)?;
        if matches!(node.target, NodeTarget::Local)
            && store
                .preferences()
                .map_err(store_error)?
                .local_acct_bin_path()
                != self.local_acct_bin
        {
            return Err("本机 acct 程序配置已变化，请刷新设备后重试。".into());
        }
        Ok(node)
    }

    pub(crate) fn configured_acct_label(&self) -> String {
        self.node
            .acct_bin_path()
            .or_else(|| self.local_acct_bin.clone())
            .map(|path| redact_text(&path.to_string_lossy(), &[]))
            .unwrap_or_else(|| "自动定位（原安装目录或 PATH）".into())
    }
    fn transport(&self) -> MultiTransport {
        MultiTransport::new(
            LocalTransport::new(self.local_acct_bin.clone()),
            WslTransport::new(),
            SshTransport::new(),
        )
    }

    pub(crate) fn matches_current(&self, node: &ManagedNode, prefs: &DesktopPreferences) -> bool {
        self.node.id == node.id
            && self.node.enabled
            && node.enabled
            && self.node.target == node.target
            && self.node.acct_bin == node.acct_bin
            && self.node.os_hint == node.os_hint
            && (!matches!(node.target, NodeTarget::Local)
                || self.local_acct_bin == prefs.local_acct_bin_path())
    }
    fn for_request(&self, store: &DesktopStore, id: &str) -> Result<ManagedNode, String> {
        if self.node.id != id {
            return Err("目标设备已变化，请刷新状态。".into());
        }
        self.resolve(store)
    }
}
pub(crate) fn warmup_codex_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    transport: &T,
    expected: &CheckedDevice,
    request: WarmupRequest,
) -> Result<NodeCallOutcome<WarmupData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    let client =
        AcctClient::for_node(transport, &node).with_timeout(preferences.quota_timeout_secs());
    let result =
        outcome(client.warmup_codex_mode(&request.aliases, request.all, request.explicit_manual));
    let targets = warmup_targets(request.all, &request.aliases);
    record(
        store,
        "warmup_codex",
        &node,
        false,
        &result,
        format!("预热 Codex {targets}"),
    );
    Ok(result)
}

/// 时间线里的预热对象：全部槽位、未指定槽位，或逐个列出的别名。
fn warmup_targets(all: bool, aliases: &[String]) -> String {
    if all {
        "全部槽位".to_owned()
    } else if aliases.is_empty() {
        "未指定槽位".to_owned()
    } else {
        aliases.join("、")
    }
}

/// 只读查询，不写时间线。
pub(crate) fn schedule_warmup_status_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = expected.resolve(store)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).schedule_warmup_status(),
    ))
}

pub(crate) fn schedule_warmup_enable_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: ScheduleWarmupEnableRequest,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    let client = AcctClient::for_node(transport, &node);
    if request.after_reset && (request.interval_mins.is_some() || request.cron.is_some()) {
        return Err("重置后预热不可同时指定固定间隔或 cron".into());
    }
    let cadence = if request.after_reset {
        acct_transport::client::WarmupCadence::AfterReset
    } else {
        acct_transport::client::WarmupCadence::Periodic {
            interval_mins: request.interval_mins,
            cron: request.cron.as_deref(),
        }
    };
    let result = outcome(client.schedule_warmup_enable_expected(
        cadence,
        &request.aliases,
        request.all,
        request.jitter_mins,
        &request.expected_targets,
    ));
    let cadence = if request.after_reset {
        "核实额度重置后".to_owned()
    } else {
        match (request.interval_mins, request.cron.as_deref()) {
            (Some(mins), _) => format!("每 {mins} 分钟"),
            (None, Some(cron)) => format!("cron {cron}"),
            (None, None) => "默认间隔".to_owned(),
        }
    };
    record(
        store,
        "schedule_warmup_enable",
        &node,
        false,
        &result,
        format!(
            "安排 Codex 预热 {cadence}（{}）",
            warmup_targets(request.all, &request.aliases)
        ),
    );
    Ok(result)
}

pub(crate) fn schedule_warmup_disable_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = expected.resolve(store)?;
    let result = outcome(AcctClient::for_node(transport, &node).schedule_warmup_disable());
    record(
        store,
        "schedule_warmup_disable",
        &node,
        false,
        &result,
        "移除 Codex 预热计划".into(),
    );
    Ok(result)
}

/// 时间线的触发条件是 `warmup_codex`，查询与规划本身不产生记录。
pub fn jobs_list_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
    limit: Option<usize>,
) -> Result<NodeCallOutcome<JobsListData>, String> {
    let node = find_node(store, node_id)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).jobs_list(limit),
    ))
}

pub fn jobs_resume_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
    job_id: &str,
    offline: bool,
) -> Result<NodeCallOutcome<JobResumePlan>, String> {
    let node = find_node(store, node_id)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).jobs_resume(job_id, offline),
    ))
}

pub fn wakeup_plan_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
    offline: bool,
) -> Result<NodeCallOutcome<WakeupPlanData>, String> {
    let node = find_node(store, node_id)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).wakeup_plan(offline),
    ))
}

fn verify_expected_endpoint(node: &ManagedNode, expected: Option<&str>) -> Result<(), String> {
    if let Some(expected) = expected.map(str::trim).filter(|value| !value.is_empty()) {
        let endpoint = if node.os_hint.as_deref() == Some("wsl-windows") {
            format!("wsl-windows://{}", node.target.endpoint())
        } else {
            node.target.endpoint()
        };
        if endpoint != expected {
            return Err("节点连接目标已变更，请重新预检后再执行切号。".into());
        }
    }
    Ok(())
}

pub fn switch_codex_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: SwitchCodexRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    let node = find_node(store, &request.node_id)?;
    switch_codex_on_node(store, transport, node, request)
}

#[cfg(test)]
fn switch_codex_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: SwitchCodexRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    switch_codex_on_node(store, transport, node, request)
}

fn switch_codex_on_node<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: ManagedNode,
    request: SwitchCodexRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    verify_expected_endpoint(&node, request.expected_endpoint.as_deref())?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.switch_codex(
        &request.alias,
        request.scope,
        request.source_owner.as_deref(),
        request.state_backend,
        request.dry_run,
    ));
    let scope = request
        .scope
        .map(|scope| format!("（{}）", switch_scope_name(scope)))
        .unwrap_or_default();
    record(
        store,
        "switch_codex",
        &node,
        request.dry_run,
        &result,
        format!(
            "切换 Codex 到 {}{scope}{}",
            request.alias,
            dry_run_suffix(request.dry_run)
        ),
    );
    Ok(result)
}

pub fn switch_agy_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: SwitchAgyRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    let node = find_node(store, &request.node_id)?;
    switch_agy_on_node(store, transport, node, request)
}

#[cfg(test)]
fn switch_agy_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: SwitchAgyRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    switch_agy_on_node(store, transport, node, request)
}

fn switch_agy_on_node<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: ManagedNode,
    request: SwitchAgyRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    verify_expected_endpoint(&node, request.expected_endpoint.as_deref())?;
    let client = AcctClient::for_node(transport, &node);
    let result =
        outcome(client.switch_agy(&request.alias, request.force_stop_external, request.dry_run));
    record(
        store,
        "switch_agy",
        &node,
        request.dry_run,
        &result,
        format!(
            "切换 AGY 到 {}{}",
            request.alias,
            dry_run_suffix(request.dry_run)
        ),
    );
    Ok(result)
}

pub fn recover_node_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
    provider: Option<AccountProvider>,
) -> Result<NodeCallOutcome<RecoverData>, String> {
    let node = find_node(store, node_id)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.recover(provider));
    let scope = provider
        .map(|provider| provider_name(provider).to_owned())
        .unwrap_or_else(|| "全部".to_owned());
    record(
        store,
        "recover_node",
        &node,
        false,
        &result,
        format!("恢复 {scope} 事务"),
    );
    Ok(result)
}

pub fn service_agy_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: ServiceAgyRequest,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    let node = find_node(store, &request.node_id)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.service_agy(request.action, request.lines));
    record(
        store,
        "service_agy",
        &node,
        false,
        &result,
        format!("AGY 服务 {}", service_action_name(request.action)),
    );
    Ok(result)
}

pub fn service_codex_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: ServiceCodexRequest,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    let node = find_node(store, &request.node_id)?;
    verify_expected_endpoint(&node, request.expected_endpoint.as_deref())?;
    let client = AcctClient::for_node(transport, &node);
    let mut result = outcome(client.service_codex(request.action));
    let details = result
        .data
        .as_mut()
        .and_then(|data| data.details.as_mut())
        .and_then(serde_json::Value::as_object_mut);
    if let (ServiceAction::Status, Some(StateBackend::Json), Some(details)) =
        (request.action, request.state_backend, details)
    {
        let mut json_state = details.remove("json_state").unwrap_or_default();
        let sources = json_state.get_mut("sources").map(serde_json::Value::take);
        details.insert(
            "sources".into(),
            sources.unwrap_or_else(|| serde_json::json!([])),
        );
        details.remove("warnings");
        if let Some(warnings) = json_state.get_mut("warnings") {
            details.insert("warnings".into(), warnings.take());
        }
    }
    record(
        store,
        "service_codex",
        &node,
        false,
        &result,
        format!("Codex 服务 {}", service_action_name(request.action)),
    );
    Ok(result)
}

/* ---------------------------- 安装 acct ---------------------------- */

/// `request.repo` 为空时用偏好里的 `release_repo` 补齐；显式给出的仓库始终优先。
pub fn install_remote_acct_using<F>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    mut request: InstallAcctRequest,
    installer: F,
) -> Result<InstallAcctResult, InstallAcctError>
where
    F: FnOnce(InstallAcctRequest) -> Result<InstallAcctResult, TransportError>,
{
    if request
        .repo
        .as_deref()
        .is_none_or(|repo| repo.trim().is_empty())
    {
        if let Some(repo) = preferences.release_repo_override() {
            request.repo = Some(repo.to_owned());
        }
    }
    let node = ManagedNode::new(
        request.candidate.id.clone(),
        request.candidate.name.clone(),
        request.candidate.target.clone(),
    );
    match installer(request) {
        Ok(installed) => {
            append_operation(
                store,
                OperationRecord::new(
                    "install_acct",
                    Some(&node),
                    false,
                    true,
                    format!("安装 acct 到 {}（{}）", node.name, installed.asset),
                    None,
                ),
            );
            Ok(installed)
        }
        Err(error) => {
            let error = InstallAcctError::from(error);
            append_operation(
                store,
                OperationRecord::new(
                    "install_acct",
                    Some(&node),
                    false,
                    false,
                    format!("安装 acct 到 {}", node.name),
                    Some(error.technical_details.message.clone()),
                ),
            );
            Err(error)
        }
    }
}

pub fn install_remote_acct_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    transport: &T,
    request: InstallAcctRequest,
) -> Result<InstallAcctResult, InstallAcctError> {
    install_remote_acct_using(store, preferences, request, |request| {
        install::install_acct(transport, request)
    })
}

/* ---------------------------- 账号槽位 ---------------------------- */

/// 只使用存储里核对过的设备和可执行路径。
fn checked_node(store: &DesktopStore, expected: &ManagedNode) -> Result<ManagedNode, String> {
    let node = find_node(store, &expected.id)?;
    if !node.enabled
        || !expected.enabled
        || node.target != expected.target
        || node.acct_bin != expected.acct_bin
        || node.os_hint != expected.os_hint
    {
        return Err("设备已停用或连接已更改，请刷新设备后重试。".into());
    }
    Ok(node)
}

pub fn list_node_accounts_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected_node: &ManagedNode,
    provider: Option<AccountProvider>,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let provider = provider.ok_or_else(|| "请选择 Codex 或 AGY 后读取账号。".to_string())?;
    let node = checked_node(store, expected_node)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).accounts_list_disk(provider),
    ))
}

// 原生程序可能返回令牌或一次性授权链接；只允许固定分类和固定提示跨越 IPC 边界。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginFailureCode {
    AcctTargetInvalid,
    ProviderStartFailed,
    ProviderExited,
    Timeout,
    CredentialMissing,
    CredentialSessionUnavailable,
    CredentialInvalid,
    SaveFailed,
    RecoveryRequired,
    PreflightBlocked,
    AccountOperationBusy,
    CodexRunning,
    CodexProcessUnknown,
    LoginSelectionChanged,
    CurrentIdentity,
    DuplicateIdentity,
    SharedGrant,
    CurrentIdentityUnknown,
    CurrentChanged,
    GrantVersionConflict,
    ProviderSlotBusy,
    AmbiguousAgySlot,
    ProviderDisabled,
    WrongIdentity,
    UnsupportedLoginOptions,
    AgySharedRunning,
    AgyPendingRotation,
    AgyWrongRoute,
    AgyBillingMismatch,
    AgyGrantOverlap,
    AgySelectionChanged,
    AgyTerminalRequired,
    IsolatedChanged,
    ProviderMissing,
    InvalidArguments,
    IoFailed,
    OperationFailed,
    ReceiptInvalid,
    ReceiptMismatch,
}

impl LoginFailureCode {
    fn from_acct_code(code: &str) -> Self {
        use acct_protocol::error_codes as codes;
        match code {
            codes::LOGIN_PROVIDER_START_FAILED => Self::ProviderStartFailed,
            codes::LOGIN_PROVIDER_EXIT => Self::ProviderExited,
            codes::LOGIN_NO_CREDENTIAL => Self::CredentialMissing,
            codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE => Self::CredentialSessionUnavailable,
            codes::CREDENTIAL_INVALID => Self::CredentialInvalid,
            codes::LOGIN_SAVE_FAILED => Self::SaveFailed,
            codes::RECOVERY_REQUIRED => Self::RecoveryRequired,
            codes::PREFLIGHT_BLOCKED => Self::PreflightBlocked,
            codes::INVALID_ARGS | codes::INVALID_CONFIG => Self::InvalidArguments,
            codes::IO_ERROR => Self::IoFailed,
            codes::COMMAND_FAILED | codes::INTERNAL_ERROR => Self::OperationFailed,
            _ => Self::ReceiptInvalid,
        }
    }

    fn classify_login(error: &acct_protocol::ErrorInfo) -> Self {
        let msg = error.message.as_str();
        if error.code == "PREFLIGHT_BLOCKED" {
            match error
                .details
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(|v| v.as_str())
            {
                Some("agy_login_billing_mismatch") => return Self::AgyBillingMismatch,
                Some("agy_login_grant_overlap") => return Self::AgyGrantOverlap,
                Some("agy_login_selection_changed") => return Self::AgySelectionChanged,
                Some("agy_login_terminal_required") => return Self::AgyTerminalRequired,
                _ => {}
            }
        }
        match error.code.as_str() {
            "PREFLIGHT_BLOCKED" => if msg.starts_with("Codex processes are still running") {
                Self::CodexRunning
            } else if msg.starts_with("Could not inspect Codex process") {
                Self::CodexProcessUnknown
            } else if msg == "Another account operation is already running" {
                Self::AccountOperationBusy
            } else if msg == "The Codex login selection changed before authorization" {
                Self::LoginSelectionChanged
            } else if msg.contains("selected the current shared Codex identity") {
                Self::CurrentIdentity
            } else if msg.contains("identity already has an account alias") {
                Self::DuplicateIdentity
            } else if msg.contains("shares a refresh grant")
                || msg.contains("grant is shared with")
                || msg.contains("grant is saved for desktop use")
                || msg.contains("did not establish a distinct grant")
                || msg.contains("grant is reserved for the shared login")
                || msg.contains("AGY grant already belongs to")
            {
                Self::SharedGrant
            } else if msg.contains("Close the shared AGY client before reauthorizing") {
                Self::AgySharedRunning
            } else if msg.contains("Resolve the pending AGY credential rotation") {
                Self::AgyPendingRotation
            } else if msg.contains("Cannot identify the current shared Codex login") {
                Self::CurrentIdentityUnknown
            } else if msg.contains("shared Codex identity changed")
                || msg.contains("shared Codex login changed")
            {
                Self::CurrentChanged
            } else if msg.contains("isolated Codex login changed") {
                Self::IsolatedChanged
            } else if msg.contains("grants have incomparable versions")
                || msg.contains(
                    "current shared Codex login and its saved account use different authorizations",
                )
            {
                Self::GrantVersionConflict
            } else if msg.contains("isolated home is already in use")
                || msg.contains("AGY conversation is still active")
            {
                Self::ProviderSlotBusy
            } else if msg.contains("More than one saved credential uses this AGY alias") {
                Self::AmbiguousAgySlot
            } else if msg == "The AGY account is disabled" {
                Self::ProviderDisabled
            } else {
                Self::PreflightBlocked
            },
            "CREDENTIAL_INVALID"
                if msg.contains("does not match the selected account")
                    || msg.contains("does not match the selected isolated account") =>
            {
                Self::WrongIdentity
            }
            "CREDENTIAL_INVALID"
                if msg.contains(
                    "does not match the selected verified identity and billing route",
                ) =>
            {
                Self::AgyWrongRoute
            }
            "COMMAND_FAILED" if msg.contains("executable was not found on PATH") => {
                Self::ProviderMissing
            }
            "INVALID_ARGS"
                if msg.contains("--expect-new")
                    || msg.contains("--expected-owner")
                    || msg.contains("--agy-billing")
                    || msg.contains("--agy-project")
                    || msg.contains("--agy-location")
                    || msg.contains("--agy-expected-identity") =>
            {
                Self::UnsupportedLoginOptions
            }
            _ => Self::from_acct_code(&error.code),
        }
    }

    pub(crate) fn requires_recheck(self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::SaveFailed
                | Self::IoFailed
                | Self::OperationFailed
                | Self::ReceiptInvalid
                | Self::ReceiptMismatch
        )
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::AcctTargetInvalid => "未能调用 acct。请检查设备设置中的安装路径和登录参数。",
            Self::ProviderStartFailed => "原生登录程序未能启动。请检查客户端安装。",
            Self::ProviderExited => "原生登录程序提前退出。请在终端登录，按终端提示完成授权。",
            Self::Timeout => "等待浏览器授权超时，请刷新状态后重试。",
            Self::CredentialMissing => "授权后未找到新凭据。请核对原生客户端的登录状态，再重试登录。",
            Self::CredentialSessionUnavailable => "当前 Windows 登录会话无法访问 AGY 凭据管理器（1312）。请使用交互式桌面会话或已配置的纯文件模式。",
            Self::CredentialInvalid => "返回的凭据无效。请重新授权并核对所选账号。",
            Self::SaveFailed => "登录凭据未能保存。请检查账号目录的写入权限，再刷新账号列表。",
            Self::RecoveryRequired => "上次切换尚未完成。请先在设备页恢复，再登录。",
            Self::PreflightBlocked => "设备拒绝本次登录，但未返回可识别的限制原因。请在登录终端查看 acct 的具体错误，不要猜测是新账号被占用。",
            Self::AccountOperationBusy=>"设备上的账号操作或目标独立任务持有操作锁，本次请求未开始。请等待原操作或任务结束后再试。",
            Self::CodexRunning=>"当前共用 Codex 登录仍有客户端或 CLI 进程运行。需保留现有登录时不要关闭或切换；已保存账号重新授权前须退出这些进程。若正在新增共用账号，请更新本机 acct。",
            Self::CodexProcessUnknown=>"设备无法确认当前 Codex 客户端或 CLI 进程是否仍在运行。重新授权前请检查该设备的进程访问权限。",
            Self::LoginSelectionChanged=>"开始授权前，所选新别名已被创建或原账号身份已改变。请刷新账号列表，再明确选择新增或重新授权。",
            Self::CurrentIdentity=>"浏览器选中了当前共用登录的账号，不是新账号。请重新打开登录并选择另一账号；若要更新当前登录，请使用其账号行。",
            Self::DuplicateIdentity=>"本次授权对应一个已保存的账号及工作区。请使用该账号行的重新授权，不要再创建同一身份的别名。",
            Self::SharedGrant=>"新授权与现有共用登录、已保存账号或独立 CLI 槽位共享同一轮换授权。为避免其中一端失效，未保存新凭据。请建立独立授权。",
            Self::CurrentIdentityUnknown=>"无法识别设备当前的 Codex 共用登录；不能确认本次授权与它独立。请在当前客户端修复登录后再新增账号。",
            Self::CurrentChanged=>"设备上的共用登录或原账号身份在授权期间发生变化。本次未保存到目标账号。请先确认当前设备登录，再重新选择目标。",
            Self::GrantVersionConflict=>"当前共用登录与已保存账号的授权不一致；不能安全覆盖原记录。请在实际对应的账号菜单选择重新授权。",
            Self::ProviderSlotBusy=>"目标独立登录目录正有任务写入，不能重新授权。请等待该目录中的任务结束，不需要退出其他账号。",
            Self::AmbiguousAgySlot=>"该 AGY 别名对应多个授权槽位，不能确定应更新哪一个。请在账号列表选择确切的凭据槽。",
            Self::ProviderDisabled=>"该 AGY 账号已停用，本次未开始授权。",
            Self::WrongIdentity=>"浏览器所选账号或工作区与原账号不一致。请重新授权并选中原账号及工作区。",
            Self::UnsupportedLoginOptions=>"设备的 acct 不支持本次绑定登录参数，请先更新 acct；不会退回旧版不绑定的登录流程。",
            Self::AgySharedRunning=>"当前共用 AGY 登录对应的服务或客户端仍在运行，不能重新授权这个槽位。请等待当前任务结束并关闭客户端，再对该槽位授权。",
            Self::AgyPendingRotation=>"此 AGY 槽位有待确认的凭据轮换；请先核对并恢复轮换记录，再重新授权，不要覆盖原凭据。",
            Self::AgyWrongRoute=>"本次 AGY 授权的 Google 身份、授权类型或计费项目和原槽位不一致，未替换原授权。请使用原账号和计费项目。",
            Self::AgyBillingMismatch => "原生授权结果无法确认所选计费方式、项目或地区，或与所选信息不一致。本次授权未保存，请按原生提示选择正确的计费方式。",
            Self::AgyGrantOverlap => "新授权与此设备的当前共用或待轮换授权重合，不能作为独立授权另存。请建立独立的新授权；这不代表账号正在使用。",
            Self::AgySelectionChanged => "预期的新别名已存在，或原账号、计费路由已变化。本次授权未保存，请刷新账号列表后重新选择。",
            Self::AgyTerminalRequired => "GCP 项目必须在交互式登录终端完成授权，不能使用后台浏览器登录。",
            Self::IsolatedChanged=>"目标独立 CLI 登录目录在授权过程中发生变化，未保存新登录。请先退出正在写入此目录的任务，再重新授权。",
            Self::ProviderMissing=>"本设备找不到 Codex/AGY 原生登录程序。请在目标设备检查客户端安装和 PATH。",
            Self::InvalidArguments => "登录参数不受支持。请核对别名和 acct 版本。",
            Self::IoFailed => "登录期间读写或进程通信失败。请检查设备状态和访问权限。",
            Self::OperationFailed => "登录命令未完成。请先核对账号列表，必要时改用终端登录。",
            Self::ReceiptInvalid => "未收到有效的登录回执。请核对设备上的账号列表，或在终端完成登录。",
            Self::ReceiptMismatch => "设备返回的登录范围、别名或身份与本次请求不一致。不能确认是否已保存；请核对实际账号列表，不要直接再次授权。",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountLoginOutcome {
    #[serde(flatten)]
    pub result: NodeCallOutcome<()>,
    pub failure_code: Option<LoginFailureCode>,
    #[serde(skip)]
    pub(crate) login_identity: Option<String>,
}

impl AccountLoginOutcome {
    fn success(exit_code: Option<i32>, identity: Option<String>) -> Self {
        Self {
            result: NodeCallOutcome {
                evidence: Vec::new(),
                ok: true,
                data: None,
                exit_code,
                error: None,
            },
            failure_code: None,
            login_identity: identity,
        }
    }

    fn failure(code: LoginFailureCode, exit_code: Option<i32>) -> Self {
        Self {
            result: NodeCallOutcome {
                evidence: Vec::new(),
                ok: false,
                data: None,
                exit_code,
                error: Some(code.message().to_owned()),
            },
            failure_code: Some(code),
            login_identity: None,
        }
    }
}

pub fn account_login_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected_node: &ManagedNode,
    request: AccountSaveRequest,
) -> Result<AccountLoginOutcome, String> {
    let node = checked_node(store, expected_node)?;
    if node.id != request.node_id || node.target != NodeTarget::Local {
        return Err("浏览器登录仅支持当前本机，远端请使用终端登录。".into());
    }
    if (request.provider == AccountProvider::Codex) != request.scope.is_some() {
        return Err("所选登录范围与账号类型不匹配。".into());
    }
    if request.agy_attempt.as_deref().is_some_and(|id| {
        request.provider != AccountProvider::Agy
            || !acct_protocol::valid_agy_credential_identity(id)
    }) {
        return Err("登录操作编号无效，请重新打开添加账号窗口。".into());
    }
    if request.provider == AccountProvider::Agy {
        match request.login_intent.as_ref() {
            Some(
                acct_protocol::SharedLoginIntent::Agy {
                    billing: acct_protocol::AgyLoginBilling::Gcp { .. },
                    ..
                }
                | acct_protocol::SharedLoginIntent::AgyRegion { .. },
            ) => {
                return Err("AGY GCP 项目登录必须使用交互式终端。".into());
            }
            Some(acct_protocol::SharedLoginIntent::Agy {
                billing: acct_protocol::AgyLoginBilling::Subscription,
                expected_identity,
            }) if expected_identity
                .as_deref()
                .is_none_or(acct_protocol::valid_agy_credential_identity) => {}
            _ => return Err("请明确选择 AGY 计费方式并核对原账号身份。".into()),
        }
    }
    let client = AcctClient::for_node(transport, &node);
    // 登录可能包含一次性链接。只上报已校验的完成状态，不透传原始回复或错误文本。
    let call = client.account_login_with_attempt(
        request.provider,
        &request.alias,
        request.scope,
        request.login_intent.as_ref(),
        request.agy_attempt.as_deref(),
    );
    let mut evidence = match &call {
        Ok(response) => NodeCallOutcome::from_response(response.clone()).evidence,
        Err(error) => error.evidence().to_vec(),
    };
    let mut result = match call {
        Ok(response) if response.ok() => match response.envelope.data {
            Some(AccountsData::Action(action))
                if action.action == AccountAction::Login
                    && action.provider == request.provider
                    && action.scope == request.scope
                    && action.alias == request.alias
                    && action.verified != Some(false)
                    && action.action_required != Some(true) =>
            {
                let identity = action.login_identity.filter(|s| match request.provider {
                    AccountProvider::Codex => {
                        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                    }
                    AccountProvider::Agy => acct_protocol::valid_agy_credential_identity(s),
                });
                let bound = match request.login_intent.as_ref() {
                    Some(acct_protocol::SharedLoginIntent::New) => identity.is_some(),
                    Some(acct_protocol::SharedLoginIntent::Reauthorize(owner)) => {
                        identity.as_ref() == Some(owner)
                    }
                    Some(acct_protocol::SharedLoginIntent::Agy {
                        expected_identity, ..
                    }) => identity.as_ref().is_some_and(|id| {
                        expected_identity
                            .as_ref()
                            .is_none_or(|expected| expected == id)
                    }),
                    Some(acct_protocol::SharedLoginIntent::AgyRegion { .. }) => false,
                    None => true,
                };
                if bound {
                    AccountLoginOutcome::success(response.exit_code, identity)
                } else {
                    AccountLoginOutcome::failure(
                        LoginFailureCode::ReceiptMismatch,
                        response.exit_code,
                    )
                }
            }
            _ => {
                AccountLoginOutcome::failure(LoginFailureCode::ReceiptMismatch, response.exit_code)
            }
        },
        Ok(response) => {
            let code = response.envelope.error.as_ref().map_or(
                LoginFailureCode::ReceiptInvalid,
                LoginFailureCode::classify_login,
            );
            AccountLoginOutcome::failure(code, response.exit_code)
        }
        Err(error) => {
            let parser_rejected = error.evidence().iter().any(|proof| {
                proof.certainty == CallCertainty::NotDispatched
                    && proof.stage == CallStage::Response
                    && proof.error.as_ref().is_some_and(|e| {
                        e.code == "UNSUPPORTED_ARGUMENT"
                            || (e.code == "INVALID_ARGS"
                                && e.message == "Unknown command or argument. Use --help for usage")
                    })
            });
            let code = match error.root_cause() {
                _ if parser_rejected => LoginFailureCode::UnsupportedLoginOptions,
                TransportError::Timeout(_) => LoginFailureCode::Timeout,
                TransportError::InvalidTarget(_)
                    if error.to_string().contains("AGY billing login unsupported") =>
                {
                    LoginFailureCode::UnsupportedLoginOptions
                }
                TransportError::InvalidTarget(_) => LoginFailureCode::AcctTargetInvalid,
                TransportError::Io(_) => LoginFailureCode::IoFailed,
                _ => LoginFailureCode::ReceiptInvalid,
            };
            evidence = NodeCallOutcome::<()>::from_transport_error(error).evidence;
            AccountLoginOutcome::failure(code, None)
        }
    };
    if result.failure_code == Some(LoginFailureCode::ReceiptMismatch) {
        derived_evidence(&mut evidence, CallCertainty::Uncertain, CallStage::Boundary);
    }
    // OAuth commands are deliberately stricter than ordinary diagnostics:
    // arbitrary callback text may itself contain credentials. Keep typed
    // classifications, actual timestamps/exit/host, and known reason metadata.
    for item in &mut evidence {
        if let Some(error) = item.error.as_mut() {
            let code = LoginFailureCode::classify_login(error);
            error.code = known_error_code(&error.code).into();
            error.message = code.message().to_owned();
            error.details = error
                .details
                .as_ref()
                .and_then(|details| details.get("reason"))
                .and_then(serde_json::Value::as_str)
                .filter(|reason| {
                    matches!(
                        *reason,
                        "agy_login_billing_mismatch"
                            | "agy_login_selection_changed"
                            | "agy_login_terminal_required"
                            | "agy_login_grant_overlap"
                    )
                })
                .map(|reason| serde_json::json!({"reason": reason}));
        }
        for warning in &mut item.warnings {
            *warning = "登录命令返回警告；原始授权内容不展示。".into();
        }
    }
    result.result.evidence = evidence;
    record(
        store,
        "account_login",
        &node,
        false,
        &result.result,
        format!(
            "登录 {} 账号 {}",
            provider_name(request.provider),
            request.alias
        ),
    );
    Ok(result)
}

pub(crate) fn account_save_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    let binding = request
        .expected_login
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or("无法核对当前登录身份，请刷新设备状态。")?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_save_checked(
        request.provider,
        &request.alias,
        request.scope,
        binding,
    ));
    record(
        store,
        "account_save",
        &node,
        false,
        &result,
        format!(
            "保存 {} 槽位 {}",
            provider_name(request.provider),
            request.alias
        ),
    );
    Ok(result)
}

pub fn account_import_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: AccountImportRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = find_node(store, &request.node_id)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_import(
        request.provider,
        Path::new(&request.path),
        request.alias.as_deref(),
    ));
    record(
        store,
        "account_import",
        &node,
        false,
        &result,
        format!("导入 {} 槽位", provider_name(request.provider)),
    );
    Ok(result)
}

pub fn account_verify_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = find_node(store, &request.node_id)?;
    account_verify_on_node(store, transport, node, request)
}

fn account_verify_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    account_verify_on_node(store, transport, node, request)
}

fn account_verify_on_node<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: ManagedNode,
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_verify(request.provider, &request.alias, request.scope));
    record(
        store,
        "account_verify",
        &node,
        false,
        &result,
        format!(
            "校验 {} 槽位 {}",
            provider_name(request.provider),
            request.alias
        ),
    );
    Ok(result)
}

pub fn account_rename_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = find_node(store, &request.node_id)?;
    account_rename_on_node(store, transport, node, request)
}

fn account_rename_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    account_rename_on_node(store, transport, node, request)
}

fn account_rename_on_node<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: ManagedNode,
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_rename(
        request.provider,
        &request.old_alias,
        &request.new_alias,
        request.scope,
    ));
    record(
        store,
        "account_rename",
        &node,
        false,
        &result,
        format!(
            "重命名 {} 槽位 {} → {}",
            provider_name(request.provider),
            request.old_alias,
            request.new_alias
        ),
    );
    Ok(result)
}

pub fn account_remove_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = find_node(store, &request.node_id)?;
    account_remove_on_node(store, transport, node, request)
}

fn account_remove_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = expected.for_request(store, &request.node_id)?;
    account_remove_on_node(store, transport, node, request)
}

fn account_remove_on_node<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: ManagedNode,
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_remove(request.provider, &request.alias, request.scope));
    record(
        store,
        "account_remove",
        &node,
        false,
        &result,
        format!(
            "移除 {} 槽位 {}",
            provider_name(request.provider),
            request.alias
        ),
    );
    Ok(result)
}

/* ---------------------------- 运维辅助 ---------------------------- */

fn open_node_terminal_checked_with<T>(
    store: &DesktopStore,
    expected: &CheckedDevice,
    request: TerminalOpenRequest,
    launch: impl FnOnce(
        &ManagedNode,
        Option<&TerminalAction>,
        Option<&Path>,
    ) -> Result<T, TransportError>,
) -> Result<T, String> {
    let node = expected.for_request(store, &request.node_id)?;
    let has_alias = request
        .alias
        .as_deref()
        .is_some_and(|a| !a.trim().is_empty());
    if request.agy_attempt.as_deref().is_some_and(|id| {
        request.provider != Some(AccountProvider::Agy)
            || !has_alias
            || !acct_protocol::valid_agy_credential_identity(id)
    }) {
        return Err("登录操作编号无效，请重新打开添加账号窗口。".into());
    }
    if request.provider == Some(AccountProvider::Agy) && has_alias {
        let valid = match request.login_intent.as_ref() {
            Some(acct_protocol::SharedLoginIntent::Agy {
                billing,
                expected_identity,
            }) => {
                billing.is_valid()
                    && expected_identity
                        .as_deref()
                        .is_none_or(acct_protocol::valid_agy_credential_identity)
            }
            Some(acct_protocol::SharedLoginIntent::AgyRegion {
                billing,
                source_identity,
            }) => {
                matches!(
                    billing,
                    acct_protocol::AgyLoginBilling::Gcp {
                        location: Some(_),
                        ..
                    }
                ) && billing.is_valid()
                    && acct_protocol::valid_agy_credential_identity(source_identity)
            }
            _ => false,
        };
        if !valid {
            return Err("请明确选择 AGY 计费方式并核对原账号身份。".into());
        }
    }
    let action = match (request.provider, request.alias.as_deref()) {
        (Some(provider), Some(alias)) if !alias.trim().is_empty() => {
            Some(TerminalAction::login_with_attempt(
                provider,
                alias,
                request.scope,
                request.login_intent,
                request.agy_attempt,
            ))
        }
        _ => None,
    };
    launch(&node, action.as_ref(), expected.local_acct_bin.as_deref()).map_err(error_text)
}

pub fn list_chrome_profiles_with() -> Result<Vec<ChromeProfileInfo>, String> {
    chrome::list_chrome_profiles(None).map_err(error_text)
}

/// 偏好里的 `chrome_profile_overrides` 优先于按邮箱自动匹配。
///
/// 覆盖目录只有在 `list_chrome_profiles` 里真实存在时才会被采用，否则按邮箱匹配。
pub fn open_in_chrome_profile_with(
    preferences: &DesktopPreferences,
    request: ChromeOpenRequest,
) -> ChromeOpenResult {
    let override_dir = preferences.chrome_profile_override(&request.email);
    chrome::open_in_chrome_profile(&request, override_dir)
}

/* ---------------------------- 原生路径选择 ---------------------------- */

/// 原生选择器的目标类型；`snake_case` 与前端 `PickPathKind` 逐字对齐。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickPathKind {
    File,
    Directory,
}

/// 归一化后的对话框参数：只有真实存在的目录才会作为起始位置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickPathOptions {
    pub kind: PickPathKind,
    pub title: Option<String>,
    pub directory: Option<PathBuf>,
    pub file_name: Option<String>,
}

/// 把前端传入的 `title` / `default_path` 归一化成可安全交给系统对话框的参数。
///
/// `default_path` 指向文件时退回它的父目录；指向不存在的路径时沿 `ancestors()`
/// 退回最近一层真实存在的目录（多级缺失也照此处理）。
///
/// 路径本身按原样使用，只拿 `trim()` 判断「是不是空白」：以空白结尾的目录名或
/// 文件名都是合法路径，`trim()` 一改就会指向别处。
pub fn pick_path_options(
    kind: PickPathKind,
    title: Option<String>,
    default_path: Option<String>,
) -> PickPathOptions {
    let title = title
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let path = default_path
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    let Some(path) = path else {
        return PickPathOptions {
            kind,
            title,
            directory: None,
            file_name: None,
        };
    };
    // 第一层存在的祖先就是安全的起始目录：路径本身是目录时就是它自己。
    let directory = path
        .ancestors()
        .find(|ancestor| ancestor.is_dir())
        .map(Path::to_path_buf);
    let file_name = match (kind, directory.as_deref(), path.is_file()) {
        (PickPathKind::File, Some(_), true) => path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned),
        _ => None,
    };
    PickPathOptions {
        kind,
        title,
        directory,
        file_name,
    }
}

/// 走可注入的 `picker`，因此单元测试无需真的弹出系统窗口。
///
/// 选中结果原样返回，不做 `trim()`：以空白结尾的文件名是合法文件名。
pub fn pick_filesystem_path_with<F>(
    kind: PickPathKind,
    title: Option<String>,
    default_path: Option<String>,
    picker: F,
) -> Result<Option<String>, String>
where
    F: FnOnce(PickPathOptions) -> Option<PathBuf>,
{
    let Some(path) = picker(pick_path_options(kind, title, default_path)) else {
        return Ok(None);
    };
    let text = path
        .to_str()
        .ok_or_else(|| "所选路径无法用文本表示".to_owned())?
        .to_owned();
    if text.is_empty() {
        return Err("没有拿到有效的路径".to_owned());
    }
    Ok(Some(text))
}

/// 真实系统对话框：文件用 `pick_file`，目录用 `pick_folder`。
fn pick_with_native_dialog(options: PickPathOptions) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new();
    if let Some(title) = options.title.as_deref() {
        dialog = dialog.set_title(title);
    }
    if let Some(directory) = options.directory.as_deref() {
        dialog = dialog.set_directory(directory);
    }
    if let Some(file_name) = options.file_name.as_deref() {
        dialog = dialog.set_file_name(file_name);
    }
    match options.kind {
        PickPathKind::File => dialog.pick_file(),
        PickPathKind::Directory => dialog.pick_folder(),
    }
}

/* ------------------------ 桌面设置与时间线 ------------------------ */

pub fn get_preferences_with(store: &DesktopStore) -> Result<DesktopPreferences, String> {
    store.preferences().map_err(store_error)
}

pub fn update_preferences_with(
    store: &DesktopStore,
    preferences: DesktopPreferences,
) -> Result<DesktopPreferences, String> {
    store.save_preferences(&preferences).map_err(store_error)
}

pub fn list_operations_with(store: &DesktopStore) -> Result<Vec<OperationRecord>, String> {
    store.operations().map_err(store_error)
}

pub fn get_magpie_annotations_with(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
) -> MagpieAnnotationsState {
    store.read_magpie_annotations(preferences)
}

fn save_checked_annotations(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    request: &MagpieAnnotationsSaveRequest,
) -> Result<MagpieAnnotationsState, String> {
    // Compare and write against the same immutable preference snapshot.
    if let Some(expected) = &request.expected_path {
        if *expected
            != store
                .magpie_annotations_path(preferences)
                .display()
                .to_string()
        {
            return Err("标注文件路径已更改，请重新读取后再保存。".into());
        }
    }
    save_magpie_annotations_with(store, preferences, &request.text)
}

pub fn save_magpie_annotations_with(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    text: &str,
) -> Result<MagpieAnnotationsState, String> {
    store
        .save_magpie_annotations(preferences, text)
        .map_err(store_error)
}

/* ------------------------------------------------------------------ */
/* 同步服务入口                                                        */
/* ------------------------------------------------------------------ */

pub fn list_nodes() -> Result<Vec<ManagedNode>, String> {
    list_nodes_with(&open_store()?)
}

pub fn upsert_node(node: ManagedNode) -> Result<UpsertNodeResult, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    upsert_node_and_inspect(&store, &preferences, &transport_for(&preferences), node)
}

pub fn delete_node(node_id: String) -> Result<Vec<ManagedNode>, String> {
    delete_node_with(&open_store()?, &node_id)
}

pub fn discover_nodes() -> Result<Vec<DiscoveryCandidate>, String> {
    discover_nodes_with()
}

pub fn probe_nodes(
    candidates: Vec<DiscoveryCandidate>,
) -> Result<Vec<ProbeCandidateResult>, String> {
    let preferences = open_store()?.preferences().map_err(store_error)?;
    let local_acct_bin = preferences.local_acct_bin_path();
    Ok(probe_nodes_with(
        &transport_for(&preferences),
        &candidates,
        local_acct_bin.as_deref(),
    ))
}

pub fn import_discovered_nodes(
    candidates: Vec<ProbeCandidateResult>,
) -> Result<Vec<ManagedNode>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    import_checked_nodes(
        &store,
        &preferences,
        &transport_for(&preferences),
        candidates,
    )
}

/// 自动探测本机 `acct`：忽略偏好里的手工路径，只反映自动找到的默认安装。
pub fn detect_local_acct() -> Result<LocalAcctProbe, String> {
    Ok(detect_local_acct_with(
        &LocalTransport::new(None),
        read_acct_version,
    ))
}

pub fn fleet_refresh() -> Result<FleetSnapshot, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    let nodes = store.nodes().map_err(store_error)?;
    Ok(fleet_refresh_with(
        &preferences,
        &transport_for(&preferences),
        &nodes,
    ))
}

pub fn refresh_node(node_id: String) -> Result<NodeSnapshot, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    let node = find_node(&store, &node_id)?;
    Ok(refresh_node_with(
        &preferences,
        &transport_for(&preferences),
        &node,
    ))
}

/// The exact checked node and executable are checked before and after the
/// single provider roster RPC; no full refresh is substituted.
fn refresh_provider_state_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    provider: AccountProvider,
) -> Result<acct_transport::fleet::ProviderRoster, String> {
    let node = expected.resolve(store)?;
    let prefs = store.preferences().map_err(store_error)?;
    let result = fleet_service(&prefs, transport).query_provider_roster(&node, provider);
    if expected.resolve(store)? != node {
        return Err("The selected device changed during provider refresh".into());
    }
    Ok(result)
}
pub(crate) fn refresh_provider_state(
    expected: &CheckedDevice,
    provider: AccountProvider,
) -> Result<acct_transport::fleet::ProviderRoster, String> {
    let store = open_store()?;
    refresh_provider_state_with(&store, &expected.transport(), expected, provider)
}

pub fn refresh_node_state(node_id: String) -> Result<NodeSnapshot, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    let node = find_node(&store, &node_id)?;
    let transport = transport_for(&preferences);
    Ok(fleet_service(&preferences, &transport).query_node_state(&node))
}

pub fn query_quota(
    expected_node: ManagedNode,
    query: QuotaQuery,
) -> Result<NodeCallOutcome<QuotaData>, String> {
    let store = open_store()?;
    let node = checked_node(&store, &expected_node)?;
    let preferences = store.preferences().map_err(store_error)?;
    Ok(query_quota_with(
        &preferences,
        &transport_for(&preferences),
        &node,
        query,
    ))
}

pub fn query_quota_batch(
    expected_node: ManagedNode,
    query: QuotaBatchQuery,
) -> Result<QuotaBatchResult, String> {
    let store = open_store()?;
    let node = checked_node(&store, &expected_node)?;
    let preferences = store.preferences().map_err(store_error)?;
    query_quota_batch_with(&preferences, &transport_for(&preferences), &node, query)
}

pub fn query_doctor(expected_node: ManagedNode) -> Result<NodeCallOutcome<DoctorData>, String> {
    let store = open_store()?;
    let node = checked_node(&store, &expected_node)?;
    let preferences = store.preferences().map_err(store_error)?;
    Ok(fleet_service(&preferences, &transport_for(&preferences)).query_doctor(&node))
}

pub(crate) fn warmup_codex(
    expected: CheckedDevice,
    request: WarmupRequest,
) -> Result<NodeCallOutcome<WarmupData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    warmup_codex_with(
        &store,
        &preferences,
        &expected.transport(),
        &expected,
        request,
    )
}

pub(crate) fn schedule_warmup_status(
    expected: CheckedDevice,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let store = open_store()?;
    schedule_warmup_status_with(&store, &expected.transport(), &expected)
}

pub(crate) fn schedule_warmup_enable(
    expected: CheckedDevice,
    request: ScheduleWarmupEnableRequest,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let store = open_store()?;
    schedule_warmup_enable_with(&store, &expected.transport(), &expected, request)
}

pub(crate) fn schedule_warmup_fleet_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    role: &str,
    instance: &str,
    authority: Option<&str>,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = expected.resolve(store)?;
    let result = outcome(
        AcctClient::for_node(transport, &node).schedule_warmup_fleet(role, instance, authority),
    );
    record(
        store,
        "schedule_warmup_fleet",
        &node,
        false,
        &result,
        "设置定时预热主调度设备".into(),
    );
    Ok(result)
}

pub(crate) fn schedule_warmup_fleet(
    expected: CheckedDevice,
    role: &str,
    instance: &str,
    authority: Option<&str>,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let store = open_store()?;
    schedule_warmup_fleet_with(
        &store,
        &expected.transport(),
        &expected,
        role,
        instance,
        authority,
    )
}

pub(crate) fn schedule_warmup_disable(
    expected: CheckedDevice,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let store = open_store()?;
    schedule_warmup_disable_with(&store, &expected.transport(), &expected)
}

pub fn jobs_list(
    node_id: String,
    limit: Option<usize>,
) -> Result<NodeCallOutcome<JobsListData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    jobs_list_with(&store, &transport_for(&preferences), &node_id, limit)
}

pub fn jobs_resume(
    node_id: String,
    job_id: String,
    offline: bool,
) -> Result<NodeCallOutcome<JobResumePlan>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    jobs_resume_with(
        &store,
        &transport_for(&preferences),
        &node_id,
        &job_id,
        offline,
    )
}

pub fn wakeup_plan(
    node_id: String,
    offline: bool,
) -> Result<NodeCallOutcome<WakeupPlanData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    wakeup_plan_with(&store, &transport_for(&preferences), &node_id, offline)
}

pub fn switch_codex(request: SwitchCodexRequest) -> Result<NodeCallOutcome<SwitchData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    switch_codex_with(&store, &transport_for(&preferences), request)
}

pub fn switch_agy(request: SwitchAgyRequest) -> Result<NodeCallOutcome<SwitchData>, String> {
    // Retained solely for the multi-device read-only preview. All ordinary
    // AGY writes use the exact device switch intent.
    if !request.dry_run || request.force_stop_external {
        return Err("AGY 旧命令只允许批量只读预检；普通切换需要设备端意图。".into());
    }
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    switch_agy_with(&store, &transport_for(&preferences), request)
}

pub fn recover_node(
    node_id: String,
    provider: Option<AccountProvider>,
) -> Result<NodeCallOutcome<RecoverData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    recover_node_with(&store, &transport_for(&preferences), &node_id, provider)
}

pub fn service_agy(request: ServiceAgyRequest) -> Result<NodeCallOutcome<ServiceData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    service_agy_with(&store, &transport_for(&preferences), request)
}

pub fn service_codex(request: ServiceCodexRequest) -> Result<NodeCallOutcome<ServiceData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    service_codex_with(&store, &transport_for(&preferences), request)
}

pub fn install_source(os: String, arch: String) -> Result<Option<String>, String> {
    let preferences = open_store()?.preferences().map_err(store_error)?;
    Ok(install::install_source(
        &os,
        &arch,
        preferences.release_repo_override(),
    ))
}

pub fn install_remote_acct(
    request: InstallAcctRequest,
) -> Result<InstallAcctResult, InstallAcctError> {
    let install_error = |message| InstallAcctError::from(TransportError::protocol(message, ""));
    let store = open_store().map_err(install_error)?;
    let preferences = store
        .preferences()
        .map_err(store_error)
        .map_err(install_error)?;
    install_remote_acct_with(&store, &preferences, &transport_for(&preferences), request)
}

pub fn list_node_accounts(
    expected_node: ManagedNode,
    provider: Option<AccountProvider>,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    list_node_accounts_with(
        &store,
        &transport_for(&preferences),
        &expected_node,
        provider,
    )
}

fn account_login_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    request: AccountSaveRequest,
) -> Result<AccountLoginOutcome, String> {
    let node = expected.for_request(store, &request.node_id)?;
    account_login_with(store, transport, &node, request)
}
pub(crate) fn account_login(
    expected: &CheckedDevice,
    request: AccountSaveRequest,
) -> Result<AccountLoginOutcome, String> {
    let store = open_store()?;
    account_login_checked_with(&store, &expected.transport(), expected, request)
}

pub(crate) fn account_save(
    expected: CheckedDevice,
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    account_save_with(&store, &expected.transport(), &expected, request)
}

fn list_checked_accounts_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    provider: AccountProvider,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = expected.resolve(store)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).accounts_list_disk(provider),
    ))
}
pub(crate) fn list_checked_accounts(
    expected: &CheckedDevice,
    provider: AccountProvider,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    list_checked_accounts_with(&store, &expected.transport(), expected, provider)
}

fn agy_login_receipt_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    attempt: &str,
) -> Result<NodeCallOutcome<AgyLoginReceiptData>, String> {
    let node = expected.resolve(store)?;
    if !acct_protocol::valid_agy_credential_identity(attempt) {
        return Err("登录操作编号无效，请重新发起授权。".into());
    }
    let mut result = outcome(AcctClient::for_node(transport, &node).agy_login_receipt(attempt));
    if result.ok
        && result.data.as_ref().is_none_or(|data| {
            data.attempt != attempt || data.receipt.as_ref().is_some_and(|r| r.attempt != attempt)
        })
    {
        let mut failed = NodeCallOutcome::failure("设备返回了不属于本次操作的 AGY 登录回执。");
        failed.evidence = result.evidence;
        derived_evidence(
            &mut failed.evidence,
            CallCertainty::Uncertain,
            CallStage::Boundary,
        );
        result = failed;
    }
    Ok(result)
}

pub(crate) fn agy_login_receipt(
    expected: &CheckedDevice,
    attempt: &str,
) -> Result<NodeCallOutcome<AgyLoginReceiptData>, String> {
    let store = open_store()?;
    agy_login_receipt_with(&store, &expected.transport(), expected, attempt)
}

fn agy_project_note_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    project_id: &str,
    name: Option<&str>,
) -> Result<NodeCallOutcome<AgyProjectNoteData>, String> {
    let node = expected.resolve(store)?;
    let mut result =
        outcome(AcctClient::for_node(transport, &node).agy_project_note(project_id, name));
    if result.ok
        && result.data.as_ref().is_none_or(|data| {
            data.project_id != project_id || data.project_name.as_deref() != name
        })
    {
        let mut failed =
            NodeCallOutcome::failure("设备返回的 AGY 项目备注与本次操作不符；请刷新再核对。");
        failed.evidence = result.evidence;
        derived_evidence(
            &mut failed.evidence,
            CallCertainty::Uncertain,
            CallStage::Boundary,
        );
        result = failed;
    }
    Ok(result)
}

pub(crate) fn agy_project_note(
    expected: &CheckedDevice,
    project_id: &str,
    name: Option<&str>,
) -> Result<NodeCallOutcome<AgyProjectNoteData>, String> {
    let store = open_store()?;
    agy_project_note_with(&store, &expected.transport(), expected, project_id, name)
}

pub fn account_import(
    request: AccountImportRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    account_import_with(&store, &transport_for(&preferences), request)
}

pub(crate) fn account_verify_checked(
    expected: &CheckedDevice,
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    account_verify_checked_with(&store, &expected.transport(), expected, request)
}

pub fn account_verify(
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    account_verify_with(&store, &transport_for(&preferences), request)
}

pub(crate) fn account_rename_checked(
    expected: &CheckedDevice,
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    account_rename_checked_with(&store, &expected.transport(), expected, request)
}

pub fn account_rename(
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    account_rename_with(&store, &transport_for(&preferences), request)
}

pub(crate) fn account_remove_checked(
    expected: &CheckedDevice,
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    account_remove_checked_with(&store, &expected.transport(), expected, request)
}

pub fn account_remove(
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    account_remove_with(&store, &transport_for(&preferences), request)
}

pub(crate) fn open_node_terminal(
    expected: &CheckedDevice,
    request: TerminalOpenRequest,
) -> Result<terminal::TerminalSession, String> {
    let store = open_store()?;
    open_node_terminal_checked_with(&store, expected, request, terminal::open_node_terminal)
}

pub fn pick_filesystem_path(
    kind: PickPathKind,
    title: Option<String>,
    default_path: Option<String>,
) -> Result<Option<String>, String> {
    pick_filesystem_path_with(kind, title, default_path, pick_with_native_dialog)
}

pub fn list_chrome_profiles() -> Result<Vec<ChromeProfileInfo>, String> {
    list_chrome_profiles_with()
}

pub fn open_in_chrome_profile(request: ChromeOpenRequest) -> Result<ChromeOpenResult, String> {
    let preferences = open_store()?.preferences().map_err(store_error)?;
    Ok(open_in_chrome_profile_with(&preferences, request))
}

pub fn get_preferences() -> Result<DesktopPreferences, String> {
    get_preferences_with(&open_store()?)
}

pub fn update_preferences(preferences: DesktopPreferences) -> Result<DesktopPreferences, String> {
    update_preferences_with(&open_store()?, preferences)
}

pub fn list_operations() -> Result<Vec<OperationRecord>, String> {
    list_operations_with(&open_store()?)
}

pub fn get_magpie_annotations() -> Result<MagpieAnnotationsState, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    Ok(get_magpie_annotations_with(&store, &preferences))
}

pub fn save_magpie_annotations(
    request: MagpieAnnotationsSaveRequest,
) -> Result<MagpieAnnotationsState, String> {
    let store = open_store()?;
    let preferences = store.preferences().map_err(store_error)?;
    save_checked_annotations(&store, &preferences, &request)
}

#[cfg(test)]
mod tests;
