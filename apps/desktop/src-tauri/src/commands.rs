//! Tauri IPC 命令层。
//!
//! 桌面壳不含业务逻辑：查额、诊断、预热、切号、恢复、服务控制、账号槽位操作与终端、
//! Chrome 打开全部委托给 `acct-transport`；这里只负责参数搬运、结果映射成前端契约，
//! 以及把桌面端自己的操作记录写入 `operations.jsonl`。
//!
//! 每个命令都有一个同名 `*_with` 函数承载真正的编排逻辑，命令本体只补上存储定位与
//! 线程调度，因此单元测试可以用 [`MockTransport`](crate::test_support::MockTransport)
//! 直接验证委托关系，无需任何真实设备或 `acct` 可执行文件。

pub mod automation;
pub mod maintenance;

use std::path::{Path, PathBuf};

use acct_protocol::{
    AccountAction, AccountProvider, AccountScope, AccountsData, DoctorData, JobResumePlan,
    JobsListData, QuotaData, RecoverData, ScheduleWarmupData, ServiceAction, ServiceData,
    StateBackend, SwitchData, SwitchScope, WakeupPlanData, WarmupData,
};
use acct_transport::{
    chrome::{self, ChromeOpenRequest, ChromeOpenResult, ChromeProfileInfo},
    client::{
        provider_name, service_action_name, switch_scope_name, AcctClient, AcctResponse,
        QuotaScope, QuotaTarget,
    },
    discovery::{self, DeviceState, DiscoveryCandidate, ProbeCandidateResult},
    fleet::{FleetService, FleetSnapshot, NodeCallOutcome, NodeSnapshot, DEFAULT_CONCURRENCY},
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
    pub node_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleWarmupEnableRequest {
    pub node_id: String,
    pub interval_mins: Option<u32>,
    #[serde(default)]
    pub jitter_mins: u32,
    pub cron: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub all: bool,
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
        Err(error) => NodeCallOutcome::failure(error.to_string()),
    }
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
            result.error.clone(),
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
        || matches!(
            snapshot.connectivity.state,
            DeviceState::MissingAcct | DeviceState::Unreachable
        )
        || no_codex_accounts(snapshot)
        || !codex_needs_offline(&snapshot.quota)
    {
        return;
    }
    let client = AcctClient::for_node(transport, &snapshot.node)
        .with_timeout(preferences.quota_timeout_secs());
    let offline = outcome(client.quota(QuotaTarget::Codex, &[], QuotaScope::All, true));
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

/// 每次仅查询选中的一行。网关按设备查询，不接受账号、目录或可执行路径。
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum QuotaQuery {
    Codex { alias: String, scope: AccountScope },
    Agy { alias: String },
    Magpie,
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
    };
    let service = fleet_service(preferences, transport);
    let mut response = service.query_quota(node, target, &aliases, scope, false);
    // 只有隔离槽有独立的本机历史。共用登录中的其他别名不能借用当前账号的记录。
    if target == QuotaTarget::Codex
        && scope == QuotaScope::Headless
        && preferences.offline_codex_fallback
    {
        let transient = response
            .data
            .as_ref()
            .and_then(|data| {
                data.codex.iter().find(|entry| {
                    entry.alias == aliases[0]
                        && entry.scope == AccountScope::Headless
                        && entry.error.as_ref().is_some_and(|e| {
                            matches!(e.code.as_str(), "QUOTA_TIMEOUT" | "QUOTA_NETWORK")
                        })
                })
            })
            .cloned();
        if let Some(failed) = transient {
            let cached = service.query_quota(node, target, &aliases, scope, true);
            if let Some(offline) = cached.data {
                let matching: Vec<_> = offline
                    .codex
                    .into_iter()
                    .filter(|entry| {
                        entry.alias == failed.alias
                            && entry.scope == failed.scope
                            && entry.codex_home == failed.codex_home
                            && entry.error.is_none()
                            && entry.source == acct_protocol::CodexQuotaSource::RolloutCache
                            && (entry.email.is_none()
                                || failed.email.is_none()
                                || entry.email == failed.email)
                    })
                    .collect();
                if let Some(data) = response.data.as_mut() {
                    data.codex = merge_codex_fallback(std::mem::take(&mut data.codex), matching);
                }
            }
        }
    }
    response
}

pub fn warmup_codex_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    transport: &T,
    request: WarmupRequest,
) -> Result<NodeCallOutcome<WarmupData>, String> {
    let node = find_node(store, &request.node_id)?;
    let client =
        AcctClient::for_node(transport, &node).with_timeout(preferences.quota_timeout_secs());
    let result = outcome(client.warmup_codex(&request.aliases, request.all));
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
pub fn schedule_warmup_status_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = find_node(store, node_id)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).schedule_warmup_status(),
    ))
}

pub fn schedule_warmup_enable_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: ScheduleWarmupEnableRequest,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = find_node(store, &request.node_id)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.schedule_warmup_enable_with_jitter(
        request.interval_mins,
        request.cron.as_deref(),
        &request.aliases,
        request.all,
        request.jitter_mins,
    ));
    let cadence = match (request.interval_mins, request.cron.as_deref()) {
        (Some(mins), _) => format!("每 {mins} 分钟"),
        (None, Some(cron)) => format!("cron {cron}"),
        (None, None) => "默认间隔".to_owned(),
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

pub fn schedule_warmup_disable_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node_id: &str,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    let node = find_node(store, node_id)?;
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
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = checked_node(store, expected_node)?;
    Ok(outcome(
        AcctClient::for_node(transport, &node).accounts_list(None),
    ))
}

// 原生程序的错误消息可能含令牌或一次性授权链接。只把固定的错误分类送回窗口和操作记录。
fn login_failure(code: &str) -> &'static str {
    match code {
        "LOGIN_NO_CREDENTIAL" => "授权后未找到新凭据。请核对原生客户端的登录状态，再重试登录。",
        "LOGIN_SAVE_FAILED" => "登录凭据未能保存。请检查账号目录的写入权限，再刷新账号列表。",
        "LOGIN_PROVIDER_EXIT" => "原生登录程序提前退出。请在终端登录，按终端提示完成授权。",
        "CREDENTIAL_INVALID" => "返回的凭据无效。请重新授权并核对所选账号。",
        "RECOVERY_REQUIRED" => "上次切换尚未完成。请先在设备页恢复，再登录。",
        "PREFLIGHT_BLOCKED" => "账号正在使用或未通过检查。请结束占用后再试。",
        "INVALID_ARGS" => "登录参数不受支持。请核对别名和 acct 版本。",
        "IO_ERROR" => "未能启动登录程序或读写账号目录。请检查安装路径和访问权限。",
        _ => "未收到有效的登录回执。请核对设备上的账号列表，或在终端完成登录。",
    }
}

pub fn account_login_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected_node: &ManagedNode,
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<()>, String> {
    let node = checked_node(store, expected_node)?;
    if node.id != request.node_id || node.target != NodeTarget::Local {
        return Err("浏览器登录仅支持当前本机，远端请使用终端登录。".into());
    }
    if (request.provider == AccountProvider::Codex) != request.scope.is_some() {
        return Err("所选登录范围与账号类型不匹配。".into());
    }
    let client = AcctClient::for_node(transport, &node);
    // 登录可能包含一次性链接。只上报已校验的完成状态，不透传原始回复或错误文本。
    let result = match client.account_login(request.provider, &request.alias, request.scope) {
        Ok(response) if response.ok() => match response.envelope.data {
            Some(AccountsData::Action(action))
                if action.action == AccountAction::Login
                    && action.provider == request.provider
                    && action.scope == request.scope
                    && action.alias == request.alias
                    && action.verified != Some(false)
                    && action.action_required != Some(true) =>
            {
                NodeCallOutcome {
                    ok: true,
                    data: None,
                    exit_code: response.exit_code,
                    error: None,
                }
            }
            _ => NodeCallOutcome::failure("登录结果与所选账号不符，请刷新状态后核对。"),
        },
        Err(TransportError::Timeout(_)) => {
            NodeCallOutcome::failure("等待浏览器授权超时，请刷新状态后重试。")
        }
        Ok(response) => {
            let code = response
                .envelope
                .error
                .as_ref()
                .map(|e| e.code.as_str())
                .unwrap_or_default();
            NodeCallOutcome {
                ok: false,
                data: None,
                exit_code: response.exit_code,
                error: Some(login_failure(code).to_owned()),
            }
        }
        Err(TransportError::Io(_)) => NodeCallOutcome::failure(login_failure("IO_ERROR")),
        Err(_) => NodeCallOutcome::failure(login_failure("")),
    };
    record(
        store,
        "account_login",
        &node,
        false,
        &result,
        format!(
            "登录 {} 账号 {}",
            provider_name(request.provider),
            request.alias
        ),
    );
    Ok(result)
}

pub fn account_save_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    let node = find_node(store, &request.node_id)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(client.account_save(request.provider, &request.alias, request.scope));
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

pub fn open_node_terminal_with(
    store: &DesktopStore,
    preferences: &DesktopPreferences,
    request: TerminalOpenRequest,
) -> Result<(), String> {
    let node = find_node(store, &request.node_id)?;
    let action = match (request.provider, request.alias.as_deref()) {
        (Some(provider), Some(alias)) if !alias.trim().is_empty() => {
            Some(TerminalAction::login(provider, alias, request.scope))
        }
        _ => None,
    };
    let local_acct_bin = preferences.local_acct_bin_path();
    terminal::open_node_terminal(&node, action.as_ref(), local_acct_bin.as_deref())
        .map_err(error_text)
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
/* Tauri 命令                                                          */
/* ------------------------------------------------------------------ */

/// 把阻塞型编排移到阻塞线程池，避免跨机调用卡住 UI 线程。
async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|error| error_text(format!("后台任务失败：{error}")))?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn list_nodes() -> Result<Vec<ManagedNode>, String> {
    run_blocking(move || list_nodes_with(&open_store()?)).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn upsert_node(node: ManagedNode) -> Result<UpsertNodeResult, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        upsert_node_and_inspect(&store, &preferences, &transport_for(&preferences), node)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn delete_node(node_id: String) -> Result<Vec<ManagedNode>, String> {
    run_blocking(move || delete_node_with(&open_store()?, &node_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn discover_nodes() -> Result<Vec<DiscoveryCandidate>, String> {
    run_blocking(discover_nodes_with).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn probe_nodes(
    candidates: Vec<DiscoveryCandidate>,
) -> Result<Vec<ProbeCandidateResult>, String> {
    run_blocking(move || {
        let preferences = open_store()?.preferences().map_err(store_error)?;
        let local_acct_bin = preferences.local_acct_bin_path();
        Ok(probe_nodes_with(
            &transport_for(&preferences),
            &candidates,
            local_acct_bin.as_deref(),
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn import_discovered_nodes(
    candidates: Vec<ProbeCandidateResult>,
) -> Result<Vec<ManagedNode>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        import_checked_nodes(
            &store,
            &preferences,
            &transport_for(&preferences),
            candidates,
        )
    })
    .await
}

/// 自动探测本机 `acct`：忽略偏好里的手工路径，只反映自动找到的默认安装。
#[tauri::command(rename_all = "snake_case")]
pub async fn detect_local_acct() -> Result<LocalAcctProbe, String> {
    run_blocking(|| {
        Ok(detect_local_acct_with(
            &LocalTransport::new(None),
            read_acct_version,
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fleet_refresh() -> Result<FleetSnapshot, String> {
    run_blocking(|| {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        let nodes = store.nodes().map_err(store_error)?;
        Ok(fleet_refresh_with(
            &preferences,
            &transport_for(&preferences),
            &nodes,
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn refresh_node(node_id: String) -> Result<NodeSnapshot, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        let node = find_node(&store, &node_id)?;
        Ok(refresh_node_with(
            &preferences,
            &transport_for(&preferences),
            &node,
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn refresh_node_state(node_id: String) -> Result<NodeSnapshot, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        let node = find_node(&store, &node_id)?;
        let transport = transport_for(&preferences);
        Ok(fleet_service(&preferences, &transport).query_node_state(&node))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn query_quota(
    expected_node: ManagedNode,
    query: QuotaQuery,
) -> Result<NodeCallOutcome<QuotaData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = checked_node(&store, &expected_node)?;
        let preferences = store.preferences().map_err(store_error)?;
        Ok(query_quota_with(
            &preferences,
            &transport_for(&preferences),
            &node,
            query,
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn query_doctor(
    expected_node: ManagedNode,
) -> Result<NodeCallOutcome<DoctorData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = checked_node(&store, &expected_node)?;
        let preferences = store.preferences().map_err(store_error)?;
        Ok(fleet_service(&preferences, &transport_for(&preferences)).query_doctor(&node))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn warmup_codex(request: WarmupRequest) -> Result<NodeCallOutcome<WarmupData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        warmup_codex_with(&store, &preferences, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn schedule_warmup_status(
    node_id: String,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        schedule_warmup_status_with(&store, &transport_for(&preferences), &node_id)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn schedule_warmup_enable(
    request: ScheduleWarmupEnableRequest,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        schedule_warmup_enable_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn schedule_warmup_disable(
    node_id: String,
) -> Result<NodeCallOutcome<ScheduleWarmupData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        schedule_warmup_disable_with(&store, &transport_for(&preferences), &node_id)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn jobs_list(
    node_id: String,
    limit: Option<usize>,
) -> Result<NodeCallOutcome<JobsListData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        jobs_list_with(&store, &transport_for(&preferences), &node_id, limit)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn jobs_resume(
    node_id: String,
    job_id: String,
    offline: bool,
) -> Result<NodeCallOutcome<JobResumePlan>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        jobs_resume_with(
            &store,
            &transport_for(&preferences),
            &node_id,
            &job_id,
            offline,
        )
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn wakeup_plan(
    node_id: String,
    offline: bool,
) -> Result<NodeCallOutcome<WakeupPlanData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        wakeup_plan_with(&store, &transport_for(&preferences), &node_id, offline)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn switch_codex(
    request: SwitchCodexRequest,
) -> Result<NodeCallOutcome<SwitchData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        switch_codex_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn switch_agy(request: SwitchAgyRequest) -> Result<NodeCallOutcome<SwitchData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        switch_agy_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn recover_node(
    node_id: String,
    provider: Option<AccountProvider>,
) -> Result<NodeCallOutcome<RecoverData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        recover_node_with(&store, &transport_for(&preferences), &node_id, provider)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn service_agy(
    request: ServiceAgyRequest,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        service_agy_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn service_codex(
    request: ServiceCodexRequest,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        service_codex_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn install_source(os: String, arch: String) -> Result<Option<String>, String> {
    run_blocking(move || {
        let preferences = open_store()?.preferences().map_err(store_error)?;
        Ok(install::install_source(
            &os,
            &arch,
            preferences.release_repo_override(),
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn install_remote_acct(
    request: InstallAcctRequest,
) -> Result<InstallAcctResult, InstallAcctError> {
    let result = run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        Ok(install_remote_acct_with(
            &store,
            &preferences,
            &transport_for(&preferences),
            request,
        ))
    })
    .await;
    result.map_err(|message| InstallAcctError::from(TransportError::protocol(message, "")))?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn list_node_accounts(
    expected_node: ManagedNode,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        list_node_accounts_with(&store, &transport_for(&preferences), &expected_node)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_login(
    expected_node: ManagedNode,
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<()>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_login_with(
            &store,
            &transport_for(&preferences),
            &expected_node,
            request,
        )
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_save(
    request: AccountSaveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_save_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_import(
    request: AccountImportRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_import_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_verify(
    request: AccountVerifyRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_verify_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_rename(
    request: AccountRenameRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_rename_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_remove(
    request: AccountRemoveRequest,
) -> Result<NodeCallOutcome<AccountsData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        account_remove_with(&store, &transport_for(&preferences), request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn open_node_terminal(request: TerminalOpenRequest) -> Result<(), String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        open_node_terminal_with(&store, &preferences, request)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn pick_filesystem_path(
    kind: PickPathKind,
    title: Option<String>,
    default_path: Option<String>,
) -> Result<Option<String>, String> {
    run_blocking(move || {
        pick_filesystem_path_with(kind, title, default_path, pick_with_native_dialog)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub fn list_chrome_profiles() -> Result<Vec<ChromeProfileInfo>, String> {
    list_chrome_profiles_with()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn open_in_chrome_profile(
    request: ChromeOpenRequest,
) -> Result<ChromeOpenResult, String> {
    run_blocking(move || {
        let preferences = open_store()?.preferences().map_err(store_error)?;
        Ok(open_in_chrome_profile_with(&preferences, request))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn get_preferences() -> Result<DesktopPreferences, String> {
    run_blocking(move || get_preferences_with(&open_store()?)).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn update_preferences(
    preferences: DesktopPreferences,
) -> Result<DesktopPreferences, String> {
    run_blocking(move || update_preferences_with(&open_store()?, preferences)).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn list_operations() -> Result<Vec<OperationRecord>, String> {
    run_blocking(move || list_operations_with(&open_store()?)).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn get_magpie_annotations() -> Result<MagpieAnnotationsState, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        Ok(get_magpie_annotations_with(&store, &preferences))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn save_magpie_annotations(
    request: MagpieAnnotationsSaveRequest,
) -> Result<MagpieAnnotationsState, String> {
    run_blocking(move || {
        let store = open_store()?;
        let preferences = store.preferences().map_err(store_error)?;
        save_checked_annotations(&store, &preferences, &request)
    })
    .await
}

#[cfg(test)]
mod tests;
