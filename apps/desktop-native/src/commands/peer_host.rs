//! Native, local-only Host integration. SSH bootstrap transfers one invitation
//! through an authenticated transport's stdin, never the command line or logs.
use super::{
    install, open_store, terminal, CheckedDevice, DesktopStore, ManagedNode, NodeTarget,
    SshTransport, TerminalAction,
};
use crate::store::{EnrollmentMarker, EnrollmentPhase, EnrollmentReservation};
use acct_peer::{
    AbandonmentDisposition, AgentBinding, AgentEnrollmentInspection, Error, HeartbeatCheckpoint,
    Host, HostBinding, HostEnrollmentInspection, HostEnrollmentState, HostOverview, Invitation,
    PeerIdentityRotationReceipt, PendingEnrollment, PublicReceiptState,
};
use acct_transport::peer_bootstrap::{
    self as bootstrap, BootstrapHost, BootstrapInstall, BootstrapRequest,
};
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) enum HostSshTarget {
    Managed(CheckedDevice),
    Draft(ManagedNode),
}
pub(crate) struct HostAttachOutcome {
    pub overview: HostOverview,
    pub device_id: String,
    pub heartbeat_verified: bool,
    pub persistent: bool,
    pub detail: Option<String>,
}

pub(crate) enum HostAttachResult {
    Attached(HostAttachOutcome),
    Review(Box<SshEnrollmentReview>),
}
/// Opaque readback: includes original authenticated SSH proof and local Host
/// scope. The public certificate receipt is fetched only at explicit resume.
pub(crate) struct SshEnrollmentReview {
    pub(crate) local: CheckedDevice,
    pub(crate) target: HostSshTarget,
    pub(crate) host: HostBinding,
    host_scope: String,
    node: ManagedNode,
    preflight: bootstrap::BootstrapPreflight,
    agent: bootstrap::ReviewedAgentEnrollment,
    pub(crate) registry: Option<HostEnrollmentInspection>,
    marker: Option<EnrollmentMarker>,
}
impl SshEnrollmentReview {
    pub(crate) fn inspection(&self) -> &AgentEnrollmentInspection {
        self.agent.inspection()
    }
    pub(crate) fn scope_id(&self) -> &str {
        self.agent.scope_id()
    }
    pub(crate) fn can_resume(&self) -> bool {
        resumable(self.inspection(), self.registry.as_ref(), &self.host)
    }
    pub(crate) fn can_cancel(&self) -> bool {
        let Some(registry) = self.registry.as_ref() else {
            return false;
        };
        let HostEnrollmentState::Pending { generation, .. } = &registry.state else {
            return false;
        };
        match self.inspection() {
            AgentEnrollmentInspection::Ready { device_id, .. } => device_id == &registry.device_id,
            AgentEnrollmentInspection::Joining { pending } => {
                pending.host == self.host
                    && pending.device_id == registry.device_id
                    && pending.generation == *generation
            }
            _ => false,
        }
    }
    pub(crate) fn can_rotate(&self) -> bool {
        abandonment_plan(self.inspection(), self.registry.as_ref(), &self.host).is_some()
    }
    pub(crate) fn can_reconcile_rotation(&self) -> bool {
        self.marker.as_ref().is_some_and(|m| {
            matching_rotation(m, self.inspection(), self.registry.as_ref()).is_some()
        })
    }
    pub(crate) fn can_release(&self) -> bool {
        self.marker.as_ref().is_some_and(|marker| {
            can_release_marker(
                marker,
                self.inspection(),
                self.registry.as_ref(),
                &self.host,
            )
        })
    }
    pub(crate) fn interrupted(&self) -> bool {
        self.marker.is_some()
    }
    pub(crate) fn can_check_connection(&self) -> bool {
        heartbeat_binding(self.inspection(), self.registry.as_ref(), &self.host).is_some()
    }
}
fn agent_id(inspection: &AgentEnrollmentInspection) -> Option<&str> {
    match inspection {
        AgentEnrollmentInspection::Uninitialized => None,
        AgentEnrollmentInspection::Ready { device_id, .. }
        | AgentEnrollmentInspection::LegacyJoining { device_id, .. } => Some(device_id),
        AgentEnrollmentInspection::Joining { pending } => Some(&pending.device_id),
        AgentEnrollmentInspection::Joined { binding, .. } => Some(&binding.device_id),
    }
}
fn agent_host_matches(binding: &AgentBinding, host: &HostBinding) -> bool {
    binding.host_id == host.host_id
        && binding.endpoint == host.endpoint
        && binding.host_fingerprint == host.host_fingerprint
}
fn joined_matches<'a>(
    agent: &'a AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> Option<&'a AgentBinding> {
    let (binding, legacy) = heartbeat_binding(agent, registry, host)?;
    (!legacy).then_some(binding)
}
fn heartbeat_binding<'a>(
    agent: &'a AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> Option<(&'a AgentBinding, bool)> {
    let AgentEnrollmentInspection::Joined {
        binding,
        generation,
        host_verification_pending,
    } = agent
    else {
        return None;
    };
    let registry = registry?;
    let HostEnrollmentState::Enrolled {
        client_fingerprint,
        generation: stored,
        ..
    } = &registry.state
    else {
        return None;
    };
    (registry.host == *host
        && registry.device_id == binding.device_id
        && agent_host_matches(binding, host)
        && &binding.client_fingerprint == client_fingerprint
        // A local certificate restored without a confirmed original Host isn't
        // an already-authenticated legacy pair. Do not clear its pending flag
        // by using the mixed-generation status-only compatibility path.
        && (!*host_verification_pending || (generation.is_some() && stored.is_some()))
        && agent.valid()
        && registry.valid()
        && generation
            .as_ref()
            .zip(stored.as_ref())
            .is_none_or(|(a, b)| a == b))
    .then_some((binding, generation.is_none() || stored.is_none()))
}
fn may_invite(
    agent: &AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> bool {
    matches!((agent,registry),(AgentEnrollmentInspection::Ready{device_id,..},Some(registry))
        if registry.host==*host&&registry.device_id==*device_id&&registry.state==HostEnrollmentState::Absent)
}
/// A Joining marker supplies the pinned original Host; a Ready-old device
/// has no such local marker, so only the exact reviewed original Host's
/// Cancelled tombstone authorizes the separate explicit Ready rotation.
fn abandonment_plan(
    agent: &AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> Option<(PendingEnrollment, Option<String>)> {
    let registry = registry?;
    if registry.host != *host {
        return None;
    }
    let pending = match agent {
        AgentEnrollmentInspection::Joining { pending }
            if pending.host == *host && pending.device_id == registry.device_id =>
        {
            pending.clone()
        }
        AgentEnrollmentInspection::Ready { device_id, .. } if device_id == &registry.device_id => {
            let HostEnrollmentState::Cancelled { generation } = &registry.state else {
                return None;
            };
            PendingEnrollment {
                device_id: device_id.clone(),
                host: host.clone(),
                generation: generation.clone(),
            }
        }
        _ => return None,
    };
    match &registry.state {
        HostEnrollmentState::Cancelled { generation } if generation == &pending.generation => {
            Some((pending, None))
        }
        HostEnrollmentState::Revoked {
            client_fingerprint,
            generation,
            ..
        } if matches!(agent, AgentEnrollmentInspection::Joining { .. })
            && generation.as_ref() == Some(&pending.generation) =>
        {
            Some((pending, Some(client_fingerprint.clone())))
        }
        _ => None,
    }
}
fn rotation_registry_matches(
    lineage: &PeerIdentityRotationReceipt,
    registry: Option<&HostEnrollmentInspection>,
) -> bool {
    let Some(registry) = registry else {
        return false;
    };
    let original = &lineage.original_pending;
    lineage.valid()
        && registry.host == original.host
        && registry.device_id == original.device_id
        && match (&lineage.disposition, &registry.state) {
            (AbandonmentDisposition::Cancelled, HostEnrollmentState::Cancelled { generation }) => {
                generation == &original.generation
            }
            (
                AbandonmentDisposition::Revoked {
                    client_fingerprint,
                    legacy_generation,
                },
                HostEnrollmentState::Revoked {
                    client_fingerprint: fp,
                    generation,
                    ..
                },
            ) => {
                client_fingerprint == fp
                    && !*legacy_generation
                    && generation.as_ref() == Some(&original.generation)
            }
            _ => false,
        }
}
fn matching_rotation<'a>(
    marker: &EnrollmentMarker,
    inspection: &'a AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
) -> Option<&'a PeerIdentityRotationReceipt> {
    let AgentEnrollmentInspection::Ready {
        device_id,
        rotation: Some(lineage),
    } = inspection
    else {
        return None;
    };
    let original = &lineage.original_pending;
    (lineage.new_device_id == *device_id
        && original.host == marker.host
        && marker.device_id.as_ref() == Some(&original.device_id)
        && marker.generation.as_ref() == Some(&original.generation)
        && marker.rotation_proof_id.as_ref() == Some(&lineage.proof_id)
        && rotation_registry_matches(lineage, registry))
    .then_some(lineage)
}
fn read_review_registry(
    host: &Host,
    binding: &HostBinding,
    inspection: &AgentEnrollmentInspection,
    marker: Option<&EnrollmentMarker>,
) -> Result<Option<HostEnrollmentInspection>, String> {
    if let (
        Some(marker),
        AgentEnrollmentInspection::Ready {
            rotation: Some(lineage),
            ..
        },
    ) = (marker, inspection)
    {
        if marker.device_id.as_ref() == Some(&lineage.original_pending.device_id) {
            return host
                .inspect_enrollment(binding, &lineage.original_pending.device_id)
                .map(Some)
                .map_err(pe);
        }
    }
    read_registry(host, binding, inspection)
}
fn resumable(
    agent: &AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> bool {
    let AgentEnrollmentInspection::Joining { pending } = agent else {
        return false;
    };
    let Some(registry) = registry else {
        return false;
    };
    matches!(&registry.state,HostEnrollmentState::Enrolled{generation:Some(generation),public_receipt:PublicReceiptState::Available,..}
        if registry.host==*host&&pending.host==*host&&registry.device_id==pending.device_id&&generation==&pending.generation)
}
fn exact_host(
    path: &std::path::Path,
    binding: &HostBinding,
    scope: &str,
    running: bool,
) -> Result<Host, String> {
    let host = Host::open(path).map_err(pe)?;
    if host.binding().map_err(pe)? != *binding || host.scope_id().map_err(pe)? != scope {
        return Err("原 Host 证书指纹、地址或私有目录已变，请重新核对；没有新签发邀请。".into());
    }
    if running && !host.overview().map_err(pe)?.running {
        return Err("原 Host 当前未运行，请启动并重新核对。".into());
    }
    Ok(host)
}
fn read_registry(
    host: &Host,
    binding: &HostBinding,
    inspection: &AgentEnrollmentInspection,
) -> Result<Option<HostEnrollmentInspection>, String> {
    agent_id(inspection)
        .map(|id| host.inspect_enrollment(binding, id).map_err(pe))
        .transpose()
}
/// BootstrapFailure contains only a fixed, transport-sanitized message and
/// enums/exit code. Never include ExecOutput, raw SSH errors or invitations.
fn bootstrap_failure(error: &bootstrap::BootstrapFailure) -> String {
    use bootstrap::{BootstrapFailureKind as K, BootstrapStage as S};
    let stage = match error.stage {
        S::Preflight => "SSH 目标核对",
        S::Install => "安装目标 CLI",
        S::AgentInit => "初始化 Agent",
        S::Join => "转交邀请并配对",
        S::Heartbeat => "核对首次心跳",
        S::PersistentStart => "设置用户级常驻",
        S::PersistentStatus => "核对用户级自启",
        S::PersistentStop => "停止当前用户专用自启",
    };
    let (kind, next) = match error.kind {
        K::UnsupportedTarget => ("不支持此目标", "选择受支持的直连 SSH 设备；不要用 WSL 桥接目标代替。"),
        K::InvalidPreflight => ("远端核对证据无效或不完整", "检查目标系统、SSH 用户及可用 shell（Windows pwsh / Linux Bash），刷新设备后重新核对。"),
        K::TargetChanged => ("目标绑定或可执行文件发生变化", "刷新并重选正确设备，核对已信任的 SSH 主机密钥、用户和 acct 路径；不要关闭主机密钥校验。"),
        K::InstallRequired => ("目标需安装或更新 acct", "在设备管理中核对现有 acct 版本和安装路径，仅使用匹配平台的离线安装包。"),
        K::ExplicitPathConflict => ("显式 CLI 路径冲突", "保留现有 CLI；先更正设备的 acct 路径，或明确更新该安装，再重新核对。"),
        K::InstallFailed => ("CLI 安装未确认", "检查目标当前用户的安装目录、写入权限和实际版本，先确认是否已安装，再决定下一步。"),
        K::CommandFailed => ("目标命令未成功返回", "检查目标 acct --version、acct agent --help 及该命令的退出状态；不要把未确认的操作当作完成。"),
        K::InvalidResponse => ("目标回执无效或不完整", "核对目标 acct 版本及 agent 子命令是否支持当前协议，刷新目标状态后再操作。"),
        K::Timeout => ("SSH 操作超时", "检查目标是否在线、SSH 是否可达，并核对该阶段的实际结果；超时不代表未执行。"),
        K::Transport => ("SSH 命令未完成，具体连接原因未确认", "核对网络、端口、SSH 登录用户、受信主机密钥及公钥认证，再检查目标状态。"),
        K::ReceiptNotYetValid => ("回执尚未生效", "本机时间早于原 Host 签发时间。请核对两台设备的时钟，再按原范围显式核验。不需要重发邀请。"),
        K::ReceiptExpired => ("回执已过期", "请从原 Host 核对同一登记、获取新回执。不要签发新的配对邀请。"),
        K::InvalidInvitation => ("邀请与已核对身份不匹配或已过期", "先检查 Host 名单及 Agent 的设备身份；确认未配对后再签发新邀请。"),
        K::JoinUnconfirmed => ("配对结果未确认", "邀请可能已消耗。先刷新 Host 设备名单，并在目标核对 Agent 绑定；不要重复邀请。"),
        K::HeartbeatUnconfirmed => ("首次 Host 心跳未确认", "核对 Host 正在监听的内网地址、目标网络与 Agent 运行；配对成功不等于连接成功，不要重新配对。"),
        K::PersistentUnavailable => ("当前用户的常驻机制不可用", "Windows 请登录对应交互用户并检查计划任务；Linux 检查 systemd 用户服务是否可用。也可在目标手动运行 acct agent run。"),
        K::PersistentConflict => ("用户级启动机制或设备绑定发生冲突", "刷新 Host，在该设备的“查看/停止自启”核对原任务；不要覆盖其它 Agent 或重新邀请。"),
        K::PersistentUnconfirmed => ("用户级常驻结果未确认", "刷新 Host 心跳，在设备的“查看/停止自启”核对匹配的任务；不要重复配对。"),
    };
    let code = error
        .exit_code
        .map(|c| format!(" · 退出码 {c}"))
        .unwrap_or_default();
    let message = acct_transport::redact::redact_text(error.message, &[]);
    format!(
        "{stage}：{kind}。\n原因：{message}\n下一步：{next}\n诊断：{:?} / {:?}{code}",
        error.stage, error.kind
    )
}

fn root(store: &DesktopStore, local: &CheckedDevice) -> Result<(ManagedNode, PathBuf), String> {
    let node = local.resolve(store)?;
    if !matches!(node.target, NodeTarget::Local) {
        return Err("Host 设置只允许在本机当前用户下执行。".into());
    }
    let root = store
        .root()
        .parent()
        .ok_or("无法核对本机 Host 数据目录。")?
        .join("peer-host");
    Ok((node, root))
}

fn pe(error: Error) -> String {
    match error {
        Error::NotInitialized => "尚未初始化 Host；请先配置并启动。".into(),
        Error::PrivateStorage => "Host 数据目录权限异常，未继续操作。".into(),
        Error::Busy => "Host 正在处理其他请求；请先刷新状态。".into(),
        Error::AlreadyInitialized => "已存在不同的 Host 配置，未覆盖原有设备。".into(),
        Error::EnrollmentCapabilityUnavailable => "原 Host 的运行进程不支持当前登记格式。为保护已有设备，未更改登记。请在原设备明确停止旧 Host 终端，升级为匹配新版并按同一地址启动，再只读核对。".into(),
        Error::ReceiptNotYetValid => "本机时间早于原 Host 的回执签发时间。核对两端时钟后再显式核验原回执，不要重发邀请。".into(),
        Error::ReceiptExpired => "回执已过期。请从原 Host 核对同一登记并获取新回执，不要重发邀请。".into(),
        Error::PendingInvitation => "Host 已有同设备未完成邀请。请先核对原绑定，必要时显式取消原邀请；不会重复签发。".into(),
        Error::AlreadyJoined => "设备已存在配对记录；请刷新名单，不要重复生成邀请。".into(),
        Error::EnrollmentUncertain => "上次加入结果未确认。请管理员核对 Host 名单与本地 Agent 状态；本版本不会自动删除身份或重复配对。".into(),
        Error::StateRetained=>"状态写入结果未确定；已保留受保护的恢复材料。请先核对状态，不要重复执行。".into(),
        Error::UnknownDevice => "设备记录已变化，请刷新名单。".into(),
        other => format!("Host：{other}"),
    }
}

fn expected_host(
    path: &std::path::Path,
    expected: &HostOverview,
    running: bool,
) -> Result<Host, String> {
    let host = Host::open(path).map_err(pe)?;
    let actual = host.overview().map_err(pe)?;
    if actual.host_id != expected.host_id || actual.endpoint != expected.endpoint {
        return Err("Host 身份或地址已变化，请刷新后重新核对。".into());
    }
    if running && !actual.running {
        return Err("Host 当前未运行。请先启动 Host 终端，再接入设备。".into());
    }
    Ok(host)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostEnrollmentAnchor {
    pub binding: HostBinding,
    pub scope_id: String,
}
pub(crate) fn host_overview(
    local: &CheckedDevice,
) -> Result<(Option<HostOverview>, Option<HostEnrollmentAnchor>), String> {
    let store = open_store()?;
    let (_, path) = root(&store, local)?;
    match Host::open(&path) {
        Ok(host) => {
            let binding = host.binding().map_err(pe)?;
            let scope_id = host.scope_id().map_err(pe)?;
            let overview = host.overview().map_err(pe)?;
            let checked = exact_host(&path, &binding, &scope_id, false)?;
            if overview.host_id != binding.host_id
                || overview.endpoint != binding.endpoint
                || checked.binding().map_err(pe)? != binding
            {
                return Err("Host 身份读取期间变化，请刷新。".into());
            }
            Ok((
                Some(overview),
                Some(HostEnrollmentAnchor { binding, scope_id }),
            ))
        }
        Err(Error::NotInitialized) => Ok((None, None)),
        Err(error) => Err(pe(error)),
    }
}

pub(crate) fn host_init(
    local: &CheckedDevice,
    name: &str,
    endpoint: SocketAddr,
) -> Result<HostOverview, String> {
    let store = open_store()?;
    let (_, path) = root(&store, local)?;
    Host::init(&path, name, endpoint)
        .and_then(|host| host.overview())
        .map_err(pe)
}

pub(crate) fn host_open_terminal(
    local: &CheckedDevice,
    expected: &HostOverview,
    discoverable: bool,
) -> Result<(), String> {
    let store = open_store()?;
    let (node, path) = root(&store, local)?;
    let current = expected_host(&path, expected, false)?
        .overview()
        .map_err(pe)?;
    if current.host_id != expected.host_id || current.endpoint != expected.endpoint {
        return Err("Host 身份或地址已变化，请重新核对。".into());
    }
    if current.running {
        return Err("Host 已在运行，不会启动另一个实例。".into());
    }
    if discoverable && expected.endpoint.ip().is_loopback() {
        return Err("仅指定的私有内网地址可广播发现。".into());
    }
    terminal::open_node_terminal(
        &node,
        Some(&TerminalAction::HostRun {
            host_id: expected.host_id.clone(),
            endpoint: expected.endpoint,
            discoverable,
        }),
        local.local_acct_bin.as_deref(),
    )
    .map(|_| ())
    .map_err(super::error_text)
}

pub(crate) fn host_invite(
    local: &CheckedDevice,
    expected: &HostOverview,
    anchor: &HostEnrollmentAnchor,
    id: &str,
    name: &str,
) -> Result<Invitation, String> {
    let store = open_store()?;
    let _reservation = store.reserve_enrollment().map_err(super::store_error)?;
    if store
        .enrollment_pending()
        .map_err(super::store_error)?
        .is_some()
    {
        return Err("有未完成的原 SSH 接入核对记录。请先核实旧目标；不会另签邀请。".into());
    }
    let (_, path) = root(&store, local)?;
    if expected.host_id != anchor.binding.host_id || expected.endpoint != anchor.binding.endpoint {
        return Err("原 Host 确认证据不一致，请刷新。".into());
    }
    let host = exact_host(&path, &anchor.binding, &anchor.scope_id, true)?;
    if expected.endpoint.ip().is_loopback() {
        return Err(
            "Host 仅监听本机回环地址；其他设备不能连接。请先配置可达的专用内网地址。".into(),
        );
    }
    let binding = anchor.binding.clone();
    let state = host.inspect_enrollment(&binding, id).map_err(pe)?;
    if state.state != HostEnrollmentState::Absent {
        return Err(
            "该设备在原 Host 已有邀请、配对或撤销记录，不能重复签发。可用可信 SSH 的“核对/恢复已有绑定”；无 SSH 时在原 Host 使用 acct --json host binding 与 acct host enrollment-inspect --help 核对原证据。管理员仅在明确世代或指纹后选择 enrollment-cancel / enrollment-revoke；不要尝试新邀请覆盖。".into(),
        );
    }
    host.invite_exact(&binding, id, name, Duration::from_secs(600), true)
        .map_err(pe)
}

pub(crate) fn host_revoke(
    local: &CheckedDevice,
    expected: &HostOverview,
    device_id: &str,
    fingerprint: &str,
) -> Result<HostOverview, String> {
    let store = open_store()?;
    let (_, path) = root(&store, local)?;
    let host = expected_host(&path, expected, false)?;
    let binding = host.binding().map_err(pe)?;
    host.revoke_enrollment_bound(&binding, device_id, fingerprint)
        .map_err(pe)?;
    host.overview().map_err(pe)
}

fn checked_ssh(store: &DesktopStore, target: &HostSshTarget) -> Result<ManagedNode, String> {
    let node = match target {
        HostSshTarget::Managed(target) => target.resolve(store)?,
        HostSshTarget::Draft(node) => {
            if store.nodes().map_err(super::store_error)?.iter().any(|n| {
                n.id == node.id
                    || n.target == node.target
                    || n.name.eq_ignore_ascii_case(&node.name)
            }) {
                return Err("此 SSH 设备或名称已登记，请选择已有设备，或明确使用其他名称。".into());
            }
            node.clone()
        }
    };
    if !node.enabled || !matches!(node.target, NodeTarget::Ssh { .. }) {
        return Err("请指定一个已确认且启用的 SSH 设备。".into());
    }
    node.target.validate().map_err(super::error_text)?;
    Ok(node)
}

fn can_release_marker(
    marker: &EnrollmentMarker,
    agent: &AgentEnrollmentInspection,
    registry: Option<&HostEnrollmentInspection>,
    host: &HostBinding,
) -> bool {
    may_invite(agent, registry, host)
        || (marker.phase == EnrollmentPhase::Preparing
            && marker.device_id.is_none()
            && marker.generation.is_none()
            && matches!(agent, AgentEnrollmentInspection::Uninitialized)
            && registry.is_none())
}
fn marker_route_matches(
    marker: &EnrollmentMarker,
    host: &HostBinding,
    host_scope: &str,
    route: &str,
    executable: Option<&str>,
) -> bool {
    marker.host == *host
        && marker.host_scope == host_scope
        && marker.route == route
        && marker
            .executable
            .as_deref()
            .is_none_or(|old| executable == Some(old))
}
fn verify_route_marker(
    marker: &EnrollmentMarker,
    host: &HostBinding,
    host_scope: &str,
    preflight: &bootstrap::BootstrapPreflight,
) -> Result<(), String> {
    if !marker_route_matches(
        marker,
        host,
        host_scope,
        &preflight.enrollment_route_binding(),
        preflight.enrollment_executable_binding().as_deref(),
    ) {
        return Err("有待核对的 SSH 接入记录，原 Host CA、目录或 SSH 主机/用户/CLI 已变化。当前仅能只读检查；请恢复原目标，核对原接入结果，不会向新目标签发邀请。".into());
    }
    Ok(())
}
// A historical Joined device can prove only current reachability, not the
// outcome of a generation-specific transaction. Never clear its marker here.
fn verify_readonly_marker(
    marker: &EnrollmentMarker,
    agent: &bootstrap::ReviewedAgentEnrollment,
    registry: Option<&HostEnrollmentInspection>,
) -> Result<(), String> {
    if let Some((binding, true)) = heartbeat_binding(agent.inspection(), registry, &marker.host) {
        let AgentEnrollmentInspection::Joined {
            generation: agent_gen,
            ..
        } = agent.inspection()
        else {
            unreachable!()
        };
        let Some(HostEnrollmentInspection {
            state:
                HostEnrollmentState::Enrolled {
                    generation: host_gen,
                    ..
                },
            ..
        }) = registry
        else {
            unreachable!()
        };
        if marker.agent_scope.as_deref() == Some(agent.scope_id())
            && marker.device_id.as_deref() == Some(binding.device_id.as_str())
            && marker
                .generation
                .as_ref()
                .is_none_or(|m| [agent_gen, host_gen].into_iter().flatten().all(|g| g == m))
        {
            return Ok(());
        }
    }
    verify_agent_marker(marker, agent, registry)
}
fn verify_agent_marker(
    marker: &EnrollmentMarker,
    agent: &bootstrap::ReviewedAgentEnrollment,
    registry: Option<&HostEnrollmentInspection>,
) -> Result<(), String> {
    if marker
        .agent_scope
        .as_ref()
        .is_some_and(|saved| saved != agent.scope_id())
    {
        return Err("原 Agent 私有范围变化，未核对旧接入。".into());
    }
    if matching_rotation(marker, agent.inspection(), registry).is_some() {
        return Ok(());
    }
    if marker
        .agent_scope
        .as_ref()
        .is_some_and(|saved| saved != agent.scope_id())
        || marker
            .device_id
            .as_deref()
            .is_some_and(|id| agent_id(agent.inspection()) != Some(id))
    {
        return Err("有待核对的原 Agent 范围或设备 ID 已变化。不能将当前设备当作新品；请恢复原目标并人工核对。".into());
    }
    if let Some(expected) = marker.generation.as_deref() {
        let agent_generation = match agent.inspection() {
            AgentEnrollmentInspection::Joining { pending } => Some(pending.generation.as_str()),
            AgentEnrollmentInspection::Joined { generation, .. } => generation.as_deref(),
            _ => None,
        };
        let registry_generation = match registry.map(|r| &r.state) {
            Some(
                HostEnrollmentState::Pending { generation, .. }
                | HostEnrollmentState::Cancelled { generation },
            ) => Some(generation.as_str()),
            Some(
                HostEnrollmentState::Enrolled { generation, .. }
                | HostEnrollmentState::Revoked { generation, .. },
            ) => generation.as_deref(),
            _ => None,
        };
        if agent_generation.is_some_and(|g| g != expected)
            || registry_generation.is_some_and(|g| g != expected)
            || matches!(
                agent.inspection(),
                AgentEnrollmentInspection::Joined { .. }
                    | AgentEnrollmentInspection::Joining { .. }
            ) && agent_generation != Some(expected)
            || matches!(
                registry.map(|r| &r.state),
                Some(
                    HostEnrollmentState::Enrolled { .. }
                        | HostEnrollmentState::Revoked { .. }
                        | HostEnrollmentState::Pending { .. }
                        | HostEnrollmentState::Cancelled { .. }
                )
            ) && registry_generation != Some(expected)
        {
            return Err(
                "原配对或邀请世代已经变化，不能清除上次未确认接入。请由原 Host 管理员核对。".into(),
            );
        }
    }
    Ok(())
}
fn ensure_marker(store: &DesktopStore, review: &SshEnrollmentReview) -> Result<(), String> {
    if store.enrollment_pending().map_err(super::store_error)? != review.marker {
        return Err("SSH 接入核对记录已变化，请重新只读核对原目标。".into());
    }
    Ok(())
}
fn clear_review_marker(
    store: &DesktopStore,
    reservation: &EnrollmentReservation,
    review: &SshEnrollmentReview,
) -> Result<(), String> {
    if let Some(marker) = review.marker.as_ref() {
        store
            .set_enrollment_pending(reservation, Some(marker), None)
            .map_err(super::store_error)?;
    }
    Ok(())
}

fn heartbeat_checkpoint(
    path: &std::path::Path,
    binding: &HostBinding,
    scope: &str,
    device: &str,
) -> Result<HeartbeatCheckpoint, String> {
    exact_host(path, binding, scope, true)?
        .heartbeat_checkpoint(binding, device)
        .map_err(pe)
}
fn confirms_heartbeat(
    path: &std::path::Path,
    binding: &HostBinding,
    scope: &str,
    before: &HeartbeatCheckpoint,
    receipt: &acct_peer::HeartbeatReceipt,
) -> bool {
    heartbeat_checkpoint(path, binding, scope, &before.device_id)
        .is_ok_and(|after| after.confirms_after(before, receipt))
}

pub(crate) fn host_review_ssh(
    local: &CheckedDevice,
    expected: &HostOverview,
    anchor: &HostEnrollmentAnchor,
    target: &HostSshTarget,
) -> Result<SshEnrollmentReview, String> {
    let store = open_store()?;
    let _reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let marker = store.enrollment_pending().map_err(super::store_error)?;
    let (_, path) = root(&store, local)?;
    if expected.host_id != anchor.binding.host_id || expected.endpoint != anchor.binding.endpoint {
        return Err("原 Host 确认证据不一致，请刷新。".into());
    }
    exact_host(&path, &anchor.binding, &anchor.scope_id, false)?;
    let binding = anchor.binding.clone();
    let host_scope = anchor.scope_id.clone();
    let node = checked_ssh(&store, target)?;
    let ssh = SshTransport::new();
    let preflight = bootstrap::probe_bootstrap(&ssh, &node).map_err(|e| bootstrap_failure(&e))?;
    if let Some(saved) = marker.as_ref() {
        verify_route_marker(saved, &binding, &host_scope, &preflight)?;
    }
    if preflight.acct_path().is_none() {
        return Err("原 SSH 设备未找到 acct，尚不能核对 Agent。请先安装匹配版本，再只读核对；没有签发邀请。".into());
    }
    let agent = bootstrap::inspect_agent_bound(
        &ssh,
        &preflight,
        marker.as_ref().and_then(|m| m.agent_scope.as_deref()),
    )
    .map_err(|e| {
        format!(
            "目标未返回强核对绑定。请更新原设备 acct 后只读检查；没有签发邀请。\n{}",
            bootstrap_failure(&e)
        )
    })?;
    let host = exact_host(&path, &binding, &host_scope, false)?;
    let registry = read_review_registry(&host, &binding, agent.inspection(), marker.as_ref())?;
    if let Some(saved) = marker.as_ref() {
        verify_readonly_marker(saved, &agent, registry.as_ref())?;
    }
    Ok(SshEnrollmentReview {
        local: local.clone(),
        target: target.clone(),
        host: binding,
        host_scope,
        node,
        preflight,
        agent,
        registry,
        marker,
    })
}
fn check_review(
    store: &DesktopStore,
    path: &std::path::Path,
    review: &SshEnrollmentReview,
    running: bool,
) -> Result<Host, String> {
    ensure_marker(store, review)?;
    if checked_ssh(store, &review.target)? != review.node {
        return Err("原 SSH 目标或 CLI 配置已变，请重新只读核对。".into());
    }
    exact_host(path, &review.host, &review.host_scope, running)
}
fn existing_heartbeat(
    store: &DesktopStore,
    path: &std::path::Path,
    review: &SshEnrollmentReview,
    agent: &bootstrap::ReviewedAgentEnrollment,
    dispatch: bool,
) -> Result<HostAttachOutcome, String> {
    let host = check_review(store, path, review, true)?;
    let registry = read_registry(&host, &review.host, agent.inspection())?;
    let (binding, legacy) = heartbeat_binding(agent.inspection(), registry.as_ref(), &review.host)
        .ok_or("原 Host、Agent 与证书绑定不一致，未核验连接。")?;
    let binding = binding.clone();
    let before = heartbeat_checkpoint(path, &review.host, &review.host_scope, &binding.device_id)?;
    if before.client_fingerprint.as_deref() != Some(binding.client_fingerprint.as_str()) {
        return Err("原 Host 配对证据变化，未核实连接。".into());
    }
    // An explicit request dispatches exactly once, including for hosts with a
    // recent historical heartbeat. An active runner owns the Agent run lock.
    // A passive read never sends traffic or infers success from the last row.
    let mut verified = false;
    let mut recent = before.online;
    let mut independent = false;
    if dispatch {
        let ssh = SshTransport::new();
        let result =
            bootstrap::heartbeat_agent_enrollment_bound(&ssh, &review.preflight, agent, |r| {
                confirms_heartbeat(path, &review.host, &review.host_scope, &before, r)
            });
        if let Ok(receipt) = result {
            verified =
                confirms_heartbeat(path, &review.host, &review.host_scope, &before, &receipt);
        }
        // A busy periodic runner (default interval 20s) may yield a fresh
        // independent observation. It is not a receipt for our command.
        if !verified && before.online {
            let deadline = std::time::Instant::now() + Duration::from_secs(22);
            loop {
                let after = heartbeat_checkpoint(
                    path,
                    &review.host,
                    &review.host_scope,
                    &binding.device_id,
                )?;
                if after.listener_epoch != before.listener_epoch
                    || after.client_fingerprint != before.client_fingerprint
                    || after.revision < before.revision
                {
                    return Err("原 Host 运行批次或登记已变化，未确认本次心跳。请重新核对。".into());
                }
                recent = after.online;
                if after.advanced_after(&before) {
                    independent = true;
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    let host = check_review(store, path, review, true)?;
    let registry = read_registry(&host, &review.host, agent.inspection())?;
    let final_checkpoint =
        heartbeat_checkpoint(path, &review.host, &review.host_scope, &binding.device_id)?;
    if heartbeat_binding(agent.inspection(), registry.as_ref(), &review.host)
        != Some((&binding, legacy))
        || final_checkpoint.listener_epoch != before.listener_epoch
        || final_checkpoint.client_fingerprint != before.client_fingerprint
        || ((verified || independent) && !final_checkpoint.advanced_after(&before))
    {
        return Err("原绑定或 Host 运行世代变化，本次连接未核实，没有重新签发邀请。".into());
    }
    let detail = if verified && legacy {
        "旧登记：已核实本次心跳，但没有双方同世代的恢复证明。没有重配或配置常驻。"
    } else if verified {
        "已核实本次发起的单次心跳；这不证明 Agent 已常驻。"
    } else if independent && legacy {
        "旧登记：已观察到原 Agent 在本次检查后新增心跳，但未取得单次命令的回执，也没有同世代恢复证明。"
    } else if independent {
        "原 Agent 在本次检查后新增了心跳；这不是单次命令的回执，也不能据此确认常驻。"
    } else if !dispatch && recent {
        "只读回看：原 Host 有近期心跳，不等于已核实当前连接。本次未发送心跳。"
    } else if !dispatch {
        "已读回原绑定；本次未发送心跳，也未确认在线。可重新打开核对并选择发送一次心跳。"
    } else {
        "本次单次心跳未获确认，不会自动重试。请在原 Agent 检查软件版本是否支持 heartbeat-exact、原 Host 是否运行及绑定是否一致；不要重新配对。"
    };
    Ok(HostAttachOutcome {
        overview: host.overview().map_err(pe)?,
        device_id: binding.device_id,
        heartbeat_verified: verified,
        persistent: false,
        detail: Some(detail.into()),
    })
}
pub(crate) fn host_check_existing(
    review: &SshEnrollmentReview,
) -> Result<HostAttachOutcome, String> {
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    check_review(&store, &path, review, true)?;
    let ssh = SshTransport::new();
    let agent = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if agent.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || agent.inspection() != review.inspection()
    {
        return Err("原 Agent 状态或执行上下文已变，请重新只读核对。".into());
    }
    if let Some(marker) = review.marker.as_ref() {
        let host = check_review(&store, &path, review, true)?;
        let registry = read_registry(&host, &review.host, agent.inspection())?;
        verify_readonly_marker(marker, &agent, registry.as_ref())?;
    }
    let host = check_review(&store, &path, review, true)?;
    let current = read_registry(&host, &review.host, agent.inspection())?;
    let (_, legacy) = heartbeat_binding(agent.inspection(), current.as_ref(), &review.host)
        .ok_or("当前登记不能核验连接。")?;
    let outcome = existing_heartbeat(&store, &path, review, &agent, true)?;
    if !legacy && outcome.heartbeat_verified {
        clear_review_marker(&store, &reservation, review)?;
    }
    Ok(outcome)
}
pub(crate) fn host_resume_ssh(review: &SshEnrollmentReview) -> Result<HostAttachOutcome, String> {
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    if !review.can_resume() {
        return Err("原绑定没有完整可恢复的公开证书回执，请核对原 Host。".into());
    }
    let host = check_review(&store, &path, review, true)?;
    let ssh = SshTransport::new();
    let fresh = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if fresh.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed {
        return Err("原 SSH 执行上下文已变，未恢复。".into());
    }
    let registry = read_registry(&host, &review.host, fresh.inspection())?;
    if joined_matches(fresh.inspection(), registry.as_ref(), &review.host).is_some() {
        // Previous action already completed. Verify only a fresh heartbeat;
        // never submit another resume or invitation.
        let AgentEnrollmentInspection::Joining { pending } = review.inspection() else {
            return Err("原核对不再有效。".into());
        };
        let AgentEnrollmentInspection::Joined {
            binding,
            generation,
            ..
        } = fresh.inspection()
        else {
            unreachable!()
        };
        let Some(original) = review.registry.as_ref() else {
            return Err("原 Host 配对记录缺失。".into());
        };
        let HostEnrollmentState::Enrolled {
            client_fingerprint, ..
        } = &original.state
        else {
            return Err("原 Host 配对记录已变。".into());
        };
        if binding.device_id != pending.device_id
            || generation.as_ref() != Some(&pending.generation)
            || &binding.client_fingerprint != client_fingerprint
        {
            return Err("Agent 已有不同绑定或世代；未恢复，请重新核对。".into());
        }
        let outcome = existing_heartbeat(&store, &path, review, &fresh, false)?;
        return Ok(outcome);
    }
    if fresh.inspection() != review.inspection()
        || !resumable(fresh.inspection(), registry.as_ref(), &review.host)
    {
        return Err("原 Agent 待恢复状态或 Host 公开回执已变，未恢复。".into());
    }
    let AgentEnrollmentInspection::Joining { pending } = fresh.inspection() else {
        unreachable!()
    };
    let registry = registry.ok_or("原 Host 配对记录缺失")?;
    let HostEnrollmentState::Enrolled {
        client_fingerprint, ..
    } = &registry.state
    else {
        unreachable!()
    };
    if !matches!(review.registry.as_ref().map(|r|&r.state),Some(HostEnrollmentState::Enrolled{client_fingerprint:fp,generation:Some(g),..}) if fp==client_fingerprint&&g==&pending.generation)
    {
        return Err("原 Host 证书或世代已变，未恢复。".into());
    }
    let receipt = host
        .public_enrollment_receipt_bound(
            &review.host,
            &pending.device_id,
            &pending.generation,
            client_fingerprint,
        )
        .map_err(pe)?;
    // Certificate material never reaches UI, logs or clipboard.
    let latest = host
        .inspect_enrollment(&review.host, &pending.device_id)
        .map_err(pe)?;
    if !resumable(fresh.inspection(), Some(&latest), &review.host)
        || !matches!(&latest.state,HostEnrollmentState::Enrolled{client_fingerprint:fp,..} if fp==client_fingerprint)
    {
        return Err("原 Host 注册状态在恢复前变化，未发送公开回执。".into());
    }
    let resumed =
        bootstrap::resume_agent_enrollment_bound(&ssh, &review.preflight, &fresh, &receipt)
            .map_err(|e| {
                format!(
                    "恢复输出未确认。请重新只读检查原绑定；不要重发恢复或邀请。\n{}",
                    bootstrap_failure(&e)
                )
            })?;
    if resumed.scope_id != review.scope_id()
        || resumed.binding != receipt.binding
        || resumed.generation != receipt.generation
        || resumed.host.relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
    {
        return Err("恢复回执与原绑定不一致，请重新只读核对；不要重发。".into());
    }
    let joined = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if joined.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || !matches!(joined.inspection(),AgentEnrollmentInspection::Joined{binding,generation:Some(g),..} if binding==&receipt.binding&&g==&receipt.generation)
    {
        return Err("收到恢复回执，但独立回读未确认原绑定；不要重复恢复。".into());
    }
    let outcome = existing_heartbeat(&store, &path, review, &joined, true)?;
    if outcome.heartbeat_verified {
        clear_review_marker(&store, &reservation, review)?;
    }
    Ok(outcome)
}
pub(crate) fn host_cancel_enrollment(review: &SshEnrollmentReview) -> Result<HostOverview, String> {
    if !review.can_cancel() {
        return Err("原状态不支持取消邀请，请重新核对。".into());
    }
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    let host = check_review(&store, &path, review, false)?;
    let ssh = SshTransport::new();
    let fresh = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if fresh.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || fresh.inspection() != review.inspection()
    {
        return Err("原 Agent 状态已变，未取消邀请。".into());
    }
    let original = review.registry.as_ref().ok_or("原邀请缺失")?;
    let HostEnrollmentState::Pending { generation, .. } = &original.state else {
        return Err("原邀请状态已变".into());
    };
    if let Some(marker) = review.marker.as_ref() {
        if marker.generation.as_ref() != Some(generation) {
            let mut updated = marker.clone();
            updated.phase = EnrollmentPhase::Sent;
            updated.generation = Some(generation.clone());
            updated.device_id = Some(original.device_id.clone());
            updated.agent_scope = Some(review.scope_id().into());
            updated.executable = review.preflight.enrollment_executable_binding();
            store
                .set_enrollment_pending(&reservation, Some(marker), Some(&updated))
                .map_err(super::store_error)?;
        }
    }
    host.cancel_pending_bound(&review.host, &original.device_id, generation)
        .map_err(pe)?;
    let read = host
        .inspect_enrollment(&review.host, &original.device_id)
        .map_err(pe)?;
    if !matches!(&read.state,HostEnrollmentState::Cancelled{generation:g} if g==generation) {
        return Err("取消已请求，但独立回读未确认；请重新检查，勿重复操作。".into());
    }
    let overview = host.overview().map_err(pe)?;
    // Preserve the old durable operation until exact peer-only rotation/retirement is reviewed.

    Ok(overview)
}
pub(crate) struct HostRotationOutcome {
    pub overview: HostOverview,
    pub lineage: PeerIdentityRotationReceipt,
}
/// An uncertain rotation is not another invitation. Preserve exact old
/// device/generation in the desktop fence before dispatch; recovery reads the
/// durable Ready rotation lineage from the original SSH scope.
pub(crate) fn host_rotate_ssh(review: &SshEnrollmentReview) -> Result<HostRotationOutcome, String> {
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    let host = check_review(&store, &path, review, false)?;
    let ssh = SshTransport::new();
    let fresh = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if fresh.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || fresh.inspection() != review.inspection()
    {
        return Err("原 Agent 已变化。只读核对原设备，不重复轮换。".into());
    }
    let registry = read_registry(&host, &review.host, fresh.inspection())?;
    let (pending, fp) = abandonment_plan(fresh.inspection(), registry.as_ref(), &review.host)
        .ok_or("原 Host 没有可验证的取消或撤销证明。")?;
    if abandonment_plan(review.inspection(), review.registry.as_ref(), &review.host)
        != Some((pending.clone(), fp.clone()))
    {
        return Err("原 Host 取消/撤销世代或指纹变化；未轮换。".into());
    }
    if let Some(old) = review.marker.as_ref() {
        verify_agent_marker(old, &fresh, registry.as_ref())?;
    }
    let mut record = EnrollmentMarker {
        version: 1,
        host: review.host.clone(),
        host_scope: review.host_scope.clone(),
        route: review.preflight.enrollment_route_binding(),
        executable: review.preflight.enrollment_executable_binding(),
        agent_scope: Some(review.scope_id().into()),
        device_id: Some(pending.device_id.clone()),
        generation: Some(pending.generation.clone()),
        rotation_proof_id: None,
        phase: EnrollmentPhase::Sent,
    };
    store
        .set_enrollment_pending(&reservation, review.marker.as_ref(), Some(&record))
        .map_err(super::store_error)?;
    let receipt = host
        .abandonment_receipt_bound(&pending, fp.as_deref())
        .map_err(pe)?;
    if receipt.claims.pending != pending {
        return Err("原 Host 签名证明与核对世代不一致，未轮换。".into());
    }
    let proof_id = receipt.proof_id().map_err(pe)?;
    let mut dispatch = record.clone();
    dispatch.rotation_proof_id = Some(proof_id.clone());
    store
        .set_enrollment_pending(&reservation, Some(&record), Some(&dispatch))
        .map_err(super::store_error)?;
    record = dispatch;
    // Certificate bytes remain inside this command; not returned, displayed or copied.
    let rotated =
        bootstrap::rotate_agent_enrollment_bound(&ssh, &review.preflight, &fresh, &receipt)
            .map_err(|e| {
                format!(
                    "身份轮换结果未确认，只读核对原目标；勿重发或签新邀请。\n{}",
                    bootstrap_failure(&e)
                )
            })?;
    let after = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if after.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed {
        return Err("轮换后原 SSH 设备上下文变化，结果未知。".into());
    }
    let host = exact_host(&path, &review.host, &review.host_scope, false)?;
    let registry = read_review_registry(&host, &review.host, after.inspection(), Some(&record))?;
    let lineage = matching_rotation(&record, after.inspection(), registry.as_ref())
        .filter(|l| l.proof_id == proof_id && l.disposition == receipt.claims.disposition)
        .ok_or("原身份轮换回执与实际新设备不一致，请只读核对原目标。")?
        .clone();
    if rotated.scope_id != review.scope_id()
        || !matches!(&rotated.inspection,AgentEnrollmentInspection::Ready{device_id,rotation:Some(r)} if device_id==&lineage.new_device_id&&r==&lineage)
    {
        return Err("轮换响应与独立回读不一致，请只读核对。".into());
    }
    let overview = host.overview().map_err(pe)?;
    store
        .set_enrollment_pending(&reservation, Some(&record), None)
        .map_err(super::store_error)?;
    Ok(HostRotationOutcome { overview, lineage })
}
pub(crate) fn host_reconcile_rotation(
    review: &SshEnrollmentReview,
) -> Result<HostRotationOutcome, String> {
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    let host = check_review(&store, &path, review, false)?;
    let marker = review.marker.as_ref().ok_or("没有旧轮换记录。")?;
    let original = matching_rotation(marker, review.inspection(), review.registry.as_ref())
        .ok_or("原轮换回执证据不完整。")?;
    let ssh = SshTransport::new();
    let fresh = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    let registry = read_review_registry(&host, &review.host, fresh.inspection(), Some(marker))?;
    if fresh.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || matching_rotation(marker, fresh.inspection(), registry.as_ref()) != Some(original)
    {
        return Err("原轮换谱系、设备或 Host 记录已变化，未解除旧接入记录。".into());
    }
    let overview = host.overview().map_err(pe)?;
    clear_review_marker(&store, &reservation, review)?;
    Ok(HostRotationOutcome {
        overview,
        lineage: original.clone(),
    })
}

pub(crate) fn host_release_enrollment(
    review: &SshEnrollmentReview,
) -> Result<HostOverview, String> {
    if !review.can_release() {
        return Err("原记录尚不能解除。".into());
    }
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let (_, path) = root(&store, &review.local)?;
    let host = check_review(&store, &path, review, false)?;
    let ssh = SshTransport::new();
    let fresh = bootstrap::inspect_agent_bound(&ssh, &review.preflight, Some(review.scope_id()))
        .map_err(|e| bootstrap_failure(&e))?;
    if fresh.host().relation(review.agent.host()) != acct_protocol::HostRelation::Confirmed
        || fresh.inspection() != review.inspection()
    {
        return Err("原 Agent 已变化，未解除核对记录。".into());
    }
    let registry = read_registry(&host, &review.host, fresh.inspection())?;
    if !review
        .marker
        .as_ref()
        .is_some_and(|m| can_release_marker(m, fresh.inspection(), registry.as_ref(), &review.host))
    {
        return Err("原 Host 仍有邀请、配对记录或 Agent 已变化，未解除。".into());
    }
    if let Some(marker) = review.marker.as_ref() {
        verify_agent_marker(marker, &fresh, registry.as_ref())?;
    }
    let view = host.overview().map_err(pe)?;
    clear_review_marker(&store, &reservation, review)?;
    Ok(view)
}

pub(crate) fn host_attach_ssh(
    local: &CheckedDevice,
    expected: &HostOverview,
    anchor: &HostEnrollmentAnchor,
    target: &HostSshTarget,
    name: &str,
    persistent: bool,
) -> Result<HostAttachResult, String> {
    let store = open_store()?;
    let reservation = store.reserve_enrollment().map_err(super::store_error)?;
    let prior_marker = store.enrollment_pending().map_err(super::store_error)?;
    let (_, path) = root(&store, local)?;
    if expected.host_id != anchor.binding.host_id || expected.endpoint != anchor.binding.endpoint {
        return Err("原 Host 确认证据不一致，请刷新。".into());
    }
    exact_host(&path, &anchor.binding, &anchor.scope_id, true)?;
    let host_binding = anchor.binding.clone();
    let host_scope = anchor.scope_id.clone();
    if expected.endpoint.ip().is_loopback() {
        return Err("Host 仅监听本机，SSH 设备无法连接。".into());
    }
    let node = checked_ssh(&store, target)?;
    let ssh = SshTransport::new();
    let preflight = bootstrap::probe_bootstrap(&ssh, &node).map_err(|e| bootstrap_failure(&e))?;
    if let Some(saved) = prior_marker.as_ref() {
        verify_route_marker(saved, &host_binding, &host_scope, &preflight)?;
        if preflight.acct_path().is_none() {
            return Err("原 SSH 接入在安装阶段未确认，目标仍缺少 CLI。请在原设备核对/安装匹配 CLI，再只读解除上次记录；不会自动重装。".into());
        }
    }
    let prior = if preflight.acct_path().is_some() {
        Some(bootstrap::inspect_agent_bound(&ssh,&preflight,prior_marker.as_ref().and_then(|m|m.agent_scope.as_deref()))
            .map_err(|e|format!("现有 CLI 不能确认绑定；请升级原设备 acct 后重新只读核对。不会重新安装或签发邀请。\n{}",bootstrap_failure(&e)))?)
    } else {
        None
    };
    if let Some(agent) = prior.as_ref() {
        let host = exact_host(&path, &host_binding, &host_scope, true)?;
        let registry = read_review_registry(
            &host,
            &host_binding,
            agent.inspection(),
            prior_marker.as_ref(),
        )?;
        if let Some(saved) = prior_marker.as_ref() {
            verify_readonly_marker(saved, agent, registry.as_ref())?;
        }
        let new = prior_marker.is_none()
            && (matches!(agent.inspection(), AgentEnrollmentInspection::Uninitialized)
                || may_invite(agent.inspection(), registry.as_ref(), &host_binding));
        if !new {
            let review = SshEnrollmentReview {
                local: local.clone(),
                target: target.clone(),
                host: host_binding,
                host_scope,
                node,
                preflight,
                agent: prior.expect("existing inspected"),
                registry,
                marker: prior_marker,
            };
            // Reopened/interrupted attempts always require an explicit read-only
            // reconciliation action; never silently finish or issue another invite.
            return Ok(HostAttachResult::Review(Box::new(review)));
        }
    }
    let actual_host = exact_host(&path, &host_binding, &host_scope, true)?;
    if !actual_host.receipt_capability(&host_binding).map_err(pe)? {
        return Err("当前 Host 由旧进程运行，不支持可恢复邀请回执。请退出旧 Host 终端并用新版启动，再接入；未安装或签发。".into());
    }
    let existing = preflight.acct_path().is_some();
    let install = if existing {
        BootstrapInstall::UseExisting
    } else {
        if install::bundled_asset(preflight.os(), preflight.arch()).is_none() {
            return Err(
                "此平台缺少与本应用配套的已验证离线 CLI 安装包；未从网络下载其他版本。".into(),
            );
        }
        BootstrapInstall::InstallDefault {
            repo: None,
            tag: None,
        }
    };
    // Recheck the reviewed destination and Host immediately before installation/init.
    if checked_ssh(&store, target)? != node {
        return Err("SSH 目标已变化，未继续。".into());
    }
    exact_host(&path, &host_binding, &host_scope, true)?;
    let mut marker = EnrollmentMarker {
        version: 1,
        host: host_binding.clone(),
        host_scope: host_scope.clone(),
        route: preflight.enrollment_route_binding(),
        executable: preflight.enrollment_executable_binding(),
        agent_scope: prior.as_ref().map(|r| r.scope_id().to_owned()),
        device_id: prior
            .as_ref()
            .and_then(|r| agent_id(r.inspection()).map(str::to_owned)),
        generation: None,
        rotation_proof_id: None,
        phase: EnrollmentPhase::Preparing,
    };
    store
        .set_enrollment_pending(&reservation, None, Some(&marker))
        .map_err(super::store_error)?;
    let installed = bootstrap::prepare_enrollment_target(&ssh, &preflight, install, |_| {})
        .map_err(|e| {
            format!(
                "安装结果未确认。请只读核对原目标。\n{}",
                bootstrap_failure(&e)
            )
        })?;
    if checked_ssh(&store, target)? != node {
        return Err("SSH 目标变化，未初始化 Agent。".into());
    }
    verify_route_marker(&marker, &host_binding, &host_scope, installed.preflight())?;
    exact_host(&path, &host_binding, &host_scope, true)?;
    let ready_before =
        bootstrap::inspect_agent_bound(&ssh, installed.preflight(), marker.agent_scope.as_deref())
            .map_err(|e| {
                format!(
                    "安装后无法核实原 Agent；未初始化。\n{}",
                    bootstrap_failure(&e)
                )
            })?;
    if let Some(old) = prior.as_ref() {
        if old.host().relation(ready_before.host()) != acct_protocol::HostRelation::Confirmed
            || old.inspection() != ready_before.inspection()
        {
            return Err("原设备或 Agent 状态变化，未初始化。请重新只读核对。".into());
        }
    }
    let host = exact_host(&path, &host_binding, &host_scope, true)?;
    let registry = read_registry(&host, &host_binding, ready_before.inspection())?;
    if !matches!(
        ready_before.inspection(),
        AgentEnrollmentInspection::Uninitialized
    ) && !may_invite(ready_before.inspection(), registry.as_ref(), &host_binding)
    {
        return Err("安装后已有 Agent 绑定或 Host 邀请；未初始化或签发。请只读核对。".into());
    }
    let mut initializing = marker.clone();
    initializing.executable = installed.preflight().enrollment_executable_binding();
    initializing.agent_scope = Some(ready_before.scope_id().to_owned());
    initializing.device_id = agent_id(ready_before.inspection()).map(str::to_owned);
    store
        .set_enrollment_pending(&reservation, Some(&marker), Some(&initializing))
        .map_err(super::store_error)?;
    marker = initializing;
    let prepared = bootstrap::initialize_agent_exact(&ssh, &installed, &ready_before, |_| {})
        .map_err(|e| {
            format!(
                "初始化结果未确认。请只读核对原目标。\n{}",
                bootstrap_failure(&e)
            )
        })?;
    if checked_ssh(&store, target)? != node {
        return Err("SSH 目标变化，未签发邀请。".into());
    }
    let agent =
        bootstrap::inspect_agent_bound(&ssh, prepared.preflight(), marker.agent_scope.as_deref())
            .map_err(|e| {
            format!(
                "初始化后未能独立核对 Agent 状态，未签发邀请。\n{}",
                bootstrap_failure(&e)
            )
        })?;
    if ready_before.host().relation(agent.host()) != acct_protocol::HostRelation::Confirmed {
        return Err("初始化后实际设备上下文变化，未签发邀请。".into());
    }
    let host = exact_host(&path, &host_binding, &host_scope, true)?;
    let registry = read_registry(&host, &host_binding, agent.inspection())?;
    let ready = matches!(agent.inspection(),AgentEnrollmentInspection::Ready{device_id,..} if device_id==prepared.device_id())
        && may_invite(agent.inspection(), registry.as_ref(), &host_binding);
    let prior_matches = prior.as_ref().is_none_or(|r| {
        r.host().relation(agent.host()) == acct_protocol::HostRelation::Confirmed
            && match r.inspection() {
                AgentEnrollmentInspection::Uninitialized => true,
                AgentEnrollmentInspection::Ready { device_id, .. } => {
                    device_id == prepared.device_id()
                }
                _ => false,
            }
    });
    if !ready || !prior_matches {
        return Ok(HostAttachResult::Review(Box::new(SshEnrollmentReview {
            local: local.clone(),
            target: target.clone(),
            host: host_binding,
            host_scope,
            node,
            preflight: prepared.preflight().clone(),
            agent,
            registry,
            marker: Some(marker),
        })));
    }
    let mut inviting = marker.clone();
    inviting.executable = prepared.preflight().enrollment_executable_binding();
    inviting.agent_scope = Some(agent.scope_id().to_owned());
    inviting.device_id = Some(prepared.device_id().to_owned());
    inviting.phase = EnrollmentPhase::Inviting;
    verify_route_marker(&marker, &host_binding, &host_scope, prepared.preflight())?;
    store
        .set_enrollment_pending(&reservation, Some(&marker), Some(&inviting))
        .map_err(super::store_error)?;
    marker = inviting;
    let invitation = host
        .invite_exact(
            &host_binding,
            prepared.device_id(),
            name,
            Duration::from_secs(600),
            true,
        )
        .map_err(pe)?;
    let pending = host
        .inspect_enrollment(&host_binding, prepared.device_id())
        .map_err(pe)?;
    let HostEnrollmentState::Pending {
        generation,
        active: true,
        ..
    } = pending.state
    else {
        return Err("邀请已签发，但原 Host 待绑定世代未核实；未发送邀请，请核对。".into());
    };
    let mut sent = marker.clone();
    sent.phase = EnrollmentPhase::Sent;
    sent.generation = Some(generation.clone());
    store
        .set_enrollment_pending(&reservation, Some(&marker), Some(&sent))
        .map_err(super::store_error)?;
    marker = sent;
    let binding = BootstrapHost {
        host_id: invitation.host_id.clone(),
        endpoint: invitation.endpoint,
        fingerprint: invitation.host_fingerprint.clone(),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&invitation).map_err(|_| "无法准备邀请，未向设备发送。")?,
    );
    let before = heartbeat_checkpoint(&path, &host_binding, &host_scope, prepared.device_id())?;
    if before.client_fingerprint.is_some() || before.revision != 0 {
        return Err("Host 邀请状态在派发前变化，未发送邀请。请只读核对。".into());
    }
    let result = bootstrap::join_bootstrap_exact(
        &ssh,
        BootstrapRequest {
            prepared: &prepared,
            host: &binding,
            invitation: &bytes,
        },
        &agent,
        |receipt| confirms_heartbeat(&path, &host_binding, &host_scope, &before, receipt),
        |_| {},
    )
    .map_err(|e| {
        format!(
            "CLI 安装/初始化可能已经完成。请先核对 Host 名单，避免重复邀请。\n{}",
            bootstrap_failure(&e)
        )
    })?;
    let host = exact_host(&path, &host_binding, &host_scope, true)?;
    let overview = host.overview().map_err(|e| {
        format!(
            "收到 Agent 配对回执，但 Host 名单未能回读；请刷新核对，不要重复邀请。\n{}",
            pe(e)
        )
    })?;
    let device_id = result.joined.device_id.clone();
    let joined = bootstrap::inspect_agent_bound(&ssh, prepared.preflight(), Some(agent.scope_id()))
        .map_err(|e| {
            format!(
                "已有绑定回执，但独立回读未核实；不要重复邀请。\n{}",
                bootstrap_failure(&e)
            )
        })?;
    let registry = host
        .inspect_enrollment(&host_binding, &device_id)
        .map_err(pe)?;
    if joined.host().relation(agent.host()) != acct_protocol::HostRelation::Confirmed
        || !matches!(joined.inspection(),AgentEnrollmentInspection::Joined{binding,generation:Some(g),..}
            if binding.device_id==device_id && binding.client_fingerprint==result.joined.client_fingerprint&&g==&generation)
        || joined_matches(joined.inspection(), Some(&registry), &host_binding).is_none()
    {
        return Err(
            "收到配对回执，但 Agent/Host 原世代独立核验未通过。请核对原绑定，勿重复邀请。".into(),
        );
    }
    if !overview.devices.iter().any(|dev| {
        dev.id == device_id
            && !dev.revoked
            && dev.client_fingerprint == result.joined.client_fingerprint
    }) {
        return Err("收到配对回执，但 Host 当前名单未确认该设备，请刷新核对。".into());
    }
    let after = heartbeat_checkpoint(&path, &host_binding, &host_scope, &device_id)?;
    if after.listener_epoch != before.listener_epoch {
        return Err("Host 运行世代变化。配对结果需重新核对，本次心跳未知；勿重复邀请。".into());
    }
    if !result.online_verified_once || !after.advanced_after(&before) {
        let detail = unconfirmed_heartbeat(&result);
        store
            .set_enrollment_pending(&reservation, Some(&marker), None)
            .map_err(super::store_error)?;
        return Ok(HostAttachResult::Attached(HostAttachOutcome {
            overview,
            device_id,
            heartbeat_verified: false,
            persistent: false,
            detail: Some(detail),
        }));
    }
    let mut confirmed = false;
    let mut detail = "已确认一次心跳；尚未启动常驻 Agent。".to_owned();
    if persistent {
        // The one-shot Agent has exited. Only the separately selected user-level
        // runner plus two subsequent matching Host receipts can prove sustained connection.
        let current = checked_ssh(&store, target).map_err(|e| {
            format!("已完成配对及首次心跳，但未设置常驻。请刷新 Host 名单，不要重复配对。\n{e}")
        })?;
        if current != node {
            return Err("已完成配对及首次心跳，但 SSH 目标配置发生变化，未设置常驻。请刷新核对，不要重复配对。".into());
        }
        exact_host(&path,&host_binding,&host_scope,true).map_err(|e| format!("已完成配对和首次心跳，但 Host 状态变化，未设置常驻。请刷新核对，不要重复配对。\n{e}"))?;
        let request = bootstrap::PersistentAgentRequest {
            prepared: &prepared,
            host: &binding,
            joined: &result.joined,
        };
        match bootstrap::start_persistent(&ssh, &request, || host.overview().ok()) {
            Ok(receipt) => {
                confirmed = receipt.persistent_confirmed;
                detail = persistent_detail(&receipt);
            }
            Err(e) => {
                detail = format!("已完成配对和首次心跳，但未确认常驻启动结果。请使用“查看/停止自启”核对，不要重复邀请。\n{}",bootstrap_failure(&e));
            }
        }
    }
    let final_checkpoint = heartbeat_checkpoint(&path, &host_binding, &host_scope, &device_id)?;
    if final_checkpoint.listener_epoch != before.listener_epoch
        || final_checkpoint.client_fingerprint.as_deref()
            != Some(result.joined.client_fingerprint.as_str())
        || !final_checkpoint.advanced_after(&before)
    {
        return Err("已取得配对记录，但 Host 运行世代或最终心跳发生变化，本次结果未核实。请只读核对，勿重复邀请。".into());
    }
    let overview = host.overview().map_err(|e| {
        format!(
            "已核实配对与首次心跳；最后的 Host 名单未能回读。请刷新，不要重复邀请。\n{detail}\n{}",
            pe(e)
        )
    })?;
    store
        .set_enrollment_pending(&reservation, Some(&marker), None)
        .map_err(super::store_error)?;
    Ok(HostAttachResult::Attached(HostAttachOutcome {
        overview,
        device_id,
        heartbeat_verified: true,
        persistent: confirmed,
        detail: Some(detail),
    }))
}

fn unconfirmed_heartbeat(result: &bootstrap::BootstrapReceipt) -> String {
    let mut text="已确认配对，但首次 Host 心跳未核实，尚未尝试常驻。请刷新名单，检查目标网络及 Agent 是否运行；如未运行，可在已配对目标手动执行 acct agent run。不要重新配对。".to_owned();
    if let Some(error) = &result.heartbeat_failure {
        text.push('\n');
        text.push_str(&bootstrap_failure(error));
    }
    if let Some(exit) = result.agent_once_exit.filter(|exit| {
        result
            .heartbeat_failure
            .as_ref()
            .is_none_or(|e| e.exit_code != Some(*exit))
    }) {
        text.push_str(&format!("\n一次性心跳命令退出码：{exit}"));
    }
    text
}

fn persistent_detail(receipt: &bootstrap::PersistentStartReceipt) -> String {
    let mut text = if receipt.persistent_confirmed {
        "已完成配对并登记当前用户自启，确认常驻 Agent 的两次连续新心跳。".to_owned()
    } else if receipt.status.awaiting_login {
        "已完成配对和首次心跳；用户级启动已登记，但须等待目标用户登录，未确认常驻。".into()
    } else if receipt.status.registered {
        "已完成配对和首次心跳，用户级启动已登记；尚未核实连续心跳。请刷新 Host 并使用“查看/停止自启”核对。".into()
    } else {
        "已完成配对和首次心跳，但未确认用户级常驻已登记。请核对目标启动状态，必要时手动运行 acct agent run。".into()
    };
    if let Some(error) = &receipt.failure {
        text.push('\n');
        text.push_str(&bootstrap_failure(error));
    }
    text
}

pub(crate) fn host_reconfigure_unpaired(
    local: &CheckedDevice,
    expected: &HostOverview,
    endpoint: SocketAddr,
) -> Result<HostOverview, String> {
    let store = open_store()?;
    let _reservation = store.reserve_enrollment().map_err(super::store_error)?;
    if store
        .enrollment_pending()
        .map_err(super::store_error)?
        .is_some()
    {
        return Err("仍有未结的 SSH 配对操作，请先在原 Host 核对结果；未更改地址。".into());
    }
    let (_, path) = root(&store, local)?;
    let host = expected_host(&path, expected, false)?;
    host.reconfigure_unpaired_bound(&expected.host_id, expected.endpoint, endpoint)
        .map_err(pe)?;
    host.overview().map_err(pe)
}

fn agent_root(store: &DesktopStore, local: &CheckedDevice) -> Result<PathBuf, String> {
    let (_, host_root) = root(store, local)?;
    Ok(host_root.with_file_name("peer-agent"))
}
pub(crate) struct LocalAgentReview {
    pub(crate) local: CheckedDevice,
    pub(crate) agent: acct_peer::ScopedAgentEnrollmentInspection,
    host: Option<(HostBinding, String, HostEnrollmentInspection)>,
}
impl LocalAgentReview {
    pub(crate) fn can_rotate(&self) -> bool {
        self.host.as_ref().is_some_and(|(binding, _, registry)| {
            abandonment_plan(&self.agent.inspection, Some(registry), binding).is_some()
        })
    }
    pub(crate) fn rotation_host(&self) -> Option<&HostBinding> {
        self.can_rotate()
            .then(|| &self.host.as_ref().expect("verified host").0)
    }
    pub(crate) fn can_resume(&self) -> bool {
        self.host.as_ref().is_some_and(|(binding, _, registry)| {
            resumable(&self.agent.inspection, Some(registry), binding)
        })
    }
}
pub(crate) fn agent_local_inspection(local: &CheckedDevice) -> Result<LocalAgentReview, String> {
    let store = open_store()?;
    let (_, host_path) = root(&store, local)?;
    let path = agent_root(&store, local)?;
    let agent = acct_peer::Agent::inspect_scoped(&path).map_err(pe)?;
    let host = match &agent.inspection {
        AgentEnrollmentInspection::Joining { pending } => {
            Host::open(&host_path).ok().and_then(|host| {
                let binding = host.binding().ok()?;
                if binding != pending.host {
                    return None;
                }
                let scope = host.scope_id().ok()?;
                let registry = host.inspect_enrollment(&binding, &pending.device_id).ok()?;
                Some((binding, scope, registry))
            })
        }
        AgentEnrollmentInspection::Ready { device_id, .. } => {
            Host::open(&host_path).ok().and_then(|host| {
                let binding = host.binding().ok()?;
                let scope = host.scope_id().ok()?;
                let registry = host.inspect_enrollment(&binding, device_id).ok()?;
                matches!(&registry.state, HostEnrollmentState::Cancelled { .. })
                    .then_some((binding, scope, registry))
            })
        }
        _ => None,
    };
    Ok(LocalAgentReview {
        local: local.clone(),
        agent,
        host,
    })
}
pub(crate) fn agent_local_rotate(
    review: &LocalAgentReview,
) -> Result<PeerIdentityRotationReceipt, String> {
    let store = open_store()?;
    let (_, host_path) = root(&store, &review.local)?;
    let agent_path = agent_root(&store, &review.local)?;
    let (binding, scope, previous) = review
        .host
        .as_ref()
        .ok_or("缺少可信原 Host 取消/撤销证据。")?;
    let before = acct_peer::Agent::inspect_scoped(&agent_path).map_err(pe)?;
    if before != review.agent {
        return Err("本机 Agent 范围或身份已变化，未轮换。".into());
    }
    let host = exact_host(&host_path, binding, scope, false)?;
    let (pending, fp) = abandonment_plan(&before.inspection, Some(previous), binding)
        .ok_or("原 Host 记录不能安全轮换。")?;
    let registry = host
        .inspect_enrollment(binding, &pending.device_id)
        .map_err(pe)?;
    if abandonment_plan(&before.inspection, Some(&registry), binding)
        != Some((pending.clone(), fp.clone()))
    {
        return Err("原 Host 取消/撤销记录已变化，未轮换。".into());
    }
    let receipt = host
        .abandonment_receipt_bound(&pending, fp.as_deref())
        .map_err(pe)?;
    if receipt.claims.pending != pending {
        return Err("原 Host 签名与审核世代不符，未轮换。".into());
    }
    let proof_id = receipt.proof_id().map_err(pe)?;
    let agent = acct_peer::Agent::open(&agent_path).map_err(pe)?;
    if agent.scope_id().map_err(pe)? != before.scope_id {
        return Err("本机 Agent 私有范围已变化。".into());
    }
    let lineage = match &before.inspection {
        AgentEnrollmentInspection::Ready { .. } => {
            agent.rotate_cancelled_ready(&before.scope_id, &pending, &receipt)
        }
        AgentEnrollmentInspection::Joining { .. } => {
            agent.rotate_abandoned_pending_exact(&before.scope_id, &pending, &receipt)
        }
        _ => return Err("本机 Agent 不支持该轮换。".into()),
    }
    .map_err(|e| match e {
        Error::ReceiptNotYetValid | Error::ReceiptExpired => pe(e),
        _ => "原身份轮换结果未确认。请重新只读核对，不要重发或签发邀请。".to_owned(),
    })?;
    let after = acct_peer::Agent::inspect_scoped(&agent_path).map_err(pe)?;
    let host = exact_host(&host_path, binding, scope, false)?;
    let registry = host
        .inspect_enrollment(binding, &pending.device_id)
        .map_err(pe)?;
    if after.scope_id != before.scope_id
        || lineage.original_pending != pending
        || lineage.proof_id != proof_id
        || !rotation_registry_matches(&lineage, Some(&registry))
        || !matches!(&after.inspection,AgentEnrollmentInspection::Ready{device_id,rotation:Some(r)} if device_id==&lineage.new_device_id&&r==&lineage)
    {
        return Err("原身份轮换独立回读未核实。请重新只读核对。".into());
    }
    Ok(lineage)
}

pub(crate) fn agent_local_resume(
    review: &LocalAgentReview,
) -> Result<(acct_peer::HeartbeatReceipt, AgentBinding), String> {
    let store = open_store()?;
    let (node, host_path) = root(&store, &review.local)?;
    let path = agent_root(&store, &review.local)?;
    let Some((binding, scope, original)) = review.host.as_ref() else {
        return Err("缺少可信原 Host 公开回执，请在原 Host 核对。".into());
    };
    if !review.can_resume() {
        return Err("原 Agent 状态不支持恢复。".into());
    }
    let fresh = acct_peer::Agent::inspect_scoped(&path).map_err(pe)?;
    let host = exact_host(&host_path, binding, scope, true)?;
    if fresh != review.agent {
        return Err("本机 Agent 私有目录或待恢复状态已变，未恢复。".into());
    }
    let AgentEnrollmentInspection::Joining { pending } = &fresh.inspection else {
        return Err("本机已非待恢复状态。".into());
    };
    let registry = host
        .inspect_enrollment(binding, &pending.device_id)
        .map_err(pe)?;
    if !resumable(&fresh.inspection, Some(&registry), binding) {
        return Err("原 Host 公开回执不可恢复。".into());
    }
    let HostEnrollmentState::Enrolled {
        client_fingerprint, ..
    } = &registry.state
    else {
        unreachable!()
    };
    if !matches!(&original.state,HostEnrollmentState::Enrolled{client_fingerprint:fp,generation:Some(g),..} if fp==client_fingerprint&&g==&pending.generation)
    {
        return Err("原 Host 证书或邀请世代已变，未恢复。".into());
    }
    let receipt = host
        .public_enrollment_receipt_bound(
            binding,
            &pending.device_id,
            &pending.generation,
            client_fingerprint,
        )
        .map_err(pe)?;
    let agent = acct_peer::Agent::open(&path).map_err(pe)?;
    if agent.scope_id().map_err(pe)? != fresh.scope_id {
        return Err("本机 Agent 目录已变。".into());
    }
    agent
        .resume_pending_exact(&fresh.scope_id, &receipt)
        .map_err(|e| format!("恢复结果未确认，请重新只读核对；不要重发。\n{}", pe(e)))?;
    let joined = acct_peer::Agent::inspect_scoped(&path).map_err(pe)?;
    if joined.scope_id != fresh.scope_id
        || !matches!(&joined.inspection,AgentEnrollmentInspection::Joined{binding,generation:Some(g),..} if binding==&receipt.binding&&g==&receipt.generation)
    {
        return Err("独立回读未确认原绑定；请只读核对。".into());
    }
    let host = exact_host(&host_path, binding, scope, true)?;
    let registry = host
        .inspect_enrollment(binding, &pending.device_id)
        .map_err(pe)?;
    if joined_matches(&joined.inspection, Some(&registry), binding).is_none() {
        return Err("原 Host 有效配对已变，未发送心跳。".into());
    }
    let before = heartbeat_checkpoint(&host_path, binding, scope, &pending.device_id)?;
    let heartbeat = agent_local_heartbeat(&review.local, &node, &fresh.scope_id, &receipt.binding)?;
    let host = exact_host(&host_path, binding, scope, true)?;
    let registry = host
        .inspect_enrollment(binding, &pending.device_id)
        .map_err(pe)?;
    if !confirms_heartbeat(&host_path, binding, scope, &before, &heartbeat)
        || joined_matches(&joined.inspection, Some(&registry), binding).is_none()
    {
        return Err("原绑定恢复已回读，但 Host 心跳未核实；请只读核对，不要重新恢复。".into());
    }
    Ok((heartbeat, receipt.binding))
}
pub(crate) fn agent_local_init(local: &CheckedDevice) -> Result<String, String> {
    let store = open_store()?;
    let path = agent_root(&store, local)?;
    acct_peer::Agent::init(&path)
        .and_then(|agent| agent.identity())
        .map_err(pe)
}

pub(crate) fn agent_local_identity(local: &CheckedDevice) -> Result<String, String> {
    let store = open_store()?;
    let path = agent_root(&store, local)?;
    acct_peer::Agent::open(&path)
        .and_then(|agent| agent.identity())
        .map_err(pe)
}
pub(crate) fn agent_local_discover(
    local: &CheckedDevice,
) -> Result<Vec<acct_peer::DiscoveredHost>, String> {
    let store = open_store()?;
    root(&store, local)?;
    acct_peer::Agent::discover(Duration::from_secs(3)).map_err(pe)
}

pub(crate) fn agent_local_join(
    local: &CheckedDevice,
    invitation: Invitation,
) -> Result<acct_peer::HeartbeatReceipt, String> {
    let store = open_store()?;
    let (node, host_path) = root(&store, local)?;
    let path = agent_root(&store, local)?;
    let agent = acct_peer::Agent::open(&path).map_err(pe)?;
    let scope = agent.scope_id().map_err(pe)?;
    if !matches!(agent.inspection().map_err(pe)?,AgentEnrollmentInspection::Ready{device_id,..} if device_id==invitation.device_id)
    {
        return Err(
            "本机 Agent 已有绑定、待恢复或旧状态；不提交新邀请。请先只读核对原绑定。".into(),
        );
    }
    if agent.identity().map_err(pe)? != invitation.device_id {
        return Err("此一次性邀请不是为本机 Agent 签发的，未发送。".into());
    }
    let expected_host = HostBinding {
        host_id: invitation.host_id.clone(),
        endpoint: invitation.endpoint,
        host_fingerprint: invitation.host_fingerprint.clone(),
    };
    let checkpoint = match Host::open(&host_path) {
        Ok(host) if host.binding().map_err(pe)? == expected_host => {
            let scope = host.scope_id().map_err(pe)?;
            let before =
                heartbeat_checkpoint(&host_path, &expected_host, &scope, &invitation.device_id)?;
            if before.revision != 0 || before.client_fingerprint.is_some() {
                return Err("原本机 Host 邀请状态已变化，未重新配对。".into());
            }
            Some((scope, before))
        }
        _ => None,
    };
    let joined = agent
        .join_exact(&scope, &invitation.device_id, &invitation)
        .map_err(pe)?;
    let expected = acct_peer::AgentBinding {
        device_id: joined.device_id.clone(),
        host_id: joined.host_id.clone(),
        endpoint: invitation.endpoint,
        host_fingerprint: invitation.host_fingerprint.clone(),
        client_fingerprint: joined.client_fingerprint.clone(),
    };
    let receipt = agent_local_heartbeat(local, &node, &scope, &expected)?;
    if let Some((scope, before)) = checkpoint {
        if !confirms_heartbeat(&host_path, &expected_host, &scope, &before, &receipt) {
            return Err("已收到 Agent 回执，但原本机 Host 运行世代或新增心跳未核实；请只读刷新，勿重新邀请。".into());
        }
    }
    Ok(receipt)
}
fn agent_local_heartbeat(
    local: &CheckedDevice,
    node: &ManagedNode,
    scope: &str,
    expected: &AgentBinding,
) -> Result<acct_peer::HeartbeatReceipt, String> {
    use acct_transport::{ExecRequest, Transport};
    let args = vec![
        "--json".into(),
        "agent".into(),
        "heartbeat-exact".into(),
        "--expect-scope".into(),
        scope.into(),
        "--expect-device-id".into(),
        expected.device_id.clone(),
        "--expect-host-id".into(),
        expected.host_id.clone(),
        "--expect-endpoint".into(),
        expected.endpoint.to_string(),
        "--expect-host-pin".into(),
        expected.host_fingerprint.clone(),
        "--expect-client-fingerprint".into(),
        expected.client_fingerprint.clone(),
    ];
    let reply = local.transport().exec_on(node, &ExecRequest::new(args).with_timeout(Some(45)))
        .map_err(|_| "本机 Agent 已完成配对，但尚未确认首次心跳。请启动 Agent 并请 Host 刷新名单，不要重复邀请。")?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ScopedHeartbeat {
        scope_id: String,
        receipt: acct_peer::HeartbeatReceipt,
    }
    let receipt = serde_json::from_slice::<acct_protocol::Envelope<ScopedHeartbeat>>(&reply.stdout)
        .ok()
        .filter(|e| {
            reply.success()
                && e.ok
                && e.command == "agent"
                && e.schema_version == acct_protocol::SCHEMA_VERSION
                && e.error.is_none()
        })
        .and_then(|e| e.data)
        .filter(|scoped| scoped.scope_id == scope)
        .map(|scoped| scoped.receipt)
        .filter(|r| {
            r.device_id == expected.device_id
                && r.host_id == expected.host_id
                && r.client_fingerprint == expected.client_fingerprint
                && r.revision > 0
                && r.received_at > 0
        });
    receipt.ok_or_else(|| {
        "本机 Agent 已配对，但首次心跳尚未确认；请启动 Agent 后查看 Host 名单，不要重复配对。"
            .into()
    })
}

pub(crate) fn agent_local_binding(
    local: &CheckedDevice,
) -> Result<Option<acct_peer::AgentBinding>, String> {
    let store = open_store()?;
    let path = agent_root(&store, local)?;
    match acct_peer::Agent::open(&path).and_then(|agent| agent.binding()) {
        Ok(binding) => Ok(Some(binding)),
        Err(Error::NotInitialized) => Ok(None),
        Err(error) => Err(pe(error)),
    }
}

pub(crate) fn agent_local_open_terminal(
    local: &CheckedDevice,
    expected_binding: &acct_peer::AgentBinding,
) -> Result<(), String> {
    let store = open_store()?;
    let (node, _) = root(&store, local)?;
    let path = agent_root(&store, local)?;
    // The foreground CLI checks exact stored enrollment before opening any
    // network connection and refuses any duplicate Agent runner.
    let agent = acct_peer::Agent::open(&path).map_err(pe)?;
    if agent.binding().map_err(pe)? != *expected_binding {
        return Err("本机 Agent 绑定的 Host、地址或身份已变化，请重新核对。".into());
    }
    terminal::open_node_terminal(
        &node,
        Some(&TerminalAction::AgentRun {
            binding: expected_binding.clone(),
        }),
        local.local_acct_bin.as_deref(),
    )
    .map(|_| ())
    .map_err(super::error_text)
}

/// Inspect or stop only a current user's previously bound Agent startup.
/// The operator must reselect its SSH destination; a matching task marker
/// and enrolled identity are independently checked on that destination.
pub(crate) fn host_ssh_lifecycle(
    local: &CheckedDevice,
    expected: &HostOverview,
    peer_id: &str,
    fingerprint: &str,
    target: &HostSshTarget,
    stop: bool,
) -> Result<bootstrap::PersistentStatus, String> {
    let store = open_store()?;
    let (_, path) = root(&store, local)?;
    let host = expected_host(&path, expected, false)?;
    let current = host.overview().map_err(pe)?;
    if !current
        .devices
        .iter()
        .any(|d| d.id == peer_id && d.client_fingerprint == fingerprint)
    {
        return Err("Host 已绑定设备身份发生变化，请刷新后核对。".into());
    }
    let node = checked_ssh(&store, target)?;
    let ssh = SshTransport::new();
    let preflight = bootstrap::probe_bootstrap(&ssh, &node)
        .map_err(|e| format!("未做任何自启变更。\n{}", bootstrap_failure(&e)))?;
    let checked = bootstrap::reopen_persistent_target(&ssh, &preflight, peer_id).map_err(|e| {
        format!(
            "未启动、重新配对或终止其他设备任务。\n{}",
            bootstrap_failure(&e)
        )
    })?;
    let host = expected_host(&path, expected, false)?;
    if checked_ssh(&store, target)? != node
        || !host
            .overview()
            .map_err(pe)?
            .devices
            .iter()
            .any(|d| d.id == peer_id && d.client_fingerprint == fingerprint)
    {
        return Err("SSH 目标或 Host 设备身份已变化，未继续。".into());
    }
    let binding = BootstrapHost {
        host_id: expected.host_id.clone(),
        endpoint: expected.endpoint,
        fingerprint: host.fingerprint().map_err(pe)?,
    };
    let joined = acct_peer::JoinReceipt {
        host_id: expected.host_id.clone(),
        device_id: peer_id.into(),
        client_fingerprint: fingerprint.into(),
    };
    let result = if stop {
        bootstrap::stop_persistent_reopened(&ssh, &checked, &binding, &joined)
    } else {
        bootstrap::persistent_status_reopened(&ssh, &checked, &binding, &joined)
    };
    result.map_err(|e| {
        format!(
            "未获得已核实的用户级启动任务结果；未执行通用停止命令。\n{}",
            bootstrap_failure(&e)
        )
    })
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use bootstrap::{BootstrapFailure, BootstrapFailureKind as K, BootstrapStage as S};
    #[test]
    fn bootstrap_diagnosis_preserves_safe_stage_kind_and_exit() {
        let e = BootstrapFailure {
            stage: S::Install,
            kind: K::ExplicitPathConflict,
            message: "The explicit acct executable cannot be replaced by the default installer",
            exit_code: Some(125),
        };
        let text = bootstrap_failure(&e);
        for expected in [
            "安装目标 CLI",
            "显式 CLI 路径冲突",
            "保留现有 CLI",
            e.message,
            "Install / ExplicitPathConflict",
            "退出码 125",
        ] {
            assert!(text.contains(expected), "{expected}");
        }
    }
    #[test]
    fn successful_pairing_without_heartbeat_and_partial_persistence_are_not_success_claims() {
        let error = BootstrapFailure {
            stage: S::Heartbeat,
            kind: K::Timeout,
            message: "SSH command timed out",
            exit_code: None,
        };
        let result = bootstrap::BootstrapReceipt {
            installed: true,
            joined: acct_peer::JoinReceipt {
                host_id: "h".into(),
                device_id: "d".into(),
                client_fingerprint: "x".into(),
            },
            heartbeat: None,
            agent_once_exit: Some(255),
            online_verified_once: false,
            heartbeat_failure: Some(error),
        };
        let text = unconfirmed_heartbeat(&result);
        assert!(
            text.contains("已确认配对")
                && text.contains("尚未尝试常驻")
                && text.contains("Timeout")
                && text.contains("不要重新配对")
                && text.contains("255")
        );
        let receipt = bootstrap::PersistentStartReceipt {
            status: bootstrap::PersistentStatus {
                backend: bootstrap::PersistentBackend::SystemdUser,
                available: true,
                registered: true,
                enabled: true,
                running: false,
                awaiting_login: true,
            },
            persistent_confirmed: false,
            heartbeat_revision: None,
            failure: Some(BootstrapFailure {
                stage: S::PersistentStart,
                kind: K::PersistentUnconfirmed,
                message: "No confirmed heartbeat",
                exit_code: None,
            }),
        };
        let text = persistent_detail(&receipt);
        assert!(
            text.contains("未确认常驻")
                && text.contains("No confirmed heartbeat")
                && !text.contains("两次连续新心跳")
        );
    }
}

#[cfg(test)]
mod enrollment_ui_tests {
    use super::*;
    use acct_peer::PendingEnrollment;
    fn binding() -> HostBinding {
        HostBinding {
            host_id: "a".repeat(64),
            endpoint: "192.168.0.1:34177".parse().unwrap(),
            host_fingerprint: "b".repeat(64),
        }
    }
    fn state(host: &HostBinding, state: HostEnrollmentState) -> HostEnrollmentInspection {
        HostEnrollmentInspection {
            host: host.clone(),
            device_id: "c".repeat(64),
            state,
        }
    }
    fn joined(host: &HostBinding) -> AgentBinding {
        AgentBinding {
            device_id: "c".repeat(64),
            host_id: host.host_id.clone(),
            endpoint: host.endpoint,
            host_fingerprint: host.host_fingerprint.clone(),
            client_fingerprint: "d".repeat(64),
        }
    }
    #[test]
    fn only_exact_original_cancelled_or_revoked_registry_has_rotation_plan_and_lineage() {
        let host = binding();
        let old = "c".repeat(64);
        let generation = "e".repeat(64);
        let pending = PendingEnrollment {
            host: host.clone(),
            device_id: old.clone(),
            generation: generation.clone(),
        };
        let ready = AgentEnrollmentInspection::Ready {
            device_id: old.clone(),
            rotation: None,
        };
        let joining = AgentEnrollmentInspection::Joining {
            pending: pending.clone(),
        };
        let cancelled = state(
            &host,
            HostEnrollmentState::Cancelled {
                generation: generation.clone(),
            },
        );
        let revoked = state(
            &host,
            HostEnrollmentState::Revoked {
                client_fingerprint: "d".repeat(64),
                generation: Some(generation.clone()),
                revision: 0,
            },
        );
        let legacy_revoked = state(
            &host,
            HostEnrollmentState::Revoked {
                client_fingerprint: "d".repeat(64),
                generation: None,
                revision: 1,
            },
        );
        assert!(abandonment_plan(&joining, Some(&legacy_revoked), &host).is_none());
        let absent = state(&host, HostEnrollmentState::Absent);
        assert_eq!(
            abandonment_plan(&ready, Some(&cancelled), &host),
            Some((pending.clone(), None))
        );
        assert_eq!(
            abandonment_plan(&joining, Some(&cancelled), &host),
            Some((pending.clone(), None))
        );
        assert!(abandonment_plan(&ready, Some(&revoked), &host).is_none());
        assert!(abandonment_plan(&joining, Some(&revoked), &host).is_some());
        assert!(abandonment_plan(&joining, Some(&absent), &host).is_none());
        assert!(!may_invite(&ready, Some(&cancelled), &host));
        let wrong_gen = state(
            &host,
            HostEnrollmentState::Cancelled {
                generation: "f".repeat(64),
            },
        );
        assert!(abandonment_plan(&joining, Some(&wrong_gen), &host).is_none());
        let marker = EnrollmentMarker {
            version: 1,
            host: host.clone(),
            host_scope: "1".repeat(64),
            route: "2".repeat(64),
            executable: Some("3".repeat(64)),
            agent_scope: Some("4".repeat(64)),
            device_id: Some(old),
            generation: Some(generation),
            rotation_proof_id: Some("0".repeat(64)),
            phase: EnrollmentPhase::Sent,
        };
        let lineage = PeerIdentityRotationReceipt {
            original_pending: pending,
            new_device_id: "f".repeat(64),
            disposition: AbandonmentDisposition::Cancelled,
            proof_id: "0".repeat(64),
            rotated_at: 1,
        };
        let rotated = AgentEnrollmentInspection::Ready {
            device_id: lineage.new_device_id.clone(),
            rotation: Some(lineage.clone()),
        };
        assert_eq!(
            matching_rotation(&marker, &rotated, Some(&cancelled)),
            Some(&lineage)
        );
        assert!(matching_rotation(&marker, &rotated, Some(&wrong_gen)).is_none());
        assert!(matching_rotation(&marker, &rotated, Some(&revoked)).is_none());
        let ordinary = AgentEnrollmentInspection::Ready {
            device_id: lineage.new_device_id.clone(),
            rotation: None,
        };
        assert!(matching_rotation(&marker, &ordinary, Some(&cancelled)).is_none());
        let mut wrong = marker.clone();
        wrong.rotation_proof_id = Some("7".repeat(64));
        assert!(matching_rotation(&wrong, &rotated, Some(&cancelled)).is_none());
        wrong = marker;
        wrong.generation = Some("7".repeat(64));
        assert!(matching_rotation(&wrong, &rotated, Some(&cancelled)).is_none());
    }
    #[test]
    fn reopened_record_rejects_route_pin_scope_and_executable_drift() {
        let host = binding();
        let marker = EnrollmentMarker {
            version: 1,
            host: host.clone(),
            host_scope: "1".repeat(64),
            route: "2".repeat(64),
            executable: Some("3".repeat(64)),
            agent_scope: Some("4".repeat(64)),
            device_id: Some("c".repeat(64)),
            generation: Some("e".repeat(64)),
            rotation_proof_id: None,
            phase: EnrollmentPhase::Sent,
        };
        let exe = marker.executable.as_deref();
        assert!(marker_route_matches(
            &marker,
            &host,
            &marker.host_scope,
            &marker.route,
            exe
        ));
        assert!(!marker_route_matches(
            &marker,
            &host,
            &marker.host_scope,
            &"5".repeat(64),
            exe
        ));
        assert!(!marker_route_matches(
            &marker,
            &host,
            &"5".repeat(64),
            &marker.route,
            exe
        ));
        assert!(!marker_route_matches(
            &marker,
            &host,
            &marker.host_scope,
            &marker.route,
            None
        ));
        assert!(!marker_route_matches(
            &marker,
            &host,
            &marker.host_scope,
            &marker.route,
            Some(&"5".repeat(64))
        ));
        let mut wrong = host.clone();
        wrong.host_fingerprint = "5".repeat(64);
        assert!(!marker_route_matches(
            &marker,
            &wrong,
            &marker.host_scope,
            &marker.route,
            exe
        ));
        let preparing = EnrollmentMarker {
            phase: EnrollmentPhase::Preparing,
            executable: None,
            agent_scope: None,
            device_id: None,
            generation: None,
            rotation_proof_id: None,
            ..marker.clone()
        };
        assert!(marker_route_matches(
            &preparing,
            &host,
            &marker.host_scope,
            &marker.route,
            exe
        ));
        assert!(can_release_marker(
            &preparing,
            &AgentEnrollmentInspection::Uninitialized,
            None,
            &host
        ));
        assert!(!can_release_marker(
            &marker,
            &AgentEnrollmentInspection::Uninitialized,
            None,
            &host
        ));
    }
    #[test]
    fn legacy_connectivity_is_read_only_and_requires_both_exact_cert_bindings() {
        let host = binding();
        let g = "e".repeat(64);
        for (agent_gen, host_gen, expected) in [
            (Some(g.clone()), Some(g.clone()), Some(false)),
            (None, Some(g.clone()), Some(true)),
            (Some(g.clone()), None, Some(true)),
            (None, None, Some(true)),
            (Some("f".repeat(64)), Some(g.clone()), None),
        ] {
            let mut agent = AgentEnrollmentInspection::Joined {
                binding: joined(&host),
                generation: agent_gen,
                host_verification_pending: false,
            };
            let registry = state(
                &host,
                HostEnrollmentState::Enrolled {
                    client_fingerprint: "d".repeat(64),
                    public_receipt: if host_gen.is_some() {
                        PublicReceiptState::Available
                    } else {
                        PublicReceiptState::LegacyUnavailable
                    },
                    generation: host_gen,
                    revision: 1,
                },
            );
            assert_eq!(
                heartbeat_binding(&agent, Some(&registry), &host).map(|(_, legacy)| legacy),
                expected
            );
            assert_eq!(
                joined_matches(&agent, Some(&registry), &host).is_some(),
                expected == Some(false)
            );
            if let AgentEnrollmentInspection::Joined { binding, .. } = &mut agent {
                binding.client_fingerprint.clear();
            }
            assert!(heartbeat_binding(&agent, Some(&registry), &host).is_none());
        }
    }
    #[test]
    fn heartbeat_receipt_must_be_new_in_same_epoch() {
        let host = binding();
        let before = HeartbeatCheckpoint {
            host: host.clone(),
            device_id: "c".repeat(64),
            listener_epoch: "0".repeat(64),
            revision: 7,
            receipt_capable: true,
            client_fingerprint: Some("d".repeat(64)),
            last_seen: Some(100),
            online: true,
        };
        let old = acct_peer::HeartbeatReceipt {
            host_id: host.host_id.clone(),
            device_id: before.device_id.clone(),
            client_fingerprint: "d".repeat(64),
            received_at: 100,
            revision: 7,
        };
        assert!(!before.confirms_after(&before, &old));
        let mut after = before.clone();
        after.revision = 8;
        after.last_seen = Some(101);
        let current = acct_peer::HeartbeatReceipt {
            received_at: 101,
            revision: 8,
            ..old
        };
        assert!(after.confirms_after(&before, &current));
        assert!(after.advanced_after(&before));
        after.listener_epoch = "1".repeat(64);
        assert!(!after.confirms_after(&before, &current));
        assert!(!after.advanced_after(&before));
    }
    #[test]
    fn lost_join_output_never_allows_new_invite_for_original_generation() {
        let host = binding();
        let ready = AgentEnrollmentInspection::Ready {
            device_id: "c".repeat(64),
            rotation: None,
        };
        let absent = state(&host, HostEnrollmentState::Absent);
        assert!(may_invite(&ready, Some(&absent), &host));
        let pending = state(
            &host,
            HostEnrollmentState::Pending {
                generation: "e".repeat(64),
                expires_at: 1,
                active: true,
            },
        );
        assert!(!may_invite(&ready, Some(&pending), &host));
        let joining = AgentEnrollmentInspection::Joining {
            pending: PendingEnrollment {
                device_id: "c".repeat(64),
                host: host.clone(),
                generation: "e".repeat(64),
            },
        };
        assert!(!may_invite(&joining, Some(&absent), &host));
        assert!(!resumable(&joining, Some(&pending), &host));
        let enrolled = state(
            &host,
            HostEnrollmentState::Enrolled {
                client_fingerprint: "d".repeat(64),
                generation: Some("e".repeat(64)),
                public_receipt: PublicReceiptState::Available,
                revision: 0,
            },
        );
        assert!(resumable(&joining, Some(&enrolled), &host));
        assert!(!may_invite(&joining, Some(&enrolled), &host));
        let done = AgentEnrollmentInspection::Joined {
            binding: joined(&host),
            generation: Some("e".repeat(64)),
            host_verification_pending: false,
        };
        assert!(joined_matches(&done, Some(&enrolled), &host).is_some());
        assert!(!may_invite(&done, Some(&enrolled), &host));
        assert!(!resumable(&done, Some(&enrolled), &host));
    }
    #[test]
    fn wrong_host_generation_revoked_legacy_and_missing_cert_never_resume() {
        let host = binding();
        let joining = AgentEnrollmentInspection::Joining {
            pending: PendingEnrollment {
                device_id: "c".repeat(64),
                host: host.clone(),
                generation: "e".repeat(64),
            },
        };
        let mut foreign = host.clone();
        foreign.host_fingerprint = "f".repeat(64);
        for registry in [
            state(
                &foreign,
                HostEnrollmentState::Enrolled {
                    client_fingerprint: "d".repeat(64),
                    generation: Some("e".repeat(64)),
                    public_receipt: PublicReceiptState::Available,
                    revision: 1,
                },
            ),
            state(
                &host,
                HostEnrollmentState::Enrolled {
                    client_fingerprint: "d".repeat(64),
                    generation: Some("f".repeat(64)),
                    public_receipt: PublicReceiptState::Available,
                    revision: 1,
                },
            ),
            state(
                &host,
                HostEnrollmentState::Enrolled {
                    client_fingerprint: "d".repeat(64),
                    generation: Some("e".repeat(64)),
                    public_receipt: PublicReceiptState::LegacyUnavailable,
                    revision: 1,
                },
            ),
            state(
                &host,
                HostEnrollmentState::Revoked {
                    client_fingerprint: "d".repeat(64),
                    generation: Some("e".repeat(64)),
                    revision: 1,
                },
            ),
        ] {
            assert!(!resumable(&joining, Some(&registry), &host));
            assert!(!may_invite(&joining, Some(&registry), &host));
        }
        let enrolled = state(
            &host,
            HostEnrollmentState::Enrolled {
                client_fingerprint: "d".repeat(64),
                generation: Some("e".repeat(64)),
                public_receipt: PublicReceiptState::Available,
                revision: 1,
            },
        );
        let legacy = AgentEnrollmentInspection::LegacyJoining {
            device_id: "c".repeat(64),
            host_id: host.host_id.clone(),
        };
        assert!(!resumable(&legacy, Some(&enrolled), &host));
        let mut wrong = joined(&host);
        wrong.client_fingerprint = "f".repeat(64);
        let done = AgentEnrollmentInspection::Joined {
            binding: wrong,
            generation: Some("e".repeat(64)),
            host_verification_pending: false,
        };
        assert!(joined_matches(&done, Some(&enrolled), &host).is_none());
    }
}
