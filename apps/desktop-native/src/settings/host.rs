//! Local Host and read-only Agent enrollment. Invitations never enter notices or logs.
use super::*;
use crate::commands::{
    self, CheckedDevice, HostAttachOutcome, HostAttachResult, HostEnrollmentAnchor,
    HostRotationOutcome, HostSshTarget, SshEnrollmentReview,
};
use acct_peer::{
    HostOverview, Invitation, PeerActivityState, PeerDevice, PeerErrorCode, PeerHarness,
    PeerProvider, PeerScope,
};
use acct_transport::peer_bootstrap::{PersistentBackend, PersistentStatus};
use acct_transport::NodeTarget;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const FRESH: Duration = Duration::from_secs(30);

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum EnrollMode {
    #[default]
    SshDraft,
    SshManaged,
    Manual,
}

#[derive(Default)]
struct SshDraft {
    host: String,
    user: String,
    os: String,
    bin: String,
}

impl SshDraft {
    fn node(&self, name: &str) -> Option<ManagedNode> {
        let target = NodeTarget::Ssh {
            host: self.host.trim().into(),
            user: optional(&self.user),
        };
        target.validate().ok()?;
        if !valid_label(name) {
            return None;
        }
        let mut node = ManagedNode::new(uuid::Uuid::new_v4().to_string(), name.trim(), target);
        node.os_hint = optional(&self.os);
        node.acct_bin = optional(&self.bin);
        Some(node)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnrollmentResolution {
    Rotate,
    ReconcileRotation,
    Release,
    Resume,
    Cancel,
    Heartbeat,
}
fn attachment_reply(value: HostAttachOutcome) -> Reply {
    Reply::Attached(
        value.overview,
        value.device_id,
        value.heartbeat_verified,
        value.persistent,
        value.detail,
    )
}
fn attach_result(value: HostAttachResult) -> Reply {
    match value {
        HostAttachResult::Attached(value) => attachment_reply(value),
        HostAttachResult::Review(review) => Reply::EnrollmentReview(review),
    }
}
enum Reply {
    Overview(Option<HostOverview>),
    AnchoredOverview(Option<HostOverview>, Option<HostEnrollmentAnchor>),
    Launched,
    Attached(HostOverview, String, bool, bool, Option<String>),
    EnrollmentReview(Box<SshEnrollmentReview>),
    EnrollmentCanceled(HostOverview),
    EnrollmentReleased(HostOverview),
    EnrollmentRotated(Box<HostRotationOutcome>),
    Invite(Invitation),
    Revoked(HostOverview),
    Lifecycle(LifecycleReceipt),
}

#[derive(Clone, PartialEq, Eq)]
struct LifecyclePeer {
    host_id: String,
    endpoint: SocketAddr,
    id: String,
    fingerprint: String,
}
impl LifecyclePeer {
    fn new(host: &HostOverview, peer: &PeerDevice) -> Self {
        Self {
            host_id: host.host_id.clone(),
            endpoint: host.endpoint,
            id: peer.id.clone(),
            fingerprint: peer.client_fingerprint.clone(),
        }
    }
    fn matches(&self, host: &HostOverview, peer: &PeerDevice) -> bool {
        self.host_id == host.host_id
            && self.endpoint == host.endpoint
            && self.id == peer.id
            && self.fingerprint == peer.client_fingerprint
    }
}
struct LifecycleReceipt {
    peer: LifecyclePeer,
    target: HostSshTarget,
    status: PersistentStatus,
    at: Instant,
    stopped: bool,
}
struct LifecycleForm {
    peer: LifecyclePeer,
    managed: bool,
    selected: String,
    name: String,
    draft: SshDraft,
    draft_id: String,
    receipt: Option<LifecycleReceipt>,
    confirming: bool,
}
impl LifecycleForm {
    fn new(peer: LifecyclePeer, name: &str) -> Self {
        Self {
            peer,
            managed: true,
            selected: String::new(),
            name: name.into(),
            draft: SshDraft::default(),
            draft_id: uuid::Uuid::new_v4().to_string(),
            receipt: None,
            confirming: false,
        }
    }
    fn target(&self, model: &Model) -> Option<HostSshTarget> {
        if self.managed {
            model
                .nodes
                .iter()
                .find(|n| {
                    n.id == self.selected
                        && n.enabled
                        && matches!(n.target, NodeTarget::Ssh { .. })
                        && n.os_hint.as_deref() != Some("wsl-windows")
                })
                .map(|n| HostSshTarget::Managed(CheckedDevice::new(n, &model.preferences)))
        } else {
            let mut draft = self.draft.node(&self.name)?;
            draft.id = self.draft_id.clone();
            (!model
                .nodes
                .iter()
                .any(|n| n.target == draft.target || n.name.eq_ignore_ascii_case(&draft.name)))
            .then_some(HostSshTarget::Draft(draft))
        }
    }
    fn matching_readback(&self, target: &HostSshTarget) -> Option<&LifecycleReceipt> {
        self.receipt.as_ref().filter(|r| {
            r.peer == self.peer
                && same_lifecycle_target(&r.target, target)
                && r.at.elapsed() <= FRESH
        })
    }
}
fn same_lifecycle_target(a: &HostSshTarget, b: &HostSshTarget) -> bool {
    match (a, b) {
        (HostSshTarget::Managed(a), HostSshTarget::Managed(b)) => a == b,
        (HostSshTarget::Draft(a), HostSshTarget::Draft(b)) => a == b,
        _ => false,
    }
}
fn lifecycle_endpoint(target: &HostSshTarget) -> String {
    match target {
        HostSshTarget::Managed(d) => d.node.target.endpoint(),
        HostSshTarget::Draft(d) => d.target.endpoint(),
    }
}

struct Readback {
    local: CheckedDevice,
    value: Option<HostOverview>,
    anchor: Option<HostEnrollmentAnchor>,
    checked_at: Instant,
    verified: bool,
}

pub(super) struct HostSettingsView {
    task: Task<Reply>,
    request_local: Option<CheckedDevice>,
    readback: Option<Readback>,
    name: String,
    endpoint: String,
    discoverable: bool,
    reconfigure: Option<String>,
    mode: EnrollMode,
    enroll_open: bool,
    name_agent: String,
    selected_ssh: String,
    draft: SshDraft,
    agent_id: String,
    confirmation: Option<EnrollConfirmation>,
    enrollment_review: Option<Box<SshEnrollmentReview>>,
    enrollment_resolution: Option<EnrollmentResolution>,
    revoke: Option<(String, String, String)>,
    lifecycle: Option<LifecycleForm>,
    show_device: Option<String>,
    invitation: Option<Invitation>,
    accept_invite: bool,
    attempted: bool,
}

enum EnrollConfirmation {
    Ssh {
        local: CheckedDevice,
        host: HostOverview,
        anchor: HostEnrollmentAnchor,
        target: HostSshTarget,
        name: String,
        persistent: bool,
    },
    Manual {
        local: CheckedDevice,
        host: HostOverview,
        anchor: HostEnrollmentAnchor,
        id: String,
        name: String,
    },
}

impl Default for HostSettingsView {
    fn default() -> Self {
        Self {
            task: Task::default(),
            request_local: None,
            readback: None,
            name: "LoginFerry Host".into(),
            endpoint: "127.0.0.1:34177".into(),
            discoverable: false,
            reconfigure: None,
            mode: EnrollMode::default(),
            enroll_open: false,
            name_agent: String::new(),
            selected_ssh: String::new(),
            draft: SshDraft::default(),
            agent_id: String::new(),
            confirmation: None,
            enrollment_review: None,
            enrollment_resolution: None,
            revoke: None,
            lifecycle: None,
            show_device: None,
            invitation: None,
            accept_invite: false,
            attempted: false,
        }
    }
}

fn valid_label(text: &str) -> bool {
    let s = text.trim();
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}
pub(super) fn valid_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn endpoint(value: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = value.trim().parse().ok()?;
    if addr.port() == 0 {
        return None;
    }
    let private = match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00 == 0xfc00),
    };
    private.then_some(addr)
}
pub(super) fn local_device(model: &Model) -> Option<CheckedDevice> {
    let mut nodes = model
        .nodes
        .iter()
        .filter(|n| n.enabled && matches!(n.target, NodeTarget::Local));
    let node = nodes.next()?;
    if nodes.next().is_some() {
        return None;
    }
    Some(CheckedDevice::new(node, &model.preferences))
}
pub(super) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

impl HostSettingsView {
    pub(super) fn leave(&mut self) {
        self.invitation = None;
        self.accept_invite = false;
        self.confirmation = None;
        self.enrollment_review = None;
        self.enrollment_resolution = None;
        self.revoke = None;
        self.lifecycle = None;
        self.reconfigure = None;
        self.attempted = false;
    }

    fn start(
        &mut self,
        model: &Model,
        local: CheckedDevice,
        description: &str,
        work: impl FnOnce() -> Result<Reply, String> + Send + 'static,
    ) {
        self.task.start(model, None, description, work);
        if self.task.active() {
            self.request_local = Some(local);
        }
    }

    fn refresh(&mut self, model: &Model, local: CheckedDevice) {
        let target = local.clone();
        self.attempted = true;
        self.start(model, local, "读取本机 Host", move || {
            commands::host_overview(&target).map(|(v, a)| Reply::AnchoredOverview(v, a))
        });
    }

    pub(super) fn update(&mut self, model: &mut Model, visible: bool) {
        let was_active = self.task.active();
        let reply = self.task.poll(model);
        let current = local_device(model);
        if was_active && !self.task.active() {
            let expected = self.request_local.take();
            if let Some(local) = expected.filter(|expected| current.as_ref() == Some(expected)) {
                let preserve_readback = matches!(
                    reply.as_ref(),
                    Some(Reply::Lifecycle(_) | Reply::EnrollmentReview(_))
                );
                let mut anchor = None;
                let (value, message) = match reply {
                    Some(Reply::AnchoredOverview(v, a)) => {
                        anchor = a;
                        (Some(v), None)
                    }
                    Some(Reply::Overview(v)) => (Some(v), None),
                    Some(Reply::Revoked(v)) => {
                        (Some(Some(v)), Some("已撤销该设备的 Host 接入。".into()))
                    }
                    Some(Reply::EnrollmentReview(review)) => {
                        if visible {
                            self.enrollment_review = Some(review);
                            self.enroll_open = true;
                        }
                        self.enrollment_resolution = None;
                        (
                            None,
                            Some(
                                "已只读核对原 SSH Agent 和 Host 注册状态；未重新签发邀请。".into(),
                            ),
                        )
                    }
                    Some(Reply::EnrollmentRotated(result)) => {
                        self.enrollment_review = None;
                        self.enrollment_resolution = None;
                        (Some(Some(result.overview)),Some(format!("已核对原身份轮换，新 Agent ID：{}。旧设备 ID 保留取消/撤销记录；新身份尚未配对，没有签发邀请。若需接入，请刷新并单独确认。",result.lineage.new_device_id)))
                    }
                    Some(Reply::EnrollmentReleased(v)) => {
                        self.enrollment_review = None;
                        self.enrollment_resolution = None;
                        (Some(Some(v)),Some("原目标已核验为未配对、无邀请，已解除原接入核对记录。未重新安装或签发邀请；如需接入，请刷新后重新确认。".into()))
                    }
                    Some(Reply::EnrollmentCanceled(v)) => {
                        self.enrollment_review = None;
                        self.enrollment_resolution = None;
                        (Some(Some(v)),Some("已确认取消原邀请并回读原世代记录。旧设备 ID 不可重新签发；请重新只读核对，再明确轮换身份。未删除 Agent 或自动配对。".into()))
                    }
                    Some(Reply::Attached(v, id, heartbeat_verified, persistent, detail)) => {
                        self.show_device = Some(id);
                        self.enroll_open = false;
                        self.enrollment_review = None;
                        self.enrollment_resolution = None;
                        let message = detail.unwrap_or_else(|| {
                            if !heartbeat_verified {
                                "已配对；首次心跳尚未确认。请刷新名单和启动已配对的 Agent，不要重复邀请。"
                            } else if persistent {
                                "已核验首次连接和当前用户常驻启动；后续请查看连接状态。"
                            } else {
                                "已核验首次连接。尚未确认常驻；请核对 Agent 运行状态。"
                            }
                            .into()
                        });
                        (Some(Some(v)), Some(message))
                    }
                    Some(Reply::Launched) => {
                        self.attempted = false;
                        (
                            None,
                            Some("已请求打开 Host 终端；实际运行状态以刷新结果为准。".into()),
                        )
                    }
                    Some(Reply::Invite(i)) => {
                        if visible && self.accept_invite && i.expires_at > now_epoch() {
                            self.invitation = Some(i);
                            (None, Some("邀请已签发。仅在有效期内可使用一次。".into()))
                        } else {
                            (None, Some("邀请已签发，但页面已离开或邀请已过期，本页未保留内容。请先核对 Host 状态。".into()))
                        }
                    }
                    Some(Reply::Lifecycle(receipt)) => {
                        let message=receipt.stopped.then(||{
                            if receipt.status.available && (!receipt.status.registered || (!receipt.status.enabled&&!receipt.status.running&&!receipt.status.awaiting_login)) {
                                "已核验所选 Agent 的专用自启不存在或已停用且未运行。未卸载 CLI、撤销绑定或停止其他终端。".into()
                            } else {"未确认所选 Agent 的专用自启已经停止；请重新核对。".into()}
                        });
                        if let Some(form) = self
                            .lifecycle
                            .as_mut()
                            .filter(|f| visible && f.peer == receipt.peer)
                        {
                            if form
                                .target(model)
                                .as_ref()
                                .is_some_and(|t| same_lifecycle_target(t, &receipt.target))
                            {
                                form.receipt = Some(receipt);
                            }
                        }
                        (None, message)
                    }
                    None => (None, None),
                };
                if let Some(v) = value {
                    if self.invitation.as_ref().is_some_and(|i| {
                        v.as_ref()
                            .is_none_or(|h| h.host_id != i.host_id || h.endpoint != i.endpoint)
                    }) {
                        self.invitation = None;
                    }
                    if anchor.is_none() && v.is_some() {
                        self.attempted = false;
                    }
                    self.readback = Some(Readback {
                        local,
                        value: v,
                        anchor,
                        checked_at: Instant::now(),
                        verified: true,
                    });
                } else if self.invitation.is_none() && !preserve_readback {
                    // A failed/request-only operation cannot refresh old authorization evidence.
                    if let Some(readback) = self.readback.as_mut() {
                        readback.verified = false;
                    }
                }
                if message.is_some() {
                    self.task.message = message;
                }
            } else {
                self.readback = None;
                self.invitation = None;
                self.lifecycle = None;
                self.enrollment_review = None;
                self.enrollment_resolution = None;
                self.task.message = Some("本机配置已变化，请重新读取 Host 状态。".into());
            }
            self.accept_invite = false;
        }
        if self
            .readback
            .as_ref()
            .is_some_and(|r| current.as_ref() != Some(&r.local))
        {
            self.readback = None;
            self.invitation = None;
            self.confirmation = None;
            self.enrollment_review = None;
            self.enrollment_resolution = None;
            self.revoke = None;
            self.lifecycle = None;
            self.reconfigure = None;
            self.attempted = false;
        }
        if self
            .invitation
            .as_ref()
            .is_some_and(|i| i.expires_at <= now_epoch())
        {
            self.invitation = None;
        }
        if self.lifecycle.as_ref().is_some_and(|form| {
            self.readback
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .is_none_or(|h| !h.devices.iter().any(|p| form.peer.matches(h, p)))
        }) {
            self.lifecycle = None;
        }
        if visible && !blocked(model, None) && !self.task.active() && !self.attempted {
            if let Some(local) = current {
                self.refresh(model, local);
            }
        }
        if visible && self.invitation.is_some() {
            model.request_wake_after(Duration::from_secs(1));
        }
        if visible && self.fresh() {
            if let Some(readback) = self.readback.as_ref() {
                model.request_wake_after(
                    FRESH.saturating_sub(readback.checked_at.elapsed()) + Duration::from_millis(10),
                );
            }
        }
        if visible {
            if let Some(receipt) = self
                .lifecycle
                .as_ref()
                .and_then(|f| f.receipt.as_ref())
                .filter(|r| r.at.elapsed() <= FRESH)
            {
                model.request_wake_after(
                    FRESH.saturating_sub(receipt.at.elapsed()) + Duration::from_millis(10),
                );
            }
        }
    }

    fn fresh(&self) -> bool {
        self.readback
            .as_ref()
            .is_some_and(|r| r.verified && r.checked_at.elapsed() <= FRESH)
    }

    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        let busy = self.task.active() || blocked(model, None);
        let local = local_device(model);
        let overview = self.readback.as_ref().and_then(|r| r.value.clone());
        let fresh = self.fresh();
        ui.row().w_fill().items_center().children(|ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.heading("Host / Agent");
                ui.text("跨设备连接 · 仅同步账号名单与设备状态，不传输凭据，不支持远程切号。")
                    .muted()
                    .w_fill();
            });
            if button(ui, "刷新 Host 状态", busy || local.is_none()) {
                self.refresh(model, local.clone().unwrap());
            }
        });
        if local.is_none() {
            ui.text("请先在纳管设备中确认唯一启用的本机设备。").muted();
        }
        ui.separator();
        ui.heading("本机 Host");
        if let Some(host) = overview.as_ref() {
            ui.text(format!(
                "{} · {}",
                host.name,
                if !fresh {
                    "状态已过期"
                } else if host.running {
                    "运行中"
                } else {
                    "已配置，未运行"
                }
            ));
            ui.text(format!("监听地址：{}", host.endpoint))
                .muted()
                .w_fill();
            if !host.running && host.devices.is_empty() {
                if self.reconfigure.is_none() && button(ui, "更改监听地址", busy || !fresh) {
                    self.reconfigure = Some(host.endpoint.to_string());
                }
                if let Some(value) = self.reconfigure.as_mut() {
                    field(ui, "新的本机监听 IP:端口", value, busy || !fresh);
                    ui.text("仅未运行、无生效邀请和已绑定设备的 Host 可更改地址；由本机再次核验，保留原 Host 身份。" ).muted().w_fill();
                    let next = endpoint(value).filter(|addr| addr != &host.endpoint);
                    ui.row().gap(8).children(|ui| {
                        if ui
                            .button("确认更改地址")
                            .primary()
                            .disabled(busy || !fresh || next.is_none() || local.is_none())
                            .clicked()
                        {
                            let device = local.clone().unwrap();
                            let target = device.clone();
                            let host = host.clone();
                            let addr = next.unwrap();
                            self.reconfigure = None;
                            self.start(model, device, "更改未配对 Host 地址", move || {
                                commands::host_reconfigure_unpaired(&target, &host, addr)
                                    .map(|v| Reply::Overview(Some(v)))
                            });
                        }
                        if button(ui, "取消改址", busy) {
                            self.reconfigure = None;
                        }
                    });
                }
            } else if host.endpoint.ip().is_loopback() {
                ui.text("当前仅本机可达。请停止 Host 并确认没有已生效邀请或已绑定设备后再更改监听地址。").muted().w_fill();
            }
            if !host.running && !host.endpoint.ip().is_loopback() {
                ui.checkbox(&mut self.discoverable, "允许局域网发现此 Host（可选）")
                    .disabled(busy || !fresh);
                ui.text("仅广播未验证的发现信息；仍需可信邀请才能绑定，不会自动信任或开放 Web。")
                    .muted()
                    .w_fill();
            }
            if button(
                ui,
                "在终端运行 Host",
                busy || !fresh || host.running || local.is_none(),
            ) {
                let device = local.clone().unwrap();
                let target = device.clone();
                let discoverable = self.discoverable && !host.endpoint.ip().is_loopback();
                let host = host.clone();
                self.start(model, device, "打开 Host 终端", move || {
                    commands::host_open_terminal(&target, &host, discoverable)
                        .map(|_| Reply::Launched)
                });
            }
            ui.text("关闭运行 Host 的终端即可停止。不会设置系统服务、修改防火墙或开放 Web。")
                .muted()
                .w_fill();
        } else {
            let known_disabled = self.readback.as_ref().is_some_and(|r| r.value.is_none()) && fresh;
            ui.text(if known_disabled {
                "尚未初始化 · 默认关闭"
            } else {
                "未确认 Host 状态 · 默认不启动本机 Host"
            })
            .muted()
            .w_fill();
            let disable_form = busy || !known_disabled || local.is_none();
            field(ui, "Host 名称", &mut self.name, disable_form);
            field(ui, "本机监听 IP:端口", &mut self.endpoint, disable_form);
            ui.text("默认仅本机可达。跨设备接入请指定本机实际的私网 IP 与端口；不接受公网或通配地址。初始化不会启动监听，请再打开终端运行 Host。").muted().w_fill();
            if ui
                .button("初始化 Host")
                .primary()
                .disabled(
                    disable_form || !valid_label(&self.name) || endpoint(&self.endpoint).is_none(),
                )
                .clicked()
            {
                let device = local.clone().unwrap();
                let target = device.clone();
                let name = self.name.trim().to_owned();
                let addr = endpoint(&self.endpoint).unwrap();
                self.start(model, device, "初始化本机 Host", move || {
                    commands::host_init(&target, &name, addr).map(|v| Reply::Overview(Some(v)))
                });
            }
        }
        self.task.status(ui);
        // Copy only the sanitized status/diagnosis, never the invitation or
        // any text from its secret-bearing clipboard workflow.
        if let Some(message) = &self.task.message {
            if self.task.diagnostic.as_ref() != Some(message)
                && button(ui, "复制接入诊断", model.demo)
            {
                ui.copy_text(acct_transport::redact::redact_text(message, &[]));
            }
        }
        ui.separator();
        let anchor = self
            .readback
            .as_ref()
            .and_then(|r| r.anchor.clone())
            .filter(|_| fresh);
        let review_host = overview.as_ref().filter(|_| fresh && anchor.is_some());
        let enrollment = overview
            .as_ref()
            .filter(|h| fresh && anchor.is_some() && h.running && !h.endpoint.ip().is_loopback());
        ui.row().w_fill().items_center().children(|ui| {
            ui.column().w_fill().children(|ui| {
                ui.heading("接入 Agent");
            });
            if self.enroll_open {
                if button(
                    ui,
                    "收起接入",
                    busy || self.confirmation.is_some() || self.invitation.is_some(),
                ) {
                    self.enroll_open = false;
                }
            } else if ui
                .button("新增 Agent")
                .small()
                .primary()
                .disabled(busy || review_host.is_none())
                .clicked()
            {
                self.enroll_open = true;
            }
        });
        if enrollment.is_none() {
            ui.text("跨设备接入需要 Host 已在明确的私网地址运行，并刷新确认。仅本机监听地址不能用于远端 Agent。").muted().w_fill();
        }
        if !self.enroll_open
            || (review_host.is_none()
                && self.invitation.is_none()
                && self.confirmation.is_none()
                && self.enrollment_review.is_none())
        {
            ui.text(
                "Host 就绪后，可直接输入 SSH 地址自动安装、接入，或通过无 SSH 的手动邀请绑定。 ",
            )
            .muted()
            .w_fill();
            ui.separator();
            self.render_devices(ui, model, overview.as_ref(), busy || !fresh);
            return;
        }
        let disabled = busy
            || local.is_none()
            || self.confirmation.is_some()
            || self.invitation.is_some()
            || self.enrollment_review.is_some();
        ui.row().w_fill().gap(4).children(|ui| {
            for (mode, label) in [
                (EnrollMode::SshDraft, "手动 SSH"),
                (EnrollMode::SshManaged, "已有 SSH 设备"),
                (EnrollMode::Manual, "无 SSH · 手动绑定"),
            ] {
                let mut b = ui.button(label).small().disabled(
                    busy || self.confirmation.is_some()
                        || self.invitation.is_some()
                        || self.enrollment_review.is_some(),
                );
                if mode == self.mode {
                    b = b.primary();
                }
                if b.clicked() {
                    self.mode = mode;
                }
            }
        });
        field(ui, "Agent 设备名称", &mut self.name_agent, disabled);
        let mut chosen: Option<HostSshTarget> = None;
        match self.mode {
            EnrollMode::SshDraft => {
                ui.row().w_fill().gap(8).children(|ui| {
                    ui.column()
                        .w_fill()
                        .gap(4)
                        .children(|ui| field(ui, "SSH 主机", &mut self.draft.host, disabled));
                    ui.column().w_fill().gap(4).children(|ui| {
                        field(ui, "SSH 用户（可选）", &mut self.draft.user, disabled)
                    });
                });
                let options = [
                    (String::new(), "自动识别"),
                    ("linux".into(), "Linux"),
                    ("windows".into(), "Windows"),
                ];
                ui.text("目标系统").muted();
                ui.select(&mut self.draft.os, &options)
                    .aria_label("Agent 目标系统")
                    .disabled(disabled);
                field(
                    ui,
                    "acct 路径（留空自动查找）",
                    &mut self.draft.bin,
                    disabled,
                );
                chosen = self.draft.node(&self.name_agent).map(HostSshTarget::Draft);
            }
            EnrollMode::SshManaged => {
                let options: Vec<_> = model
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.enabled
                            && matches!(n.target, NodeTarget::Ssh { .. })
                            && n.os_hint.as_deref() != Some("wsl-windows")
                    })
                    .map(|n| {
                        (
                            n.id.clone(),
                            format!("{} · {}", n.name, n.target.endpoint()),
                        )
                    })
                    .collect();
                if options.is_empty() {
                    ui.text("没有已启用的直接 SSH 设备，请使用手动 SSH。")
                        .muted()
                        .w_fill();
                } else {
                    let mut all = vec![(String::new(), "请选择设备".into())];
                    all.extend(options);
                    ui.select(&mut self.selected_ssh, &all)
                        .aria_label("选择已有 SSH 设备")
                        .w_fill()
                        .disabled(disabled);
                    chosen = model
                        .nodes
                        .iter()
                        .find(|n| {
                            n.id == self.selected_ssh && all.iter().any(|(id, _)| id == &n.id)
                        })
                        .map(|n| HostSshTarget::Managed(CheckedDevice::new(n, &model.preferences)));
                }
            }
            EnrollMode::Manual => {
                ui.text("在另一台电脑打开“本机加入 Host”，初始化并复制设备 ID。将邀请安全带到该设备并确认绑定；也可用 acct agent init --json、acct agent join --stdin 和 acct agent run。完成后刷新本页确认连接。").w_fill();
                field(
                    ui,
                    "Agent 设备 ID（64 位十六进制）",
                    &mut self.agent_id,
                    disabled,
                );
            }
        }
        if self.mode != EnrollMode::Manual {
            ui.text("SSH 必须事先信任目标 host key。接入会检查并按需安装 acct、建立绑定并验证首次连通；常驻启动需要在下一步单独确认。").muted().w_fill();
        }
        if self.mode != EnrollMode::Manual {
            if ui
                .button("核对 / 恢复已有绑定")
                .outline()
                .disabled(disabled || review_host.is_none() || chosen.is_none())
                .clicked()
            {
                if let (Some(local), Some(host), Some(target)) =
                    (local.clone(), review_host.cloned(), chosen.clone())
                {
                    let saved = local.clone();
                    let anchor = anchor.clone().unwrap();
                    self.start(model, local, "只读核对原 SSH 绑定", move || {
                        commands::host_review_ssh(&saved, &host, &anchor, &target)
                            .map(|r| Reply::EnrollmentReview(Box::new(r)))
                    });
                }
            }
            ui.text("已有 Agent 先核对原设备和 Host 注册状态。输出丢失时只重新读取，不重新安装、发邀请或盲目恢复。").muted().text_sm().w_fill();
        }
        let valid = valid_label(&self.name_agent)
            && if self.mode == EnrollMode::Manual {
                valid_id(self.agent_id.trim())
            } else {
                chosen.is_some()
            };
        if ui
            .button(if self.mode == EnrollMode::Manual {
                "生成绑定邀请"
            } else {
                "安装并接入 Host"
            })
            .primary()
            .disabled(disabled || enrollment.is_none() || !valid)
            .clicked()
        {
            let local = local.clone().unwrap();
            let host = enrollment.unwrap().clone();
            let anchor = anchor.unwrap();
            let name = self.name_agent.trim().to_owned();
            self.confirmation = Some(if self.mode == EnrollMode::Manual {
                EnrollConfirmation::Manual {
                    local,
                    host,
                    anchor,
                    id: self.agent_id.trim().into(),
                    name,
                }
            } else {
                EnrollConfirmation::Ssh {
                    local,
                    host,
                    anchor,
                    target: chosen.unwrap(),
                    name,
                    persistent: false,
                }
            });
        }
        self.render_confirmation(ui, model, busy);
        self.render_enrollment_review(ui, model, busy);
        self.render_invitation(ui);
        ui.separator();
        self.render_devices(ui, model, overview.as_ref(), busy || !fresh);
    }

    fn render_confirmation(&mut self, ui: &mut Ui<'_>, model: &Model, busy: bool) {
        let Some(confirm) = self.confirmation.as_ref() else {
            return;
        };
        let (target, host, anchor, local, name) = match confirm {
            EnrollConfirmation::Ssh {
                local,
                host,
                anchor,
                target,
                name,
                ..
            } => (
                match target {
                    HostSshTarget::Managed(d) => d.node.target.endpoint(),
                    HostSshTarget::Draft(d) => d.target.endpoint(),
                },
                host,
                anchor,
                local,
                name,
            ),
            EnrollConfirmation::Manual {
                local,
                host,
                anchor,
                id,
                name,
            } => (id.clone(), host, anchor, local, name),
        };
        let target_current = match confirm {
            EnrollConfirmation::Ssh {
                target: HostSshTarget::Managed(device),
                ..
            } => model
                .nodes
                .iter()
                .any(|node| device.matches_current(node, &model.preferences)),
            EnrollConfirmation::Ssh {
                target: HostSshTarget::Draft(draft),
                ..
            } => !model.nodes.iter().any(|node| {
                node.target == draft.target || node.name.eq_ignore_ascii_case(&draft.name)
            }),
            _ => true,
        };
        let current = target_current
            && self.fresh()
            && self.readback.as_ref().and_then(|r| r.anchor.as_ref()) == Some(anchor)
            && self
                .readback
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .is_some_and(|h| {
                    h.host_id == host.host_id && h.endpoint == host.endpoint && h.running
                })
            && local_device(model).as_ref() == Some(local);
        let header = format!("确认将 {name} 接入 {}（{}）", host.name, host.endpoint);
        let identity = format!(
            "原 Host CA 指纹：{} · 私有目录范围：{}",
            anchor.binding.host_fingerprint, anchor.scope_id
        );
        let manual = matches!(confirm, EnrollConfirmation::Manual { .. });
        ui.column().w_fill().gap(6).p(10).bg_surface().children(|ui| {
            ui.text(header).w_fill();
            ui.text(format!("目标：{target}")).w_fill();
            ui.text(identity).muted().text_sm().w_fill();
            ui.text(if manual {"将为该设备签发一次性短时邀请。请只交给预期设备。"} else {"允许在指定 SSH 目标上安装必要的 CLI 并保存绑定。首次连接成功不等于后台服务已设置。"}).muted().w_fill();
            if let Some(EnrollConfirmation::Ssh{persistent,..})=self.confirmation.as_mut() {
                ui.checkbox(persistent,"同时启动当前用户的常驻 Agent").disabled(busy || !current);
                ui.text("仅在确认后设置当前用户的常驻启动，不创建系统全局服务；若不选择，首次连通后需自行运行 acct agent run。").muted().w_fill();
            }
            if !current {ui.text("Host 或 SSH 目标已变化、冲突或过期，请取消后刷新确认。").muted();}
            ui.row().gap(8).children(|ui| {
                if ui.button("确认接入").primary().disabled(busy || !current).clicked() {
                    // Ownership is moved only when the user confirms this precise target.
                    let confirm=self.confirmation.take().unwrap();
                    match confirm {
                        EnrollConfirmation::Ssh{local,host,anchor,target,name,persistent} => {let saved=local.clone();self.start(model,local,"安装、绑定并核验首次连接",move || commands::host_attach_ssh(&saved,&host,&anchor,&target,&name,persistent).map(attach_result));}
                        EnrollConfirmation::Manual{local,host,anchor,id,name} => {let saved=local.clone();self.start(model,local,"签发一次性邀请",move || commands::host_invite(&saved,&host,&anchor,&id,&name).map(Reply::Invite));self.accept_invite=self.task.active();}
                    }
                }
                if button(ui,"取消接入",busy) {self.confirmation=None;}
            });
        });
    }

    fn render_enrollment_review(&mut self, ui: &mut Ui<'_>, model: &Model, busy: bool) {
        use acct_peer::{
            AgentEnrollmentInspection as Agent, HostEnrollmentState as Host, PublicReceiptState,
        };
        let Some(review) = self.enrollment_review.as_ref() else {
            return;
        };
        let same_target = match &review.target {
            HostSshTarget::Managed(device) => model
                .nodes
                .iter()
                .any(|node| device.matches_current(node, &model.preferences)),
            HostSshTarget::Draft(node) => !model
                .nodes
                .iter()
                .any(|n| n.target == node.target || n.name.eq_ignore_ascii_case(&node.name)),
        };
        let current = same_target
            && local_device(model).as_ref() == Some(&review.local)
            && self.fresh()
            && self
                .readback
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .is_some_and(|h| {
                    h.host_id == review.host.host_id && h.endpoint == review.host.endpoint
                });
        let running = self
            .readback
            .as_ref()
            .and_then(|r| r.value.as_ref())
            .is_some_and(|h| h.running);
        let mut action = None;
        let mut dismiss = false;
        ui.column().w_fill().gap(6).p(10).bg_surface().children(|ui|{
            ui.heading("原绑定核对");
            ui.text(format_args!("SSH：{} · Host：{}",lifecycle_endpoint(&review.target),review.host.endpoint)).w_fill();
            ui.text(format_args!("Host ID：{}",review.host.host_id)).text_sm().selectable().w_fill();
            ui.text(format_args!("CA 指纹：{}",review.host.host_fingerprint)).text_sm().selectable().w_fill();
            ui.text(format_args!("原 Agent 私有目录核对码：{}",review.scope_id())).text_sm().selectable().w_fill();
            if review.interrupted(){ui.text("检测到上次未确认的接入记录。本次只核对原目标；解除或恢复前不能重复安装/签发。").muted().w_fill();}
            match review.inspection() {
                Agent::Uninitialized=>{ui.text("Agent 尚未初始化。未创建身份；可返回安装接入。").w_fill();}
                Agent::Ready{device_id,rotation}=>{ui.text(format!("Agent 已初始化，尚未绑定：{device_id}")).w_fill(); if rotation.is_some(){ui.text("已保留原设备身份轮换回执；尚未重新配对。").muted().w_fill();}}
                Agent::Joining{pending}=>{
                    ui.text(format!("Agent 待恢复：{} · 原 Host {} · 世代 {}",pending.device_id,pending.host.host_id,pending.generation)).selectable().w_fill();
                    if pending.host!=review.host {ui.alert("Agent 原 Host 身份、地址或 CA 与当前 Host 不一致。禁止恢复、重新签发或清理原状态。").warning();}
                }
                Agent::LegacyJoining{device_id,host_id}=>{
                    ui.alert("旧版待绑定记录缺少原 CA/世代，不可自动恢复。请由原 Host 与原设备管理员核对，勿删除原状态。").warning();
                    ui.text(format!("{device_id} · 原 Host {host_id}")).text_sm().selectable().w_fill();
                }
                Agent::Joined{binding,generation,host_verification_pending}=>{
                    ui.text(format!("Agent 已有绑定：{} · Host {} · 世代 {}",binding.device_id,binding.host_id,generation.as_deref().unwrap_or("旧版未记录"))).selectable().w_fill();
                    if *host_verification_pending {ui.text("本地已恢复证书，原 Host 的当前有效心跳仍待核验。").muted().w_fill();}
                    ui.text("有配对记录不等同于在线；仅实时匹配心跳可确认连接。").text_sm().muted().w_fill();
                }
            }
            if let Some(registry)=&review.registry {
                match &registry.state {
                    Host::Absent=>{ui.text("当前 Host：已确认没有该设备记录。").w_fill();}
                    Host::Pending{generation,active,..}=>{
                        ui.text(format!("当前 Host：已有待完成邀请（{}）· 世代 {generation}",if *active{"尚有效"}else{"已过期"})).selectable().w_fill();
                        ui.text("没有已完成配对的公开回执，不能恢复。可明确取消原邀请；未取消前不会重新签发。").muted().w_fill();
                    }
                    Host::Cancelled{generation}=>{ui.text(format!("原 Host：该邀请已取消，旧设备 ID 不可重新签发 · 世代 {generation}")).selectable().w_fill();}
                    Host::Enrolled{client_fingerprint,generation,public_receipt,..}=>{
                        ui.text(format!("当前 Host：已配对 · 指纹 {client_fingerprint} · 世代 {}",generation.as_deref().unwrap_or("旧版未记录"))).selectable().w_fill();
                        ui.text(match public_receipt {PublicReceiptState::Available=>"原公开证书回执可用于精确恢复",PublicReceiptState::LegacyUnavailable=>"旧版未保留原公开证书回执；不可重新生成替代证书",PublicReceiptState::InvalidOrExpired=>"原公开回执无效或过期；禁止自动恢复"}).text_sm().w_fill();
                    }
                    Host::Revoked{client_fingerprint,generation,..}=>{
                        ui.alert("当前 Host 已撤销该设备，禁止连接或恢复。请由原设备管理员明确处理原身份与重新配对；不自动轮换。").warning();
                        ui.text(format!("撤销指纹 {client_fingerprint} · 世代 {}",generation.as_deref().unwrap_or("旧版未记录"))).text_sm().selectable().w_fill();
                    }
                }
            }
            if !current {ui.alert("原 Host、SSH 配置或本机状态已变化。请关闭并重新只读核对。").warning();}
            if let Some(confirmed)=self.enrollment_resolution {
                ui.text(match confirmed{
                    EnrollmentResolution::Rotate=>"确认使用原 Host 对原取消/撤销世代的签名证明，仅轮换指定 SSH Agent 的设备身份与密钥。不会改账号凭据、重装、启动常驻或新签邀请；新 ID 仍未配对。",
                    EnrollmentResolution::ReconcileRotation=>"只读核对原轮换谱系，并解除该笔本机接入核对记录。不会重新轮换、签发邀请或配对。",
                    EnrollmentResolution::Release=>"确认原 SSH 目标仍是未配对的同一个 Agent，原 Host 没有邀请或配对。仅解除上次本机接入核对记录；下次需要重新确认，不会自动签发邀请。",
                    EnrollmentResolution::Resume=>"确认恢复原邀请世代与原公开证书；不会新签发邀请或替换其他设备。若回执丢失，只重新核对。",
                    EnrollmentResolution::Cancel=>"确认仅取消原 Host 这一世代未完成邀请；不会删除 Agent 身份或撤销其他设备。待恢复 Agent 仍须在原设备明确处理。",
                    EnrollmentResolution::Heartbeat=>"向已核对的原 Agent 请求一次心跳；不会重发邀请、恢复证书或设置常驻。原常驻 Agent 忙时最多再观察 22 秒，不自动重试。",
                }).w_fill();
                ui.row().gap(8).children(|ui|{
                    if ui.button("确认原绑定操作").primary().disabled(busy||!current||(!matches!(confirmed,EnrollmentResolution::Cancel|EnrollmentResolution::Release|EnrollmentResolution::Rotate|EnrollmentResolution::ReconcileRotation)&&!running)).clicked(){action=Some(confirmed);}
                    if button(ui,"取消确认",busy){self.enrollment_resolution=None;}
                });
            } else {
                if review.can_rotate() && ui.button("确认轮换已取消/撤销的 Agent 身份").outline().disabled(busy||!current).clicked(){self.enrollment_resolution=Some(EnrollmentResolution::Rotate);}
                if review.can_reconcile_rotation() && ui.button("核对已轮换身份并解除旧记录").outline().disabled(busy||!current).clicked(){self.enrollment_resolution=Some(EnrollmentResolution::ReconcileRotation);}
                if review.can_release() && ui.button("解除已核实的旧接入记录").outline().disabled(busy||!current).clicked(){self.enrollment_resolution=Some(EnrollmentResolution::Release);}
                if review.can_resume() && ui.button("恢复上次绑定").primary().disabled(busy||!current||!running).clicked(){
                    self.enrollment_resolution=Some(EnrollmentResolution::Resume);
                }
                if review.can_cancel() && ui.button("取消原待完成邀请").outline().disabled(busy||!current).clicked(){
                    self.enrollment_resolution=Some(EnrollmentResolution::Cancel);
                }
                if review.can_check_connection() && ui.button("向原设备发送一次心跳").outline().disabled(busy||!current||!running).clicked(){
                    self.enrollment_resolution=Some(EnrollmentResolution::Heartbeat);
                }
                if !review.can_resume()&&!review.can_cancel()&&!review.can_check_connection()&&!review.can_release()&&!review.can_rotate()&&!review.can_reconcile_rotation() {
                    ui.text("当前证据不允许恢复。请核对原 Host 记录、原 Agent 身份与 CLI 版本；不要盲目重试。").muted().w_fill();
                }
                if button(ui,"关闭核对结果（重新读取）",busy){dismiss=true;}
            }
        });
        if dismiss {
            self.enrollment_review = None;
            self.enrollment_resolution = None;
        }
        if let Some(action) = action {
            if let Some(review) = self.enrollment_review.take() {
                self.enrollment_resolution = None;
                let local = review.local.clone();
                self.start(model, local, "执行原绑定明确操作", move || match action {
                    EnrollmentResolution::Rotate => commands::host_rotate_ssh(&review)
                        .map(|outcome| Reply::EnrollmentRotated(Box::new(outcome))),
                    EnrollmentResolution::ReconcileRotation => {
                        commands::host_reconcile_rotation(&review)
                            .map(|outcome| Reply::EnrollmentRotated(Box::new(outcome)))
                    }
                    EnrollmentResolution::Release => {
                        commands::host_release_enrollment(&review).map(Reply::EnrollmentReleased)
                    }
                    EnrollmentResolution::Resume => {
                        commands::host_resume_ssh(&review).map(attachment_reply)
                    }
                    EnrollmentResolution::Cancel => {
                        commands::host_cancel_enrollment(&review).map(Reply::EnrollmentCanceled)
                    }
                    EnrollmentResolution::Heartbeat => {
                        commands::host_check_existing(&review).map(attachment_reply)
                    }
                });
            }
        }
    }
    fn render_invitation(&mut self, ui: &mut Ui<'_>) {
        if let Some(i) = self.invitation.as_ref() {
            ui.text(format!(
                "邀请剩余约 {} 秒 · 仅一次使用",
                i.expires_at.saturating_sub(now_epoch())
            ))
            .w_fill();
            ui.text(format!("Host：{} · ID：{}", i.endpoint, i.host_id))
                .w_fill();
            ui.text(format!("证书指纹：{}", i.host_fingerprint))
                .muted()
                .w_fill();
            ui.text("复制后仅通过安全方式送至目标。系统剪贴板历史或跨设备同步可能保留内容；勿放入命令参数、聊天、日志或共享文件，完成后清空剪贴板。").muted().w_fill();
            let mut discard = false;
            let mut copied = false;
            ui.row().gap(6).children(|ui| {
                if ui.button("复制一次邀请 JSON").primary().clicked() {
                    if i.expires_at > now_epoch() {
                        if let Ok(json) = serde_json::to_string(i) {
                            let json = Zeroizing::new(json);
                            ui.copy_text(json.as_str());
                            copied = true;
                        }
                    }
                    discard = true;
                }
                if button(ui, "丢弃邀请", false) {
                    discard = true;
                }
            });
            if discard {
                self.invitation = None;
                self.task.message = Some(
                    if copied {
                        "已请求复制邀请；本页不再保留内容。完成绑定后清空剪贴板。"
                    } else {
                        "已丢弃本页邀请内容；未撤销 Host 已签发的邀请，请等待其过期。"
                    }
                    .into(),
                );
            }
        }
    }

    fn render_devices(
        &mut self,
        ui: &mut Ui<'_>,
        model: &Model,
        host: Option<&HostOverview>,
        disabled: bool,
    ) {
        ui.heading("已绑定 Agent");
        ui.text("运行观测只反映受管任务与进程；看到进程不代表正在处理任务。账号名单为只读。 ")
            .muted()
            .w_fill();
        let Some(host) = host else {
            ui.text("先读取本机 Host 状态。").muted();
            return;
        };
        if host.devices.is_empty() {
            ui.text("尚无已绑定设备。完成上方接入后可查看首次连接与账号名单。")
                .muted()
                .w_fill();
        }
        for peer in &host.devices {
            ui.key(("peer", &peer.id), |ui| {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.column().w_fill().gap(3).children(|ui| {
                        ui.text(&peer.name).w_fill();
                        ui.text(peer_status(peer, host.running, self.fresh()))
                            .muted()
                            .w_fill();
                        ui.text(activity_summary(
                            peer,
                            self.fresh() && host.running && peer.online,
                        ))
                        .muted()
                        .w_fill();
                        if let Some(last) = peer
                            .last_seen
                            .and_then(|v| i64::try_from(v).ok())
                            .and_then(|v| chrono::DateTime::from_timestamp(v, 0))
                        {
                            ui.text(format!(
                                "最后连接：{}",
                                last.with_timezone(&chrono::Local)
                                    .format("%Y-%m-%d %H:%M:%S")
                            ))
                            .muted();
                        }
                    });
                    if button(ui, "查看名单", peer.snapshot.is_none() || peer.revoked) {
                        self.show_device = if self.show_device.as_deref() == Some(&peer.id) {
                            None
                        } else {
                            Some(peer.id.clone())
                        };
                    }
                    if button(ui, "撤销绑定", disabled || peer.revoked) {
                        self.revoke = Some((
                            host.host_id.clone(),
                            peer.id.clone(),
                            peer.client_fingerprint.clone(),
                        ));
                    }
                    if ui.button("查看/停止自启").small().disabled(disabled).tooltip("重新核对可信 SSH 设备，仅查看或停止这个 Agent 的用户级自启。可在撤销绑定后清理。").clicked() {
                        let key=LifecyclePeer::new(host,peer);
                        self.lifecycle=Some(LifecycleForm::new(key,&peer.name));
                    }
                });
                if self.show_device.as_deref() == Some(&peer.id) && !peer.revoked {
                    render_roster(ui, peer, self.fresh() && host.running && peer.online);
                }
                if self.revoke.as_ref().is_some_and(|(host_id, id, fp)| {
                    host_id == &host.host_id && id == &peer.id && fp == &peer.client_fingerprint
                }) {
                    ui.text(format!(
                        "确认撤销 {} 的连接资格？已安装的程序和设备账号不会删除。",
                        peer.name
                    ))
                    .w_fill();
                    ui.row().gap(6).children(|ui| {
                        if ui.button("确认撤销").danger().disabled(disabled).clicked() {
                            if let Some(local) = local_device(model) {
                                let saved = local.clone();
                                let host = host.clone();
                                let id = peer.id.clone();
                                let fp = peer.client_fingerprint.clone();
                                self.revoke = None;
                                self.start(model, local, "撤销 Agent 绑定", move || {
                                    commands::host_revoke(&saved, &host, &id, &fp)
                                        .map(Reply::Revoked)
                                });
                            }
                        }
                        if button(ui, "取消撤销", false) {
                            self.revoke = None;
                        }
                    });
                }
                if self.lifecycle.as_ref().is_some_and(|f|f.peer.matches(host,peer)) {self.render_lifecycle(ui,model,host,peer,disabled);}
                ui.separator();
            });
        }
    }

    fn render_lifecycle(
        &mut self,
        ui: &mut Ui<'_>,
        model: &Model,
        host: &HostOverview,
        peer: &PeerDevice,
        disabled: bool,
    ) {
        let Some(form) = self.lifecycle.as_mut() else {
            return;
        };
        let editing_disabled = self.task.active() || blocked(model, None) || form.confirming;
        let mut requested = None;
        let mut close = false;
        ui.column().w_fill().gap(6).p(10).bg_surface().children(|ui|{
            ui.text(format!("{} · 用户级自启",peer.name)).w_fill();
            ui.text(format!("Agent ID：{}",peer.id)).muted().w_fill();
            ui.text(format!("签发凭据指纹：{}",peer.client_fingerprint)).muted().w_fill();
            ui.text("重新指定可信 SSH 目标。只检查与此 Host、Agent 设备和签发凭据匹配的专用自启；无需 Host 正在运行，也可在撤销绑定后处理。 ").muted().w_fill();
            ui.row().gap(6).children(|ui|{
                for (managed,label) in [(true,"已有 SSH 设备"),(false,"手填 SSH 目标")] {
                    let mut button=ui.button(label).small().disabled(editing_disabled);
                    if form.managed==managed {button=button.primary();}
                    if button.clicked(){form.managed=managed;}
                }
            });
            if form.managed {
                let mut options=vec![(String::new(),"请选择设备".into())];
                options.extend(model.nodes.iter().filter(|n|n.enabled&&matches!(n.target,NodeTarget::Ssh{..})&&n.os_hint.as_deref()!=Some("wsl-windows")).map(|n|(n.id.clone(),format!("{} · {}",n.name,n.target.endpoint()))));
                ui.select(&mut form.selected,&options).aria_label("自启 SSH 目标").w_fill().disabled(editing_disabled);
            } else {
                field(ui,"SSH 目标名称",&mut form.name,editing_disabled);
                ui.row().w_fill().gap(8).children(|ui|{
                    ui.column().w_fill().gap(4).children(|ui|field(ui,"SSH 主机",&mut form.draft.host,editing_disabled));
                    ui.column().w_fill().gap(4).children(|ui|field(ui,"SSH 用户（可选）",&mut form.draft.user,editing_disabled));
                });
                let options=[(String::new(),"自动识别"),("linux".into(),"Linux"),("windows".into(),"Windows")];
                ui.text("目标系统").muted();ui.select(&mut form.draft.os,&options).aria_label("自启 SSH 目标系统").disabled(editing_disabled);
                field(ui,"acct 路径（留空自动查找）",&mut form.draft.bin,editing_disabled);
            }
            let target=form.target(model);
            if form.receipt.as_ref().is_some_and(|r|target.as_ref().is_none_or(|t|!same_lifecycle_target(t,&r.target))) {form.receipt=None;form.confirming=false;}
            let readback=target.as_ref().and_then(|t|form.matching_readback(t));
            if let Some(r)=readback {
                let s=&r.status;
                ui.text(lifecycle_status(s)).w_fill();
                if r.stopped && s.available && (!s.registered || (!s.enabled&&!s.running&&!s.awaiting_login)) {ui.text("已核验该专用自启未启用且未运行。其他 Agent 或手动终端不受影响。").muted().w_fill();}
                else if s.awaiting_login {ui.text("用户级启动已登记，等待该用户登录；并未发现运行实例。").muted().w_fill();}
                ui.text("此回执来自 SSH 目标的专用启动机制，不代表 Host 心跳状态。").muted().w_fill();
            } else if form.receipt.is_some() {ui.text("自启状态核对已过期，请重新查看。").muted().w_fill();}
            let can_stop=readback.is_some_and(|r|r.status.available&&r.status.registered&&(r.status.enabled||r.status.running||r.status.awaiting_login));
            ui.row().gap(6).children(|ui|{
                if button(ui,"查看自启状态",disabled||target.is_none()||form.confirming){requested=target.clone().map(|t|(t,false));}
                if ui.button("停止并禁用自启").danger().small().disabled(disabled||!can_stop||form.confirming).clicked(){form.confirming=true;}
                if button(ui,"关闭自启面板",self.task.active()){close=true;}
            });
            if form.confirming {
                let destination=target.as_ref().map(lifecycle_endpoint).unwrap_or_default();
                ui.text(format!("确认停止并禁用 {}（SSH：{}）的当前用户专用自启？不卸载 acct、不撤销绑定，也不停止其他 Agent 或手动终端。",peer.name,destination)).w_fill();
                ui.row().gap(6).children(|ui|{
                    if ui.button("确认停止并禁用").danger().disabled(disabled||!can_stop).clicked(){requested=target.map(|t|(t,true));}
                    if button(ui,"取消停止",self.task.active()){form.confirming=false;}
                });
            }
        });
        if close {
            self.lifecycle = None;
            return;
        }
        if let Some((target, stop)) = requested {
            let Some(local) = local_device(model) else {
                return;
            };
            let saved = local.clone();
            let expected = host.clone();
            let key = form.peer.clone();
            form.receipt = None;
            form.confirming = false;
            self.start(
                model,
                local,
                if stop {
                    "停止并核验用户级自启"
                } else {
                    "核对用户级自启状态"
                },
                move || {
                    commands::host_ssh_lifecycle(
                        &saved,
                        &expected,
                        &key.id,
                        &key.fingerprint,
                        &target,
                        stop,
                    )
                    .map(|status| {
                        Reply::Lifecycle(LifecycleReceipt {
                            peer: key,
                            target,
                            status,
                            at: Instant::now(),
                            stopped: stop,
                        })
                    })
                },
            );
        }
    }
}

fn lifecycle_status(status: &PersistentStatus) -> String {
    let backend = match status.backend {
        PersistentBackend::WindowsInteractiveTask => "Windows 当前用户计划任务",
        PersistentBackend::SystemdUser => "systemd 用户级服务",
    };
    if !status.available {
        return format!("{backend} · 当前不可用，无法确认自启状态");
    }
    if !status.registered {
        return format!("{backend} · 未发现匹配的专用自启");
    }
    format!(
        "{backend} · 已登记 · {} · {}{}",
        if status.enabled {
            "已启用"
        } else {
            "已禁用"
        },
        if status.running {
            "运行中"
        } else {
            "未运行"
        },
        if status.awaiting_login {
            " · 等待用户登录"
        } else {
            ""
        }
    )
}

fn peer_status(peer: &PeerDevice, host_running: bool, fresh: bool) -> &'static str {
    if peer.revoked {
        "已撤销"
    } else if !fresh {
        "状态已过期"
    } else if !host_running {
        "Host 未运行 · 连接未确认"
    } else if peer.online {
        "近期有心跳 · 账号名单只读"
    } else if peer.last_seen.is_some() {
        "暂无近期心跳 · 保留上次名单"
    } else {
        "待首次连接"
    }
}

fn activity_summary(peer: &PeerDevice, live: bool) -> String {
    let Some(snapshot) = peer.snapshot.as_ref().filter(|_| !peer.revoked) else {
        return "任务与进程状态未核实".into();
    };
    let values = [
        (PeerHarness::Codex, "Codex"),
        (PeerHarness::Agy, "AGY"),
        (PeerHarness::Pi, "Pi"),
    ]
    .into_iter()
    .map(|(h, label)| {
        let entry = snapshot.activities.iter().find(|a| a.harness == h);
        let state = entry.map_or(PeerActivityState::Unknown, |a| a.state);
        let value = match state {
            PeerActivityState::ManagedBusy => "受管任务运行".into(),
            PeerActivityState::ProcessPresent => entry
                .and_then(|a| a.process_count)
                .map_or_else(|| "有进程".into(), |n| format!("有进程（{n}）")),
            PeerActivityState::IdleObserved => "未观察到运行".into(),
            PeerActivityState::Unknown => "未核实".into(),
            PeerActivityState::NotInstalled => "未安装".into(),
        };
        format!("{label}：{value}")
    })
    .collect::<Vec<_>>()
    .join(" · ");
    format!("{} · {values}", if live { "最近观测" } else { "上次观测" })
}

fn provider(p: PeerProvider) -> &'static str {
    match p {
        PeerProvider::Codex => "Codex",
        PeerProvider::Agy => "AGY",
    }
}
fn render_roster(ui: &mut Ui<'_>, peer: &PeerDevice, live: bool) {
    let Some(mut snapshot) = peer.snapshot.clone().filter(|_| !peer.revoked) else {
        return;
    };
    snapshot.redact_display_fields();
    let privacy = snapshot.display_privacy();
    ui.column().w_fill().gap(4).p(8).children(|ui| {
        ui.text(format!(
            "{} · {} / {} · acct {}",
            if live {
                "最近同步名单"
            } else {
                "历史名单（非实时）"
            },
            snapshot.os,
            snapshot.arch,
            snapshot.acct_version
        ))
        .muted()
        .w_fill();
        ui.text(format!(
            "已上报 {} 项账号记录（不含读取受阻的供应商）。项目备注不共享；未上报不代表没有。",
            snapshot.accounts.len()
        ))
        .muted()
        .w_fill();
        let hidden = [
            ("隐藏别名", privacy.hidden_aliases),
            ("隐藏项目 ID", privacy.hidden_project_ids),
            ("隐藏项目备注", privacy.hidden_project_names),
            ("隐藏地区", privacy.hidden_locations),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(kind, n)| format!("{kind} {n} 项"))
        .collect::<Vec<_>>();
        if !hidden.is_empty() {
            ui.text(format!(
                "{}。别名序号仅用于本次名单展示，不是账号身份，名单变化后可能改变。",
                hidden.join(" · ")
            ))
            .muted()
            .w_fill();
        }
        for error in &snapshot.provider_errors {
            ui.text(format!(
                "{} · {}",
                provider(error.provider),
                match error.code {
                    PeerErrorCode::Unavailable => "当前不可用",
                    PeerErrorCode::NotInstalled => "未安装",
                    PeerErrorCode::Blocked => "读取受阻",
                    PeerErrorCode::Failed => "读取失败",
                }
            ))
            .muted()
            .w_fill();
        }
        if snapshot.accounts.is_empty() {
            ui.text("此快照没有账号记录。").muted();
        }
        for a in &snapshot.accounts {
            ui.text(format!(
                "{} · {} · {}{}",
                provider(a.provider),
                match a.scope {
                    PeerScope::Desktop => "共用",
                    PeerScope::Headless => "独立 CLI",
                },
                a.alias,
                if a.active {
                    if a.scope == PeerScope::Headless {
                        " · 上报时默认"
                    } else {
                        " · 上报时当前"
                    }
                } else {
                    ""
                }
            ))
            .w_fill();
            if let Some(id) = &a.project_id {
                ui.text(format!(
                    "项目 ID：{} · 地区：{}",
                    id,
                    a.location.as_deref().unwrap_or("未确认")
                ))
                .muted()
                .w_fill();
            } else if let Some(region) = &a.location {
                ui.text(format!("地区：{region}")).muted().w_fill();
            }
            if let Some(name) = &a.project_name {
                ui.text(format!("项目备注：{name}")).muted().w_fill();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_peer::{AgentSnapshot, PeerAccount, PeerActivity};
    use cpui_test::{Harness, Role, Setup};

    pub(super) fn capture<A: cpui::App>(h: &Harness<A>, name: &str) {
        if let Some(dir) = std::env::var_os("LOGIN_FERRY_HOST_CAPTURE_DIR") {
            let snap = h.snapshot();
            let rgba = snap
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                .collect::<Vec<_>>();
            std::fs::write(
                std::path::PathBuf::from(dir).join(format!("{name}.png")),
                cpui_render::png::encode(snap.width, snap.height, &rgba),
            )
            .unwrap();
        }
    }
    struct Demo {
        host: HostSettingsView,
        model: Model,
    }
    impl cpui::App for Demo {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            ui.scroll()
                .fill()
                .gap(12)
                .children(|ui| self.host.render(ui, &mut self.model));
        }
    }
    fn fixture() -> Demo {
        let model = Model::new(true);
        let mut host = HostSettingsView::default();
        let overview = HostOverview {
            host_id: "1".repeat(64),
            name: "合成 Host".into(),
            endpoint: "192.168.50.2:34177".parse().unwrap(),
            running: true,
            devices: vec![PeerDevice {
                id: "2".repeat(64),
                name: "合成 Linux Agent".into(),
                last_seen: Some(now_epoch()),
                online: true,
                revoked: false,
                client_fingerprint: "3".repeat(64),
                revision: 1,
                snapshot: Some(AgentSnapshot {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    acct_version: "0.4.0".into(),
                    accounts: vec![PeerAccount {
                        provider: PeerProvider::Agy,
                        scope: PeerScope::Desktop,
                        alias: "demo".into(),
                        active: true,
                        project_id: Some("demo-project".into()),
                        project_name: Some("合成备注".into()),
                        location: Some("us".into()),
                    }],
                    provider_errors: vec![],
                    activities: vec![
                        PeerActivity {
                            harness: PeerHarness::Codex,
                            state: PeerActivityState::ProcessPresent,
                            process_count: Some(1),
                            managed_busy: Some(false),
                        },
                        PeerActivity {
                            harness: PeerHarness::Agy,
                            state: PeerActivityState::ManagedBusy,
                            process_count: Some(2),
                            managed_busy: Some(true),
                        },
                    ],
                }),
            }],
        };
        host.show_device = Some(overview.devices[0].id.clone());
        host.readback = Some(Readback {
            local: local_device(&model).unwrap(),
            anchor: Some(HostEnrollmentAnchor {
                binding: acct_peer::HostBinding {
                    host_id: overview.host_id.clone(),
                    endpoint: overview.endpoint,
                    host_fingerprint: "c".repeat(64),
                },
                scope_id: "d".repeat(64),
            }),
            value: Some(overview),
            checked_at: Instant::now(),
            verified: true,
        });
        Demo { host, model }
    }
    #[test]
    fn private_bind_and_draft_are_explicit_not_wildcard_or_public() {
        for input in [
            "0.0.0.0:34177",
            "8.8.8.8:34177",
            "[::]:34177",
            "example.test:34177",
            "127.0.0.1:0",
            "[::ffff:192.168.1.1]:34177",
        ] {
            assert!(endpoint(input).is_none(), "{input}");
        }
        for input in ["127.0.0.1:34177", "192.168.1.2:34177", "[fd00::1]:34177"] {
            assert!(endpoint(input).is_some());
        }
        let mut draft = SshDraft {
            host: "-oStrictHostKeyChecking=no".into(),
            ..Default::default()
        };
        assert!(draft.node("synthetic").is_none());
        draft.host = "fixture-host".into();
        assert!(draft.node("synthetic").is_some());
    }

    #[test]
    fn roster_privacy_markers_and_current_flag_render_without_legacy_note_or_revoked_rows() {
        struct Roster(PeerDevice);
        impl cpui::App for Roster {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                render_roster(ui, &self.0, true);
            }
        }
        let mut peer = fixture()
            .host
            .readback
            .unwrap()
            .value
            .unwrap()
            .devices
            .remove(0);
        let snapshot = peer.snapshot.as_mut().unwrap();
        let mut hidden = snapshot.accounts[0].clone();
        hidden.alias = "sk-synthetic-alias-canary".into();
        hidden.project_name = Some("PRIVATE NOTE CANARY".into());
        snapshot.accounts[0].active = false;
        snapshot.accounts[0].project_name = None;
        snapshot.accounts.insert(0, hidden);
        let h = Harness::with(Setup::new().size(900, 600), Roster(peer.clone()));
        assert!(h
            .find(Role::Label, "AGY · 共用 · [隐藏别名 #1] · 上报时当前")
            .is_some());
        assert!(h.find(Role::Label, "AGY · 共用 · demo").is_some());
        assert!(h.find(Role::Label, "项目备注：[项目备注已隐藏]").is_some());
        assert!(h
            .find(Role::Label, "项目备注：PRIVATE NOTE CANARY")
            .is_none());
        peer.revoked = true;
        let revoked = Harness::with(Setup::new().size(900, 600), Roster(peer));
        assert!(revoked
            .find(Role::Label, "AGY · 共用 · [隐藏别名 #1] · 上报时当前")
            .is_none());
    }
    #[test]
    fn synthetic_host_read_only_roster_and_enrollment_render_in_two_viewports() {
        let mut h = Harness::with(Setup::new().size(900, 600), fixture());
        assert!(h.get(Role::Button, "新增 Agent").node.is_disabled());
        assert!(h.get(Role::Button, "撤销绑定").node.is_disabled());
        assert!(h
            .find(Role::Label, "项目 ID：demo-project · 地区：us")
            .is_some());
        assert!(h
            .find(Role::Label, "项目名称（设备本地备注）：合成备注")
            .is_none());
        assert!(h.find(Role::Button, "切换账号").is_none());
        assert!(h
            .find(
                Role::Label,
                "最近观测 · Codex：有进程（1） · AGY：受管任务运行 · Pi：未核实"
            )
            .is_some());
        capture(&h, "host-readonly-900x600");
        h.app.host.enroll_open = true;
        h.app.host.name_agent = "synthetic-agent".into();
        h.app.host.draft.host = "demo-ssh".into();
        h.app.host.draft.user = "demo-user".into();
        h.frame();
        assert!(h.get(Role::Button, "安装并接入 Host").node.is_disabled());
        capture(&h, "host-manual-ssh-900x600");
        let rect = h.get(Role::Button, "安装并接入 Host").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        let rect = h.get(Role::Button, "安装并接入 Host").rect();
        assert!(rect.y >= 0.0 && rect.bottom() <= 600.0);
        capture(&h, "host-manual-ssh-submit-900x600");
        let local = local_device(&h.app.model).unwrap();
        let host = h.app.host.readback.as_ref().unwrap().value.clone().unwrap();
        let target = HostSshTarget::Draft(h.app.host.draft.node("synthetic-agent").unwrap());
        h.app.host.confirmation = Some(EnrollConfirmation::Ssh {
            local,
            host,
            anchor: h
                .app
                .host
                .readback
                .as_ref()
                .unwrap()
                .anchor
                .clone()
                .unwrap(),
            target,
            name: "synthetic-agent".into(),
            persistent: false,
        });
        h.frame();
        let rect = h.get(Role::Button, "确认接入").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        let rect = h.get(Role::Button, "确认接入").rect();
        assert!(rect.y >= 0.0 && rect.bottom() <= 600.0);
        assert!(h.get(Role::Button, "确认接入").node.is_disabled());
        assert!(h.get(Role::Button, "取消接入").rect().bottom() <= 600.0);
        capture(&h, "host-confirm-ssh-900x600");
        let mut h = Harness::with(Setup::new().size(1200, 780), fixture());
        h.app.host.enroll_open = true;
        h.app.host.mode = EnrollMode::Manual;
        h.app.host.agent_id = "4".repeat(64);
        h.app.host.name_agent = "synthetic-agent".into();
        h.frame();
        assert!(h.get(Role::Button, "生成绑定邀请").node.is_disabled());
        capture(&h, "host-no-ssh-1200x780");
        h.app.host.readback.as_mut().unwrap().verified = false;
        h.frame();
        // With an unverified readback and no pending enrollment, production
        // hides the form and explains how to re-establish Host readiness.
        assert!(h.find(Role::Button, "生成绑定邀请").is_none());
        assert!(h.all(Role::Label).iter().any(|label| label
            .name()
            .is_some_and(|text| text.contains("Host 就绪后，可直接输入 SSH 地址"))));
        h.app.host.enroll_open = false;
        h.frame();
        assert!(h.get(Role::Button, "新增 Agent").node.is_disabled());
    }

    #[test]
    fn settings_shell_contains_real_host_role_navigation_in_compact_viewport() {
        struct Full {
            settings: Settings,
            model: Model,
        }
        impl cpui::App for Full {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.column()
                    .fill()
                    .p(12)
                    .children(|ui| self.settings.render(ui, &mut self.model));
            }
        }
        let Demo { host, model } = fixture();
        let settings = Settings {
            tab: Tab::Host,
            host,
            ..Settings::default()
        };
        let h = Harness::with(Setup::new().size(900, 600), Full { settings, model });
        assert!(h.find(Role::Button, "本机作为 Host").is_some());
        assert!(h.find(Role::Button, "本机加入 Host").is_some());
        capture(&h, "host-settings-navigation-900x600");
        let Demo { host, model } = fixture();
        let settings = Settings {
            tab: Tab::Host,
            host,
            ..Settings::default()
        };
        let theme = crate::host::window_options(true).themes.1;
        let h = Harness::with(
            Setup::new().size(1200, 780).theme(theme),
            Full { settings, model },
        );
        capture(&h, "host-settings-dark-1200x780");
    }

    #[test]
    fn revoked_peer_lifecycle_uses_exact_ssh_readback_and_never_uses_heartbeat_as_startup_evidence()
    {
        let mut demo = fixture();
        let host = demo.host.readback.as_mut().unwrap().value.as_mut().unwrap();
        host.running = false;
        host.devices[0].revoked = true;
        host.devices[0].online = false;
        let key = LifecyclePeer::new(host, &host.devices[0]);
        let mut form = LifecycleForm::new(key.clone(), "synthetic-agent");
        form.selected = "demo-remote".into();
        let target = form.target(&demo.model).unwrap();
        let status = PersistentStatus {
            backend: PersistentBackend::SystemdUser,
            available: true,
            registered: true,
            enabled: true,
            running: true,
            awaiting_login: false,
        };
        form.receipt = Some(LifecycleReceipt {
            peer: key.clone(),
            target: target.clone(),
            status: status.clone(),
            at: Instant::now(),
            stopped: false,
        });
        assert!(form.matching_readback(&target).is_some());
        assert!(key.matches(host, &host.devices[0]));
        form.selected = "demo-missing".into();
        assert!(form
            .matching_readback(&form.target(&demo.model).unwrap())
            .is_none());
        form.selected = "demo-remote".into();
        form.receipt.as_mut().unwrap().at = Instant::now() - FRESH - Duration::from_secs(1);
        assert!(form.matching_readback(&target).is_none());
        form.receipt.as_mut().unwrap().at = Instant::now();
        form.confirming = true;
        assert!(lifecycle_status(&status).contains("已启用 · 运行中"));
        let waiting = PersistentStatus {
            backend: PersistentBackend::WindowsInteractiveTask,
            running: false,
            awaiting_login: true,
            ..status.clone()
        };
        assert!(lifecycle_status(&waiting).contains("等待用户登录"));
        assert!(lifecycle_status(&PersistentStatus {
            available: false,
            ..status
        })
        .contains("无法确认"));
        demo.host.lifecycle = Some(form);
        let mut h = Harness::with(Setup::new().size(900, 600), demo);
        assert!(h.get(Role::Button, "查看/停止自启").node.is_disabled());
        assert!(h.get(Role::Button, "确认停止并禁用").node.is_disabled());
        let rect = h.get(Role::Button, "确认停止并禁用").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        let rect = h.get(Role::Button, "确认停止并禁用").rect();
        assert!(rect.y >= 0.0 && rect.bottom() <= 600.0);
        capture(&h, "host-revoked-stop-confirm-900x600");
    }
}
