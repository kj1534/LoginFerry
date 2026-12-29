//! Local Agent enrollment. LAN discovery is a hint, never an authenticated peer.
use super::{
    host::{endpoint, local_device, now_epoch, valid_id},
    *,
};
use crate::commands::{self, CheckedDevice, LocalAgentReview};
use acct_peer::{
    AgentBinding, DiscoveredHost, HeartbeatReceipt, Invitation, MAX_FRAME, MAX_INVITE_SECONDS,
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

enum Reply {
    Identity(String, Result<Option<AgentBinding>, String>),
    Discovery(Vec<DiscoveredHost>),
    Joined(
        Result<HeartbeatReceipt, String>,
        String,
        String,
        std::net::SocketAddr,
        String,
        Result<Option<AgentBinding>, String>,
    ),
    TerminalOpened,
    Enrollment(Box<LocalAgentReview>),
    Recovered(HeartbeatReceipt, AgentBinding),
    Rotated(acct_peer::PeerIdentityRotationReceipt),
}

#[derive(Default)]
pub(super) struct AgentSettingsView {
    task: Task<Reply>,
    expected: Option<CheckedDevice>,
    identity: Option<(CheckedDevice, String)>,
    binding: Option<(Instant, Option<AgentBinding>)>,
    discovery: Option<(Instant, Vec<DiscoveredHost>)>,
    selected: Option<DiscoveredHost>,
    invite: Option<Invitation>,
    message: Option<&'static str>,
    joined: Option<HeartbeatReceipt>,
    enrollment_review: Option<Box<LocalAgentReview>>,
    recovery_confirm: bool,
    rotation_confirm: bool,
}
const BINDING_FRESH: Duration = Duration::from_secs(30);

fn exact_binding(binding: &AgentBinding, device: &str) -> bool {
    binding.device_id == device
        && valid_id(device)
        && valid_id(&binding.host_id)
        && valid_id(&binding.host_fingerprint)
        && valid_id(&binding.client_fingerprint)
        && endpoint(&binding.endpoint.to_string()) == Some(binding.endpoint)
}

fn reread_binding(local: &CheckedDevice, id: &str) -> Result<Option<AgentBinding>, String> {
    let result = commands::agent_local_binding(local)?;
    if commands::agent_local_identity(local)? != id {
        return Err("本机 Agent 身份在读取绑定期间变化，请重新核对。".into());
    }
    Ok(result)
}

fn parse_invitation(
    raw: &str,
    device: &str,
    selected: Option<&DiscoveredHost>,
    now: u64,
) -> Result<Invitation, &'static str> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        return Err("剪贴板没有完整、符合大小限制的邀请 JSON。");
    }
    let invite: Invitation =
        serde_json::from_str(raw).map_err(|_| "剪贴板内容不是有效的 Host 邀请 JSON。")?;
    if invite.version != 1
        || !valid_id(&invite.host_id)
        || !valid_id(&invite.host_fingerprint)
        || !valid_id(&invite.device_id)
        || invite.device_id != device
        || invite.expires_at <= now
        || invite.expires_at.saturating_sub(now) > MAX_INVITE_SECONDS
        || endpoint(&invite.endpoint.to_string()) != Some(invite.endpoint)
        || invite.endpoint.ip().is_loopback()
    {
        return Err(
            "邀请已过期、不兼容、设备 ID 不符，或不是可达的私网 Host 地址。请核对原设备和完整邀请。",
        );
    }
    if selected.is_some_and(|hint| {
        hint.host_id != invite.host_id
            || hint.endpoint != invite.endpoint
            || hint.protocol_version != invite.version
    }) {
        return Err("邀请与所选发现项的 Host ID 或地址不符。不要连接；请向可信 Host 核对邀请。");
    }
    Ok(invite)
}

fn receipt_matches(receipt: &HeartbeatReceipt, host: &str, device: &str) -> bool {
    receipt.host_id == host
        && receipt.device_id == device
        && valid_id(&receipt.client_fingerprint)
        && receipt.received_at > 0
        && receipt.revision > 0
}

impl AgentSettingsView {
    pub(super) fn leave(&mut self) {
        self.invite = None;
        self.enrollment_review = None;
        self.recovery_confirm = false;
        self.rotation_confirm = false;
        self.selected = None;
        self.discovery = None;
        self.message = None;
        self.binding = None;
    }

    fn fresh_binding(&self) -> Option<&Option<AgentBinding>> {
        self.binding
            .as_ref()
            .filter(|(at, _)| at.elapsed() <= BINDING_FRESH)
            .map(|(_, value)| value)
    }
    fn accept_binding(&mut self, result: Result<Option<AgentBinding>, String>) -> bool {
        self.binding = None;
        match result {
            Ok(value)
                if self
                    .identity
                    .as_ref()
                    .is_some_and(|(_, id)| value.as_ref().is_none_or(|b| exact_binding(b, id))) =>
            {
                if self.joined.as_ref().is_some_and(|r| {
                    value.as_ref().is_none_or(|b| {
                        r.host_id != b.host_id
                            || r.device_id != b.device_id
                            || r.client_fingerprint != b.client_fingerprint
                    })
                }) {
                    self.joined = None;
                }
                self.binding = Some((Instant::now(), value));
                self.message = None;
                true
            }
            Ok(_) => {
                self.identity = None;
                self.invite = None;
                self.joined = None;
                self.message = Some(
                    "本机 Agent 设备身份已变化；请重新初始化或读取原设备 ID 后核对绑定。未启动连接。",
                );
                false
            }
            Err(error) => {
                self.task.set_error(error);
                self.message = Some(
                    "无法核实本机绑定。若首次配对结果不确定，请由管理员核对原 Host 名单和设备状态；不要删除本地状态或盲目重复邀请。",
                );
                false
            }
        }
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
            self.expected = Some(local);
        }
        self.message = None;
    }

    pub(super) fn update(&mut self, model: &mut Model, visible: bool) {
        let current = local_device(model);
        if self
            .identity
            .as_ref()
            .is_some_and(|(local, _)| Some(local) != current.as_ref())
        {
            self.identity = None;
            self.binding = None;
            self.invite = None;
            self.joined = None;
        }
        if self
            .enrollment_review
            .as_ref()
            .is_some_and(|review| Some(&review.local) != current.as_ref())
        {
            self.enrollment_review = None;
            self.recovery_confirm = false;
            self.rotation_confirm = false;
        }
        if self
            .invite
            .as_ref()
            .is_some_and(|i| i.expires_at <= now_epoch())
        {
            self.invite = None;
            self.message = Some("邀请已过期。请向 Host 获取新邀请，不会自动重新配对。");
        }
        let active = self.task.active();
        let reply = self.task.poll(model);
        if active && !self.task.active() {
            let expected = self.expected.take();
            if let (Some(reply), Some(local)) =
                (reply, expected.filter(|e| Some(e) == current.as_ref()))
            {
                match reply {
                    Reply::Enrollment(review) => {
                        self.enrollment_review=Some(review);self.recovery_confirm=false;self.rotation_confirm=false;
                        self.invite=None;
                    }
                    Reply::Rotated(lineage)=>{
                        self.identity=Some((local.clone(),lineage.new_device_id));
                        self.binding=Some((Instant::now(),None));
                        self.invite=None;
                        self.joined=None;
                        self.enrollment_review=None;
                        self.recovery_confirm=false;
                        self.rotation_confirm=false;
                        self.message=Some("已核实原身份轮换。新设备 ID 未绑定；如需配对，请把新 ID 单独交给可信 Host，未自动签发邀请。");
                    }
                    Reply::Recovered(receipt,binding) => {
                        let id=binding.device_id.clone();
                        self.identity=Some((local.clone(),id));
                        self.binding=Some((Instant::now(),Some(binding)));
                        self.joined=Some(receipt);
                        self.enrollment_review=None;self.recovery_confirm=false;self.rotation_confirm=false;
                        self.message=Some("已核对原配对世代并确认一次真实 Host 心跳；未重新签发邀请或设置常驻。");
                    }
                    Reply::Identity(id, binding) if valid_id(&id) => {
                        self.identity = Some((local, id));
                        if self.accept_binding(binding) {
                            self.message = Some(
                                "本机设备 ID 与绑定状态已核对。未绑定时可将公有 ID 交给可信 Host。",
                            );
                        }
                    }
                    Reply::Identity(_, _) => {
                        self.identity = None;
                        self.binding = None;
                        self.message = Some("设备未返回有效 ID，不能继续绑定。");
                    }
                    Reply::Discovery(hints) => {
                        if visible {
                            self.discovery = Some((Instant::now(), hints));
                            self.selected = None;
                            self.message = Some("发现结果仅用于核对地址；尚未验证任何 Host 身份。");
                        }
                    }
                    Reply::Joined(receipt, host, device, address, host_fingerprint, binding) => {
                        // Confirm the actual local persisted enrollment independently from the one-shot heartbeat.
                        let matching =
                            binding
                                .as_ref()
                                .ok()
                                .and_then(Option::as_ref)
                                .is_some_and(|b| {
                                    exact_binding(b, &device)
                                        && b.host_id == host
                                        && b.endpoint == address
                                        && b.host_fingerprint == host_fingerprint
                                });
                        let binding_error =
                            binding.as_ref().err().map(|error| safe_diagnostic(error));
                        let matched = matching && self.accept_binding(binding);
                        if let Some(error) = &binding_error {
                            self.task.set_error(format!("本机绑定回读：{error}"));
                        }
                        if !matched {
                            self.binding = None;
                            self.joined = None;
                            self.message = Some(
                                "本次配对的本地绑定尚未核实，或与选择的 Host 不一致。请由管理员核对原 Host 名单和设备状态；不要删除状态或重复邀请。 ",
                            );
                        }
                        match receipt {
                            Ok(receipt)
                                if matched
                                    && receipt_matches(&receipt, &host, &device)
                                    && self
                                        .fresh_binding()
                                        .and_then(Option::as_ref)
                                        .is_some_and(|b| {
                                            b.client_fingerprint == receipt.client_fingerprint
                                        }) =>
                            {
                                self.joined = Some(receipt);
                                self.message = Some(
                                    "已核实本地绑定并收到 Agent 心跳回执。请在原 Host 刷新名单核对实时连接；未启动常驻。",
                                );
                            }
                            Ok(_) => {
                                self.joined = None;
                                self.binding = None;
                                self.message = Some(
                                    "回执身份与本地实际绑定不一致。本次连接未确认；请核对 Host 名单，不要重复配对。",
                                );
                            }
                            Err(error) => {
                                let error = match binding_error {
                                    Some(binding_error) => format!(
                                        "本机绑定回读：{binding_error}\n配对或心跳：{error}"
                                    ),
                                    None => error,
                                };
                                self.task.set_error(error);
                                if matched {
                                    self.message = Some(
                                        "本机绑定已回读核实，首次心跳仍未确认；可核对下方 Host 身份后运行 Agent 并到 Host 名单检查，不要重新配对。",
                                    );
                                }
                            }
                        }
                    }
                    Reply::TerminalOpened => {
                        self.message = Some(
                            "已请求打开 Agent 终端。实际持续连接请在 Host 设备名单确认；关闭终端将停止同步。",
                        )
                    }
                }
            }
        }
        if visible && self.invite.is_some() {
            model.request_wake_after(Duration::from_secs(1));
        }
        if visible {
            if let Some((at, _)) = &self.binding {
                if at.elapsed() <= BINDING_FRESH {
                    model.request_wake_after(
                        BINDING_FRESH.saturating_sub(at.elapsed()) + Duration::from_millis(10),
                    );
                }
            }
        }
        if let Some((at, _)) = &self.discovery {
            if at.elapsed() > Duration::from_secs(30) {
                self.discovery = None;
                self.selected = None;
            } else if visible {
                model.request_wake_after(
                    Duration::from_secs(30).saturating_sub(at.elapsed())
                        + Duration::from_millis(10),
                );
            }
        }
    }

    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        let local = local_device(model);
        let busy = self.task.active() || blocked(model, None) || local.is_none();
        ui.heading("本机 Agent");
        ui.text("无需 SSH 服务。通过可信 Host 签发的一次性邀请绑定本机，然后在当前用户的终端保持连接。不会同步登录凭据或开放 Web。").muted().w_fill();
        if local.is_none() {
            ui.text("请先在纳管设备中确认唯一启用的本机设备。")
                .muted()
                .w_fill();
        } else if blocked(model, None) && !self.task.active() {
            ui.text(if model.demo {
                "演示模式不执行真实设备操作。"
            } else {
                "本机或其他设备操作正在进行；请等待当前任务完成后重试。"
            })
            .muted()
            .w_fill();
        }
        ui.separator();
        ui.heading("1. 确认本机设备 ID");
        if let Some((_, id)) = &self.identity {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(id).w_fill();
                if button(ui, "复制设备 ID", model.demo) {
                    ui.copy_text(id);
                }
            });
        } else {
            ui.text("首次初始化会在当前用户下生成随机设备 ID 与本机私有密钥；已初始化则读取原 ID，不创建另一个设备。仅需把公有 ID 交给可信 Host。").muted().w_fill();
            if ui
                .button("初始化 / 读取设备 ID")
                .primary()
                .disabled(busy)
                .clicked()
            {
                let local = local.clone().unwrap();
                let checked = local.clone();
                self.start(model, local, "确认本机 Agent ID", move || {
                    let id = commands::agent_local_init(&checked)?;
                    let binding = reread_binding(&checked, &id);
                    Ok(Reply::Identity(id, binding))
                });
            }
        }
        if self.identity.is_some() && button(ui, "刷新本机绑定", busy || self.invite.is_some())
        {
            let local = local.clone().unwrap();
            let checked = local.clone();
            self.binding = None;
            self.identity = None;
            self.joined = None;
            self.start(model, local, "回读本机 Agent 绑定", move || {
                let id = commands::agent_local_identity(&checked)?;
                let binding = reread_binding(&checked, &id);
                Ok(Reply::Identity(id, binding))
            });
        }
        if button(
            ui,
            "只读核对 / 恢复原 Agent 绑定",
            busy || self.invite.is_some(),
        ) {
            if let Some(local) = local.clone() {
                let checked = local.clone();
                self.enrollment_review = None;
                self.recovery_confirm = false;
                self.rotation_confirm = false;
                self.start(model, local, "只读核对本机 Agent", move || {
                    commands::agent_local_inspection(&checked)
                        .map(|r| Reply::Enrollment(Box::new(r)))
                });
            }
        }
        let mut resume = false;
        let mut rotate = false;
        let mut dismiss = false;
        if let Some(review) = self.enrollment_review.as_ref() {
            use acct_peer::AgentEnrollmentInspection as State;
            ui.text("本机 Agent 原状态（不代表在线）").font_semibold();
            match &review.agent.inspection {
                State::Uninitialized => {
                    ui.text("尚未初始化；未创建身份。").w_fill();
                }
                State::Ready {
                    device_id,
                    rotation,
                } => {
                    ui.text(format!("尚未绑定 · {device_id}"))
                        .selectable()
                        .w_fill();
                    if rotation.is_some() {
                        ui.text("已记录原身份轮换；当前新设备 ID 未绑定。")
                            .muted()
                            .w_fill();
                    }
                }
                State::Joining { pending } => {
                    ui.text(format!(
                        "待恢复 · 原 Host {} · {} · 世代 {}",
                        pending.host.host_id, pending.host.endpoint, pending.generation
                    ))
                    .selectable()
                    .w_fill();
                    ui.text(format!("原 CA 指纹 {}", pending.host.host_fingerprint))
                        .text_sm()
                        .selectable()
                        .w_fill();
                    if !review.can_resume() && !review.can_rotate() {
                        ui.alert("本机没有可验证的原 Host 公开回执。请在原 Host 通过已有可信 SSH 核对/恢复，或由原设备管理员核验。不会用新邀请或剪贴板证书替换。").warning();
                    }
                }
                State::LegacyJoining { device_id, host_id } => {
                    ui.alert("旧待绑定记录缺少原 CA 与世代；请原 Host 管理员核对，禁止自动恢复。")
                        .warning();
                    ui.text(format!("{device_id} · {host_id}"))
                        .selectable()
                        .w_fill();
                }
                State::Joined {
                    binding,
                    generation,
                    host_verification_pending,
                } => {
                    ui.text(format!(
                        "已有配对 · Host {} · {} · 世代 {}",
                        binding.host_id,
                        binding.endpoint,
                        generation.as_deref().unwrap_or("旧版未记录")
                    ))
                    .w_fill();
                    if *host_verification_pending {
                        ui.text("本机已恢复原证书，但 Host 当前有效心跳仍待核验。")
                            .muted()
                            .w_fill();
                    }
                }
            }
            if review.can_rotate() {
                if let Some(host) = review.rotation_host() {
                    ui.text(format!(
                        "可信本机原 Host：{} · {} · CA {}",
                        host.host_id, host.endpoint, host.host_fingerprint
                    ))
                    .text_sm()
                    .selectable()
                    .w_fill();
                }
                if self.rotation_confirm {
                    ui.text("确认使用原 Host 签名的确切取消/撤销证明，仅轮换本机 Agent 身份与私有密钥。新 ID 未配对；不会改账号凭据、启动常驻或签新邀请。").w_fill();
                    if ui
                        .button("确认轮换本机 Agent 身份")
                        .primary()
                        .disabled(busy)
                        .clicked()
                    {
                        rotate = true;
                    }
                    if button(ui, "取消轮换确认", busy) {
                        self.rotation_confirm = false;
                    }
                } else if ui
                    .button("轮换已取消/撤销的旧身份")
                    .outline()
                    .disabled(busy)
                    .clicked()
                {
                    self.rotation_confirm = true;
                    self.recovery_confirm = false;
                }
            }
            if review.can_resume() {
                if self.recovery_confirm {
                    ui.text("确认仅从本机已核实原 Host 注册表恢复此世代原证书，并验证一次心跳。不会重新签发邀请。").w_fill();
                    if ui
                        .button("确认恢复原绑定")
                        .primary()
                        .disabled(busy)
                        .clicked()
                    {
                        resume = true;
                    }
                    if button(ui, "取消确认", busy) {
                        self.recovery_confirm = false;
                        self.rotation_confirm = false;
                    }
                } else if ui.button("恢复原绑定").primary().disabled(busy).clicked() {
                    self.recovery_confirm = true;
                }
            }
            if button(ui, "关闭原绑定核对", busy) {
                dismiss = true;
            }
        }
        if dismiss {
            self.enrollment_review = None;
            self.recovery_confirm = false;
            self.rotation_confirm = false;
        }
        if rotate {
            if let Some(review) = self.enrollment_review.take() {
                self.recovery_confirm = false;
                self.rotation_confirm = false;
                let local = review.local.clone();
                self.start(model, local, "轮换原本机 Agent 身份", move || {
                    commands::agent_local_rotate(&review).map(Reply::Rotated)
                });
            }
        }
        if resume {
            if let Some(review) = self.enrollment_review.take() {
                self.recovery_confirm = false;
                self.rotation_confirm = false;
                let local = review.local.clone();
                self.start(
                    model,
                    local,
                    "恢复原 Agent 绑定并核验心跳",
                    move || {
                        commands::agent_local_resume(&review).map(|(r, b)| Reply::Recovered(r, b))
                    },
                );
            }
        }
        let unbound = matches!(self.fresh_binding(), Some(None))
            && self.enrollment_review.as_ref().is_none_or(|r| {
                matches!(
                    r.agent.inspection,
                    acct_peer::AgentEnrollmentInspection::Ready { .. }
                )
            });
        let shown_binding = self.binding.as_ref().and_then(|(_, b)| b.clone());
        let bound = self.fresh_binding().and_then(Option::as_ref).cloned();
        if self.identity.is_some() && self.fresh_binding().is_none() {
            ui.text(
                "本机绑定未核实或已过期，请刷新；未确认未绑定之前不会接收新邀请，也不会启动连接。",
            )
            .muted()
            .w_fill();
        }
        ui.separator();
        if shown_binding.is_none() {
            ui.heading("2. 寻找 Host（可选）");
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("仅查找启用了局域网发现的 Host。不验证身份，不会自动连接。 ")
                    .muted()
                    .w_fill();
                if button(ui, "查找局域网 Host", busy || self.invite.is_some()) {
                    let local = local.clone().unwrap();
                    let checked = local.clone();
                    self.start(
                        model,
                        local,
                        "查找未验证的局域网 Host",
                        move || commands::agent_local_discover(&checked).map(Reply::Discovery),
                    );
                }
            });
            if let Some((_, hints)) = &self.discovery {
                if hints.is_empty() {
                    ui.text("未发现可用提示。仍可从可信 Host 获取邀请，不会尝试连接其他设备。")
                        .muted()
                        .w_fill();
                }
                for hint in hints {
                    ui.key((&hint.host_id, hint.endpoint), |ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.column().w_fill().gap(2).children(|ui| {
                                ui.text(format!("{} · 未验证", hint.endpoint)).w_fill();
                                ui.text(format!("Host ID：{}", hint.host_id))
                                    .muted()
                                    .w_fill();
                            });
                            if button(
                                ui,
                                if self.selected.as_ref() == Some(hint) {
                                    "已选核对项"
                                } else {
                                    "用于核对邀请"
                                },
                                busy || self.invite.is_some(),
                            ) {
                                self.selected = Some(hint.clone());
                            }
                        });
                    });
                }
                if self.selected.is_some()
                    && button(ui, "取消发现项筛选", busy || self.invite.is_some())
                {
                    self.selected = None;
                }
            }
            ui.separator();
            ui.heading("3. 粘贴并核对邀请");
            ui.text("可信 Host 在‘无 SSH · 手动绑定’中输入本机设备 ID，签发一次性邀请。将完整 JSON 通过安全方式带到本机，再手动粘贴。邀请不会显示明文或存入日志。").muted().w_fill();
            if ui
                .button("从剪贴板读取邀请")
                .primary()
                .disabled(busy || !unbound || self.invite.is_some())
                .clicked()
            {
                if let Some(raw) = ui.clipboard_text() {
                    let raw = Zeroizing::new(raw);
                    let device = &self.identity.as_ref().unwrap().1;
                    match parse_invitation(&raw, device, self.selected.as_ref(), now_epoch()) {
                        Ok(invite) => {
                            self.invite = Some(invite);
                            self.message = None;
                        }
                        Err(e) => self.message = Some(e),
                    }
                } else {
                    self.message = Some("剪贴板中没有可读取的邀请文本。");
                }
            }
            if let Some(invite) = self.invite.as_ref() {
                ui.column().w_fill().gap(5).p(10).bg_surface().children(|ui| {
                ui.text(format!("目标 Host：{}",invite.endpoint)).w_fill();
                ui.text(format!("Host ID：{}",invite.host_id)).w_fill();
                ui.text(format!("证书指纹：{}",invite.host_fingerprint)).muted().w_fill();
                ui.text(format!("剩余约 {} 秒 · 本机设备 ID 已匹配",invite.expires_at.saturating_sub(now_epoch()))).muted();
                ui.text("请通过可信渠道核对 Host 地址、ID 与证书指纹后再确认；发现结果不能替代安全核对。完成后清空剪贴板。").muted().w_fill();
            });
                let valid = invite.expires_at > now_epoch();
                ui.row().gap(8).children(|ui| {
                    if ui
                        .button("确认绑定本机 Agent")
                        .primary()
                        .disabled(busy || !valid || !unbound)
                        .clicked()
                    {
                        let Some(invite) = self.invite.take() else {
                            return;
                        };
                        let host = invite.host_id.clone();
                        let device = invite.device_id.clone();
                        let address = invite.endpoint;
                        let host_fingerprint = invite.host_fingerprint.clone();
                        let local = local.clone().unwrap();
                        let checked = local.clone();
                        self.binding = None;
                        self.start(
                            model,
                            local,
                            "建立绑定并读取首次心跳回执",
                            move || {
                                let receipt = commands::agent_local_join(&checked, invite);
                                let binding = reread_binding(&checked, &device);
                                Ok(Reply::Joined(
                                    receipt,
                                    host,
                                    device,
                                    address,
                                    host_fingerprint,
                                    binding,
                                ))
                            },
                        );
                    }
                    if button(ui, "丢弃邀请", busy) {
                        self.invite = None;
                    }
                });
            }
            ui.separator();
        }
        ui.heading(if shown_binding.is_some() {
            "2. 已绑定 Host 与连接"
        } else {
            "4. 保持连接"
        });
        if let Some(binding) = &shown_binding {
            ui.text(format!(
                "{}：{}",
                if bound.is_some() {
                    "已绑定 Host"
                } else {
                    "上次读取的 Host（已过期）"
                },
                binding.endpoint
            ))
            .w_fill();
            ui.text(format!("Host ID：{}", binding.host_id)).w_fill();
            ui.text(format!("Host 证书指纹：{}", binding.host_fingerprint))
                .muted()
                .w_fill();
            ui.text(format!(
                "本机 Agent 证书指纹：{}",
                binding.client_fingerprint
            ))
            .muted()
            .w_fill();
        } else if unbound {
            ui.text("本机尚未绑定 Host；请先完成邀请绑定。")
                .muted()
                .w_fill();
        } else {
            ui.text("本机绑定未核实，请刷新本机绑定。若授权不确定，请管理员核对 Host 名单，不要删除状态或重复邀请。").muted().w_fill();
        }
        if let Some(receipt) = self.joined.as_ref().filter(|r| {
            bound.as_ref().is_some_and(|b| {
                r.host_id == b.host_id
                    && r.device_id == b.device_id
                    && r.client_fingerprint == b.client_fingerprint
            })
        }) {
            ui.text(format!("Agent 心跳回执 · Host ID：{}", receipt.host_id))
                .muted()
                .w_fill();
        } else {
            ui.text("当前未核实本次连接心跳；绑定信息不等于持续在线。 ")
                .muted()
                .w_fill();
        }
        if ui
            .button("在终端运行已绑定 Agent")
            .primary()
            .disabled(busy || bound.is_none() || self.invite.is_some())
            .clicked()
        {
            let local = local.clone().unwrap();
            let checked = local.clone();
            let binding = bound.unwrap();
            self.start(model, local, "打开 Agent 终端", move || {
                commands::agent_local_open_terminal(&checked, &binding)
                    .map(|_| Reply::TerminalOpened)
            });
        }
        ui.text(
            "不设置系统服务或开机启动；关闭此终端后不再同步，实际连接状态以 Host 收到的心跳为准。",
        )
        .muted()
        .w_fill();
        if let Some(message) = self.message {
            ui.text(message).w_fill();
        }
        self.task.status(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui_test::{Harness, Role, Setup};
    fn invitation(now: u64) -> Invitation {
        Invitation {
            version: 1,
            host_id: "1".repeat(64),
            endpoint: "192.168.50.2:34177".parse().unwrap(),
            host_ca_der: "synthetic-cert".into(),
            host_fingerprint: "2".repeat(64),
            device_id: "3".repeat(64),
            expires_at: now + 300,
            secret: "synthetic-not-a-real-secret".into(),
        }
    }
    #[test]
    fn invite_parsing_rejects_wrong_identity_untrusted_hint_expiry_and_public_route() {
        let now = 1000;
        let mut invite = invitation(now);
        let raw = Zeroizing::new(serde_json::to_string(&invite).unwrap());
        assert!(parse_invitation(&raw, &invite.device_id, None, now).is_ok());
        assert!(parse_invitation(&raw, &"4".repeat(64), None, now).is_err());
        assert!(parse_invitation(&raw, &invite.device_id, None, invite.expires_at).is_err());
        let hint = DiscoveredHost {
            host_id: "4".repeat(64),
            endpoint: invite.endpoint,
            protocol_version: 1,
        };
        assert!(parse_invitation(&raw, &invite.device_id, Some(&hint), now).is_err());
        invite.endpoint = "8.8.8.8:34177".parse().unwrap();
        let raw = Zeroizing::new(serde_json::to_string(&invite).unwrap());
        assert!(parse_invitation(&raw, &invite.device_id, None, now).is_err());
        let receipt = HeartbeatReceipt {
            host_id: "1".repeat(64),
            device_id: invite.device_id.clone(),
            client_fingerprint: "5".repeat(64),
            received_at: now,
            revision: 1,
        };
        assert!(receipt_matches(
            &receipt,
            &invite.host_id,
            &invite.device_id
        ));
        assert!(!receipt_matches(
            &receipt,
            &"6".repeat(64),
            &invite.device_id
        ));
    }
    struct Demo {
        agent: AgentSettingsView,
        model: Model,
    }
    impl cpui::App for Demo {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            ui.scroll()
                .fill()
                .gap(12)
                .children(|ui| self.agent.render(ui, &mut self.model));
        }
    }
    #[test]
    fn agent_invite_is_memory_only_never_rendered_and_demo_blocks_clipboard_and_commands() {
        let model = Model::new(true);
        let mut agent = AgentSettingsView::default();
        let invite = invitation(now_epoch());
        agent.identity = Some((local_device(&model).unwrap(), invite.device_id.clone()));
        agent.binding = Some((Instant::now(), None));
        agent.invite = Some(invite);
        let mut h = Harness::with(Setup::new().size(900, 600), Demo { agent, model });
        assert!(h.get(Role::Button, "从剪贴板读取邀请").node.is_disabled());
        assert!(h.get(Role::Button, "确认绑定本机 Agent").node.is_disabled());
        let rect = h.get(Role::Button, "确认绑定本机 Agent").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        let rect = h.get(Role::Button, "确认绑定本机 Agent").rect();
        assert!(rect.y >= 0.0 && rect.bottom() <= 600.0);
        assert!(h.find(Role::Label, "synthetic-not-a-real-secret").is_none());
        if let Some(dir) = std::env::var_os("LOGIN_FERRY_HOST_CAPTURE_DIR") {
            let snap = h.snapshot();
            let rgba = snap
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                .collect::<Vec<_>>();
            std::fs::write(
                std::path::PathBuf::from(dir).join("agent-confirm-900x600.png"),
                cpui_render::png::encode(snap.width, snap.height, &rgba),
            )
            .unwrap();
        }
        h.app.agent.leave();
        h.frame();
        assert!(h.app.agent.invite.is_none());
        assert!(h.find(Role::Button, "确认绑定本机 Agent").is_none());
        let rect = h.get(Role::Button, "在终端运行已绑定 Agent").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        let rect = h.get(Role::Button, "在终端运行已绑定 Agent").rect();
        assert!(rect.y >= 0.0 && rect.bottom() <= 600.0);
    }

    #[test]
    fn agent_launch_only_uses_fresh_full_persisted_binding_and_uncertain_blocks_remint() {
        let model = Model::new(true);
        let local = local_device(&model).unwrap();
        let id = "3".repeat(64);
        let mut agent = AgentSettingsView {
            identity: Some((local.clone(), id.clone())),
            ..AgentSettingsView::default()
        };
        let binding = AgentBinding {
            device_id: id.clone(),
            host_id: "1".repeat(64),
            endpoint: "192.168.50.2:34177".parse().unwrap(),
            host_fingerprint: "2".repeat(64),
            client_fingerprint: "4".repeat(64),
        };
        assert!(agent.fresh_binding().is_none());
        assert!(agent.accept_binding(Ok(None)));
        assert!(matches!(agent.fresh_binding(), Some(None)));
        assert!(agent.accept_binding(Ok(Some(binding.clone()))));
        assert_eq!(
            agent.fresh_binding().and_then(Option::as_ref),
            Some(&binding)
        );
        agent.binding.as_mut().unwrap().0 = Instant::now() - BINDING_FRESH - Duration::from_secs(1);
        assert!(agent.fresh_binding().is_none());
        assert!(!agent.accept_binding(Err("fixture uncertain".into())));
        assert!(agent.fresh_binding().is_none());
        assert!(agent.message.unwrap().contains("不要删除本地状态"));
        assert_eq!(agent.task.diagnostic.as_deref(), Some("fixture uncertain"));
        let mut other = binding.clone();
        other.device_id = "5".repeat(64);
        assert!(!agent.accept_binding(Ok(Some(other))));
        assert!(agent.identity.is_none());
        agent.identity = Some((local, id));
        assert!(agent.accept_binding(Ok(Some(binding))));
        let mut h = Harness::with(Setup::new().size(900, 600), Demo { agent, model });
        assert!(h.find(Role::Button, "从剪贴板读取邀请").is_none());
        let rect = h.get(Role::Button, "在终端运行已绑定 Agent").rect();
        h.scroll_at((450.0, 520.0), 0.0, (rect.bottom() - 520.0).max(0.0));
        assert!(h
            .get(Role::Button, "在终端运行已绑定 Agent")
            .node
            .is_disabled());
        assert!(h
            .find(Role::Label, "已绑定 Host：192.168.50.2:34177")
            .is_some());
        if let Some(dir) = std::env::var_os("LOGIN_FERRY_HOST_CAPTURE_DIR") {
            let snap = h.snapshot();
            let rgba = snap
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                .collect::<Vec<_>>();
            std::fs::write(
                std::path::PathBuf::from(dir).join("agent-exact-binding-900x600.png"),
                cpui_render::png::encode(snap.width, snap.height, &rgba),
            )
            .unwrap();
        }
    }
}
