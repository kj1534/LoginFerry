//! User-facing maintenance with explicit inspect/confirm/update stages.
use super::*;
use crate::commands::{self, CheckedDevice, ToolInspection};
use acct_protocol::{
    maintenance_cli::*, AgyConflictReason, AgyCredentialConflict, AgyCredentialLayoutData,
    AgyCredentialSource, AgyLayoutAction, AgyLayoutMode, AgyLayoutRouteState, AgyLayoutSourceState,
    AgyLayoutState, AgyUnixCredentialLayout,
};
use std::time::{Duration, Instant};

pub(crate) fn tool_name(tool: CliTool) -> &'static str {
    match tool {
        CliTool::Codex => "Codex",
        CliTool::Agy => "AGY",
        CliTool::Pi => "Pi",
    }
}
pub(crate) fn activity_name(state: CliActivityState) -> &'static str {
    match state {
        CliActivityState::ManagedBusy => "受管任务正在运行",
        CliActivityState::ProcessPresent => "观察到进程（未确认活动轮次）",
        CliActivityState::IdleObserved => "本次未观察到活动",
        CliActivityState::Unknown => "运行状态未核实",
        CliActivityState::NotInstalled => "未检测到安装",
    }
}
fn install_name(state: CliInstallSource) -> &'static str {
    match state {
        CliInstallSource::OfficialNpm => "匹配原厂 npm 包来源记录（非签名验真）",
        CliInstallSource::OfficialAgy => "识别原厂 AGY 安装位置（非签名验真）",
        CliInstallSource::Manual => "需使用原安装方式",
        CliInstallSource::Unknown => "安装来源未核实",
        CliInstallSource::NotInstalled => "未安装",
    }
}
fn method_name(method: CliUpdateMethod) -> &'static str {
    match method {
        CliUpdateMethod::Npm => "同一 npm 包更新",
        CliUpdateMethod::NativeAgy => "原厂 AGY 更新器",
        CliUpdateMethod::Manual => "人工更新（不更换包或安装方式）",
        CliUpdateMethod::Unsupported => "当前更新方式不支持",
    }
}
fn update_ready(data: &CliMaintenanceInspection) -> bool {
    commands::cli_review_ready(data)
}
fn old_maintenance_cli(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    [
        "unrecognized subcommand 'maintenance'",
        "unknown subcommand 'maintenance'",
        "unrecognized subcommand 'inspect'",
    ]
    .iter()
    .any(|needle| error.contains(needle))
}
fn failed_inspection_next(error: &str) -> &'static str {
    if old_maintenance_cli(error) {
        "目标 acct 不识别维护命令。请在该设备确认 acct --version，先更新 LoginFerry 的 acct，再重新检查工具；这不是 Codex、AGY 或 Pi 自身的更新错误。"
    } else {
        "尚未取得有效检查结果。先刷新目标设备状态；若仍失败，在目标设备核对 acct --version 和 acct maintenance inspect --help，确定连接、安装及命令支持情况后重新检查。"
    }
}
fn inspection_next(data: &CliMaintenanceInspection) -> Option<&'static str> {
    if update_ready(data) {
        return None;
    }
    if data.installed == Some(false) || data.activity.state == CliActivityState::NotInstalled {
        return Some("当前用户的搜索路径未找到工具。请在目标设备核对安装和 PATH；若未安装，请使用该工具自己的安装方式。LoginFerry 不会在此自动安装。");
    }
    if data.reason.as_deref()
        == Some("CLI update requires the OS user's default profile and data directory")
    {
        return Some("当前维护路径不是此操作允许的系统用户默认配置与数据目录。请切回该用户默认 LoginFerry 路径再检查，不要用其它数据目录绕过门禁。");
    }
    match data.activity.state {
        CliActivityState::ManagedBusy=>Some("先等待受管任务或账号操作结束，再重新检查；不会自动中断任务。"),
        CliActivityState::ProcessPresent if data.tool==CliTool::Agy=>Some("检测到 AGY 应用、CLI 或服务进程，但不能据此确定是否有活动请求。请先确认会话已结束，必要时自行安全退出，再重新检查；不会自动停止或重启服务。"),
        CliActivityState::ProcessPresent=>Some("检测到匹配进程，不代表一定正在执行请求。请确认自己的会话已结束并安全退出，再重新检查；不会强制停止进程。"),
        CliActivityState::Unknown=>Some("未能确认空闲。请先核对自身任务、旧版切号器或外部启动器等可能占用；不要随意停止不相关进程。确认安全后重新检查。"),
        CliActivityState::IdleObserved=>{
            if data.install_source==CliInstallSource::Manual||data.update_method==CliUpdateMethod::Manual {
                Some("未满足自动更新的来源核验要求。请保留当前原厂、定制版或 fork 的实际安装方式，使用已知的原安装器手动更新；不会自动改用 npm 或替换为其他发行版。")
            } else if data.install_source==CliInstallSource::Unknown||data.update_method==CliUpdateMethod::Unsupported {
                Some("来源或更新方式未核实。请先确认实际安装器及当前用户配置，必要时用原安装器手动更新；不会猜测命令或回退到其他安装方式。")
            } else {
                Some("尚未取得完整有效的更新预检（版本、安装位置、运行状态或一次性确认）。请重新检查；若目标不支持维护命令，先更新该设备的 acct。")
            }
        }
        CliActivityState::NotInstalled=>None,
    }
}
fn inspection_value(data: &CliMaintenanceInspection, value: &str) -> String {
    let secrets = data
        .reviewed_binding
        .as_deref()
        .into_iter()
        .collect::<Vec<_>>();
    safe_diagnostic(&acct_transport::redact::redact_text(value, &secrets))
}
fn inspection_diagnostic(data: &CliMaintenanceInspection) -> String {
    format!("{}\n版本：{}\n安装来源：{}\n安装位置：{}\n活动：{}，匹配进程：{}，受管占用：{}\n更新方式：{}\n原因：{}\n下一步：{}",
        tool_name(data.tool), inspection_value(data,data.version.as_deref().unwrap_or("未核实")),
        install_name(data.install_source), inspection_value(data,data.executable.as_deref().unwrap_or("未核实")),
        activity_name(data.activity.state),data.activity.process_count.map_or_else(||"未核实".into(),|n|n.to_string()),
        match data.activity.managed_busy {Some(true)=>"有",Some(false)=>"未观察到",None=>"未核实"},
        method_name(data.update_method),inspection_value(data,data.reason.as_deref().unwrap_or("无额外说明")),
        inspection_next(data).unwrap_or("预检已取得，确认后仍会重新核对。"))
}
pub(crate) fn agy_conflict_text(c: &AgyCredentialConflict) -> String {
    let source = |source| match source {
        AgyCredentialSource::CredentialManager => "Windows 凭据管理器",
        AgyCredentialSource::UnifiedCli => "统一 CLI 文件",
        AgyCredentialSource::UnifiedDesktop => "统一桌面文件",
        AgyCredentialSource::LegacyCli => "旧版 CLI 文件",
        AgyCredentialSource::LegacyDesktop => "旧版桌面文件",
        AgyCredentialSource::NativeSource => "原生凭据来源",
    };
    let reasons = c
        .reasons
        .iter()
        .map(|r| match r {
            AgyConflictReason::InternalRegionConflict => "单份凭据的地区字段互相矛盾",
            AgyConflictReason::RefreshGrantMismatch => "刷新授权不同",
            AgyConflictReason::SubjectMismatch => "Google 账号主体不一致",
            AgyConflictReason::EmailMismatch => "账号邮箱字段不一致",
            AgyConflictReason::BillingRouteMismatch => "订阅/Google Cloud 计费方式不一致",
            AgyConflictReason::ProjectMismatch => "Google Cloud 项目不同",
            AgyConflictReason::RegionMismatch => "项目地区不同",
            AgyConflictReason::LicenseTypeMismatch => "许可/计费子型不同",
        })
        .collect::<Vec<_>>()
        .join("、");
    match c.right {
        Some(right) => format!("{} 与 {}：{}", source(c.left), source(right), reasons),
        None => format!("{}：{}", source(c.left), reasons),
    }
}
pub(crate) fn agy_conflict_details(error: &acct_protocol::ErrorInfo) -> Vec<String> {
    acct_protocol::agy_status_error_with_details(&error.code, error.details.as_ref())
        .and_then(|safe| safe.details)
        .and_then(|details| {
            serde_json::from_value::<Vec<AgyCredentialConflict>>(details["agy_conflicts"].clone())
                .ok()
        })
        .unwrap_or_default()
        .iter()
        .map(agy_conflict_text)
        .collect()
}
fn layout_state(state: AgyLayoutState) -> &'static str {
    match state {
        AgyLayoutState::Current => "当前支持的布局",
        AgyLayoutState::Partial => "部分来源缺失",
        AgyLayoutState::Missing => "未发现选定凭据",
        AgyLayoutState::LegacyOnly => "发现旧路径，未确认新版授权",
        AgyLayoutState::Conflicting => "选定来源冲突",
        AgyLayoutState::Unknown => "状态未核实",
    }
}
fn source_state(s: Option<AgyLayoutSourceState>) -> &'static str {
    match s {
        None => "不适用",
        Some(AgyLayoutSourceState::Missing) => "未发现",
        Some(AgyLayoutSourceState::Present) => "存在",
        Some(AgyLayoutSourceState::Invalid) => "结构无效",
        Some(AgyLayoutSourceState::UnsafeOrUnavailable) => "不安全/不可访问",
        Some(AgyLayoutSourceState::SessionUnavailable) => "当前登录会话不可访问",
        Some(AgyLayoutSourceState::Unknown) => "未核实",
    }
}
fn action_name(action: AgyLayoutAction) -> &'static str {
    match action {
        AgyLayoutAction::None => "无需因检测到的布局而迁移（未验证服务端授权活性）。",
        AgyLayoutAction::NativeReauth => {
            "请从账号列表添加/重新授权，打开原厂 AGY 授权终端；不复制旧原厂凭据。"
        }
        AgyLayoutAction::ResolveConflict => "先核对凭据来源冲突。未覆盖或删除任何来源。",
        AgyLayoutAction::OpenInteractiveUserSession => {
            "请在目标 Windows 当前用户的交互式登录会话核对，SSH 会话可能无凭据管理器访问权。"
        }
        AgyLayoutAction::InspectUnsupportedVersion => {
            "先核对当前 AGY CLI 版本和安装来源；没有自动覆盖旧数据。"
        }
        AgyLayoutAction::Unknown => "无法确定下一步；先核对设备、版本和存储模式。",
    }
}
fn route_name(state: AgyLayoutRouteState) -> &'static str {
    match state {
        AgyLayoutRouteState::Exact => "授权路由元数据完整（非授权有效证明）",
        AgyLayoutRouteState::Incomplete => "元数据缺失，需要核对",
        AgyLayoutRouteState::Conflicting => "元数据冲突",
        AgyLayoutRouteState::Unverified => "身份或路由未核实",
        AgyLayoutRouteState::PendingRotation => "有待处理的凭据写回",
        AgyLayoutRouteState::Unusable => "当前记录不可用于精确授权",
    }
}

enum Reply {
    Inspection(CheckedDevice, Vec<ToolInspection>),
    Layout(CheckedDevice, AgyCredentialLayoutData),
    Update(CheckedDevice, CliUpgradeResult),
}
struct Readback {
    device: CheckedDevice,
    tools: Vec<ToolInspection>,
    at: Instant,
}

#[derive(Default)]
pub(super) struct ToolsView {
    selected: String,
    section: usize,
    task: Task<Reply>,
    inspected: Option<Readback>,
    layout: Option<(CheckedDevice, AgyCredentialLayoutData)>,
    confirming: Option<(CheckedDevice, CliMaintenanceInspection)>,
    completed: Option<(CheckedDevice, String)>,
}
impl ToolsView {
    pub(super) fn update(&mut self, model: &mut Model, visible: bool) {
        if !visible {
            self.confirming = None;
        }
        let was_active = self.task.active();
        match self.task.poll(model) {
            Some(Reply::Inspection(device, tools)) => {
                self.inspected = Some(Readback {
                    device,
                    tools,
                    at: Instant::now(),
                })
            }
            Some(Reply::Layout(device, layout)) => self.layout = Some((device, layout)),
            Some(Reply::Update(device, result)) => {
                let text = if result.changed {
                    format!(
                        "已回读核实 {}：{} → {}。",
                        tool_name(result.tool),
                        result.previous_version,
                        result.version
                    )
                } else {
                    format!(
                        "{} 更新器已返回，回读版本仍为 {}；未确认版本变化。",
                        tool_name(result.tool),
                        result.version
                    )
                };
                self.completed = Some((device, text));
                self.inspected = None;
                self.layout = None;
            }
            None if was_active && !self.task.active() => {
                // Any uncertain result invalidates the prior update confirmation.
                self.inspected = None;
                self.confirming = None;
                if self.task.description == "执行并核对 CLI 更新" {
                    let reason = self
                        .task
                        .message
                        .take()
                        .unwrap_or_else(|| "没有收到完整更新回执。".into());
                    let message=format!("更新结果尚未确认。请重新检查实际安装来源和版本；若更新器仍在运行，先等待结束。不要复用旧确认，不会自动重试。\n{reason}");
                    self.task.set_error(message);
                }
            }
            _ => {}
        }
    }
    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.column()
            .w_fill()
            .gap(6)
            .children(|ui| self.render_content(ui, model));
    }

    fn render_content(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.heading("CLI 与凭据维护");
        let Some(node) = select_node(ui, model, &mut self.selected) else {
            return;
        };
        let expected = CheckedDevice::new(&node, &model.preferences);
        let busy = blocked(model, Some(&node.id)) || self.task.active() || !node.enabled;
        let same = |d: &CheckedDevice| d.matches_current(&node, &model.preferences);
        if self.inspected.as_ref().is_some_and(|r| !same(&r.device)) {
            self.inspected = None;
        }
        if self.layout.as_ref().is_some_and(|(d, _)| !same(d)) {
            self.layout = None;
        }
        if self.completed.as_ref().is_some_and(|(d, _)| !same(d)) {
            self.completed = None;
        }
        if self.confirming.as_ref().is_some_and(|(d, _)| !same(d)) {
            self.confirming = None;
        }
        self.task.status(ui);
        ui.tabs(&mut self.section, &[(0, "CLI 更新"), (1, "AGY 凭据检测")])
            .line()
            .disabled(self.confirming.is_some());
        if self.section == 0 {
            ui.text(
                "管理所选设备的 Codex、AGY、Pi CLI；不会更新桌面客户端或扩展，也不会强制停止进程。",
            )
            .muted()
            .w_fill();
            if button(ui, "检查版本、安装来源及运行状态", busy) {
                self.confirming = None;
                self.inspected = None;
                let target = expected.clone();
                self.task
                    .start(model, Some(&node.id), "检查三种 CLI", move || {
                        commands::inspect_cli_tools(&target).map(|v| Reply::Inspection(target, v))
                    });
            }
            if let Some((_, message)) = &self.completed {
                ui.text(message).w_fill();
            }
            if let Some(readback) = &self.inspected {
                let fresh = readback.at.elapsed() < Duration::from_secs(60);
                if !fresh {
                    ui.text("检查已超过 60 秒，请重新检查后再更新。")
                        .muted()
                        .w_fill();
                }
                for row in &readback.tools {
                    ui.separator();
                    if !row.result.ok {
                        ui.text(tool_name(row.tool)).font_semibold();
                        let error = row
                            .result
                            .error
                            .as_deref()
                            .unwrap_or("检查失败，未取得有效设备回执。");
                        let next = failed_inspection_next(error);
                        ui.text(safe_diagnostic(error)).w_fill();
                        ui.text(next).muted().w_fill();
                        if button(ui, &format!("复制 {} 检查诊断", tool_name(row.tool)), false)
                        {
                            ui.copy_text(format!(
                                "{} 检查失败（退出码：{}）\n{}\n{}",
                                tool_name(row.tool),
                                row.result
                                    .exit_code
                                    .map_or_else(|| "未核实".into(), |n| n.to_string()),
                                safe_diagnostic(error),
                                next
                            ));
                        }
                        continue;
                    }
                    let Some(data) = row.result.data.as_ref() else {
                        ui.text(tool_name(row.tool)).font_semibold();
                        ui.text("设备回执缺失，无法判断。").w_fill();
                        ui.text(failed_inspection_next("")).muted().w_fill();
                        continue;
                    };
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.column().w_fill().gap(3).children(|ui| {
                            ui.text(tool_name(row.tool)).font_semibold();
                            ui.text(format!(
                                "{} · {}",
                                inspection_value(
                                    data,
                                    data.version.as_deref().unwrap_or("版本未核实")
                                ),
                                install_name(data.install_source)
                            ))
                            .muted()
                            .w_fill();
                        });
                        if button(
                            ui,
                            &format!("更新 {}", tool_name(row.tool)),
                            busy || !fresh || !update_ready(data),
                        ) {
                            self.confirming = Some((expected.clone(), data.clone()));
                        }
                    });
                    if let Some(path) = data.executable.as_deref() {
                        ui.text(format!("安装位置：{}", inspection_value(data, path)))
                            .muted()
                            .w_fill()
                            .selectable();
                    }
                    let count = data
                        .activity
                        .process_count
                        .map_or_else(|| "进程数未核实".into(), |n| format!("匹配进程 {n}"));
                    ui.text(format!(
                        "{} · {} · {}",
                        activity_name(data.activity.state),
                        count,
                        method_name(data.update_method)
                    ))
                    .w_fill();
                    if let Some(reason) = data.reason.as_deref() {
                        ui.text(inspection_value(data, reason)).muted().w_fill();
                    }
                    if let Some(next) = inspection_next(data) {
                        ui.text(next).w_fill();
                    }
                    if button(ui, &format!("复制 {} 检查诊断", tool_name(row.tool)), false) {
                        ui.copy_text(inspection_diagnostic(data));
                    }
                }
            } else {
                ui.text("尚未核对所选设备的 CLI 安装与运行状态。")
                    .muted()
                    .w_fill();
            }
            if let Some((d, plan)) = self.confirming.clone() {
                let valid =
                    self.inspected.as_ref().is_some_and(|r| {
                        same(&r.device) && r.at.elapsed() < Duration::from_secs(60)
                    }) && same(&d)
                        && update_ready(&plan);
                ui.separator();
                ui.heading("确认 CLI 更新");
                ui.text(format!(
                    "设备：{} · {} 当前版本 {}",
                    node.name,
                    tool_name(plan.tool),
                    plan.version.as_deref().unwrap_or("未核实")
                ))
                .w_fill();
                ui.text(format!(
                    "执行：{}。可能下载并安装新版；不会自动关闭活动会话或切换登录。",
                    method_name(plan.update_method)
                ))
                .w_fill();
                ui.row().gap(8).children(|ui| {
                    if button(ui, "确认更新", busy || !valid) {
                        self.confirming = None;
                        self.inspected = None;
                        self.completed = None;
                        self.task.start(
                            model,
                            Some(&node.id),
                            "执行并核对 CLI 更新",
                            move || {
                                commands::upgrade_cli_tool(&d, &plan).map(|r| Reply::Update(d, r))
                            },
                        );
                    }
                    if button(ui, "取消更新", false) {
                        self.confirming = None;
                    }
                });
            }
        } else {
            ui.heading("AGY 凭据布局检测");
            ui.text("检测旧版或统一存储，不启动授权、不刷新、不移动原厂凭据。若旧 grant 缺乏新版兼容证明，使用原厂重新授权。").muted().w_fill();
            if button(ui, "检查 AGY 凭据布局", busy) {
                self.layout = None;
                let target = expected;
                self.task.start(
                    model,
                    Some(&node.id),
                    "检查 AGY 凭据布局",
                    move || {
                        commands::agy_credential_layout(&target).map(|d| Reply::Layout(target, d))
                    },
                );
            }
            if let Some((_, layout)) = &self.layout {
                render_layout(ui, layout);
            }
        }
    }
}

fn render_layout(ui: &mut Ui<'_>, layout: &AgyCredentialLayoutData) {
    ui.text(format!(
        "AGY {} · {}",
        layout.agy_version.as_deref().unwrap_or("版本未核实"),
        layout_state(layout.layout_state)
    ))
    .w_fill();
    ui.text(format!(
        "模式：{}",
        match layout.mode {
            AgyLayoutMode::CredentialManager => "Windows 凭据管理器",
            AgyLayoutMode::FileOnly => "Windows 文件模式",
            AgyLayoutMode::UnixFiles => "Linux/WSL 文件模式",
            AgyLayoutMode::Unknown => "未核实",
        }
    ))
    .muted();
    if let Some(observed) = layout.unix_file_layout {
        ui.text(format!(
            "Linux 实际凭据布局：{}",
            match observed {
                AgyUnixCredentialLayout::Legacy => "旧版",
                AgyUnixCredentialLayout::Unified => "统一存储",
                AgyUnixCredentialLayout::Mixed => "旧版与统一布局并存，须核对",
                AgyUnixCredentialLayout::Missing => "未发现原生文件",
                AgyUnixCredentialLayout::Unknown => "未核实",
            }
        ))
        .w_fill();
        ui.text(format!(
            "新版路径 CLI：{} · 桌面：{}",
            source_state(layout.unified_cli),
            source_state(layout.unified_desktop)
        ))
        .muted()
        .w_fill();
        if layout.unified_session_marker.is_some() || layout.credential_user_scope.is_some() {
            ui.text(format!(
                "原厂状态文件（仅查存在）：unified-session {} · user-scope {}",
                source_state(layout.unified_session_marker),
                source_state(layout.credential_user_scope)
            ))
            .muted()
            .w_fill();
        }
        match layout.unix_native_writes_supported {
            Some(false) => {
                ui.text("此版本与布局的原生写入尚未核实或实现；可按当前已支持的读取/保存入口使用，不强行切换。").w_fill();
            }
            None => {
                ui.text("当前布局写入能力未核实。").muted().w_fill();
            }
            Some(true) => {}
        }
    }
    if layout.adc_env_present {
        ui.text("检测到 AGY_ADC_AUTH 环境变量，未判定实际是否启用 ADC。原厂 Remote Control 不支持 ADC，不会自动改环境或停止服务。").w_fill();
    }
    if layout.mode_matches_configuration == Some(false) {
        ui.text("当前进程的存储模式与用户配置不一致。").w_fill();
    }
    ui.text(format!(
        "CLI：{} · 桌面：{} · 凭据管理器：{}",
        source_state(Some(layout.cli)),
        source_state(Some(layout.desktop)),
        source_state(layout.credential_manager)
    ))
    .w_fill();
    if layout.legacy_cli.is_some() || layout.legacy_desktop.is_some() {
        ui.text(format!(
            "旧版文件 CLI：{} · 桌面：{}（不作为统一布局的静默回退）",
            source_state(layout.legacy_cli),
            source_state(layout.legacy_desktop)
        ))
        .muted()
        .w_fill();
    }
    for conflict in &layout.conflicts {
        ui.text(agy_conflict_text(conflict)).w_fill();
    }
    ui.text(action_name(layout.recommended_action)).w_fill();
    if !layout.legacy_conversion_verified {
        ui.text("旧原厂授权直接转换为新版的兼容性尚未验证。不会自动伪造或覆盖登录。")
            .muted()
            .w_fill();
    }
    if layout.saved_slot_count > 0 {
        ui.text("已保存且路由明确的槽，可继续使用正常的切换/隔离入口，由现有安全流程写入当前平台支持的布局；并非所有已保存账号都必须重新登录。").muted().w_fill();
        ui.text(format!(
            "本地已保存槽：{}（展示 {}）",
            layout.saved_slot_count,
            layout.saved_slots.len()
        ))
        .muted();
        for slot in &layout.saved_slots {
            ui.text(format!("{} · {}", slot.alias, route_name(slot.route)))
                .w_fill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn positive_process_and_unknown_never_enable_update() {
        let mut data = CliMaintenanceInspection {
            tool: CliTool::Codex,
            installed: Some(true),
            version: Some("1.2.3".into()),
            executable: Some("fixture".into()),
            install_source: CliInstallSource::OfficialNpm,
            update_method: CliUpdateMethod::Npm,
            activity: CliActivity {
                tool: CliTool::Codex,
                state: CliActivityState::Unknown,
                process_count: Some(0),
                managed_busy: Some(false),
            },
            reason: None,
            reviewed_binding: Some("a".repeat(64)),
        };
        for s in [
            CliActivityState::Unknown,
            CliActivityState::ProcessPresent,
            CliActivityState::ManagedBusy,
            CliActivityState::NotInstalled,
        ] {
            data.activity.state = s;
            assert!(!update_ready(&data));
        }
        data.activity.state = CliActivityState::IdleObserved;
        assert!(update_ready(&data));
        assert!(inspection_next(&data).is_none());
        data.reason = Some(format!(
            "fixture review {}",
            data.reviewed_binding.as_deref().unwrap()
        ));
        assert!(!inspection_diagnostic(&data).contains(&"a".repeat(64)));
        data.reviewed_binding = None;
        assert!(!update_ready(&data));
        assert!(inspection_next(&data).unwrap().contains("重新检查"));
        data.install_source = CliInstallSource::Manual;
        data.update_method = CliUpdateMethod::Manual;
        assert!(inspection_next(&data).unwrap().contains("原安装器"));
        data.activity.state = CliActivityState::ProcessPresent;
        data.tool = CliTool::Agy;
        assert!(inspection_next(&data)
            .unwrap()
            .contains("不会自动停止或重启服务"));
        assert!(old_maintenance_cli(
            "error: unrecognized subcommand 'maintenance'"
        ));
        assert!(!old_maintenance_cli(
            "SSH timeout while checking maintenance"
        ));
        assert!(failed_inspection_next("SSH timeout").contains("先刷新目标设备状态"));
    }
    #[test]
    fn synthetic_maintenance_view_shows_evidence_without_enabling_demo_updates() {
        use cpui_test::{Harness, Role, Setup};
        struct Demo {
            tools: ToolsView,
            model: Model,
        }
        impl cpui::App for Demo {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.scroll()
                    .fill()
                    .gap(12)
                    .children(|ui| self.tools.render(ui, &mut self.model));
            }
        }
        let model = Model::new(true);
        let node = model.nodes[0].clone();
        let expected = CheckedDevice::new(&node, &model.preferences);
        let rows = CliTool::ALL
            .into_iter()
            .map(|tool| {
                let state = match tool {
                    CliTool::Codex => CliActivityState::IdleObserved,
                    CliTool::Agy => CliActivityState::ProcessPresent,
                    CliTool::Pi => CliActivityState::Unknown,
                };
                let data = CliMaintenanceInspection {
                    tool,
                    installed: Some(true),
                    version: Some("1.2.3".into()),
                    executable: Some(format!("C:/Example/{}/cli", tool.as_str())),
                    install_source: if tool == CliTool::Codex {
                        CliInstallSource::OfficialNpm
                    } else {
                        CliInstallSource::Manual
                    },
                    update_method: if tool == CliTool::Codex {
                        CliUpdateMethod::Npm
                    } else {
                        CliUpdateMethod::Manual
                    },
                    activity: CliActivity {
                        tool,
                        state,
                        process_count: if tool == CliTool::Codex {
                            Some(0)
                        } else if tool == CliTool::Agy {
                            Some(2)
                        } else {
                            None
                        },
                        managed_busy: if tool == CliTool::Pi {
                            None
                        } else {
                            Some(false)
                        },
                    },
                    reason: if tool == CliTool::Pi {
                        Some("无法确认实际安装来源。".into())
                    } else {
                        None
                    },
                    reviewed_binding: if tool == CliTool::Codex {
                        Some("a".repeat(64))
                    } else {
                        None
                    },
                };
                ToolInspection {
                    tool,
                    result: NodeCallOutcome {
                        evidence: Vec::new(),
                        ok: true,
                        data: Some(data),
                        error: None,
                        exit_code: Some(0),
                    },
                }
            })
            .collect();
        let tools = ToolsView {
            selected: node.id,
            inspected: Some(Readback {
                device: expected,
                tools: rows,
                at: Instant::now(),
            }),
            ..Default::default()
        };
        let h = Harness::with(Setup::new().size(900, 600), Demo { tools, model });
        assert!(h.get(Role::Button, "更新 Codex").node.is_disabled());
        assert!(h.get(Role::Button, "更新 AGY").node.is_disabled());
        assert!(h.find(Role::Button, "检查 AGY 凭据布局").is_none());
        if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
            let snap = h.snapshot();
            let rgba = snap
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                .collect::<Vec<_>>();
            std::fs::write(
                std::path::PathBuf::from(dir).join("maintenance-tools-900x600.png"),
                cpui_render::png::encode(snap.width, snap.height, &rgba),
            )
            .unwrap();
        }
        let mut h = h;
        for (width, height) in [(510, 390), (1280, 800)] {
            h.resize(width, height);
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let snap = h.snapshot();
                let rgba = snap
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir)
                        .join(format!("maintenance-tools-{width}x{height}.png")),
                    cpui_render::png::encode(snap.width, snap.height, &rgba),
                )
                .unwrap();
            }
        }
        h.resize(510, 390);
        h.click(Role::Tab, "AGY 凭据检测");
        assert!(h.get(Role::Button, "检查 AGY 凭据布局").node.is_disabled());
        assert!(h.find(Role::Button, "更新 Codex").is_none());
        if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
            let snap = h.snapshot();
            let rgba = snap
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                .collect::<Vec<_>>();
            std::fs::write(
                std::path::PathBuf::from(dir).join("maintenance-agy-510x390.png"),
                cpui_render::png::encode(snap.width, snap.height, &rgba),
            )
            .unwrap();
        }
        h.click(Role::Tab, "CLI 更新");
        assert!(h.get(Role::Button, "更新 Codex").node.is_disabled());
    }
    #[test]
    fn legacy_layout_never_promises_conversion() {
        assert!(action_name(AgyLayoutAction::NativeReauth).contains("不复制旧原厂凭据"));
        assert!(route_name(AgyLayoutRouteState::Exact).contains("非授权有效证明"));
    }
}
