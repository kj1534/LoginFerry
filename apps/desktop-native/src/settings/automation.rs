use super::*;
use crate::commands::{
    self, automation, CheckedDevice, ScheduleWarmupEnableRequest, WarmupRequest,
};
use acct_protocol::{
    AccountProvider, AccountScope, AgyRetrySettings, ScheduleBackend, ScheduleWarmupData,
    WarmupData, WarmupTargetExpectation,
};
use acct_transport::fleet::NodeSnapshot;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Automation {
    selected: String,
    section: usize,
    target: Option<CheckedDevice>,
    task: Task<(CheckedDevice, Reply)>,
    retry: Option<AgyRetrySettings>,
    retry_enabled: bool,
    timeout: String,
    retry_error: Option<String>,
    schedule: Option<ScheduleWarmupData>,
    schedule_error: Option<String>,
    primary_id: String,
    all: bool,
    after_reset: bool,
    custom: bool,
    interval: String,
    cron: String,
    jitter: String,
    slots: BTreeSet<String>,
    confirm: Option<Change>,
    confirm_provider_revision: Option<u64>,
    warmup: Option<WarmupData>,
}
enum Reply {
    Read(
        Result<AgyRetrySettings, String>,
        Result<ScheduleWarmupData, String>,
    ),
    Retry(AgyRetrySettings),
    Schedule(ScheduleWarmupData),
    Warmup {
        data: WarmupData,
        complete: bool,
        error: Option<String>,
    },
}
#[derive(Clone)]
enum Change {
    Enable(ScheduleWarmupEnableRequest),
    Fleet {
        role: String,
        instance: String,
        authority: Option<String>,
    },
    Disable,
    Warm(WarmupRequest),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WarmupTiming {
    Interval,
    Cron,
    AfterReset,
}
// The canonical account roster is the only source for actionable aliases.
// Overview's headless_slots also includes config-only homes and can be stale
// after a provider-only refresh. Return whether every saved headless entry
// is verified so --all cannot silently include a currently unknown grant.
fn warmup_slots(snapshot: Option<&NodeSnapshot>) -> Option<(Vec<String>, bool)> {
    let snapshot = snapshot.filter(|snapshot| {
        crate::quota_history::provider_ready(snapshot, AccountProvider::Codex)
    })?;
    let mut slots = Vec::new();
    let mut all_verified = true;
    for row in crate::quota_history::rows(snapshot).iter().filter(|row| {
        row.provider == AccountProvider::Codex && row.scope == Some(AccountScope::Headless)
    }) {
        let verified = row
            .quota_identity
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
            && row
                .codex_home
                .as_deref()
                .is_some_and(|home| !home.trim().is_empty())
            && row.reauth_pending != Some(true)
            && crate::quota_history::unique_row(snapshot, row.provider, row.scope, &row.alias)
                == Some(row);
        if verified {
            slots.push(row.alias.clone());
        } else {
            all_verified = false;
        }
    }
    Some((slots, all_verified))
}
/// Bind the exact account roster shown when the user opens the confirmation.
/// The core re-reads the managed slots before changing a scheduler.
fn schedule_expectations(
    snapshot: Option<&NodeSnapshot>,
    aliases: &[String],
) -> Result<Vec<WarmupTargetExpectation>, String> {
    let changed =
        || "无法核实已选账号的登录身份或目录，请重新读取 Codex 账号状态并核对选择。".to_owned();
    let snapshot = snapshot
        .filter(|snapshot| crate::quota_history::provider_ready(snapshot, AccountProvider::Codex))
        .ok_or_else(changed)?;
    let targets = aliases
        .iter()
        .map(|alias| {
            let row = crate::quota_history::unique_row(
                snapshot,
                AccountProvider::Codex,
                Some(AccountScope::Headless),
                alias,
            )
            .filter(|row| row.reauth_pending != Some(true))
            .ok_or_else(changed)?;
            commands::warmup_target_expectation(row).ok_or_else(changed)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !acct_protocol::valid_warmup_target_expectations(&targets) {
        return Err(changed());
    }
    Ok(targets)
}
fn require_node(node: &ManagedNode) -> Result<(), String> {
    if commands::list_nodes()?
        .iter()
        .any(|n| n == node && n.enabled)
    {
        Ok(())
    } else {
        Err("设备连接已变化，请刷新后再操作。".into())
    }
}
fn fleet_receipt(s: &ScheduleWarmupData, role: &str, instance: &str) -> bool {
    !native_transition_pending(s)
        && !s.enabled
        && s.command.is_none()
        && s.scheduler_id.as_deref() == Some(instance)
        && match (&s.fleet, role) {
            (None, "leave") => true,
            (Some(f), "primary") => f.instance == instance && f.authority == instance,
            (Some(f), id) => f.instance == instance && f.authority == id && f.instance != id,
            _ => false,
        }
}
fn schedule_request(
    id: &str,
    timing: WarmupTiming,
    interval: &str,
    cron: &str,
    jitter: &str,
    all: bool,
    expected_targets: Vec<WarmupTargetExpectation>,
) -> Result<ScheduleWarmupEnableRequest, String> {
    let interval = if timing == WarmupTiming::AfterReset {
        None
    } else if timing == WarmupTiming::Cron {
        if cron.split_whitespace().count() != 5 {
            return Err("请输入五段 cron 表达式。".into());
        }
        None
    } else {
        Some(
            interval
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=10080).contains(n))
                .ok_or("间隔须为 1–10080 分钟的整数。")?,
        )
    };
    let jitter_mins = jitter
        .parse::<u32>()
        .ok()
        .filter(|j| {
            if timing == WarmupTiming::AfterReset {
                *j <= 300
            } else {
                *j <= 1440 && interval.is_none_or(|n| *j < n)
            }
        })
        .ok_or(if timing == WarmupTiming::AfterReset {
            "重置后随机延迟须在 0–300 分钟内。"
        } else {
            "随机延迟须在 0–1440 分钟内，且小于预热间隔。"
        })?;
    if !acct_protocol::valid_warmup_target_expectations(&expected_targets) {
        return Err("请选择并核实要预热的独立 CLI 账号。".into());
    }
    Ok(ScheduleWarmupEnableRequest {
        node_id: id.into(),
        after_reset: timing == WarmupTiming::AfterReset,
        interval_mins: interval,
        jitter_mins,
        cron: (timing == WarmupTiming::Cron).then(|| cron.trim().to_owned()),
        aliases: if all {
            vec![]
        } else {
            expected_targets.iter().map(|t| t.alias.clone()).collect()
        },
        all,
        expected_targets,
    })
}
fn schedule_enable_error(error: String) -> String {
    if error.contains("Scheduled warmup target identities or slot selection changed since review")
        || error.contains("Invalid confirmed warmup target selection")
        || error.contains("invalid reviewed warmup targets")
    {
        return "未启用定时预热：已确认的账号身份、目录或选定集合发生变化。未更新计划，请重新读取 Codex 账号状态、核对账号，再确认定时预热。".into();
    }
    if error.contains("Target acct does not support confirmed warmup targets") {
        return "未启用定时预热：目标设备的 acct 版本不支持确认账号身份，未降级或重复提交。请更新该设备的 CLI 后重新读取并确认。".into();
    }
    error
}
fn native_transition_warning(warning: &str) -> bool {
    warning.contains("Unresolved native warmup transition ")
        && warning.contains("Scheduled dispatch is blocked")
}
fn native_transition_pending(receipt: &ScheduleWarmupData) -> bool {
    receipt
        .warning
        .as_deref()
        .is_some_and(native_transition_warning)
}
fn schedule_state_text(receipt: &ScheduleWarmupData) -> &'static str {
    if native_transition_pending(receipt) {
        "本机原计划操作待恢复 · 已禁止派发"
    } else if schedule_dispatch_blocked(receipt) {
        if receipt.enabled {
            "系统任务已安装 · 暂停派发"
        } else {
            "禁止派发 · 系统任务状态未确认"
        }
    } else if receipt.enabled {
        "已开启"
    } else {
        "未开启"
    }
}
fn schedule_change_blocked(receipt: Option<&ScheduleWarmupData>, change: &Change) -> bool {
    receipt.is_some_and(native_transition_pending) && !matches!(change, Change::Warm(_))
}
fn schedule_dispatch_blocked(receipt: &ScheduleWarmupData) -> bool {
    receipt.warning.as_deref().is_some_and(|warning| {
        warning.contains("Scheduled dispatch is blocked")
            || warning.contains("dispatch is blocked: fleet authority")
            || warning.contains("reset ledger activation failed")
    })
}
fn schedule_warning_text(warning: &str) -> String {
    if native_transition_warning(warning) {
        return "本机原计划操作的结果尚未确认，已禁止定时派发。请不要在此停用、重新开启或修改跨设备角色。
在原设备核对并仅删除该 LoginFerry 预热任务：Windows 计划任务 AccountSwitcher-Warmup-Codex；Linux 用户级 acct-warmup-codex.timer/service、对应未结作业和确切的 AccountSwitcher-Warmup-Codex crontab 标记区块。重新启动原设备，确认上述原任务已不存在。
在原数据目录执行 acct schedule warmup status --json，读取原调度编号、事务 ID 和 CLI 的完整恢复命令；核对后按提示执行 recovery-ack。它只确认并清除该恢复记录，不会重新启用计划。可复制 CLI 恢复原文。即时预热仍是独立请求。".into();
    }
    let mut messages = Vec::new();
    if warning.contains("Scheduled dispatch is blocked") {
        messages.push("旧计划没有确切账号身份绑定。系统任务仍保留，当前不会派发；重新读取 Codex 账号，核对选择后点更新/开启定时预热，生成新确认计划。即时预热仍可手动执行。");
    }
    if warning.contains("dispatch is blocked: fleet authority") {
        messages.push("系统任务与当前主设备、计划编号、执行命令或周期不一致，不会派发。停用旧任务，在实际主设备或独立设备核对配置后重新开启。");
    }
    if warning.contains("reset ledger activation failed") {
        messages.push("系统任务已安装，但重置记录激活失败，暂不会派发。检查账号数据目录写权限/磁盘，重新读取后明确开启。");
    }
    if warning.contains("All is a fixed snapshot") {
        messages.push("当前的“全部”只绑定本次开启时已确认的账号集合。新增、改名或换登录的槽不会被自动纳入，需要重新确认计划。");
    }
    if warning.contains("slot(s) have no confirmed login") {
        messages.push(
            "部分选定账号没有可核实登录，相关项不派发。先完成登录并刷新账号状态，再重新确认计划。",
        );
    }
    if warning.contains("User systemd linger is disabled") {
        messages.push("未启用用户会话后台常驻；定时器仅在该用户登录时运行。若需要注销后运行，在进程与服务中核对常驻设置。");
    }
    if messages.is_empty() {
        messages.push("目标设备返回尚未分类的计划检查警告。重新读取设备调度状态并核对实际账户；不要将已安装任务直接当作已派发。可用目标设备的 acct schedule warmup status 核对。");
    }
    messages.join("\n")
}
fn schedule_matches(request: &ScheduleWarmupEnableRequest, receipt: &ScheduleWarmupData) -> bool {
    receipt.enabled
        && !schedule_dispatch_blocked(receipt)
        && request.after_reset == receipt.after_reset
        && if request.after_reset {
            receipt.interval_mins == Some(5)
        } else {
            request.interval_mins == receipt.interval_mins
        }
        && request.cron == receipt.cron
        && request.jitter_mins == receipt.jitter_mins
        && request.all == receipt.all
        && (request.all
            || request.aliases.iter().collect::<BTreeSet<_>>()
                == receipt.accounts.iter().collect::<BTreeSet<_>>())
}
impl Automation {
    pub(super) fn update(&mut self, model: &mut Model) {
        if let Some((device, result)) = self.task.poll(model) {
            let node = &device.node;
            let belongs = self.target.as_ref() == Some(&device)
                && device == CheckedDevice::new(node, &model.preferences)
                && model.node_matches(node);
            if !belongs {
                model.report(format!(
                    "{} 的自动化操作已返回；设备已变化，请重新读取。",
                    node.name
                ));
                return;
            }
            match result {
                Reply::Read(retry, schedule) => {
                    match retry {
                        Ok(r) => {
                            self.retry = Some(r);
                            self.retry_enabled = r.enabled;
                            self.timeout = r.timeout_secs.to_string();
                            self.retry_error = None;
                        }
                        Err(e) => {
                            self.retry = None;
                            self.retry_error = Some(e);
                        }
                    }
                    match schedule {
                        Ok(s) => {
                            self.read_schedule(s);
                            self.schedule_error = None;
                        }
                        Err(e) => {
                            self.schedule = None;
                            self.schedule_error = Some(e);
                        }
                    }
                }
                Reply::Retry(r) => {
                    self.retry = Some(r);
                    self.retry_error = None;
                    self.retry_enabled = r.enabled;
                    self.timeout = r.timeout_secs.to_string();
                    self.task.message = Some("AGY 设置已保存。".into());
                    model.report(format!("{} 的 AGY 设置已保存。", node.name));
                }
                Reply::Schedule(s) => {
                    self.read_schedule(s);
                    self.schedule_error = None;
                    self.task.message = Some("已返回设备调度状态。".into());
                    model.report(format!("{} 的定时预热状态已更新。", node.name));
                }
                Reply::Warmup {
                    data,
                    complete,
                    error,
                } => {
                    self.warmup = Some(data);
                    self.task.message = Some(if complete {
                        "预热操作已返回。".into()
                    } else {
                        error.unwrap_or_else(|| "部分预热未成功，请检查逐项结果。".into())
                    });
                    model.refresh_node(&node.id);
                }
            }
        }
    }
    fn read_schedule(&mut self, s: ScheduleWarmupData) {
        self.all = !s.enabled || s.all;
        if let Some(fleet) = &s.fleet {
            self.primary_id = fleet.authority.clone();
        }
        self.after_reset = s.after_reset;
        self.custom = s.cron.is_some();
        self.interval = s.interval_mins.unwrap_or(240).to_string();
        self.cron = s.cron.clone().unwrap_or_default();
        self.jitter = s.jitter_mins.to_string();
        self.slots = s.accounts.iter().cloned().collect();
        self.schedule = Some(s);
    }
    fn invalidate_retry_write(&mut self) {
        self.retry = None;
        self.retry_error =
            Some("AGY 设置尚未回读确认。请重新读取设备任务后再修改；不要重复提交。".into());
    }
    fn invalidate_schedule_write(&mut self) {
        self.schedule = None;
        self.schedule_error =
            Some("Codex 调度尚未回读确认。请重新读取设备任务后再修改；不要重复提交。".into());
    }
    fn invalidate_change(&mut self, change: &Change) {
        if matches!(change, Change::Warm(_)) {
            self.warmup = None;
        } else {
            self.invalidate_schedule_write();
        }
    }
    fn load(&mut self, model: &Model, node: &ManagedNode) {
        self.invalidate_retry_write();
        self.invalidate_schedule_write();
        self.confirm = None;
        let expected = node.clone();
        let target = CheckedDevice::new(node, &model.preferences);
        self.task
            .start(model, Some(&node.id), "读取设备自动化", move || {
                require_node(&expected)?;
                let retry = automation::agy_retry_settings(expected.clone(), None).and_then(data);
                let schedule = commands::schedule_warmup_status(target.clone()).and_then(data);
                Ok((target, Reply::Read(retry, schedule)))
            });
    }
    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.column()
            .w_fill()
            .gap(6)
            .children(|ui| self.render_content(ui, model));
    }

    fn render_content(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.heading("设备任务");
        ui.text("选择要配置的设备。任务与账号状态均以该设备回执为准。")
            .muted()
            .w_fill();
        let Some(node) = select_node(ui, model, &mut self.selected) else {
            return;
        };
        let command_target = CheckedDevice::new(&node, &model.preferences);
        if self.target.as_ref() != Some(&command_target) {
            self.target = Some(command_target.clone());
            self.retry = None;
            self.schedule = None;
            self.confirm = None;
            self.confirm_provider_revision = None;
            self.warmup = None;
            self.retry_error = None;
            self.schedule_error = None;
            self.slots.clear();
            self.timeout = "180".into();
            self.interval = "240".into();
            self.jitter = "0".into();
            self.after_reset = false;
            self.all = true;
            self.custom = false;
            self.cron.clear();
            self.primary_id.clear();
        }
        let busy = self.task.active() || blocked(model, Some(&node.id)) || !ready(model, &node);
        if !ready(model, &node) {
            ui.text("选择已启用且连接正常的设备。请先在纳管设备中检查连接或 acct 路径，再重新读取任务。").muted().w_fill();
            self.task.status(ui);
            return;
        }
        if blocked(model, Some(&node.id)) && !self.task.active() {
            ui.text(if model.demo {
                "演示模式不执行真实设备操作。"
            } else {
                "设备有其他操作正在进行；等待完成后重新读取任务。"
            })
            .muted()
            .w_fill();
        }
        if button(ui, "读取 / 刷新设备任务", busy) {
            self.load(model, &node);
        }
        let roster = warmup_slots(model.snapshot(&node.id));
        let roster_known = roster.is_some();
        let (slots, all_verified) = roster.unwrap_or_default();
        let provider_revision = model.provider_revision(&node.id, AccountProvider::Codex);
        let transition_pending = self
            .schedule
            .as_ref()
            .is_some_and(native_transition_pending);
        if self
            .confirm
            .as_ref()
            .is_some_and(|change| schedule_change_blocked(self.schedule.as_ref(), change))
        {
            self.confirm = None;
            self.confirm_provider_revision = None;
        }
        if matches!(self.confirm, Some(Change::Enable(_) | Change::Warm(_)))
            && (!roster_known || self.confirm_provider_revision != Some(provider_revision))
        {
            self.confirm = None;
            self.confirm_provider_revision = None;
            self.task.set_error(
                "Codex 独立账号名单已变化或未确认。请核对当前账号后重新选择预热目标。".into(),
            );
        }
        self.task.status(ui);
        ui.tabs(
            &mut self.section,
            &[(0, "预热计划"), (1, "跨设备协调"), (2, "AGY 重试")],
        )
        .line()
        .disabled(self.confirm.is_some());
        if self
            .schedule
            .as_ref()
            .is_some_and(native_transition_pending)
        {
            ui.text("原定时预热计划尚待恢复；当前已禁止定时派发。请在预热计划或跨设备协调中查看恢复说明。")
                .w_fill().selectable();
        }
        if self.section == 2 {
            ui.heading("AGY 异常重试");
            ui.text("仅调整所选设备的 AGY 持续重试上限。")
                .muted()
                .w_fill();
            if let Some(error) = &self.retry_error {
                show_diagnostic(ui, error);
            }
            if let Some(current) = self.retry {
                ui.checkbox(&mut self.retry_enabled, "限制持续重试时间")
                    .disabled(busy);
                field(ui, "重试上限（1–86400 秒）", &mut self.timeout, busy);
                let seconds = self
                    .timeout
                    .parse::<u64>()
                    .ok()
                    .filter(|x| (1..=86400).contains(x));
                if self.retry_enabled && seconds.is_none() {
                    ui.text("请输入 1 至 86400 的整数秒；在关闭重试限制时无需变更此值。")
                        .muted()
                        .w_fill();
                }
                if button(
                    ui,
                    "保存 AGY 设置",
                    busy || (self.retry_enabled && seconds.is_none()),
                ) {
                    let next = AgyRetrySettings {
                        enabled: self.retry_enabled,
                        timeout_secs: seconds.unwrap_or(current.timeout_secs),
                    };
                    let expected = node.clone();
                    let target = command_target.clone();
                    self.invalidate_retry_write();
                    self.task
                        .start(model, Some(&node.id), "保存 AGY 设置", move || {
                            require_node(&expected)?;
                            let reply = data(automation::agy_retry_settings(
                                expected.clone(),
                                Some(next),
                            )?)?;
                            if reply != next {
                                return Err("设置回执不一致，请重新读取。".into());
                            }
                            Ok((target, Reply::Retry(reply)))
                        });
                }
            } else {
                ui.text("尚未确认 AGY 重试配置。").muted();
            }
            return;
        }
        ui.heading(if self.section == 0 {
            "Codex 独立 CLI 账号预热"
        } else {
            "主设备协调"
        });
        ui.text("预热可能消耗额度；正常启用的系统计划不依赖桌面端运行。")
            .muted()
            .w_fill();
        if self.section == 0 {
            ui.text("目标账号").font_semibold();
            ui.checkbox(&mut self.all, "全部独立 CLI 账号")
                .disabled(busy);
            if self.all {
                if !slots.is_empty() {
                    ui.text(format!("已核实 {} 个：{}", slots.len(), slots.join("、")))
                        .muted()
                        .w_fill()
                        .selectable();
                }
            } else {
                for alias in &slots {
                    let mut selected = self.slots.contains(alias);
                    ui.key(("warmup", alias), |ui| {
                        if ui
                            .checkbox(&mut selected, alias)
                            .disabled(busy || self.all)
                            .changed()
                        {
                            if selected {
                                self.slots.insert(alias.clone());
                            } else {
                                self.slots.remove(alias);
                            }
                        }
                    });
                }
            }
        }
        let selected: Vec<_> = slots
            .iter()
            .filter(|x| self.slots.contains(*x))
            .cloned()
            .collect();
        if self.section == 0 {
            if !roster_known {
                ui.text("Codex 账号名单未确认；请先刷新 Codex 账号状态。")
                    .muted()
                    .w_fill();
            } else if slots.is_empty() {
                ui.text("当前未确认可用的 Codex 独立 CLI 账号；请先创建独立账号或刷新设备状态。")
                    .muted()
                    .w_fill();
            }
            if self.all && !all_verified && roster_known {
                ui.text("有尚未核实的独立账号授权。请取消“全部”并只选择已核实的账号。")
                    .muted()
                    .w_fill();
            }
            if self.all && all_verified && !slots.is_empty() {
                ui.text("定时预热的“全部”只绑定当前已核实的账号集合。未来新增、更名或换登录需要重新确认计划；即时预热仅执行本次所选。")
                .muted()
                .w_fill();
            }
            if !self.all && selected.is_empty() && !slots.is_empty() {
                ui.text("请至少选择一个独立 CLI 账号。").muted().w_fill();
            }
        }
        let manual_disabled = busy
            || self.schedule.is_none()
            || slots.is_empty()
            || (self.all && !all_verified)
            || (!self.all && selected.is_empty());
        let mut manual_clicked = false;
        if let Some(error) = &self.schedule_error {
            show_diagnostic(ui, error);
        }
        if let Some(schedule) = &self.schedule {
            ui.separator();
            ui.text("当前计划").font_semibold();
            ui.text(format!(
                "定时预热：{} · {}",
                schedule_state_text(schedule),
                schedule
                    .backend
                    .map(|v| match v {
                        ScheduleBackend::Schtasks => "Windows 计划任务",
                        ScheduleBackend::SystemdUser => "Linux 用户定时器",
                        ScheduleBackend::Crontab => "Cron 定时任务",
                    })
                    .unwrap_or("调度器未核实")
            ));
            let follower = schedule
                .fleet
                .as_ref()
                .is_some_and(|f| f.instance != f.authority);
            if schedule.enabled && !transition_pending {
                ui.text(format!(
                    "目标：{} · 下次系统触发：{}",
                    if schedule.all {
                        "全部独立 CLI 账号".into()
                    } else {
                        schedule.accounts.join(", ")
                    },
                    schedule.next_run_at.as_deref().unwrap_or("未返回")
                ))
                .muted()
                .w_fill();
            }
            if let Some(warning) = &schedule.warning {
                let diagnostic = schedule_warning_text(warning);
                ui.text(&diagnostic).w_fill().selectable();
                if ui.button("复制预热检查说明").small().outline().clicked() {
                    ui.copy_text(&diagnostic);
                }
                if transition_pending && ui.button("复制 CLI 恢复原文").small().outline().clicked()
                {
                    ui.copy_text(warning);
                }
            }
            if self.section == 1 {
                ui.separator();
                ui.text("跨设备角色").font_semibold();
                if transition_pending {
                    ui.text("当前有未结的原计划操作；先处理恢复，再修改跨设备角色。")
                        .muted()
                        .w_fill();
                } else {
                    ui.text("先在各设备停用旧计划并等待在途请求结束。只选一台主设备，把同一主设备编号填到每个参与节点，逐台核对后再开启主设备计划。").muted().w_fill();
                }
                ui.text("间隔、cron 和重置计划仅在主设备运行。目标账号须在主设备独立登录；同一用户和工作区只发一次。主设备离线不会转交，未加入设备、旧版程序和手动请求不参与去重。").muted().w_fill();
                let instance = schedule.scheduler_id.as_deref().filter(|id| {
                    schedule
                        .fleet
                        .as_ref()
                        .is_none_or(|fleet| fleet.instance == *id)
                });
                if instance.is_none() {
                    ui.text("此设备未返回调度编号。更新 acct 并刷新后才能修改跨设备角色。")
                        .muted()
                        .w_fill();
                }
                let fleet_change = |role: String| {
                    instance.map(|instance| Change::Fleet {
                        role,
                        instance: instance.to_owned(),
                        authority: schedule.fleet.as_ref().map(|fleet| fleet.authority.clone()),
                    })
                };
                let locked = busy
                    || transition_pending
                    || schedule.enabled
                    || schedule.command.is_some()
                    || instance.is_none();
                if !transition_pending && (schedule.enabled || schedule.command.is_some()) {
                    ui.text(
                        "已有调度计划：先停用定时预热，确认在途请求结束后，才能更改跨设备角色。",
                    )
                    .muted()
                    .w_fill();
                }
                if let Some(fleet) = &schedule.fleet {
                    ui.text(if follower {
                        "本设备跟随主设备，不执行定时预热。"
                    } else {
                        "本设备负责执行定时预热。"
                    })
                    .w_fill();
                    field(ui, "主设备编号（可选中复制）", &mut self.primary_id, busy);
                    if self.primary_id != fleet.authority {
                        ui.text(format!("当前生效：{}", fleet.authority))
                            .muted()
                            .w_fill();
                    }
                    if button(ui, "退出跨设备定时预热", locked) {
                        self.confirm = fleet_change("leave".into());
                    }
                } else {
                    ui.text("本设备尚未加入。").muted();
                    if button(ui, "设为主设备", locked) {
                        self.confirm = fleet_change("primary".into());
                    }
                    field(ui, "已有主设备编号", &mut self.primary_id, locked);
                    let id = self.primary_id.trim();
                    let valid_id = id.len() == 32
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                    if !valid_id {
                        ui.text("请输入主设备返回的 32 位小写十六进制调度编号。")
                            .muted()
                            .w_fill();
                    }
                    if button(ui, "跟随此主设备", locked || !valid_id) {
                        self.confirm = fleet_change(id.to_owned());
                    }
                }
            } else {
                ui.separator();
                ui.text("设置定时触发").font_semibold();
                ui.checkbox(&mut self.after_reset, "按已知 5 小时额度重置触发")
                    .disabled(busy || transition_pending);
                let timing = if self.after_reset {
                    ui.text("先读取实时额度并记录已证实的重置时刻；到期核对满额和可用性，最多预热一次。证据不足、已使用或超时则跳过。")
                        .muted().w_fill();
                    WarmupTiming::AfterReset
                } else {
                    ui.checkbox(&mut self.custom, "自定义 cron")
                        .disabled(busy || transition_pending);
                    if self.custom {
                        WarmupTiming::Cron
                    } else {
                        WarmupTiming::Interval
                    }
                };
                let fields_disabled = busy || transition_pending;
                let mut timing_field = |ui: &mut Ui<'_>| match timing {
                    WarmupTiming::Cron => {
                        field(ui, "五段 cron 表达式", &mut self.cron, fields_disabled)
                    }
                    WarmupTiming::Interval => {
                        field(ui, "预热间隔（分钟）", &mut self.interval, fields_disabled)
                    }
                    WarmupTiming::AfterReset => {}
                };
                if timing != WarmupTiming::AfterReset && ui.available_width() >= 520.0 {
                    ui.row().w_fill().gap(10).children(|ui| {
                        ui.column().w_fill().gap(3).children(timing_field);
                        ui.column().w_fill().gap(3).children(|ui| {
                            field(
                                ui,
                                "最多随机延迟（分钟）",
                                &mut self.jitter,
                                fields_disabled,
                            );
                        });
                    });
                } else {
                    timing_field(ui);
                    field(
                        ui,
                        "最多随机延迟（分钟）",
                        &mut self.jitter,
                        fields_disabled,
                    );
                }
                let req = schedule_expectations(
                    model.snapshot(&node.id),
                    if self.all { &slots } else { &selected },
                )
                .and_then(|targets| {
                    schedule_request(
                        &node.id,
                        timing,
                        &self.interval,
                        &self.cron,
                        &self.jitter,
                        self.all,
                        targets,
                    )
                });
                if let Err(e) = &req {
                    ui.text(e).muted();
                }
                if follower && !transition_pending {
                    ui.text("跟随设备不能启用或更新定时预热；请在主设备操作。")
                        .muted()
                        .w_fill();
                }
                ui.row().w_fill().gap(6).children(|ui| {
                    if button(
                        ui,
                        if schedule.enabled {
                            "更新定时预热"
                        } else {
                            "开启定时预热"
                        },
                        busy || transition_pending
                            || follower
                            || slots.is_empty()
                            || (self.all && !all_verified)
                            || req.is_err(),
                    ) {
                        self.confirm = req.ok().map(Change::Enable);
                        self.confirm_provider_revision = Some(provider_revision);
                    }
                    if (transition_pending || schedule.enabled || schedule.command.is_some())
                        && button(ui, "停用定时预热", busy || transition_pending)
                    {
                        self.confirm = Some(Change::Disable);
                    }
                    manual_clicked = button(ui, "立即预热", manual_disabled);
                });
            }
        } else {
            ui.text("尚未确认设备调度状态。请重新读取设备任务，再修改计划或提交立即预热。")
                .muted()
                .w_fill();
            if self.section == 0 {
                button(ui, "立即预热", manual_disabled);
            }
        }
        if manual_clicked {
            self.confirm_provider_revision = Some(provider_revision);
            self.confirm = Some(Change::Warm(WarmupRequest {
                explicit_manual: true,
                node_id: node.id.clone(),
                aliases: if self.all { vec![] } else { selected },
                all: self.all,
            }));
        }
        if let Some(change) = self.confirm.clone() {
            let summary = match &change {
                Change::Enable(r) => format!(
                    "{}：{}，{}，随机延迟 {} 分钟。",
                    node.name,
                    if r.after_reset {
                        "已知 5 小时重置经核对后最多预热一次（可能消耗额度）".into()
                    } else {
                        r.cron.clone().unwrap_or_else(|| {
                            format!("每 {} 分钟", r.interval_mins.unwrap_or_default())
                        })
                    },
                    if r.all {
                        format!(
                            "当前已核实的全部 {} 个独立 CLI 账号：{}（固定集合）",
                            r.expected_targets.len(),
                            r.expected_targets.iter().map(|t| t.alias.as_str()).collect::<Vec<_>>().join(", ")
                        )
                    } else {
                        r.aliases.join(", ")
                    },
                    r.jitter_mins
                ),
                Change::Fleet { role, .. } if role == "primary" => format!(
                    "将 {} 设为唯一主设备，不会立即开启计划。请确认其余设备均已停止定时预热；不要在其他机器另建主设备。",
                    node.name
                ),
                Change::Fleet { role, .. } if role == "leave" => format!(
                    "{} 退出后不再受主设备约束；此次不会启动任何计划。迁移主设备时请先停用旧主设备，跨过旧计划的周期后再开启新计划。",
                    node.name
                ),
                Change::Fleet { role, .. } => format!(
                    "{} 将跟随主设备 {}，不再执行本地定时预热。",
                    node.name, role
                ),
                Change::Disable => format!("停用 {} 上的定时预热。", node.name),
                Change::Warm(r) => format!(
                    "立即预热 {}：{}。这是一次独立请求，不参与跨设备定时去重，可能消耗额度。",
                    node.name,
                    if r.all {
                        "全部独立 CLI 账号".into()
                    } else {
                        r.aliases.join(", ")
                    }
                ),
            };
            ui.separator();
            ui.text("确认操作").font_semibold();
            ui.text(summary).w_fill();
            if ui
                .button("确认执行")
                .primary()
                .disabled(busy || schedule_change_blocked(self.schedule.as_ref(), &change))
                .clicked()
            {
                self.confirm = None;
                self.confirm_provider_revision = None;
                self.invalidate_change(&change);
                self.task
                    .start(model, Some(&node.id), "提交预热任务", move || {
                        let reply = match change {
                            Change::Enable(r) => {
                                let s = commands::schedule_warmup_enable(
                                    command_target.clone(),
                                    r.clone(),
                                )
                                .and_then(data)
                                .map_err(schedule_enable_error)?;
                                if !schedule_matches(&r, &s) {
                                    return Err(
                                        "调度回执与确认的计划不一致，请重新读取设备。".into()
                                    );
                                }
                                Reply::Schedule(s)
                            }
                            Change::Fleet {
                                role,
                                instance,
                                authority,
                            } => {
                                let s = data(commands::schedule_warmup_fleet(
                                    command_target.clone(),
                                    &role,
                                    &instance,
                                    authority.as_deref(),
                                )?)?;
                                if !fleet_receipt(&s, &role, &instance) {
                                    return Err(
                                        "设备未确认原调度编号及目标角色，请重新读取。".into()
                                    );
                                }
                                Reply::Schedule(s)
                            }
                            Change::Disable => {
                                let s = data(commands::schedule_warmup_disable(
                                    command_target.clone(),
                                )?)?;
                                if native_transition_pending(&s) {
                                    return Err(schedule_warning_text(
                                        s.warning.as_deref().unwrap_or_default(),
                                    ));
                                }
                                if s.enabled {
                                    return Err("未确认调度已停用。".into());
                                }
                                Reply::Schedule(s)
                            }
                            Change::Warm(r) => {
                                let result = commands::warmup_codex(command_target.clone(), r)?;
                                let d = result.data.ok_or_else(|| {
                                    result.error.clone().unwrap_or("未返回预热结果。".into())
                                })?;
                                Reply::Warmup {
                                    data: d,
                                    complete: result.ok,
                                    error: result.error,
                                }
                            }
                        };
                        Ok((command_target, reply))
                    });
            }
            if button(ui, "取消", self.task.active()) {
                self.confirm = None;
            }
        }
        if let Some(warmup) = &self.warmup {
            for row in &warmup.results {
                ui.text(format!(
                    "{} · {}",
                    row.alias,
                    row.error
                        .as_ref()
                        .map(|e| e.message.as_str())
                        .unwrap_or("已返回额度结果")
                ))
                .w_fill();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn warmup_candidates_follow_verified_scoped_roster_not_stale_inventory() {
        let model = Model::new(true);
        let node = model.nodes[0].clone();
        let mut snap = model.snapshot(&node.id).unwrap().clone();
        snap.status
            .data
            .as_mut()
            .unwrap()
            .providers
            .codex
            .headless_slots = vec![
            acct_protocol::HeadlessSlot {
                alias: "remote".into(),
                codex_home: "demo/remote".into(),
            },
            acct_protocol::HeadlessSlot {
                alias: "config-only".into(),
                codex_home: "demo/config-only".into(),
            },
        ];
        assert_eq!(
            warmup_slots(Some(&snap)),
            Some((vec!["remote".into()], true))
        );
        let mut rows: Vec<_> = crate::quota_history::rows(&snap)
            .iter()
            .filter(|r| r.provider == AccountProvider::Codex)
            .cloned()
            .collect();
        let row = rows
            .iter_mut()
            .find(|r| r.scope == Some(AccountScope::Headless))
            .unwrap();
        row.alias = "renamed".into();
        row.codex_home = Some("demo/renamed".into());
        let mut added = row.clone();
        added.alias = "new".into();
        added.codex_home = Some("demo/new".into());
        added.active = false;
        rows.push(added);
        crate::model::fixture_scoped_baseline(&mut snap);
        let host = snap.host.clone();
        let actual = |error| {
            crate::model::fixture_actual_call(
                host.as_ref().unwrap(),
                "accounts list codex disk-only",
                error,
            )
        };
        let apply = |snap: &mut NodeSnapshot, rows: Vec<acct_protocol::AccountEntry>| {
            snap.merge_provider_roster(acct_transport::fleet::ProviderRoster {
                evidence: vec![actual(None)],
                node: node.clone(),
                provider: AccountProvider::Codex,
                host: host.clone(),
                checked_at: "fixture".into(),
                rows: Some(rows),
                error: None,
            })
            .unwrap();
        };
        apply(&mut snap, rows.clone());
        assert_eq!(
            warmup_slots(Some(&snap)),
            Some((vec!["renamed".into(), "new".into()], true))
        );
        rows.retain(|r| r.alias != "renamed");
        rows.iter_mut()
            .find(|r| r.alias == "new")
            .unwrap()
            .quota_identity = None;
        apply(&mut snap, rows);
        assert_eq!(warmup_slots(Some(&snap)), Some((vec![], false)));
        let error = acct_protocol::ErrorInfo {
            code: "PREFLIGHT_BLOCKED".into(),
            message: "fixture".into(),
            details: None,
        };
        snap.merge_provider_roster(acct_transport::fleet::ProviderRoster {
            evidence: vec![actual(Some(error.clone()))],
            node,
            provider: AccountProvider::Codex,
            host: host.clone(),
            checked_at: "fixture".into(),
            rows: None,
            error: Some(error),
        })
        .unwrap();
        assert_eq!(warmup_slots(Some(&snap)), None);
    }

    #[test]
    fn uncertain_write_revokes_only_selected_automation_readback() {
        let schedule: ScheduleWarmupData = serde_json::from_value(serde_json::json!({
            "enabled":true,"backend":"systemd_user","task_name":"synthetic","interval_mins":240,
            "cron":null,"all":true,"accounts":[],"next_run_at":null,"last_run_at":null,"command":null
        })).unwrap();
        let retry = AgyRetrySettings {
            enabled: true,
            timeout_secs: 180,
        };
        let mut view = Automation {
            retry: Some(retry),
            schedule: Some(schedule.clone()),
            ..Default::default()
        };
        view.invalidate_retry_write();
        view.task
            .set_error("synthetic disconnected after write".into());
        assert!(view.retry.is_none());
        assert!(view.retry_error.as_deref().unwrap().contains("重新读取"));
        assert!(view.schedule.as_ref().unwrap().enabled);
        // No successful response means no retry readback may be restored.
        view.retry = Some(retry);
        view.invalidate_change(&Change::Disable);
        assert!(view.schedule.is_none());
        assert!(view
            .schedule_error
            .as_deref()
            .unwrap()
            .contains("不要重复提交"));
        assert_eq!(view.retry, Some(retry));
        // Subsequent explicit readback re-establishes the schedule.
        view.read_schedule(schedule);
        assert!(view.schedule.as_ref().unwrap().enabled);
    }

    #[test]
    fn fleet_receipts_must_identify_the_original_scheduler_even_after_leave() {
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let mut state: ScheduleWarmupData = serde_json::from_value(serde_json::json!({
            "enabled":false,"backend":"systemd_user","task_name":"synthetic","interval_mins":null,
            "cron":null,"all":false,"accounts":[],"next_run_at":null,"last_run_at":null,"command":null,
            "scheduler_id":a.clone(),"fleet":{"instance":a.clone(), "authority":a.clone()}
        })).unwrap();
        assert!(fleet_receipt(&state, "primary", &a));
        assert!(!fleet_receipt(&state, "primary", &b));
        state.fleet = None;
        assert!(fleet_receipt(&state, "leave", &a));
        assert!(!fleet_receipt(&state, "leave", &b));
        state.scheduler_id = None;
        assert!(!fleet_receipt(&state, "leave", &a));
    }

    fn fixture_target(alias: &str) -> WarmupTargetExpectation {
        WarmupTargetExpectation {
            alias: alias.into(),
            owner: "a".repeat(64),
            home_sha256: "b".repeat(64),
        }
    }

    #[test]
    fn schedule_request_rejects_invalid_or_empty_targets() {
        assert!(schedule_request(
            "fixture",
            WarmupTiming::Interval,
            "10",
            "",
            "10",
            true,
            vec![]
        )
        .is_err());
        assert!(schedule_request(
            "fixture",
            WarmupTiming::Cron,
            "",
            "0 * * *",
            "0",
            true,
            vec![]
        )
        .is_err());
        assert!(schedule_request(
            "fixture",
            WarmupTiming::Interval,
            "10",
            "",
            "0",
            false,
            vec![]
        )
        .is_err());
        let req = schedule_request(
            "fixture",
            WarmupTiming::Interval,
            "60",
            "",
            "3",
            false,
            vec![fixture_target("mine")],
        )
        .unwrap();
        assert_eq!(req.interval_mins, Some(60));
        assert_eq!(req.aliases, vec!["mine"]);
        assert_eq!(req.expected_targets, vec![fixture_target("mine")]);
        let all = schedule_request(
            "fixture",
            WarmupTiming::Interval,
            "60",
            "",
            "3",
            true,
            vec![fixture_target("mine"), fixture_target("other")],
        )
        .unwrap();
        assert!(all.aliases.is_empty());
        assert_eq!(all.expected_targets.len(), 2);
    }
    #[test]
    fn schedule_expectations_follow_identity_and_exact_selected_scope() {
        let model = Model::new(true);
        let node = model.nodes[0].clone();
        let mut snap = model.snapshot(&node.id).unwrap().clone();
        let mut rows: Vec<_> = crate::quota_history::rows(&snap)
            .iter()
            .filter(|row| row.provider == AccountProvider::Codex)
            .cloned()
            .collect();
        let row = rows
            .iter_mut()
            .find(|row| row.scope == Some(AccountScope::Headless))
            .unwrap();
        row.reauth_identity = Some("a".repeat(64));
        crate::model::fixture_scoped_baseline(&mut snap);
        let host = snap.host.clone();
        let apply = |snap: &mut NodeSnapshot, rows: Vec<acct_protocol::AccountEntry>| {
            snap.merge_provider_roster(acct_transport::fleet::ProviderRoster {
                evidence: vec![crate::model::fixture_actual_call(
                    host.as_ref().unwrap(),
                    "accounts list codex disk-only",
                    None,
                )],
                node: node.clone(),
                provider: AccountProvider::Codex,
                host: host.clone(),
                checked_at: "fixture".into(),
                rows: Some(rows),
                error: None,
            })
            .unwrap();
        };
        apply(&mut snap, rows.clone());
        let targets = schedule_expectations(Some(&snap), &["remote".into()]).unwrap();
        assert_eq!(targets[0].owner, "a".repeat(64));
        assert_eq!(targets[0].alias, "remote");
        assert!(schedule_expectations(Some(&snap), &["backup".into()]).is_err());
        assert!(schedule_expectations(Some(&snap), &["remote".into(), "remote".into()]).is_err());
        rows.iter_mut()
            .find(|row| row.scope == Some(AccountScope::Headless))
            .unwrap()
            .reauth_identity = None;
        apply(&mut snap, rows);
        assert!(schedule_expectations(Some(&snap), &["remote".into()]).is_err());
    }

    #[test]
    fn reset_warmup_is_an_explicit_separate_timing_mode() {
        assert!(schedule_request(
            "fixture",
            WarmupTiming::AfterReset,
            "",
            "",
            "301",
            true,
            vec![]
        )
        .is_err());
        let request = schedule_request(
            "fixture",
            WarmupTiming::AfterReset,
            "60",
            "0 * * * *",
            "90",
            false,
            vec![fixture_target("mine")],
        )
        .unwrap();
        assert!(request.after_reset);
        assert_eq!(request.interval_mins, None);
        assert_eq!(request.cron, None);
        assert_eq!(request.jitter_mins, 90);
    }
    #[test]
    fn failed_schedule_cas_explains_next_step_without_upstream_body() {
        let stale = schedule_enable_error("PREFLIGHT_BLOCKED: Scheduled warmup target identities or slot selection changed since review; refresh the account roster and confirm again. SYNTHETIC_SECRET_CANARY".into());
        assert!(stale.contains("未更新计划"));
        assert!(stale.contains("重新读取 Codex"));
        assert!(!stale.contains("SYNTHETIC_SECRET_CANARY"));
        let old = schedule_enable_error("Target acct does not support confirmed warmup targets; update it and confirm again. No unbound retry was sent.".into());
        assert!(old.contains("更新该设备的 CLI"));
        assert!(old.contains("未降级"));
    }
    #[test]
    fn old_schedule_warning_describes_safe_reenable_and_fixed_all_membership() {
        let text=schedule_warning_text("Scheduled dispatch is blocked: this native warmup plan has no confirmed target identities; re-enable it explicitly with the intended accounts. For an immediate independent request use --manual. All is a fixed snapshot of 3 registered slots at enable; newly added or renamed slots require re-enabling SYNTHETIC_SECRET_CANARY");
        assert!(text.contains("当前不会派发"));
        assert!(text.contains("点更新/开启定时预热"));
        assert!(text.contains("未来") || text.contains("新增"));
        assert!(!text.contains("SYNTHETIC_SECRET_CANARY"));
    }

    #[test]
    fn synthetic_device_task_views_fit_compact_and_regular_windows() {
        use cpui_test::{Harness, Role, Setup};
        struct FixtureView {
            automation: Automation,
            model: Model,
        }
        impl cpui::App for FixtureView {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.scroll()
                    .fill()
                    .gap(8)
                    .children(|ui| self.automation.render(ui, &mut self.model));
            }
        }
        for (width, height) in [(510, 390), (720, 480), (900, 600), (1280, 800)] {
            let model = Model::new(true);
            let node = model.nodes[0].clone();
            let mut automation = Automation {
                selected: node.id.clone(),
                target: Some(CheckedDevice::new(&node, &model.preferences)),
                retry: Some(AgyRetrySettings {
                    enabled: true,
                    timeout_secs: 180,
                }),
                retry_enabled: true,
                timeout: "180".into(),
                ..Default::default()
            };
            automation.read_schedule(
                serde_json::from_value(serde_json::json!({
                    "enabled": true, "backend": "schtasks", "task_name": "fixture",
                    "interval_mins": 240, "cron": null, "all": true, "accounts": ["fixture"],
                    "next_run_at": "2026-12-29T20:00:00", "last_run_at": null, "command": "fixture",
                    "scheduler_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }))
                .unwrap(),
            );
            let mut h = Harness::with(
                Setup::new().size(width, height),
                FixtureView { automation, model },
            );
            for (idx, tab) in ["预热计划", "跨设备协调", "AGY 重试"]
                .into_iter()
                .enumerate()
            {
                if idx > 0 {
                    h.click(Role::Tab, tab);
                }
                assert!(h
                    .get(Role::Button, "读取 / 刷新设备任务")
                    .node
                    .is_disabled());
                if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                    let snap = h.snapshot();
                    let rgba = snap
                        .pixels
                        .iter()
                        .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                        .collect::<Vec<_>>();
                    std::fs::write(
                        std::path::PathBuf::from(dir)
                            .join(format!("automation-{idx}-{width}x{height}.png")),
                        cpui_render::png::encode(snap.width, snap.height, &rgba),
                    )
                    .unwrap();
                }
            }
        }
    }

    #[test]
    fn unresolved_native_transition_blocks_schedule_controls_but_not_manual_read_or_warmup() {
        use cpui_test::{Harness, Role, Setup};
        let instance = "a".repeat(32);
        let transition = "b".repeat(32);
        let notice = format!(
            "Unresolved native warmup transition {transition} (disable) on scheduler {instance}. Scheduled dispatch is blocked and remains revoked. Do not retry enable, disable or fleet changes. Use acct schedule warmup recovery-ack --expect-instance {instance} --transition-id {transition}."
        );
        let state: ScheduleWarmupData = serde_json::from_value(serde_json::json!({
            "enabled":false, "backend":"systemd_user", "task_name":"synthetic",
            "interval_mins":null, "cron":null, "all":false, "accounts":[],
            "next_run_at":null, "last_run_at":null, "command":null,
            "scheduler_id":instance, "warning":notice
        }))
        .unwrap();
        assert_eq!(
            schedule_state_text(&state),
            "本机原计划操作待恢复 · 已禁止派发"
        );
        assert!(schedule_dispatch_blocked(&state));
        assert!(!fleet_receipt(&state, "leave", &instance));
        let text = schedule_warning_text(state.warning.as_deref().unwrap());
        assert!(text.contains("acct schedule warmup status --json"));
        assert!(text.contains("recovery-ack"));
        assert!(text.contains("重新启动原设备"));
        assert!(text.contains("不要在此停用"));
        assert!(!text.contains("系统任务已安装"));
        assert!(!text.contains("点更新/开启定时预热"));
        let ordinary = ScheduleWarmupData { warning: Some("Scheduled dispatch is blocked: this native warmup plan has no confirmed target identities".into()), ..state.clone() };
        assert!(!native_transition_pending(&ordinary));
        assert_ne!(schedule_state_text(&ordinary), schedule_state_text(&state));

        // Only render a synthetic model; no device commands or clicks on
        // actionable controls are executed. The non-demo flag lets the test
        // distinguish pending-specific disables from demo-wide disables.
        struct FixtureView {
            automation: Automation,
            model: Model,
        }
        impl cpui::App for FixtureView {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.automation.render(ui, &mut self.model);
            }
        }
        let mut model = Model::new(true);
        model.demo = false;
        let node = model.nodes[0].clone();
        let mut automation = Automation {
            selected: node.id.clone(),
            target: Some(CheckedDevice::new(&node, &model.preferences)),
            ..Automation::default()
        };
        automation.read_schedule(state);
        automation.primary_id = "c".repeat(32);
        automation.confirm = Some(Change::Disable);
        let mut h = Harness::with(
            Setup::new().size(1200, 1600),
            FixtureView { automation, model },
        );
        assert!(
            h.app.automation.confirm.is_none(),
            "stale schedule confirmation was retained"
        );
        for label in ["开启定时预热", "停用定时预热"] {
            assert!(h.get(Role::Button, label).node.is_disabled(), "{label}");
        }
        assert!(!h
            .get(Role::Button, "读取 / 刷新设备任务")
            .node
            .is_disabled());
        assert!(!h.get(Role::Button, "立即预热").node.is_disabled());
        assert!(!h.get(Role::Button, "复制 CLI 恢复原文").node.is_disabled());
        h.click(Role::Tab, "跨设备协调");
        for label in ["设为主设备", "跟随此主设备"] {
            assert!(h.get(Role::Button, label).node.is_disabled(), "{label}");
        }
        assert!(!h.get(Role::Button, "复制 CLI 恢复原文").node.is_disabled());
        h.click(Role::Tab, "AGY 重试");
        assert!(h.find(Role::Button, "开启定时预热").is_none());
        assert!(!h
            .get(Role::Button, "读取 / 刷新设备任务")
            .node
            .is_disabled());
    }
}
