//! Native operations summary and bounded detail page. Explicit confirmation for service/recovery writes.
use crate::{
    commands::{self, CheckedDevice},
    model::{Model, Pending},
};
use acct_protocol::agy_repair::{
    AgyRepairHealth, AgyRepairPlan, AgyRepairResult, AgyRepairTarget, AgyRepairTargetsData,
};
use acct_protocol::{
    AccountProvider, CheckStatus, DesktopResumeLeaseFailure, DesktopResumeLeaseInspection,
    DesktopResumeLeasePhase, DesktopResumeLeaseReleaseReceipt, DesktopResumeLeaseState, DoctorData,
    HostInfo, HostRelation, JobResumePlan, JobsListData, ReadKnowledge, RecoverData,
    RecoveryAdvice, RecoveryApplyReceipt, RecoveryInspection, RecoveryReason, RecoveryScope,
    RecoverySourceKind, RecoveryState, ServiceAction, ServiceData, WakeupPlanData,
};
use acct_transport::{
    discovery::DeviceState,
    fleet::{NodeCallOutcome, NodeSnapshot},
    ManagedNode,
};
use cpui::Ui;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone, Copy, PartialEq)]
enum Tab {
    #[default]
    Issues,
    Services,
    Jobs,
}

#[derive(Clone)]
enum Action {
    InspectRecovery(AccountProvider, Box<HostInfo>),
    InspectResumeLease(Box<HostInfo>),
    ReleaseResumeLease(Box<ResumeLeaseReview>, bool),
    Recover(Box<RecoveryReview>),
    RepairTargets,
    RepairPrepare(String),
    RepairApply(AgyRepairPlan),
    Service(AccountProvider, ServiceAction),
    Doctor,
    Jobs,
    JobPlan { id: String, offline: bool },
    Wakeup { offline: bool },
}
#[derive(Clone)]
struct RecoveryReview {
    device: CheckedDevice,
    host: HostInfo,
    inspection: RecoveryInspection,
}
#[derive(Clone)]
struct ResumeLeaseReview {
    device: CheckedDevice,
    host: HostInfo,
    inspection: DesktopResumeLeaseInspection,
    read_at: std::time::Instant,
    explicit_review: bool,
}
impl ResumeLeaseReview {
    fn release_ready(&self, confirmed_stopped: bool) -> bool {
        self.explicit_review
            && acct_protocol::valid_desktop_resume_lease_inspection(&self.inspection)
            && self.inspection.can_release
            && self.read_at.elapsed() <= std::time::Duration::from_secs(120)
            && confirmed_stopped == self.inspection.requires_confirmed_stopped
    }
}
fn checked_resume_lease(
    expected: &CheckedDevice,
    host: &HostInfo,
) -> Result<DesktopResumeLeaseInspection, String> {
    let response = commands::maintenance::desktop_resume_lease_inspect_checked(expected)?;
    if !commands::switch_intent::confirmed_response(&response, host, &["jobs resume-lease-inspect"])
    {
        if response
            .evidence
            .iter()
            .filter_map(|e| e.error.as_ref())
            .any(|e| e.code == "UNSUPPORTED_ARGUMENT")
        {
            return Err("目标 acct 不支持独立续跑围栏检查；请升级原设备 CLI 后重新只读检查。不会改用共用恢复命令。".into());
        }
        return Err("未取得原设备的 Codex 续跑围栏强回执。若目标 acct 为旧版，请升级后只读检查；若连接或设备身份变化，请恢复原目标，不要释放或重跑任务。".into());
    }
    response
        .data
        .filter(acct_protocol::valid_desktop_resume_lease_inspection)
        .ok_or_else(|| "续跑围栏证据不完整；只能继续只读检查。".into())
}
fn resume_release_verified(
    result: &NodeCallOutcome<DesktopResumeLeaseReleaseReceipt>,
    host: &HostInfo,
    binding: &str,
) -> bool {
    commands::switch_intent::confirmed_response(result, host, &["jobs resume-lease-release"])
        && result.data.as_ref().is_some_and(|r| {
            acct_protocol::valid_desktop_resume_lease_release_receipt(r)
                && r.review_binding == binding
        })
}
fn resume_lease_diagnostic(review: &ResumeLeaseReview, stopped: bool) -> String {
    let endpoint = acct_transport::redact::redact_text(&review.device.node.target.endpoint(), &[]);
    let configuration =
        acct_transport::redact::redact_text(&review.device.configured_acct_label(), &[]);
    let mut guide=format!("原连接：{endpoint}\n原 acct 配置：{configuration}\n在原设备/用户/登录目录只读检查：acct --json jobs resume-lease-inspect");
    let Some(binding) = review
        .inspection
        .review_binding
        .as_deref()
        .filter(|v| acct_protocol::valid_desktop_resume_lease_binding(v))
    else {
        return guide;
    };
    guide.push_str(&format!("\n原检查世代：{binding}"));
    if !review.explicit_review {
        guide.push_str("\n仅为回读证据；如需另一笔解除，必须重新进行明确只读检查。");
    } else if review.inspection.requires_confirmed_stopped && !stopped {
        guide
            .push_str("\n原任务停止条件未确认，不提供解除命令。先在原设备确认原续跑任务确已停止。");
    } else {
        let flag = if review.inspection.requires_confirmed_stopped {
            " --confirmed-stopped"
        } else {
            ""
        };
        guide.push_str(&format!("\n仅重新只读核对且原世代仍匹配时的解除命令：acct --json jobs resume-lease-release {binding}{flag}"));
    }
    guide.push_str("\n回执不确定时先只读检查；勿盲目重发、重跑原任务或换登录目录。");
    guide
}
fn resume_phase_text(phase: DesktopResumeLeasePhase) -> &'static str {
    use DesktopResumeLeasePhase::*;
    match phase {
        Prepared => "预备运行",
        DispatchPending => "派发结果待确认",
        Armed => "原生启动前已设围栏",
        AbortedBeforeNative => "已确认未启动原生任务",
        LaunchPending => "原生启动待确认",
        Running => "原生任务运行记录",
        Ended => "原生任务已记录结束",
        Released => "已解除原续跑围栏",
    }
}
fn resume_failure_text(reason: DesktopResumeLeaseFailure) -> &'static str {
    use DesktopResumeLeaseFailure::*;
    match reason {
        SupervisorStartFailed => "监督进程启动失败。检查原设备 acct 版本、执行权限和进程环境。",
        SupervisorIdentityUnconfirmed => "监督进程身份未确认。读取原任务与进程状态，勿再次派发。",
        SelectionChanged => "原账号/登录目录选择变化。核对原设备与原账号，不要续跑另一授权。",
        ProgramUnavailableOrChanged => "原 Codex 程序不可用或版本变化。核对原可执行文件和版本。",
        GrantUnavailable => "原授权无法核实。先核对原账号授权；不要替换当前登录来强行续跑。",
        ReceiptOrNativeVersionChanged => "回执或原生程序版本变化。先读取原设备/版本证据。",
        ProcessBoundaryUnavailable => "无法核实进程归属与边界。用原系统查看进程及原任务。",
        GrantFenceUnavailable => "授权围栏不可用。核对原登录目录与恢复标记，勿手动删除。",
        NativeSpawnUncertain => "原生任务可能已启动。先确认原会话和进程是否仍运行。",
        NativeProcessObservationUnknown => "无法确认原任务进程状态；不能当作空闲。",
        NativeExitNonzero => "原生任务返回非零结果。先查看原会话和运行记录，勿自动重放。",
        NativeReadbackUnknown => "原生退出后的状态未核实。只读核对原任务与围栏。",
    }
}
fn resume_state_text(state: DesktopResumeLeaseState) -> &'static str {
    use DesktopResumeLeaseState::*;
    match state {
        NoRecord => "未找到续跑记录；不代表所有 Codex 进程空闲。",
        Active => "原续跑任务或监督进程仍活动；不可解除或重复续跑。",
        BusyOrUnknown => "原上下文被占用或结果未知；原任务可能仍活动。",
        PendingReview => "原围栏待人工核对；先核实原任务状态，符合条件才可解除。",
        PreviousBootReview => "记录属于上次系统启动；该次启动已结束，仍需核对并明确解除原围栏。",
        Unknown => "围栏或任务证据未知；不要当作空闲、删除文件或重放任务。",
        Clear => "原续跑记录已处于终态；不表示其它任务或共享登录都已空闲。",
    }
}

fn checked_recovery(
    expected: &CheckedDevice,
    host: &HostInfo,
    provider: AccountProvider,
) -> Result<RecoveryInspection, String> {
    let response = commands::maintenance::recovery_inspect_checked(expected, provider)?;
    let label = match provider {
        AccountProvider::Codex => "recovery inspect codex",
        AccountProvider::Agy => "recovery inspect agy",
    };
    if !commands::switch_intent::confirmed_response(&response, host, &[label]) {
        return Err("原设备恢复检查未得到强身份回执。请刷新或升级目标 acct。".into());
    }
    response
        .data
        .filter(|r| r.provider == provider && acct_protocol::valid_recovery_inspection(r))
        .ok_or_else(|| "恢复检查回执不能确认。".into())
}
// Recovery touches only this provider's shared journal and native fence.
// Isolated run/handoff evidence remains visible, but is not a shared CAS input.
fn same_shared_sources(left: &RecoveryInspection, right: &RecoveryInspection) -> bool {
    if left.provider != right.provider
        || !acct_protocol::valid_recovery_inspection(left)
        || !acct_protocol::valid_recovery_inspection(right)
    {
        return false;
    }
    let shared = |r: &acct_protocol::RecoverySource| r.scope == RecoveryScope::Shared;
    left.sources.iter().filter(|r| shared(r)).all(|old| {
        right
            .sources
            .iter()
            .filter(|r| shared(r))
            .any(|new| new == old)
    }) && left.sources.iter().filter(|r| shared(r)).count()
        == right.sources.iter().filter(|r| shared(r)).count()
}
fn same_shared_recovery(left: &RecoveryInspection, right: &RecoveryInspection) -> bool {
    left.can_review_shared_recovery()
        && right.can_review_shared_recovery()
        && left.review_binding == right.review_binding
        && same_shared_sources(left, right)
}
fn recovery_apply_label(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Codex => "recovery apply codex",
        AccountProvider::Agy => "recovery apply agy",
    }
}
fn verified_apply_receipt(
    result: &NodeCallOutcome<RecoveryApplyReceipt>,
    host: &HostInfo,
    provider: AccountProvider,
    binding: &str,
) -> bool {
    commands::switch_intent::confirmed_response(result, host, &[recovery_apply_label(provider)])
        && result
            .data
            .as_ref()
            .is_some_and(|r| acct_protocol::valid_recovery_apply_receipt(r, provider, binding))
}
fn verified_recovery_completion(
    provider: AccountProvider,
    receipt: &RecoverData,
    after: &RecoveryInspection,
) -> bool {
    // AGY's existing CLI calls the no-journal result "clean"; Codex calls it "clear".
    let exact = matches!(
        (provider, receipt.recovered, receipt.status.as_str()),
        (_, true, "recovered")
            | (AccountProvider::Codex, false, "clear")
            | (AccountProvider::Agy, false, "clean")
    );
    receipt.provider == provider
        && after.provider == provider
        && exact
        && acct_protocol::valid_recovery_inspection(after)
        && after.shared_state() == RecoveryState::Clear
}
// Called only after an exact recovery-apply receipt and same-host Clear readback.
fn recovery_interruption_feedback(r: &RecoverData) -> Option<(String, String)> {
    if r.provider != AccountProvider::Agy || !r.recovered || r.status != "recovered" {
        return None;
    }
    let fields = r.details.as_ref()?.as_object()?;
    if fields.len() != 1 {
        return None;
    }
    let rows = fields.get("interrupted_pids")?.as_array()?;
    if rows.len() > 4096 {
        return None;
    }
    let pids: Vec<u32> = rows
        .iter()
        .map(|v| u32::try_from(v.as_u64()?).ok().filter(|pid| *pid > 0))
        .collect::<Option<_>>()?;
    let summary = if pids.is_empty() {
        "原事务未记录中断的 PID。".into()
    } else {
        let preview = pids
            .iter()
            .take(8)
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let list = if pids.len() > 8 {
            format!("共 {} 条，前 8 条：{preview}（完整明细可复制）", pids.len())
        } else {
            preview
        };
        format!("原事务记录曾中断的 PID：{list}。这不表示本次恢复又停止了这些进程；如需接续，请先核对原会话。")
    };
    let diagnostic = format!(
        "AGY 原事务中断记录（不是本次恢复新停进程的证明）\n{}\n如需接续，请核对原会话。",
        serde_json::json!({"interrupted_pids":pids})
    );
    Some((summary, diagnostic))
}
fn recovery_result_with_postcheck(
    mut result: NodeCallOutcome<RecoveryApplyReceipt>,
    host: &HostInfo,
    provider: AccountProvider,
    binding: &str,
    post: Option<NodeCallOutcome<RecoveryInspection>>,
) -> NodeCallOutcome<RecoveryApplyReceipt> {
    use acct_transport::fleet::{CallCertainty, CallEvidence, CallStage};
    let actual_ok = verified_apply_receipt(&result, host, provider, binding);
    let was_ok = result.ok;
    let verified = post.as_ref().is_some_and(|read| {
        let label = match provider {
            AccountProvider::Codex => "recovery inspect codex",
            AccountProvider::Agy => "recovery inspect agy",
        };
        actual_ok
            && commands::switch_intent::confirmed_response(read, host, &[label])
            && result
                .data
                .as_ref()
                .zip(read.data.as_ref())
                .is_some_and(|(receipt, after)| {
                    verified_recovery_completion(provider, &receipt.result, after)
                })
    });
    if let Some(post) = post {
        result.evidence.extend(post.evidence);
    }
    if verified {
        result.evidence.push(CallEvidence::derived(
            CallCertainty::ConfirmedSuccess,
            CallStage::Aggregate,
            None,
            None,
        ));
    } else if was_ok {
        result.ok = false;
        result.data = None;
        result.error =
            Some("恢复回执或独立复查终态未核实。请在原设备只读检查，不要重复恢复。".into());
        result.evidence.push(CallEvidence::derived(
            CallCertainty::Uncertain,
            CallStage::Boundary,
            None,
            Some(acct_protocol::ErrorInfo {
                code: "TRANSPORT_RESPONSE_UNVERIFIED".into(),
                message:
                    "Recovery completion could not be verified against the independent readback"
                        .into(),
                details: None,
            }),
        ));
    }
    result
}
impl Action {
    fn title(&self) -> String {
        match self {
            Self::RepairTargets => "读取 AGY 已保存的恢复候选".into(),
            Self::RepairPrepare(_) => "预览 AGY 凭据冲突修复".into(),
            Self::RepairApply(plan) => format!("修复 AGY 凭据至 {}", plan.target.alias),
            Self::InspectResumeLease(_) => "只读检查 Codex 长时续跑围栏".into(),
            Self::ReleaseResumeLease(..) => "解除已核对的 Codex 续跑围栏".into(),
            Self::InspectRecovery(p, _) => format!("只读检查 {} 恢复状态", provider(*p)),
            Self::Recover(review) => {
                format!("恢复 {} 未结事务", provider(review.inspection.provider))
            }
            Self::Service(p, a) => format!(
                "{} {}",
                provider(*p),
                match a {
                    ServiceAction::Status => "凭据体检",
                    ServiceAction::Start => "启动",
                    ServiceAction::Stop => "停止",
                    ServiceAction::Restart => "重启",
                    ServiceAction::Logs => "日志",
                    ServiceAction::Upgrade => "升级",
                    ServiceAction::EnableLinger => "开启后台保活",
                }
            ),
            Self::Doctor => "设备体检".into(),
            Self::Jobs => "读取作业绑定".into(),
            Self::JobPlan { .. } => "生成作业接续计划".into(),
            Self::Wakeup { .. } => "生成唤醒计划".into(),
        }
    }
    fn requires_confirmation(&self) -> bool {
        matches!(
            self,
            Self::Recover(_)
                | Self::ReleaseResumeLease(..)
                | Self::RepairApply(_)
                | Self::Service(
                    _,
                    ServiceAction::Start
                        | ServiceAction::Stop
                        | ServiceAction::Restart
                        | ServiceAction::Upgrade
                        | ServiceAction::EnableLinger
                )
        )
    }
}
fn provider(p: AccountProvider) -> &'static str {
    match p {
        AccountProvider::Codex => "Codex",
        AccountProvider::Agy => "AGY",
    }
}

enum Reply {
    Recovery(RecoverData),
    RecoveryInspection(Box<RecoveryReview>),
    ResumeLeaseInspection(Box<ResumeLeaseReview>),
    ResumeLeaseReleased(Option<Box<ResumeLeaseReview>>, String),
    RepairTargets(AgyRepairTargetsData),
    RepairPlan(AgyRepairPlan),
    Repaired(AgyRepairResult),
    Service(AccountProvider, ServiceData),
    Doctor(DoctorData, Option<String>),
    Jobs(JobsListData),
    Plan(JobResumePlan),
    Wakeup(WakeupPlanData),
}
fn data<T>(outcome: NodeCallOutcome<T>) -> Result<T, String> {
    if !outcome.ok {
        return Err(crate::commands::call_failure(&outcome));
    }
    outcome
        .data
        .ok_or_else(|| "设备返回缺少结果，无法确认操作完成。".into())
}
fn check_node(node: &ManagedNode) -> Result<(), String> {
    if commands::list_nodes()?
        .iter()
        .any(|n| n == node && n.enabled)
    {
        Ok(())
    } else {
        Err("设备配置已更改，请刷新后再操作。".into())
    }
}
fn run(node: ManagedNode, action: Action, expected: &CheckedDevice) -> Result<Reply, String> {
    check_node(&node)?;
    let id = node.id.clone();
    match action {
        Action::RepairTargets => {
            commands::maintenance::list_agy_repair_targets(expected).map(Reply::RepairTargets)
        }
        Action::RepairPrepare(credential) => {
            commands::maintenance::prepare_agy_repair(expected, &credential).map(Reply::RepairPlan)
        }
        Action::RepairApply(plan) => {
            commands::maintenance::apply_agy_repair(expected, &plan).map(Reply::Repaired)
        }
        Action::InspectResumeLease(host) => {
            let inspection = checked_resume_lease(expected, &host)?;
            Ok(Reply::ResumeLeaseInspection(Box::new(ResumeLeaseReview {
                device: expected.clone(),
                host: *host,
                inspection,
                read_at: std::time::Instant::now(),
                explicit_review: true,
            })))
        }
        Action::ReleaseResumeLease(review, confirmed_stopped) => {
            if &review.device != expected
                || !review.release_ready(confirmed_stopped)
                || checked_resume_lease(expected, &review.host)? != review.inspection
            {
                return Err(
                    "原设备、续跑阶段或检查世代已变化。本次未派发；请重新只读检查。".into(),
                );
            }
            let binding = review
                .inspection
                .review_binding
                .as_deref()
                .ok_or("没有有效的原围栏检查世代。")?;
            let id = commands::maintenance::begin_desktop_resume_lease_release(
                expected,
                binding,
                confirmed_stopped,
            )?;
            let result = commands::maintenance::desktop_resume_lease_release_checked(
                expected,
                binding,
                confirmed_stopped,
            );
            let verified = result
                .as_ref()
                .is_ok_and(|r| resume_release_verified(r, &review.host, binding));
            if !verified {
                let message=format!("原围栏解除结果未核实。可能已执行；只读核对原设备，勿重复解除或重跑任务。\n原操作：{id}\n{}",resume_lease_diagnostic(&review,confirmed_stopped));
                commands::maintenance::finish_desktop_resume_lease_release(
                    expected, &id, binding, false, &message,
                );
                return Err(message);
            }
            // Verified receipt confirms only the reviewed original release. A
            // subsequent lease may already exist, and must not be released.
            let after = checked_resume_lease(expected, &review.host).ok();
            let message=match after.as_ref().map(|r|r.state){
                Some(DesktopResumeLeaseState::NoRecord|DesktopResumeLeaseState::Clear)=>"已确认原续跑围栏解除；独立回读当前无待处理续跑记录。未停止进程、未重跑作业；其它账号与任务状态仍需独立核对。",
                Some(_)=>"已确认原续跑围栏解除，但当前回读存在新的或未核实的记录。仅原世代已解除；请重新只读核对当前状态，不要再使用原检查世代。",
                None=>"已确认原续跑围栏解除回执；原设备当前状态未获独立强回执。不能确认所有围栏已清。请只读核对，勿重发原检查世代。"
            }.to_owned();
            commands::maintenance::finish_desktop_resume_lease_release(
                expected, &id, binding, true, &message,
            );
            let readback = after.map(|inspection| {
                Box::new(ResumeLeaseReview {
                    device: expected.clone(),
                    host: review.host.clone(),
                    inspection,
                    read_at: std::time::Instant::now(),
                    explicit_review: false,
                })
            });
            Ok(Reply::ResumeLeaseReleased(readback, message))
        }
        Action::InspectRecovery(p, host) => {
            let inspection = checked_recovery(expected, &host, p)?;
            Ok(Reply::RecoveryInspection(Box::new(RecoveryReview {
                device: expected.clone(),
                host: *host,
                inspection,
            })))
        }
        Action::Recover(review) => {
            let p = review.inspection.provider;
            if &review.device != expected
                || !review.inspection.can_review_shared_recovery()
                || !same_shared_recovery(
                    &review.inspection,
                    &checked_recovery(expected, &review.host, p)?,
                )
            {
                return Err("原设备、恢复来源或事务已变，请重新只读检查；未发送恢复。".into());
            }
            let binding = review
                .inspection
                .review_binding
                .as_deref()
                .ok_or("原检查缺少事务世代绑定，请重新只读检查。")?;
            let raw = commands::maintenance::recovery_apply_checked(expected, p, binding)?;
            // Only an exact new apply receipt from the original host licenses
            // one read-only terminal-state inspection. No legacy recover, no retry.
            let post = if verified_apply_receipt(&raw, &review.host, p, binding) {
                commands::maintenance::recovery_inspect_checked(expected, p).ok()
            } else {
                None
            };
            let result = recovery_result_with_postcheck(raw, &review.host, p, binding, post);
            commands::maintenance::record_recovery_outcome(expected, p, binding, &result);
            if !result.ok {
                return Err(format!(
                    "恢复终态未核实；请在原设备只读检查，不要重复恢复。{}",
                    commands::call_failure(&result)
                ));
            }
            Ok(Reply::Recovery(data(result)?.result))
        }
        Action::Service(p, a) => {
            let result = commands::maintenance::service_checked(
                expected,
                p,
                a,
                (a == ServiceAction::Logs).then_some(200),
            )?;
            let s = data(result)?;
            if s.action != a {
                return Err("服务操作回执不符，请刷新实际状态后核对。".into());
            }
            Ok(Reply::Service(p, s))
        }
        Action::Doctor => {
            let r = commands::query_doctor(node)?;
            let status = if r.ok {
                None
            } else {
                Some(r.error.unwrap_or("存在未通过的体检项。".into()))
            };
            let checks = r
                .data
                .ok_or_else(|| status.clone().unwrap_or("体检没有返回检查项。".into()))?;
            Ok(Reply::Doctor(checks, status))
        }
        Action::Jobs => Ok(Reply::Jobs(data(commands::jobs_list(id, Some(100))?)?)),
        Action::JobPlan { id: job, offline } => {
            let p = data(commands::jobs_resume(id, job.clone(), offline)?)?;
            if p.job_id != job {
                return Err("作业接续计划与所选作业不符。".into());
            }
            Ok(Reply::Plan(p))
        }
        Action::Wakeup { offline } => Ok(Reply::Wakeup(data(commands::wakeup_plan(id, offline)?)?)),
    }
}
#[derive(Default)]
struct View {
    expected: Option<CheckedDevice>,
    doctor: Option<DoctorData>,
    logs: Vec<String>,
    credential_health: Option<String>,
    repair_targets: Option<AgyRepairTargetsData>,
    repair_plan: Option<AgyRepairPlan>,
    repair_expected: Option<CheckedDevice>,
    recovery_review: Option<Box<RecoveryReview>>,
    resume_lease_review: Option<Box<ResumeLeaseReview>>,
    resume_stopped: bool,
    resume_lease_diagnostic: Option<String>,
    recovery_interruption_diagnostic: Option<String>,
    jobs: Option<JobsListData>,
    plan: Option<JobResumePlan>,
    wakeup: Option<WakeupPlanData>,
    message: Option<String>,
}

pub struct Ops {
    tab: Tab,
    expanded: bool,
    // An explicit recovery request may come from a background banner owned by
    // a different device than the current workbench route.
    explicit_target: Option<CheckedDevice>,
    explicit_invalidated: bool,
    seen: BTreeSet<String>,
    selected: String,
    views: BTreeMap<String, View>,
    pending: Option<(CheckedDevice, Action, Pending<Reply>)>,
    confirm: Option<(ManagedNode, Action, CheckedDevice)>,
    offline: bool,
}
impl Default for Ops {
    fn default() -> Self {
        Self {
            tab: Tab::Issues,
            expanded: false,
            explicit_target: None,
            explicit_invalidated: false,
            seen: BTreeSet::new(),
            selected: String::new(),
            views: BTreeMap::new(),
            pending: None,
            confirm: None,
            offline: true,
        }
    }
}
fn agy_service(name: &str) -> bool {
    matches!(
        name,
        "antigravity-desktop" | "antigravity-cli-daemon.service"
    )
}
impl Ops {
    pub(crate) fn open_issues(&mut self, target: CheckedDevice) {
        self.confirm = None;
        self.selected = target.node.id.clone();
        self.explicit_target = Some(target);
        self.explicit_invalidated = false;
        self.tab = Tab::Issues;
        self.expanded = true;
    }
    pub(crate) fn agy_repair_target_platform(
        node: &ManagedNode,
        snapshot: Option<&NodeSnapshot>,
    ) -> bool {
        windows(node, snapshot)
    }
    pub(crate) fn can_read_agy_saved_targets(model: &Model, node: &ManagedNode) -> bool {
        allowed(model, node, &Action::RepairTargets)
    }
    // An explicit one-shot request from the AGY conflict page. Reuse the
    // existing checked-device read path, never select or prepare a grant here.
    pub(crate) fn open_agy_saved_targets(&mut self, model: &mut Model, target: CheckedDevice) {
        self.open_issues(target);
        self.verify_explicit(model);
        let Some(node) = model
            .nodes
            .iter()
            .find(|n| self.in_scope(model, n))
            .cloned()
        else {
            model.report("原设备已变化，请重新选择并核对。");
            return;
        };
        if self.pending.is_some() || !Self::can_read_agy_saved_targets(model, &node) {
            model.report("暂不能读取原设备的恢复目标，请先核对设备连接、版本或等待当前操作结束。");
            return;
        }
        self.request(model, node, Action::RepairTargets);
    }
    pub fn expanded(&self) -> bool {
        self.expanded
    }

    pub fn has_explicit_target(&self) -> bool {
        self.explicit_target.is_some()
    }

    fn in_scope(&self, model: &Model, node: &ManagedNode) -> bool {
        if let Some(target) = &self.explicit_target {
            !self.explicit_invalidated && target.matches_current(node, &model.preferences)
        } else {
            model.selected.as_ref().is_none_or(|id| id == &node.id)
        }
    }

    fn verify_explicit(&mut self, model: &Model) {
        if self.explicit_target.as_ref().is_some_and(|target| {
            !model
                .nodes
                .iter()
                .any(|node| target.matches_current(node, &model.preferences))
        }) {
            // Do not revive an old review if an ID is later reused or its
            // previous configuration is restored. The user must reopen it.
            self.explicit_invalidated = true;
            self.confirm = None;
        }
    }

    pub fn close(&mut self) {
        self.expanded = false;
        self.explicit_target = None;
        self.explicit_invalidated = false;
        // A confirmation not yet submitted is dismissed, as before. The
        // pending worker and its exact original target remain owned by Ops.
        self.confirm = None;
    }

    pub fn update(&mut self, model: &mut Model) {
        self.verify_explicit(model);
        let scoped: Vec<_> = model
            .nodes
            .iter()
            .filter(|n| self.in_scope(model, n))
            .collect();
        let mut issues = BTreeSet::new();
        for node in scoped {
            if !node.enabled {
                continue;
            }
            if let Some(s) = model.snapshot(&node.id) {
                for p in [AccountProvider::Codex, AccountProvider::Agy] {
                    if crate::quota_history::shared_state(s, p) != RecoveryState::Clear {
                        issues.insert(format!("{}:recover:{p:?}", node.id));
                    }
                }
                if let Some(status) = &s.status.data {
                    for tx in &status.pending_transactions {
                        issues.insert(format!("{}:{:?}:{}", node.id, tx.provider, tx.id));
                    }
                    if status.providers.agy.error.is_some() {
                        issues.insert(format!("{}:agy-credential", node.id));
                    }
                }
                if let Some(d) = &s.doctor.data {
                    for c in &d.checks {
                        if c.status == CheckStatus::Fail {
                            issues.insert(format!("{}:{:?}", node.id, c.check));
                        }
                    }
                }
            }
        }
        if issues.difference(&self.seen).next().is_some() && !self.expanded {
            // Discover and surface new issues without hijacking the user's
            // current page. The summary badge remains visible until reviewed.
            self.tab = Tab::Issues;
        }
        self.seen = issues;
        self.views.retain(|_, v| {
            v.expected.as_ref().is_some_and(|target| {
                model
                    .nodes
                    .iter()
                    .any(|node| target.matches_current(node, &model.preferences))
            })
        });
        for view in self.views.values_mut() {
            if view.repair_expected.as_ref().is_some_and(|expected| {
                !model
                    .nodes
                    .iter()
                    .any(|n| expected.matches_current(n, &model.preferences))
            }) {
                view.repair_targets = None;
                view.repair_plan = None;
                view.repair_expected = None;
            }
        }
        let outcome = self.pending.as_mut().and_then(|(_, _, p)| p.poll());
        let Some(outcome) = outcome else {
            return;
        };
        let (target, action, _) = self.pending.take().expect("polled pending");
        let node = target.node.clone();
        if !model
            .nodes
            .iter()
            .any(|current| target.matches_current(current, &model.preferences))
        {
            model.report(format!(
                "{} 的{}已返回，但连接已变化，请重新读取。",
                node.name,
                action.title()
            ));
            return;
        }
        let view = self.views.entry(node.id.clone()).or_default();
        view.expected = Some(target);
        match outcome {
            Err(error) => {
                if let Action::ReleaseResumeLease(review, stopped) = &action {
                    view.resume_lease_diagnostic = Some(resume_lease_diagnostic(review, *stopped));
                }
                view.message = Some(error);
                if action.requires_confirmation() {
                    model.refresh_node(&node.id);
                }
            }
            Ok(reply) => match reply {
                Reply::RepairTargets(data) => {
                    view.message = Some(if data.targets.is_empty() {
                        "本次未返回已保存的 AGY 恢复目标；这不证明当前没有账号或登录。请先核对原设备。若确无可用记录，再用原厂 AGY 完成所需账号的登录后重新体检。"
                            .into()
                    } else {
                        "已读取独立恢复名单，当前激活账号仍未知。请明确选择已保存目标并核对计费路线，再预览。".into()
                    });
                    view.repair_targets = Some(data);
                }
                Reply::RepairPlan(plan) => {
                    view.message = Some(
                        "恢复预览已返回。请查看选定账号与冲突原因后确认；尚未更改凭据。".into(),
                    );
                    view.repair_plan = Some(plan);
                }
                Reply::Repaired(result) => {
                    view.repair_targets = None;
                    view.repair_plan = None;
                    view.repair_expected = None;
                    view.credential_health = None;
                    view.message=Some(format!("已恢复到 {}，保留 {} 个其他不同授权（含已经存在的记录）。请再次体检并启动原厂 AGY 核对登录；本次未验证远程授权。",result.target.alias,result.archived_sources));
                    if model
                        .snapshot(&node.id)
                        .is_some_and(crate::quota_history::authoritative)
                    {
                        model.refresh_provider(&node.id, AccountProvider::Agy);
                    } else {
                        // The operator may have recovered from an acct status error;
                        // a trustworthy full device baseline is now needed.
                        model.refresh_node(&node.id);
                    }
                }
                Reply::ResumeLeaseInspection(review) => {
                    view.resume_lease_review = Some(review);
                    view.resume_stopped = false;
                    view.message =
                        Some("已只读核对 Codex 续跑围栏；没有恢复、解除或重跑任务。".into());
                }
                Reply::ResumeLeaseReleased(after, message) => {
                    if let Action::ReleaseResumeLease(original, _) = &action {
                        let mut original = (**original).clone();
                        original.explicit_review = false;
                        view.resume_lease_diagnostic =
                            Some(resume_lease_diagnostic(&original, false));
                    }
                    // Only explicit fresh inspection can enable another release.
                    view.resume_lease_review = after;
                    view.resume_stopped = false;
                    view.message = Some(message);
                }
                Reply::RecoveryInspection(review) => {
                    view.message = Some("只读检查已返回；没有修改账号文件。".into());
                    view.recovery_review = Some(review);
                }
                Reply::Recovery(r) => {
                    view.recovery_review = None;
                    view.message = Some(if r.recovered {
                        format!(
                            "{} 事务已处理，独立复查确认共用登录无待恢复标记。请核对当前登录。",
                            provider(r.provider)
                        )
                    } else {
                        format!("{} 共用恢复标记已清，独立复查确认无待恢复事务；本次未报告账号文件回滚。请核对当前登录。",provider(r.provider))
                    });
                    if let Some((summary, diagnostic)) = recovery_interruption_feedback(&r) {
                        if let Some(message) = view.message.as_mut() {
                            message.push('\n');
                            message.push_str(&summary);
                        }
                        view.recovery_interruption_diagnostic = Some(diagnostic);
                    }
                    // A scoped roster refresh cannot refresh recovery markers.
                    model.refresh_node(&node.id);
                }
                Reply::Service(p, s) => {
                    let text = match s.action {
                        ServiceAction::Status if p == AccountProvider::Agy => {
                            view.credential_health = Some(
                                s.details
                                    .as_ref()
                                    .and_then(credential_health)
                                    .unwrap_or_else(|| {
                                        "未返回凭据模式详情，请检查 acct 版本。".into()
                                    }),
                            );
                            "凭据体检已返回".into()
                        }
                        ServiceAction::Logs => {
                            view.logs = s
                                .logs
                                .iter()
                                .map(|l| acct_transport::redact::redact_text(l, &[]))
                                .collect();
                            "日志已更新".into()
                        }
                        ServiceAction::Start if !s.service.running => {
                            "已提交启动，但尚未确认服务运行。".into()
                        }
                        ServiceAction::Stop if s.service.running => {
                            "已提交停止，但仍检测到服务运行。".into()
                        }
                        ServiceAction::Upgrade => format!(
                            "升级回执已返回 · 版本 {}",
                            s.version.as_deref().unwrap_or("未读取")
                        ),
                        ServiceAction::EnableLinger => {
                            "后台保活操作已返回，请刷新状态核对。".into()
                        }
                        _ => format!(
                            "{}：{}",
                            provider(p),
                            if s.service.running {
                                "运行中"
                            } else {
                                "未运行"
                            }
                        ),
                    };
                    view.message = Some(text);
                    if s.action != ServiceAction::Status && s.action != ServiceAction::Logs {
                        model.refresh_node(&node.id);
                    }
                }
                Reply::Doctor(d, message) => {
                    view.doctor = Some(d);
                    view.message = message.or_else(|| Some("体检已返回。".into()));
                }
                Reply::Jobs(j) => {
                    view.jobs = Some(j);
                    view.plan = None;
                    view.message = Some("作业列表已更新。".into());
                }
                Reply::Plan(p) => {
                    view.plan = Some(p);
                    view.message = Some("接续计划已返回；没有启动任务。".into());
                }
                Reply::Wakeup(p) => {
                    view.wakeup = Some(p);
                    view.message = Some("唤醒计划已返回；没有启动任务。".into());
                }
            },
        }
        if action.requires_confirmation() {
            if let Some(message) = &view.message {
                model.report(format!("{} · {}", node.name, message));
            }
        }
    }
    fn start(
        &mut self,
        model: &mut Model,
        node: ManagedNode,
        action: Action,
        expected: CheckedDevice,
    ) {
        if self.pending.is_some()
            || !self.in_scope(model, &node)
            || !allowed(model, &node, &action)
            || !model
                .nodes
                .iter()
                .any(|current| expected.matches_current(current, &model.preferences))
            || !expected.matches_current(&node, &model.preferences)
        {
            return;
        }
        let n = node.clone();
        let act = action.clone();
        let view = self.views.entry(node.id.clone()).or_default();
        view.expected = Some(expected.clone());
        view.message = None;
        view.recovery_interruption_diagnostic = None;
        if matches!(
            action,
            Action::InspectResumeLease(_) | Action::ReleaseResumeLease(..)
        ) {
            view.resume_lease_review = None;
            view.resume_stopped = false;
            view.resume_lease_diagnostic = None;
        }
        if matches!(action, Action::InspectRecovery(..) | Action::Recover(_)) {
            view.recovery_review = None;
        }
        if matches!(
            action,
            Action::RepairTargets | Action::RepairPrepare(_) | Action::RepairApply(_)
        ) {
            if let Action::RepairApply(plan) = &action {
                if view.repair_plan.as_ref() != Some(plan) {
                    view.message = Some("当前恢复预览已变更，请重新选择确认。".into());
                    return;
                }
            }
            if matches!(action, Action::RepairTargets) {
                view.repair_targets = None;
            } else if view.repair_expected.as_ref() != Some(&expected) {
                view.repair_targets = None;
                view.repair_plan = None;
                view.message = Some("设备或 acct 程序已变化，请重新读取恢复候选。".into());
                return;
            }
            view.repair_plan = None;
            view.repair_expected = Some(expected.clone());
        }
        if matches!(action, Action::Service(_, ServiceAction::Status)) {
            view.credential_health = None;
        }
        if matches!(action, Action::Service(_, ServiceAction::Logs)) {
            view.logs.clear();
        }
        let target = expected.clone();
        match model.spawn(Some(&node.id), move || run(n, act, &expected)) {
            Ok(pending) => self.pending = Some((target, action, pending)),
            Err(error) => view.message = Some(error),
        }
    }
    fn request(&mut self, model: &mut Model, node: ManagedNode, action: Action) {
        if !self.in_scope(model, &node) || !allowed(model, &node, &action) || self.pending.is_some()
        {
            return;
        }
        // The repair preview already presents the exact target, conflict,
        // consequences and a single-use "确认恢复选定账号" action. Do not hide a
        // second redundant confirmation at the bottom of a long scroll area.
        self.confirm = None;
        let expected = CheckedDevice::new(&node, &model.preferences);
        if action.requires_confirmation() && !matches!(action, Action::RepairApply(_)) {
            self.confirm = Some((node, action, expected));
        } else {
            self.start(model, node, action, expected);
        }
    }
    fn render_resume_lease(
        &mut self,
        ui: &mut Ui<'_>,
        model: &mut Model,
        node: &ManagedNode,
        snapshot: &NodeSnapshot,
    ) {
        ui.separator();
        ui.text("Codex 长时续跑围栏").font_semibold();
        ui.text("与共用登录恢复分开。只检查原任务与围栏；不自动续跑、杀进程或清除授权。")
            .muted()
            .text_sm()
            .w_fill();
        if let Some(host) = snapshot
            .host
            .as_ref()
            .filter(|h| h.relation(h) == HostRelation::Confirmed)
        {
            self.action_button(
                ui,
                model,
                node,
                Action::InspectResumeLease(Box::new(host.clone())),
                "只读检查续跑围栏",
                false,
            );
        } else {
            ui.text("设备身份尚未核实；请刷新原连接并更新目标 acct，再只读检查。")
                .muted()
                .w_fill();
        }
        if let Some(guide) = self
            .views
            .get(&node.id)
            .and_then(|v| v.resume_lease_diagnostic.as_ref())
        {
            if ui
                .button("复制上一笔围栏核对指引")
                .outline()
                .small()
                .clicked()
            {
                ui.copy_text(guide.clone());
            }
        }
        let review = self
            .views
            .get(&node.id)
            .and_then(|v| v.resume_lease_review.as_ref())
            .filter(|r| {
                r.device.matches_current(node, &model.preferences)
                    && snapshot
                        .host
                        .as_ref()
                        .is_some_and(|h| r.host.relation(h) == HostRelation::Confirmed)
            })
            .cloned();
        if let Some(review) = review {
            let state = &review.inspection;
            ui.text(resume_state_text(state.state)).w_fill();
            if state.phase.is_none()
                && matches!(
                    state.state,
                    DesktopResumeLeaseState::BusyOrUnknown | DesktopResumeLeaseState::Unknown
                )
            {
                ui.text("原始续跑记录或围栏尚未确认；缺少阶段不表示围栏不存在。共用登录恢复必须另行检查。").muted().text_sm().w_fill();
            }
            if let Some(target) = state.target.as_ref().filter(|t| t.valid()) {
                ui.text(format!(
                    "原线程 {} · 中断轮次 {}",
                    target.thread_id, target.turn_id
                ))
                .selectable()
                .text_sm()
                .w_fill();
                ui.text(format!("创建时间（Unix 秒）{}；历史监督 / 子进程 PID：{} / {}（仅供辨认，不可凭 PID 结束进程）", target.created_at_unix, target.recorded_supervisor_pid.map_or_else(|| "未知".into(), |v| v.to_string()), target.recorded_child_pid.map_or_else(|| "未知".into(), |v| v.to_string()))).text_sm().w_fill();
                if target.grant_release_eligible == Some(false) {
                    ui.text("独立原生程序的安装来源未核实；本次原生输出不能授权解除旧授权围栏。请核对原任务，必要时重新授权，不要重发原轮次。").text_sm().w_fill();
                }
                if target.tree_ended {
                    ui.text("已确认本次受管进程树结束。").text_sm().w_fill();
                }
                if let Some(released) = target.original_grant_released {
                    ui.text(if released {
                        "原授权围栏已解除。"
                    } else {
                        "本次未解除原授权围栏；不要重试旧授权。"
                    })
                    .text_sm()
                    .w_fill();
                }
                if let Some(turn) = &target.observed_turn_id {
                    ui.text(format!("已观察到本次续接的新轮次：{turn}"))
                        .selectable()
                        .text_sm()
                        .w_fill();
                }
                ui.text(if target.native_succeeded {
                    "已核实原生成功结果。"
                } else {
                    "尚未核实原生成功结果。"
                })
                .text_sm()
                .w_fill();
            }
            if let Some(phase) = state.phase {
                ui.text(format!("实际阶段：{}", resume_phase_text(phase)))
                    .text_sm()
                    .w_fill();
            }
            if let Some(reason) = state.failure {
                ui.text(resume_failure_text(reason))
                    .muted()
                    .text_sm()
                    .w_fill();
            }
            if state.can_release {
                if let Some(binding) = state.review_binding.as_deref() {
                    ui.text(format_args!("原检查世代：{binding}"))
                        .selectable()
                        .text_sm()
                        .w_fill();
                }
                let mut stopped = self.views.get(&node.id).is_some_and(|v| v.resume_stopped);
                if state.requires_confirmed_stopped {
                    ui.text("必须先到原设备原会话核对并实际确认原任务已停止。LoginFerry 不会替你结束进程。").muted().w_fill();
                    ui.checkbox(&mut stopped, "我已核实原续跑任务已停止")
                        .disabled(self.pending.is_some());
                    if let Some(view) = self.views.get_mut(&node.id) {
                        view.resume_stopped = stopped;
                    }
                } else {
                    stopped = false;
                }
                if !review.explicit_review {
                    ui.text("当前状态仅来自解除后的独立回读；若需另一笔释放，必须重新选择只读检查并明确确认。").muted().text_sm().w_fill();
                }
                if !review.release_ready(stopped) {
                    ui.text("需满足停止条件且重新取得两分钟内原设备检查证据。")
                        .muted()
                        .text_sm()
                        .w_fill();
                }
                if ui.button("复制原围栏检查指引").outline().small().clicked() {
                    ui.copy_text(resume_lease_diagnostic(&review, stopped));
                }
                self.action_button(
                    ui,
                    model,
                    node,
                    Action::ReleaseResumeLease(review, stopped),
                    "确认解除原围栏",
                    false,
                );
            } else {
                ui.text("当前证据不允许解除。若旧 CLI 不支持，请升级原设备 acct；若仍活动或未知，请等待或核对原设备进程与会话。").muted().text_sm().w_fill();
            }
        }
        ui.separator();
    }
    fn action_button(
        &mut self,
        ui: &mut Ui<'_>,
        model: &mut Model,
        node: &ManagedNode,
        action: Action,
        label: &str,
        disabled: bool,
    ) {
        let blocked = disabled || self.pending.is_some() || !allowed(model, node, &action);
        if ui.button(label).small().disabled(blocked).clicked() {
            self.request(model, node.clone(), action);
        }
    }
    pub fn render_summary(&mut self, ui: &mut Ui<'_>, model: &Model) {
        self.verify_explicit(model);
        let scope: Vec<_> = model
            .nodes
            .iter()
            .filter(|n| self.in_scope(model, n))
            .cloned()
            .collect();
        let enabled = scope.iter().filter(|n| n.enabled).count();
        let connected = scope
            .iter()
            .filter(|n| {
                n.enabled
                    && model
                        .snapshot(&n.id)
                        .is_some_and(|s| s.connectivity.state == DeviceState::Ready)
            })
            .count();
        let pids: usize = scope
            .iter()
            .filter_map(|n| model.snapshot(&n.id))
            .filter_map(|s| s.status.data.as_ref())
            .flat_map(|s| s.processes.iter())
            .filter(|p| p.name == "codex")
            .map(|p| p.pids.len())
            .sum();
        let services: Vec<_> = scope
            .iter()
            .filter_map(|n| model.snapshot(&n.id))
            .filter_map(|s| s.status.data.as_ref())
            .flat_map(|s| s.services.iter())
            .filter(|s| agy_service(&s.name))
            .collect();
        let running = services.iter().filter(|s| s.running).count();
        let known = |p| {
            scope.iter().filter(|n| n.enabled).all(|n| {
                model
                    .snapshot(&n.id)
                    .and_then(|s| crate::quota_history::provider_overview(s, p))
                    .is_some_and(|e| e.processes == ReadKnowledge::Known)
            })
        };
        let codex_count = if known(AccountProvider::Codex) {
            pids.to_string()
        } else {
            "未知".into()
        };
        let agy_count = if known(AccountProvider::Agy) {
            format!("{running}/{}", services.len())
        } else {
            "未知".into()
        };
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let summary = if self.explicit_target.is_some() && scope.is_empty() {
                "原请求设备已移除或连接配置已变化".to_owned()
            } else {
                format!("已连接 {connected}/{enabled} · Codex 进程 {codex_count} · AGY 服务 {agy_count}")
            };
            ui.text(summary)
            .muted()
            .text_sm()
            .truncate()
            .w_fill();
            if self.pending.is_some() {
                ui.badge("运维处理中");
            }
            if !self.seen.is_empty() {
                ui.badge(format!("{} 项待处理", self.seen.len())).warning();
            }
            if !self.expanded && ui.button("运维详情").small().ghost()
                .aria_description("查看设备恢复与体检、进程服务和作业接续。")
                .clicked()
            {
                self.expanded = true;
            }
        });
    }

    pub fn render_detail(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            ui.heading("设备运维");
            ui.spacer();
            if ui
                .button("返回上一页")
                .small()
                .outline()
                .tooltip("返回原页面；已提交的操作仍会继续。")
                .aria_description("返回原页面；已提交的操作仍会继续。")
                .clicked()
            {
                self.close();
            }
        });
        if !self.expanded {
            return;
        }
        self.verify_explicit(model);
        let scope: Vec<_> = model
            .nodes
            .iter()
            .filter(|n| self.in_scope(model, n))
            .cloned()
            .collect();
        let choices: Vec<_> = scope
            .iter()
            .map(|n| (n.id.clone(), n.name.clone()))
            .collect();
        if let Some(target) = self.explicit_target.as_ref() {
            // No fallback to the current page or a replacement with the same ID.
            let id = &target.node.id;
            let Some((_, name)) = choices.iter().find(|(candidate, _)| candidate == id) else {
                self.confirm = None;
                let message = if model.nodes.iter().any(|node| &node.id == id) {
                    "原请求设备的连接配置已变化。请返回后核对原设备；不会改用其他设备。"
                } else {
                    "原请求设备已不存在。请返回后核对原设备；不会改用其他设备。"
                };
                ui.text(message).w_fill();
                return;
            };
            if self.selected != *id {
                self.selected = id.clone();
                self.confirm = None;
            }
            ui.text(format!("原请求设备：{name}")).font_bold().w_fill();
        } else {
            if choices.is_empty() {
                ui.text("暂无设备。").muted();
                return;
            }
            if !choices.iter().any(|(id, _)| id == &self.selected) {
                self.selected = choices[0].0.clone();
                self.confirm = None;
            }
            if ui
                .select(&mut self.selected, &choices)
                .aria_label("运维设备")
                .changed()
            {
                self.confirm = None;
            }
        }
        let Some(node) = scope.iter().find(|n| n.id == self.selected).cloned() else {
            return;
        };
        ui.row().gap(6).children(|ui| {
            for (tab, label) in [
                (Tab::Issues, "恢复与体检"),
                (Tab::Services, "进程与服务"),
                (Tab::Jobs, "作业接续"),
            ] {
                if self.tab == tab {
                    ui.button(label).small().primary();
                } else if ui.button(label).small().ghost().clicked() {
                    self.tab = tab;
                    self.confirm = None;
                }
            }
        });
        ui.scroll().w_fill().h_fill().gap(7).children(|ui| {
            match self.tab {
                Tab::Issues => self.issues(ui, model, &node),
                Tab::Services => self.services(ui, model, &node),
                Tab::Jobs => self.jobs(ui, model, &node),
            }
            if let Some((target, action, expected)) = self.confirm.clone() {
                if target != node || !expected.matches_current(&node,&model.preferences) {
                    self.confirm = None;
                } else {
                    ui.separator();
                    ui.text(format!(
                        "确认在 {}（{}）执行{}？",
                        node.name,
                        node.target.endpoint(),
                        action.title()
                    ))
                    .w_fill();
                    let hint = match action {
                        Action::ReleaseResumeLease(..) => "仅解除原设备已检查的续跑围栏世代；设备持锁重新核对。不会终止任何进程、重跑原任务、修改账号授权或清除其它恢复标记。",
                        Action::Recover(_) => "仅执行原设备、原登录目录已检查的事务标记世代。设备持锁重新核对；若标记被更换、处理或新增，将拒绝，必须重新只读检查。",
                        Action::RepairApply(_) => "将用已保存的确切授权恢复本机原生 CLI 与桌面文件。保留其他授权，不自动关闭应用、发起登录或删除凭据。",
                        Action::Service(_, ServiceAction::Stop | ServiceAction::Restart) => {
                            "可能中断正在运行的任务或会话。"
                        }
                        Action::Service(_, ServiceAction::Upgrade) => {
                            "将更新设备上的服务程序，请先结束正在运行的任务。"
                        }
                        Action::Service(_, ServiceAction::EnableLinger) => {
                            "服务可能在断开连接后继续运行。"
                        }
                        _ => "操作会改变目标设备的运行状态。",
                    };
                    ui.text(hint).muted().w_fill();
                    ui.row().gap(6).children(|ui| {
                        if ui
                            .button("确认执行")
                            .primary()
                            .disabled(self.pending.is_some() || !allowed(model, &node, &action))
                            .clicked()
                        {
                            self.confirm = None;
                            self.start(model, node.clone(), action, expected);
                        }
                        if ui.button("取消").small().clicked() {
                            self.confirm = None;
                        }
                    });
                }
            }
            if let Some((target, action, _)) = &self.pending {
                ui.text(format!("{} · {}…", target.node.name, action.title()))
                    .muted();
            }
            if let Some(message) = self.views.get(&node.id).and_then(|v| v.message.as_ref()) {
                ui.text(message).w_fill().selectable();
            }
            if let Some(diagnostic)=self.views.get(&node.id).and_then(|v|v.recovery_interruption_diagnostic.as_ref()) {
                if ui.button("复制原事务中断明细").small().outline().clicked() {
                    ui.copy_text(diagnostic.clone());
                }
            }
        });
    }
    fn issues(&mut self, ui: &mut Ui<'_>, model: &mut Model, node: &ManagedNode) {
        let snapshot = model.snapshot(&node.id).cloned();
        let windows_target = windows(node, snapshot.as_ref());
        ui.row().gap(6).items_center().children(|ui| {
            self.action_button(ui, model, node, Action::Doctor, "运行体检", false);
            if windows_target {
                self.action_button(
                    ui,
                    model,
                    node,
                    Action::Service(AccountProvider::Agy, ServiceAction::Status),
                    "Windows 凭据体检",
                    false,
                );
                self.action_button(
                    ui,
                    model,
                    node,
                    Action::RepairTargets,
                    "读取已保存的恢复候选",
                    false,
                );
            }
        });
        if windows_target {
            // This is the currently actionable recovery path; keep it before
            // lengthy diagnostics and old transactions in the compact panel.
            self.repair_credential(ui, model, node);
        }
        ui.heading("恢复未结事务");
        if ui
            .button("刷新独立恢复状态")
            .small()
            .outline()
            .disabled(model.demo || model.busy(Some(&node.id)) || !node.enabled)
            .clicked()
        {
            model.refresh_node(&node.id);
        }

        if let Some(s) = &snapshot {
            if s.status.data.is_none() {
                self.render_resume_lease(ui, model, node, s);
            }
            if s.status.data.is_some() {
                for p in [AccountProvider::Codex, AccountProvider::Agy] {
                    let state = crate::quota_history::shared_state(s, p);
                    ui.text(format!(
                        "{} 共用登录恢复：{}",
                        provider(p),
                        recovery_state_text(state)
                    ))
                    .font_semibold();
                    if let Some(e) = crate::quota_history::provider_overview(s, p) {
                        render_recovery_sources(ui, &e.recovery);
                    } else {
                        ui.text("未知：目标 acct 未提供独立恢复证据。请升级并刷新。")
                            .muted()
                            .text_sm()
                            .w_fill();
                    }
                    if let Some(host) = s
                        .host
                        .as_ref()
                        .filter(|h| h.relation(h) == HostRelation::Confirmed)
                    {
                        self.action_button(
                            ui,
                            model,
                            node,
                            Action::InspectRecovery(p, Box::new(host.clone())),
                            "只读检查恢复来源",
                            false,
                        );
                    }
                    if p == AccountProvider::Codex {
                        self.render_resume_lease(ui, model, node, s);
                    }
                    if let Some(review) = self
                        .views
                        .get(&node.id)
                        .and_then(|v| v.recovery_review.as_ref())
                        .filter(|r| {
                            r.inspection.provider == p
                                && r.device.matches_current(node, &model.preferences)
                        })
                        .cloned()
                    {
                        ui.text("原设备共用恢复检查").muted().text_sm().w_fill();
                        render_recovery_sources(ui, &review.inspection);
                        if let Some(binding) = review
                            .inspection
                            .review_binding
                            .as_deref()
                            .filter(|_| review.inspection.can_review_shared_recovery())
                        {
                            ui.text(format_args!("已核验标记世代：{binding}"))
                                .text_sm()
                                .selectable()
                                .w_fill();
                            if ui.button("复制检查世代").outline().small().clicked() {
                                let label = match p {
                                    AccountProvider::Codex => "codex",
                                    AccountProvider::Agy => "agy",
                                };
                                ui.copy_text(format!(
                                    "{} 共用恢复检查世代：{binding}\n原连接：{}\n原 acct 配置：{}\n原设备/原用户/原登录目录只读复查参数：--json recovery inspect {label}\n不要把旧世代用于不确定结果的重复恢复。",
                                    provider(p),acct_transport::redact::redact_text(&review.device.node.target.endpoint(),&[]),
                                    review.device.configured_acct_label()
                                ));
                            }
                            self.action_button(
                                ui,
                                model,
                                node,
                                Action::Recover(review),
                                "确认恢复本供应商",
                                false,
                            );
                        } else if review.inspection.shared_state() == RecoveryState::Pending {
                            ui.text("原事务世代未核验，不能应用恢复。请使用原设备、原用户和登录目录，核对权限；若需更新 acct，请前往设置 → 维护 → 设备安装 → 批量更新 acct，再重新检查。").text_sm().w_fill();
                        }
                    }
                }
                if let Some(error) = s.provider_error(AccountProvider::Agy) {
                    let mut lines = vec![format!("AGY 凭据状态未知：{}", error.message)];
                    lines.extend(crate::settings::tools::agy_conflict_details(error));
                    lines.push("若原厂凭据来源冲突，先结束当前工作并手动退出 AGY Desktop 与 CLI，再在下方选择恢复候选。".into());
                    for line in &lines {
                        ui.text(line).w_fill().selectable();
                    }
                    if ui.button("复制 AGY 状态").small().clicked() {
                        ui.copy_text(lines.join("\n"));
                    }
                }
            }
            if s.connectivity.state != DeviceState::Ready {
                ui.text(
                    s.connectivity
                        .summary
                        .as_deref()
                        .unwrap_or("连接或 acct 状态未就绪。"),
                )
                .w_fill();
            }
        } else {
            ui.text("还未取得设备状态。").muted();
        }
        ui.heading("体检结果");
        if let Some(v) = self
            .views
            .get(&node.id)
            .and_then(|v| v.credential_health.as_ref())
        {
            ui.text(v).w_fill().selectable();
            if ui.button("复制凭据体检结果").small().clicked() {
                ui.copy_text(v);
            }
        }
        let checks = self
            .views
            .get(&node.id)
            .and_then(|v| v.doctor.as_ref())
            .or_else(|| snapshot.as_ref().and_then(|s| s.doctor.data.as_ref()));
        if let Some(checks) = checks {
            let lines: Vec<_> = checks
                .checks
                .iter()
                .map(|c| {
                    format!(
                        "{} · {:?} · {}",
                        match c.status {
                            CheckStatus::Pass => "通过",
                            CheckStatus::Fail => "异常",
                            CheckStatus::Skipped => "跳过",
                        },
                        c.check,
                        acct_transport::redact::redact_text(&c.message, &[]),
                    )
                })
                .collect();
            for line in &lines {
                ui.text(line).w_fill().selectable();
            }
            if ui.button("复制本次体检").small().clicked() {
                ui.copy_text(lines.join("\n"));
            }
        } else {
            ui.text("尚未运行体检。").muted();
        }
    }
    fn repair_credential(&mut self, ui: &mut Ui<'_>, model: &mut Model, node: &ManagedNode) {
        ui.heading("修复 AGY 凭据冲突");
        ui.text("独立恢复名单：已保存目标不代表当前激活已知，也不证明远程授权有效。")
            .w_fill()
            .muted();
        ui.text("仅用于 Windows 纯文件模式的原厂凭据冲突。可先只读查看；应用恢复前请结束当前工作、手动退出 AGY Desktop 与 CLI。强制停止并不能解决授权不一致。").w_fill().muted();
        ui.text("若旧版 acct 不支持独立恢复名单，请先核对原设备版本及未结事务，再显式更新；也可在目标本机使用命令：").text_sm().w_fill().muted();
        ui.text("acct credentials agy-repair-targets")
            .text_sm()
            .selectable()
            .w_fill();
        ui.text("acct --json credentials agy-repair-prepare --credential <选定的准确槽ID>")
            .text_sm()
            .selectable()
            .w_fill();
        ui.text("只在核实预览和原厂已退出后，用返回的 reviewed_binding 在有效期内执行 apply；过期重新预览，不要重复旧确认。").text_sm().w_fill().muted();
        ui.text("acct credentials agy-repair-apply --confirm <reviewed_binding>")
            .text_sm()
            .selectable()
            .w_fill();
        let (targets, plan) = self
            .views
            .get(&node.id)
            .map(|v| (v.repair_targets.clone(), v.repair_plan.clone()))
            .unwrap_or_default();
        if let Some(plan) = plan {
            ui.separator();
            ui.heading("恢复预览");
            ui.text(format!("将恢复到：{}", repair_target_label(&plan.target)))
                .w_fill()
                .selectable();
            for conflict in &plan.conflicts {
                ui.text(crate::settings::tools::agy_conflict_text(conflict))
                    .w_fill()
                    .selectable();
            }
            ui.text("请保持 AGY 完全退出直到恢复完成；LoginFerry 无法锁定不受其控制的原厂进程。会归档其他可识别授权并核对写回，不请求新授权。").w_fill().muted();
            if !commands::maintenance::agy_repair_plan_ready(&plan) {
                ui.text("预览已过期或不符合恢复要求，请重新预览。")
                    .w_fill()
                    .muted();
            }
            self.action_button(
                ui,
                model,
                node,
                Action::RepairApply(plan),
                "确认恢复选定账号",
                false,
            );
            if ui.button("返回候选列表").small().outline().clicked() {
                if let Some(view) = self.views.get_mut(&node.id) {
                    view.repair_plan = None;
                }
            }
        } else if let Some(targets) = targets {
            if targets.targets.is_empty() {
                ui.text("本次未返回已保存恢复目标；不代表没有当前账号。确认确无可用记录后，再用原厂登录所需账号/路线并重新体检。")
                    .w_fill();
            }
            for target in targets.targets {
                ui.key(("agy-repair", &target.credential_id), |ui| {
                    ui.text(repair_target_label(&target)).w_fill().selectable();
                    ui.text("已保存目标 · 当前是否激活：未知").text_sm().muted();
                    if let Some(reason) = &target.reason {
                        ui.text(repair_target_reason(reason))
                            .muted()
                            .w_fill()
                            .selectable();
                    }
                    self.action_button(
                        ui,
                        model,
                        node,
                        Action::RepairPrepare(target.credential_id.clone()),
                        "预览恢复此账号",
                        !target.eligible,
                    );
                });
            }
        }
    }

    fn services(&mut self, ui: &mut Ui<'_>, model: &mut Model, node: &ManagedNode) {
        let snapshot = model.snapshot(&node.id).cloned();
        let status = snapshot
            .as_ref()
            .filter(|s| {
                s.node == *node
                    && s.reachable
                    && s.connectivity.state == DeviceState::Ready
                    && s.status.ok
            })
            .and_then(|s| s.status.data.as_ref());
        ui.heading("进程");
        if ui
            .button("刷新进程与服务")
            .small()
            .disabled(model.demo || model.busy(Some(&node.id)) || !node.enabled)
            .clicked()
        {
            model.refresh_node(&node.id);
        }
        if let Some(status) = status {
            for provider_id in [AccountProvider::Codex, AccountProvider::Agy] {
                if status
                    .independent_providers
                    .as_ref()
                    .is_none_or(|e| e.provider(provider_id).processes != ReadKnowledge::Known)
                {
                    ui.text(format!("{} 进程状态未知", provider(provider_id)))
                        .muted()
                        .w_fill();
                }
            }
            for p in &status.processes {
                ui.text(format!(
                    "{} · {} · PID {}",
                    p.name,
                    if p.running { "运行中" } else { "未运行" },
                    p.pids
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .w_fill();
            }
            if let Some(activity) = &status.activity {
                for row in &activity.tools {
                    ui.text(format!(
                        "{} · {}",
                        crate::settings::tools::tool_name(row.tool),
                        crate::settings::tools::activity_name(row.state)
                    ))
                    .muted()
                    .w_fill();
                }
                ui.text("进程存在不等于正在执行对话；受管任务以本机实际运行锁为准。")
                    .muted()
                    .w_fill();
            } else {
                ui.text("CLI 活动状态未核实；若需更新此设备的 acct，请前往设置 → 维护 → 设备安装 → 批量更新 acct。")
                    .muted()
                    .w_fill();
            }
            if !status.active_sessions.is_empty() {
                ui.text("最近会话 / 已绑定任务（并非实时活动证明）").muted();
            }
            for s in &status.active_sessions {
                ui.text(format!(
                    "{} · {} · {}",
                    provider(s.provider),
                    s.alias.as_deref().unwrap_or("未知账号"),
                    s.title.as_deref().or(s.cwd.as_deref()).unwrap_or("会话")
                ))
                .muted()
                .w_fill();
            }
        } else {
            ui.text("当前进程与活动状态未核实；设备断开或刷新失败时不把上次缓存当作实时状态。")
                .muted()
                .w_fill();
        }
        ui.heading("Codex 桌面端");
        let pids = status
            .and_then(|s| s.processes.iter().find(|p| p.name == "codex"))
            .map(|p| p.pids.len());
        self.action_button(
            ui,
            model,
            node,
            Action::Service(AccountProvider::Codex, ServiceAction::Start),
            "启动 Codex",
            pids.is_none_or(|n| n > 0),
        );
        self.action_button(
            ui,
            model,
            node,
            Action::Service(AccountProvider::Codex, ServiceAction::Stop),
            "停止 Codex",
            pids.is_none_or(|n| n == 0),
        );
        ui.heading("AGY 服务");
        ui.text("更新 Codex、AGY 或 Pi CLI 请前往设置 → 维护 → CLI 与凭据 → CLI 更新，先检查安装来源与运行状态。")
            .muted()
            .w_fill();
        if windows(node, snapshot.as_ref()) {
            self.action_button(
                ui,
                model,
                node,
                Action::Service(AccountProvider::Agy, ServiceAction::Status),
                "凭据体检",
                false,
            );
            ui.text("Windows 的 AGY 由桌面端管理，Linux / WSL 后台服务操作不适用。")
                .muted()
                .w_fill();
        } else if linux(node, snapshot.as_ref()) {
            if let Some(s) = status.and_then(|s| s.services.iter().find(|s| agy_service(&s.name))) {
                ui.text(if s.running {
                    "CLI 后台服务：运行中"
                } else {
                    "CLI 后台服务：未运行"
                });
            } else {
                ui.text("CLI 后台服务状态未知。").muted();
            }
            ui.text("后台服务运行不代表 Remote Control 已连通。原厂侧栏、手机或网页的实际可访问性需要单独核对。").w_fill().muted().selectable();
            let current_project = snapshot
                .as_ref()
                .and_then(|s| {
                    if s.provider_error(AccountProvider::Agy).is_some() {
                        return None;
                    }
                    let acct_protocol::AccountsData::List(list) = s.accounts.data.as_ref()? else {
                        return None;
                    };
                    list.accounts
                        .iter()
                        .find(|r| r.provider == AccountProvider::Agy && r.active)
                })
                .is_some_and(crate::quota_history::project_account);
            if current_project {
                ui.text("当前 AGY 使用 Google Cloud 项目计费。AGY 1.6.4 实测：Google Cloud PAYG 后台 daemon 可以 active，但原厂 Remote Control 仍不可连接；不要把启动或重启服务当成恢复远程连接。请使用该设备本机 CLI 或 SSH。").w_fill().selectable();
            }
            for (a, label) in [
                (ServiceAction::Start, "启动"),
                (ServiceAction::Stop, "停止"),
                (ServiceAction::Restart, "重启"),
                (ServiceAction::Logs, "查看日志"),
            ] {
                self.action_button(
                    ui,
                    model,
                    node,
                    Action::Service(AccountProvider::Agy, a),
                    label,
                    false,
                );
            }
            if status.and_then(|s| s.providers.agy.linger_enabled) == Some(false) {
                ui.text("未开启后台保活，断开连接后服务可能退出。").muted();
                self.action_button(
                    ui,
                    model,
                    node,
                    Action::Service(AccountProvider::Agy, ServiceAction::EnableLinger),
                    "开启后台保活",
                    false,
                );
            }
        } else {
            ui.text("目标系统尚未确认。").muted();
        }
        if let Some(v) = self.views.get(&node.id) {
            if let Some(health) = &v.credential_health {
                ui.text(health).w_fill().selectable();
                if ui.button("复制凭据体检结果").small().clicked() {
                    ui.copy_text(health);
                }
            }
            if !v.logs.is_empty() {
                ui.scroll().w_fill().h(130).children(|ui| {
                    for line in &v.logs {
                        ui.text(line).w_fill().selectable();
                    }
                });
            }
        }
    }
    fn jobs(&mut self, ui: &mut Ui<'_>, model: &mut Model, node: &ManagedNode) {
        ui.heading("作业接续");
        if let Some(snapshot) = model.snapshot(&node.id).cloned() {
            self.render_resume_lease(ui, model, node, &snapshot);
        }
        ui.text("只生成原作业的接续与唤醒建议，不会自动执行命令。联网计划可能查询实际额度。")
            .muted()
            .w_fill();
        let mut online = !self.offline;
        if ui.checkbox(&mut online, "联网核对额度").changed() {
            self.offline = !online;
        }
        self.action_button(ui, model, node, Action::Jobs, "读取作业绑定", false);
        self.action_button(
            ui,
            model,
            node,
            Action::Wakeup {
                offline: self.offline,
            },
            "生成唤醒计划",
            false,
        );
        let jobs = self
            .views
            .get(&node.id)
            .and_then(|v| v.jobs.as_ref())
            .cloned();
        if let Some(jobs) = jobs {
            if jobs.bindings.is_empty() {
                ui.text("暂无作业绑定。").muted();
            }
            for j in jobs.bindings {
                ui.key(("job", &j.job_id), |ui| {
                    ui.text(format!(
                        "{} · {} · {}",
                        provider(j.provider),
                        j.alias,
                        j.job_id
                    ))
                    .w_fill();
                    self.action_button(
                        ui,
                        model,
                        node,
                        Action::JobPlan {
                            id: j.job_id.clone(),
                            offline: self.offline,
                        },
                        "接续计划",
                        false,
                    );
                    if let Some(command) = &j.resume_command {
                        if ui.button("复制原作业命令").small().clicked() {
                            ui.copy_text(command);
                        }
                    }
                });
            }
        }
        if let Some(view) = self.views.get(&node.id) {
            if let Some(plan) = &view.plan {
                show_plan(ui, plan);
            }
            if let Some(wakeup) = &view.wakeup {
                ui.heading("唤醒建议");
                ui.text(format!(
                    "最早重置：{} · 等待 {} 秒",
                    wakeup.earliest_reset_at.as_deref().unwrap_or("未确认"),
                    wakeup
                        .wait_secs
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "未知".into())
                ))
                .w_fill();
                for account in &wakeup.accounts {
                    ui.text(format!(
                        "{} · {} · {}",
                        provider(account.provider),
                        account.alias.replace('\n', " "),
                        account
                            .remaining_pct
                            .map(|x| format!("{x:.1}%"))
                            .unwrap_or_else(|| account.error.clone().unwrap_or("额度未知".into()))
                    ))
                    .w_fill();
                }
                for plan in &wakeup.jobs {
                    show_plan(ui, plan);
                }
            }
        }
    }
}
fn show_plan(ui: &mut Ui<'_>, p: &JobResumePlan) {
    ui.key(("plan", &p.job_id), |ui| {
        ui.text(format!(
            "{} · {} · {}",
            p.alias,
            p.job_id,
            if p.slot_available {
                "原登录当前可用"
            } else {
                "原登录当前不可用"
            }
        ))
        .w_fill();
        ui.text(format!(
            "剩余额度 {} · 等待 {}",
            p.remaining_pct
                .map(|x| format!("{x:.1}%"))
                .unwrap_or("未知".into()),
            p.wait_secs
                .map(|x| format!("{x} 秒"))
                .unwrap_or("未知".into())
        ))
        .muted();
        if let Some(hint) = &p.restart_hint {
            ui.text(hint).w_fill();
        }
        if let Some(alt) = &p.alternative_alias {
            ui.text(format!("候选账号：{alt}。不会自动切换。")).muted();
        }
        ui.text(&p.resume_command).w_fill().selectable();
        if ui
            .button("复制接续命令")
            .small()
            .disabled(!p.slot_available || p.resume_command.is_empty())
            .clicked()
        {
            ui.copy_text(&p.resume_command);
        }
    });
}
fn windows(node: &ManagedNode, snapshot: Option<&NodeSnapshot>) -> bool {
    snapshot
        .and_then(|s| s.host.as_ref().map(|h| h.os.as_str()))
        .map_or(
            matches!(node.os_hint.as_deref(), Some("windows" | "wsl-windows")),
            |os| os == "windows",
        )
}
fn linux(node: &ManagedNode, snapshot: Option<&NodeSnapshot>) -> bool {
    if windows(node, snapshot) {
        return false;
    }
    snapshot
        .and_then(|s| s.host.as_ref().map(|h| h.os.as_str()))
        .map_or(
            matches!(node.os_hint.as_deref(), Some("linux" | "wsl"))
                || matches!(node.target, acct_transport::NodeTarget::Wsl { .. }),
            |os| matches!(os, "linux" | "wsl"),
        )
}
fn diagnostic_transport_ready(node: &ManagedNode, s: &NodeSnapshot) -> bool {
    node.enabled
        && s.node == *node
        && s.reachable
        && (s.connectivity.state == DeviceState::Ready
            || (s.connectivity.state == DeviceState::AcctError
                && (s.host.is_some() || s.status.exit_code.is_some_and(|c| c >= 0))))
}
fn diagnostic_allowed(node: &ManagedNode, s: &NodeSnapshot) -> bool {
    node.enabled
        && s.node == *node
        && windows(node, Some(s))
        && s.reachable
        && (s.connectivity.state == DeviceState::Ready
            || (s.connectivity.state == DeviceState::AcctError
                && (s.host.is_some() || s.status.exit_code.is_some_and(|c| c >= 0))))
}
fn recovery_state_text(state: RecoveryState) -> &'static str {
    match state {
        RecoveryState::Clear => "无待恢复标记",
        RecoveryState::Pending => "待恢复",
        RecoveryState::Unknown => "未知",
    }
}
fn render_recovery_sources(ui: &mut Ui<'_>, inspection: &RecoveryInspection) {
    for source in &inspection.sources {
        let name = match source.kind {
            RecoverySourceKind::TransactionJournal => "共用登录事务标记",
            RecoverySourceKind::NativeFence => "共用登录原生文件围栏",
            RecoverySourceKind::IsolatedRun => "独立运行恢复标记",
            RecoverySourceKind::IsolatedHandoff => "独立交接标记",
        };
        let reason = match source.reason {
            RecoveryReason::Absent => "无标记",
            RecoveryReason::MarkerPresent => "存在标记",
            RecoveryReason::LegacyUnfenced => {
                "未确认原事务围栏（可能是旧版，也可能属于其他登录目录）"
            }
            RecoveryReason::OwnedFence => "本上下文围栏",
            RecoveryReason::PartialFence => "围栏不完整",
            RecoveryReason::ForeignFence => "其它上下文围栏",
            RecoveryReason::ScopeMismatch => "范围不一致",
            RecoveryReason::Busy => "当前占用",
            RecoveryReason::Unreadable => "读取失败",
            RecoveryReason::WrongPlatform => "平台不匹配",
        };
        ui.text(format!(
            "{name} · {} · {reason}",
            recovery_state_text(source.state)
        ))
        .text_sm()
        .w_fill();
        let advice = match source.advice {
            RecoveryAdvice::None => None,
            RecoveryAdvice::ReviewTransaction => Some("可只读检查该事务，核对后明确恢复。"),
            RecoveryAdvice::UseOriginalContext => {
                Some("只能回到原设备、原用户及原账号目录核实；不能直接恢复，不要删除围栏。")
            }
            RecoveryAdvice::WaitAndRead => Some("等待原操作结束，再重新检查。"),
            RecoveryAdvice::InspectEvidence => Some("先检查原设备证据与目录权限，不要盲目恢复。"),
            RecoveryAdvice::RecoverStoppedRun => {
                Some("在原设备确认独立运行已停止，按 acct 的独立运行恢复指引处理。")
            }
            RecoveryAdvice::ReviewHandoff => {
                Some("在原设备终端核对独立交接记录，按 acct 提供的恢复指引处理。")
            }
        };
        if let Some(advice) = advice {
            ui.text(advice).muted().text_sm().w_fill();
        }
    }
}
fn allowed(model: &Model, node: &ManagedNode, action: &Action) -> bool {
    if model.demo || model.busy(Some(&node.id)) || !node.enabled || !model.node_matches(node) {
        return false;
    }
    let Some(s) = model.snapshot(&node.id) else {
        return false;
    };
    if matches!(action, Action::Doctor) {
        return diagnostic_transport_ready(node, s);
    }
    if matches!(
        action,
        Action::Service(
            AccountProvider::Agy,
            ServiceAction::Status | ServiceAction::Logs
        )
    ) {
        return (windows(node, Some(s))
            && matches!(action, Action::Service(_, ServiceAction::Status))
            || linux(node, Some(s)))
            && diagnostic_transport_ready(node, s);
    }
    if matches!(
        action,
        Action::RepairTargets | Action::RepairPrepare(_) | Action::RepairApply(_)
    ) {
        return diagnostic_allowed(node, s)
            && match action {
                Action::RepairApply(plan) => commands::maintenance::agy_repair_plan_ready(plan),
                _ => true,
            };
    }
    // All ordinary operations need usable status from the exact node.
    if s.node != *node || s.connectivity.state != DeviceState::Ready || !s.reachable {
        return false;
    }
    if let Action::InspectResumeLease(host) = action {
        return s
            .host
            .as_ref()
            .is_some_and(|actual| host.relation(actual) == HostRelation::Confirmed);
    }
    if let Action::ReleaseResumeLease(review, stopped) = action {
        return review.device.matches_current(node, &model.preferences)
            && review.release_ready(*stopped)
            && s.host
                .as_ref()
                .is_some_and(|actual| review.host.relation(actual) == HostRelation::Confirmed);
    }
    if let Action::InspectRecovery(_, host) = action {
        return s
            .host
            .as_ref()
            .is_some_and(|actual| host.relation(actual) == HostRelation::Confirmed);
    }
    if let Action::Recover(review) = action {
        return review.device.matches_current(node, &model.preferences)
            && s.host
                .as_ref()
                .is_some_and(|actual| review.host.relation(actual) == HostRelation::Confirmed)
            && review.inspection.can_review_shared_recovery()
            && crate::quota_history::provider_overview(s, review.inspection.provider).is_some_and(
                |e| {
                    same_shared_sources(&review.inspection, &e.recovery)
                        && e.recovery
                            .review_binding
                            .as_ref()
                            .is_none_or(|v| review.inspection.review_binding.as_ref() == Some(v))
                },
            );
    }
    if let Action::Service(p, _) = action {
        return (*p != AccountProvider::Agy || linux(node, Some(s)))
            && crate::quota_history::provider_ready(s, *p);
    }

    true
}
fn repair_target_reason(reason: &str) -> &'static str {
    match reason {
        "Saved grant is disabled or revoked" => {
            "此已保存授权已停用或撤销，不可直接用来恢复。请先在原厂客户端核实并重新授权。"
        }
        "Saved identity or billing route is incomplete or inconsistent" => {
            "本机记录的身份或计费路线不完整/不一致。请在原厂正确账号及路线完成授权、核对后再恢复。"
        }
        "Saved grant identity is not unique" => {
            "多条本机记录的授权身份无法区分。请先核对并整理别名与已有授权；不要覆盖。"
        }
        "Resolve pending AGY grant rotation before repairing" => {
            "本机已有待核实的授权轮换。先核对对应已保存账号并执行验证或重新授权，不要新建覆盖记录。"
        }
        "More than one saved grant has the same displayed identity and billing route" => {
            "多条记录显示相同账号与计费路线，不能明确选择。先核对已有记录、别名及具体授权。"
        }
        _ => "本机保存记录暂不能确认可恢复。先执行凭据体检并核对原厂登录，保留已有记录。",
    }
}
fn repair_target_label(target: &AgyRepairTarget) -> String {
    let route = match target.auth_method.as_deref() {
        Some("gcp") => "Google Cloud",
        Some("consumer") => "个人订阅",
        Some("business") => "Google Cloud（Business）",
        _ => "路线待核实",
    };
    let health = match target.health {
        AgyRepairHealth::Valid => "本地记录曾核实（未请求服务端）",
        AgyRepairHealth::Unverified => "授权活性未核实",
        AgyRepairHealth::Revoked => "已撤销",
    };
    format!(
        "{} · {}{}{} · {}",
        target.alias,
        route,
        target
            .project_id
            .as_deref()
            .map(|p| format!(" · 项目 {p}"))
            .unwrap_or_default(),
        target
            .location
            .as_deref()
            .map(|r| format!(" · 地区 {r}"))
            .unwrap_or_default(),
        health
    )
}
fn credential_health(details: &serde_json::Value) -> Option<String> {
    let sync = details.get("credential_sync")?;
    let mode_key = sync.get("mode")?.as_str()?;
    let mode = match mode_key {
        "file_only" => "纯文件",
        "credential_manager" => "凭据管理器",
        _ => return None,
    };
    let state = |v: Option<&serde_json::Value>| match v.and_then(|v| v.as_str()) {
        Some("valid") => "有可识别凭据",
        Some("missing") => "未找到凭据",
        Some("invalid") => "凭据格式无法识别",
        Some("conflict") => "凭据不一致",
        Some("session_unavailable") => "当前会话无法访问（1312）",
        _ => "未知",
    };
    let user = match sync.get("user_file_mode").and_then(|v| v.as_str()) {
        Some("enabled") => "已启用纯文件",
        Some("disabled") => "未启用纯文件",
        Some("unset") => "未配置",
        _ => "未知",
    };
    let matches = sync.get("matches_user_mode").and_then(|v| v.as_bool());
    let same = match matches {
        Some(true) => "一致",
        Some(false) => "不一致",
        None => "未知",
    };
    let consistent = match sync.get("in_sync").and_then(|v| v.as_bool()) {
        Some(true) => "一致",
        Some(false) => "未同步或存在残留",
        None => "无法确认",
    };
    let expiry = |v: Option<&serde_json::Value>| match v
        .and_then(|v| v.get("access_expiry"))
        .and_then(|v| v.as_str())
    {
        Some("expired") => "本地访问凭据已过期",
        Some("not_expired") => "本地访问凭据未过期（非服务端验证）",
        Some("missing") => "有效期缺失",
        _ => "有效期未知",
    };
    let manager = sync.get("credential_manager").and_then(|v| v.as_str());
    let active = sync.get("active_state").and_then(|v| v.as_str());
    let manager_text = if mode_key == "file_only" && manager == Some("missing") {
        "未找到凭据（纯文件模式下正常）"
    } else {
        state(sync.get("credential_manager"))
    };
    let mut lines = vec![
        format!("当前会话：{mode}；用户配置：{user}（{same}）"),
        format!(
            "当前凭据：{}；存储一致性：{consistent}",
            state(sync.get("active_state"))
        ),
        format!("Windows 凭据管理器：{manager_text}"),
        format!(
            "CLI 文件：{}；{}",
            state(sync.get("cli_token").and_then(|v| v.get("state"))),
            expiry(sync.get("cli_token"))
        ),
        format!(
            "桌面文件：{}；{}",
            state(sync.get("jetski").and_then(|v| v.get("state"))),
            expiry(sync.get("jetski"))
        ),
        "其他运行中的 CLI / Desktop 使用的存储模式尚未核实。".into(),
    ];
    if [sync.get("cli_token"), sync.get("jetski")].iter().any(|v| {
        v.and_then(|v| v.get("access_expiry"))
            .and_then(|v| v.as_str())
            == Some("expired")
    }) {
        lines.push(
            "访问凭据过期并不等于登录授权已撤销；本次未请求服务端，也不能据此断定哪个文件可用。"
                .into(),
        );
    }
    if let Some(conflicts) = sync.get("conflicts").and_then(|v| {
        serde_json::from_value::<Vec<acct_protocol::AgyCredentialConflict>>(v.clone()).ok()
    }) {
        for conflict in &conflicts {
            lines.push(crate::settings::tools::agy_conflict_text(conflict));
        }
    }
    if matches == Some(false) {
        lines.push("处理：当前执行会话与 Windows 用户配置不一致。请用实际登录该 Windows 的同一用户打开本机 LoginFerry 并重新体检；不要强制更改凭据模式。".into());
    }
    if active == Some("conflict") {
        lines.push("原因：当前选定的原厂凭据来源身份、刷新授权或计费路线不一致，LoginFerry 无法安全推断应使用哪一份。".into());
        lines.push("处理：1. 等正在执行的任务结束，退出本机 AGY Desktop 和 CLI。2. 在恢复与体检中选择“修复 AGY 凭据冲突”，从已保存记录明确选择想恢复的账号/路线，再预览确认。3. 若没有可用的已保存记录，使用原厂 AGY 登录想使用的账号与路线，完成后退出并再次体检。不要自行删除凭据文件。".into());
    } else if active == Some("session_unavailable") || manager == Some("session_unavailable") {
        lines.push("处理：当前 Windows 登录会话无法访问凭据管理器（例如仅 SSH 公钥登录）。请在实际登录的同一 Windows 用户桌面运行 LoginFerry；不要将不可访问误当作没有凭据。".into());
    } else if matches!(active, Some("missing" | "invalid")) {
        lines.push(
            "处理：用原厂 AGY 打开所需账号与路线，待原厂确认登录后重新体检；保留已有文件。".into(),
        );
    }
    if sync
        .get("previous_file_layout_present")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        lines.push("发现旧版凭据布局；旧授权直接转为新版尚未验证，不自动转换。".into());
    }
    Some(lines.join("\n"))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn synthetic_resume_review(
        phase: DesktopResumeLeasePhase,
        state: DesktopResumeLeaseState,
        requires_stopped: bool,
    ) -> ResumeLeaseReview {
        let host = HostInfo {
            hostname: "fixture".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            evidence: Some(acct_protocol::HostEvidence {
                acct_version: "0.4.0".into(),
                instance_context: Some("a".repeat(64)),
                principal_context: Some("b".repeat(64)),
            }),
        };
        let node = ManagedNode::new(
            "lease-fixture",
            "lease-fixture",
            acct_transport::NodeTarget::Local,
        );
        let binding = matches!(
            state,
            DesktopResumeLeaseState::PendingReview | DesktopResumeLeaseState::PreviousBootReview
        )
        .then(|| "c".repeat(64));
        ResumeLeaseReview {
            device: CheckedDevice::new(&node, &crate::store::DesktopPreferences::default()),
            host,
            inspection: DesktopResumeLeaseInspection {
                phase: Some(phase),
                failure: None,
                target: None,
                follow_up_confirmed: Some(false),
                state,
                can_release: binding.is_some(),
                review_binding: binding,
                requires_confirmed_stopped: requires_stopped,
            },
            read_at: std::time::Instant::now(),
            explicit_review: true,
        }
    }
    #[test]
    fn resume_lease_review_distinguishes_active_unknown_prior_boot_and_stale() {
        use DesktopResumeLeasePhase as P;
        use DesktopResumeLeaseState as S;
        let current = synthetic_resume_review(P::Running, S::PendingReview, true);
        assert!(!current.release_ready(false));
        assert!(current.release_ready(true));
        assert!(!resume_lease_diagnostic(&current, false).contains("jobs resume-lease-release"));
        assert!(resume_lease_diagnostic(&current, true).contains(" --confirmed-stopped"));
        let previous = synthetic_resume_review(P::LaunchPending, S::PreviousBootReview, false);
        assert!(previous.release_ready(false));
        assert!(!previous.release_ready(true));
        assert!(!resume_lease_diagnostic(&previous, false).contains("--confirmed-stopped"));
        for state in [S::Active, S::BusyOrUnknown, S::Unknown] {
            let r = synthetic_resume_review(P::Running, state, false);
            assert!(!r.release_ready(false));
            assert!(!r.release_ready(true));
            assert!(!resume_lease_diagnostic(&r, false).contains("jobs resume-lease-release"));
            if state != S::Active {
                let mut absent_phase = r.clone();
                absent_phase.inspection.phase = None;
                assert!(!absent_phase.release_ready(false));
                assert!(!resume_lease_diagnostic(&absent_phase, false)
                    .contains("jobs resume-lease-release"));
            }
        }
        let mut stale = current.clone();
        stale.read_at -= std::time::Duration::from_secs(121);
        assert!(!stale.release_ready(true));
        let mut post = previous;
        post.explicit_review = false;
        assert!(!post.release_ready(false));
        assert!(!resume_lease_diagnostic(&post, false).contains("jobs resume-lease-release"));
        assert!(resume_phase_text(P::AbortedBeforeNative).contains("未启动"));
    }
    #[test]
    fn resume_release_requires_exact_actual_host_and_binding_and_never_reissues() {
        use crate::test_support::MockTransport;
        use acct_transport::client::AcctClient;
        let review = synthetic_resume_review(
            DesktopResumeLeasePhase::Running,
            DesktopResumeLeaseState::PendingReview,
            true,
        );
        let binding = review.inspection.review_binding.as_deref().unwrap();
        let wire = serde_json::to_string(&acct_protocol::Envelope::success(
            "jobs",
            review.host.clone(),
            "2026-12-28T06:00:00Z",
            DesktopResumeLeaseReleaseReceipt {
                review_binding: binding.into(),
                released: true,
            },
        ))
        .unwrap();
        let transport = MockTransport::static_output(0, &wire, "");
        let result = NodeCallOutcome::from_response(
            AcctClient::for_node(&transport, &review.device.node)
                .desktop_resume_lease_release(binding, true)
                .unwrap(),
        );
        assert!(resume_release_verified(&result, &review.host, binding));
        assert!(!resume_release_verified(
            &result,
            &review.host,
            &"d".repeat(64)
        ));
        let mut wrong = review.host.clone();
        wrong.evidence.as_mut().unwrap().instance_context = Some("d".repeat(64));
        assert!(!resume_release_verified(&result, &wrong, binding));
        let unknown = NodeCallOutcome::failure("fixture reply lost");
        assert!(!resume_release_verified(&unknown, &review.host, binding));
        assert_eq!(transport.calls().len(), 1);
        assert_eq!(
            transport.arguments()[0],
            [
                "--json",
                "jobs",
                "resume-lease-release",
                binding,
                "--confirmed-stopped"
            ]
        );
    }
    #[test]
    fn shared_review_ignores_isolated_changes_but_not_shared_sources() {
        let mut original = crate::model::synthetic_independent_evidence().agy.recovery;
        let source = original
            .sources
            .iter_mut()
            .find(|s| s.kind == RecoverySourceKind::NativeFence)
            .unwrap();
        source.state = RecoveryState::Pending;
        source.reason = RecoveryReason::OwnedFence;
        source.advice = RecoveryAdvice::ReviewTransaction;
        source.marker_count = Some(1);
        assert!(!original.can_review_shared_recovery());
        original.review_binding = Some("a".repeat(64));
        assert!(original.can_review_shared_recovery());
        let mut after = original.clone();
        let isolated = after
            .sources
            .iter_mut()
            .find(|s| s.scope == RecoveryScope::Isolated)
            .unwrap();
        isolated.state = RecoveryState::Pending;
        isolated.reason = RecoveryReason::MarkerPresent;
        isolated.advice = RecoveryAdvice::RecoverStoppedRun;
        isolated.marker_count = Some(1);
        assert!(same_shared_recovery(&original, &after));
        after.review_binding = Some("b".repeat(64));
        assert!(!same_shared_recovery(&original, &after));
        after.review_binding = original.review_binding.clone();
        let shared = after
            .sources
            .iter_mut()
            .find(|s| s.kind == RecoverySourceKind::NativeFence)
            .unwrap();
        shared.marker_count = Some(2);
        assert!(!same_shared_recovery(&original, &after));
        assert!(!same_shared_recovery(
            &original,
            &crate::model::synthetic_independent_evidence()
                .codex
                .recovery
        ));
    }

    #[test]
    fn recovery_interrupted_pids_are_bounded_and_never_imply_new_interruption() {
        let mut r = RecoverData {
            provider: AccountProvider::Agy,
            recovered: true,
            status: "recovered".into(),
            message: "fixture".into(),
            details: None,
        };
        assert!(recovery_interruption_feedback(&r).is_none());
        r.details = Some(serde_json::json!({"interrupted_pids":[]}));
        let (summary, diagnostic) = recovery_interruption_feedback(&r).unwrap();
        assert!(summary.contains("未记录") && diagnostic.contains("[]"));
        r.details =
            Some(serde_json::json!({"interrupted_pids":[7,11,13,17,19,23,29,31,4294967295u32]}));
        let (summary, diagnostic) = recovery_interruption_feedback(&r).unwrap();
        assert!(
            summary.contains("9 条")
                && summary.contains("前 8 条")
                && !summary.contains("4294967295")
        );
        assert!(summary.contains("不表示本次恢复又停止") && summary.contains("核对原会话"));
        assert!(diagnostic.contains("4294967295"));
        for details in [
            serde_json::json!({"interrupted_pids":[0]}),
            serde_json::json!({"interrupted_pids":[4294967296u64]}),
            serde_json::json!({"interrupted_pids":[1],"extra":"fixture"}),
            serde_json::json!({"interrupted_pids":vec![1;4097]}),
        ] {
            r.details = Some(details);
            assert!(recovery_interruption_feedback(&r).is_none());
        }
        r.details = Some(serde_json::json!({"interrupted_pids":[7]}));
        r.provider = AccountProvider::Codex;
        assert!(recovery_interruption_feedback(&r).is_none());
        r.provider = AccountProvider::Agy;
        r.recovered = false;
        r.status = "clean".into();
        assert!(recovery_interruption_feedback(&r).is_none());
    }

    #[test]
    fn recovery_history_success_requires_actual_same_host_postcheck() {
        use crate::test_support::MockTransport;
        use acct_protocol::{Envelope, HostEvidence};
        use acct_transport::{
            client::AcctClient,
            fleet::{CallCertainty, CallSource, CallStage},
            NodeTarget,
        };
        let host = HostInfo {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            evidence: Some(HostEvidence {
                acct_version: "0.4.0".into(),
                instance_context: Some("a".repeat(64)),
                principal_context: Some("b".repeat(64)),
            }),
        };
        let provider = AccountProvider::Codex;
        let node = ManagedNode::new("fixture", "fixture", NodeTarget::Local);
        let binding = "a".repeat(64);
        let result = RecoverData {
            provider,
            recovered: false,
            status: "clear".into(),
            message: "fixture".into(),
            details: None,
        };
        let wire = serde_json::to_string(&Envelope::success(
            "recovery",
            host.clone(),
            "2026-12-28T06:00:00Z",
            RecoveryApplyReceipt {
                review_binding: binding.clone(),
                result,
            },
        ))
        .unwrap();
        let transport = MockTransport::static_output(0, &wire, "");
        let raw = NodeCallOutcome::from_response(
            AcctClient::for_node(&transport, &node)
                .recovery_apply(provider, &binding)
                .unwrap(),
        );
        let after = crate::model::synthetic_independent_evidence()
            .codex
            .recovery;
        let post_wire = serde_json::to_string(&Envelope::success(
            "recovery",
            host.clone(),
            "2026-12-28T06:00:01Z",
            after.clone(),
        ))
        .unwrap();
        let inspect = MockTransport::static_output(0, &post_wire, "");
        let post = NodeCallOutcome::from_response(
            AcctClient::for_node(&inspect, &node)
                .recovery_inspect(provider)
                .unwrap(),
        );
        let success = recovery_result_with_postcheck(
            raw.clone(),
            &host,
            provider,
            &binding,
            Some(post.clone()),
        );
        assert!(success.ok && success.data.is_some());
        assert!(
            !recovery_result_with_postcheck(
                raw.clone(),
                &host,
                provider,
                &"b".repeat(64),
                Some(post.clone())
            )
            .ok
        );
        assert_eq!(
            transport.arguments()[0],
            ["--json", "recovery", "apply", "codex", binding.as_str()]
        );
        assert_eq!(
            success
                .evidence
                .iter()
                .filter(|e| e.source == CallSource::Actual)
                .count(),
            2
        );
        let failed = recovery_result_with_postcheck(raw.clone(), &host, provider, &binding, None);
        assert!(!failed.ok && failed.data.is_none());
        assert_eq!(failed.evidence.first(), raw.evidence.first());
        assert_eq!(failed.evidence.last().unwrap().stage, CallStage::Boundary);
        assert_eq!(
            failed.evidence.last().unwrap().certainty,
            CallCertainty::Uncertain
        );
        let mut foreign = post;
        foreign.evidence[0]
            .host
            .as_mut()
            .unwrap()
            .evidence
            .as_mut()
            .unwrap()
            .instance_context = Some("c".repeat(64));
        let failed =
            recovery_result_with_postcheck(raw.clone(), &host, provider, &binding, Some(foreign));
        assert!(!failed.ok);
        assert_eq!(
            failed
                .evidence
                .iter()
                .filter(|e| e.source == CallSource::Actual)
                .count(),
            2
        );
        let mut pending = after;
        source_unknown(&mut pending);
        let post_wire = serde_json::to_string(&Envelope::success(
            "recovery",
            host.clone(),
            "2026-12-28T06:00:02Z",
            pending,
        ))
        .unwrap();
        let inspect_pending = MockTransport::static_output(0, &post_wire, "");
        let post = NodeCallOutcome::from_response(
            AcctClient::for_node(&inspect_pending, &node)
                .recovery_inspect(provider)
                .unwrap(),
        );
        assert!(!recovery_result_with_postcheck(raw, &host, provider, &binding, Some(post)).ok);
        assert_eq!(transport.calls().len(), 1);
        assert_eq!(inspect.calls().len(), 1);
        assert_eq!(inspect_pending.calls().len(), 1);
    }

    #[test]
    fn fence_only_clear_requires_same_provider_and_actual_clear_post_check() {
        for (provider_id, clean_word) in [
            (AccountProvider::Codex, "clear"),
            (AccountProvider::Agy, "clean"),
        ] {
            let mut clear = crate::model::synthetic_independent_evidence()
                .provider(provider_id)
                .recovery
                .clone();
            let mut receipt = RecoverData {
                provider: provider_id,
                recovered: false,
                status: clean_word.into(),
                message: "fixture".into(),
                details: None,
            };
            assert!(verified_recovery_completion(provider_id, &receipt, &clear));
            receipt.recovered = true;
            receipt.status = "recovered".into();
            assert!(verified_recovery_completion(provider_id, &receipt, &clear));
            let source = clear
                .sources
                .iter_mut()
                .find(|s| s.kind == RecoverySourceKind::NativeFence)
                .unwrap();
            source.state = RecoveryState::Pending;
            source.reason = RecoveryReason::OwnedFence;
            source.advice = RecoveryAdvice::ReviewTransaction;
            source.marker_count = Some(1);
            assert!(!verified_recovery_completion(provider_id, &receipt, &clear));
            source_unknown(&mut clear);
            assert!(!verified_recovery_completion(provider_id, &receipt, &clear));
            let exact_clear = crate::model::synthetic_independent_evidence()
                .provider(provider_id)
                .recovery
                .clone();
            receipt.status = "unknown".into();
            assert!(!verified_recovery_completion(
                provider_id,
                &receipt,
                &exact_clear
            ));
        }
    }
    fn source_unknown(inspection: &mut RecoveryInspection) {
        let source = inspection
            .sources
            .iter_mut()
            .find(|s| s.kind == RecoverySourceKind::NativeFence)
            .unwrap();
        source.state = RecoveryState::Unknown;
        source.reason = RecoveryReason::Unreadable;
        source.advice = RecoveryAdvice::InspectEvidence;
        source.marker_count = None;
    }
    #[test]
    fn windows_credential_diagnostic_respects_exact_target_and_transport() {
        use acct_transport::{discovery::DeviceConnectivity, NodeTarget};
        let mut node = ManagedNode::new("box", "fixture", NodeTarget::Local);
        node.os_hint = Some("windows".into());
        let mut snapshot = NodeSnapshot::from_connectivity(
            &node,
            DeviceConnectivity {
                state: DeviceState::AcctError,
                summary: None,
                technical_details: None,
            },
        );
        assert!(!diagnostic_allowed(&node, &snapshot));
        snapshot.status.exit_code = Some(1);
        assert!(diagnostic_allowed(&node, &snapshot));
        snapshot.node.name = "changed".into();
        assert!(!diagnostic_allowed(&node, &snapshot));
        snapshot.node = node.clone();
        snapshot.connectivity.state = DeviceState::MissingAcct;
        assert!(!diagnostic_allowed(&node, &snapshot));
        assert!(agy_service("antigravity-desktop"));
        assert!(agy_service("antigravity-cli-daemon.service"));
        assert!(Ops::default().offline);
    }
    #[test]
    fn credential_status_only_displays_known_fields() {
        let details = serde_json::json!({"credential_sync":{"mode":"file_only","user_file_mode":"enabled","active_state":"session_unavailable","unknown":"SYNTHETIC_PRIVATE","cli_token":{"state":"valid","access_expiry":"expired"}}});
        let text = credential_health(&details).unwrap();
        assert!(text.contains("1312"));
        assert!(text.contains("本地访问凭据已过期"));
        assert!(!text.contains("SYNTHETIC_PRIVATE"));
        assert!(
            credential_health(&serde_json::json!({"credential_sync":{"mode":"unknown"}})).is_none()
        );
    }
    #[test]
    fn office_file_only_conflict_has_concrete_guidance_without_hidden_values() {
        let details = serde_json::json!({"credential_sync":{
            "mode":"file_only","user_file_mode":"enabled","matches_user_mode":true,
            "active_state":"conflict","in_sync":false,"credential_manager":"missing",
            "cli_token":{"state":"valid","access_expiry":"expired"},
            "jetski":{"state":"valid","access_expiry":"expired"},
            "conflicts":[{"left":"unified_cli","right":"unified_desktop","reasons":["refresh_grant_mismatch","billing_route_mismatch"]}],
            "hidden":"SYNTHETIC_SECRET"
        }});
        let diagnosis = credential_health(&details).unwrap();
        for text in [
            "纯文件模式下正常",
            "本地访问凭据已过期",
            "并不等于登录授权已撤销",
            "刷新授权不同",
            "计费方式不一致",
            "修复 AGY 凭据冲突",
            "不要自行删除凭据文件",
        ] {
            assert!(diagnosis.contains(text), "{text}");
        }
        assert!(!diagnosis.contains("SYNTHETIC_SECRET"));
    }
    #[test]
    fn returning_from_operations_preserves_the_exact_pending_worker() {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        model.selected = Some(node.id.clone());
        let mut ops = Ops::default();
        ops.open_issues(CheckedDevice::new(&node, &model.preferences));

        // Only the channel fixture is started. With no node argument there is
        // no DesktopStore read; the demo bit is restored before any UI/update.
        let (release, wait) = mpsc::channel();
        model.demo = false;
        let pending = model
            .spawn(None, move || -> Result<Reply, String> {
                wait.recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                Err("synthetic operation result".into())
            })
            .unwrap();
        model.demo = true;
        ops.pending = Some((
            CheckedDevice::new(&node, &model.preferences),
            Action::Doctor,
            pending,
        ));

        ops.close();
        assert!(!ops.expanded());
        assert_eq!(ops.pending.as_ref().unwrap().0.node, node);
        assert!(
            !model.can_exit(),
            "closing the page must not release the operation gate"
        );

        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while ops.pending.is_some() && Instant::now() < deadline {
            ops.update(&mut model);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(ops.pending.is_none());
        assert!(
            !ops.expanded(),
            "a completed hidden worker must not hijack navigation"
        );
        assert_eq!(
            ops.views[&node.id].message.as_deref(),
            Some("synthetic operation result")
        );
    }

    #[test]
    fn changed_local_program_never_rebinds_a_pending_original_reply() {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };
        let mut model = Model::new(true);
        let node = model
            .nodes
            .iter()
            .find(|node| matches!(node.target, acct_transport::NodeTarget::Local))
            .unwrap()
            .clone();
        let target = CheckedDevice::new(&node, &model.preferences);
        let mut ops = Ops::default();
        ops.open_issues(target.clone());
        let (release, wait) = mpsc::channel();
        model.demo = false;
        let pending = model
            .spawn(None, move || -> Result<Reply, String> {
                wait.recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                Err("synthetic old program reply".into())
            })
            .unwrap();
        model.demo = true;
        ops.pending = Some((target.clone(), Action::Doctor, pending));
        model.preferences.local_acct_bin = Some("/synthetic/new-acct".into());
        ops.update(&mut model);
        assert!(ops.explicit_invalidated);
        assert!(!ops.in_scope(&model, &node));
        ops.close();
        assert!(ops
            .pending
            .as_ref()
            .is_some_and(|(original, _, _)| original == &target));
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while ops.pending.is_some() && Instant::now() < deadline {
            ops.update(&mut model);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ops.pending.is_none());
        assert!(!ops.expanded());
        assert!(!ops.views.contains_key(&node.id));
    }

    #[test]
    fn synthetic_repair_preview_shows_exact_route_and_can_cancel_without_writes() {
        use cpui_test::{Harness, Role, Setup};
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        model.selected = Some(node.id.clone());
        let mut ops = Ops::default();
        ops.open_issues(CheckedDevice::new(&node, &model.preferences));
        let target = AgyRepairTarget {
            credential_id: "fixture-slot".into(),
            alias: "fixture-gcp-eu".into(),
            auth_method: Some("gcp".into()),
            project_id: Some("fixture-project".into()),
            location: Some("eu".into()),
            health: AgyRepairHealth::Unverified,
            eligible: true,
            reason: None,
        };
        let plan = AgyRepairPlan {
            target: target.clone(),
            reviewed_binding: "a".repeat(64),
            expires_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 120,
            conflicts: vec![acct_protocol::AgyCredentialConflict {
                left: acct_protocol::AgyCredentialSource::UnifiedCli,
                right: Some(acct_protocol::AgyCredentialSource::UnifiedDesktop),
                reasons: vec![acct_protocol::AgyConflictReason::BillingRouteMismatch],
            }],
        };
        let expected = CheckedDevice::new(&node, &model.preferences);
        ops.views.insert(
            node.id.clone(),
            View {
                expected: Some(expected.clone()),
                repair_expected: Some(expected),
                repair_targets: Some(AgyRepairTargetsData {
                    targets: vec![target],
                }),
                repair_plan: Some(plan),
                ..View::default()
            },
        );
        struct PreviewFixture {
            ops: Ops,
            model: Model,
        }
        impl cpui::App for PreviewFixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.ops.render_detail(ui, &mut self.model);
            }
        }
        let mut h = Harness::with(Setup::new().size(1000, 780), PreviewFixture { ops, model });
        assert!(h.find(Role::Label,"将恢复到：fixture-gcp-eu · Google Cloud · 项目 fixture-project · 地区 eu · 授权活性未核实").is_some());
        assert!(h.get(Role::Button, "确认恢复选定账号").node.is_disabled());
        h.click(Role::Button, "返回候选列表");
        assert!(h.app.ops.views[&node.id].repair_plan.is_none());
        assert!(h.find(Role::Button, "预览恢复此账号").is_some());
        assert!(h
            .find(Role::Label, "已保存目标 · 当前是否激活：未知")
            .is_some());
        assert!(h
            .find(Role::Label, "acct credentials agy-repair-targets")
            .is_some());
        assert!(h.find(Role::Button, "确认恢复选定账号").is_none());
        assert!(h.app.ops.pending.is_none());
        // Demo mode cannot dispatch the direct read action, let alone a repair.
        let target = CheckedDevice::new(&node, &h.app.model.preferences);
        h.app.ops.open_agy_saved_targets(&mut h.app.model, target);
        assert!(h.app.ops.pending.is_none());
        assert!(h.app.ops.views[&node.id].repair_plan.is_none());
    }
}
