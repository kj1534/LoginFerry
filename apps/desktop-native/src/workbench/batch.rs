//! Explicit selection, per-device preflight and one-shot, serial confirmation.
//! A legacy/AGY dry run never authorizes a commit.
use super::guards::*;
use crate::{
    commands::{
        self,
        batch_switch::{BatchCallFailure, BatchProblem, CallReceipt},
        SwitchAgyRequest, SwitchCodexRequest,
    },
    model::{Model, Pending},
};
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, HostInfo, StateBackend, SwitchData,
};
use acct_transport::{
    fleet::{NodeCallOutcome, NodeSnapshot},
    ManagedNode,
};
use cpui::Ui;
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

const PREVIEW_MAX_AGE: Duration = Duration::from_secs(300);

#[derive(Clone, PartialEq, Eq)]
struct Choice {
    node: ManagedNode,
    host: HostInfo,
    from: AccountEntry,
    to: AccountEntry,
    revision: u64,
    local_bin: Option<std::path::PathBuf>,
}

fn usable_identity(row: &AccountEntry) -> bool {
    row.reauth_pending != Some(true)
        && row
            .reauth_identity
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
        && row
            .quota_identity
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
}

fn matching_scope(a: &AccountEntry, b: &AccountEntry) -> bool {
    a.provider == b.provider && a.scope == b.scope
}

struct CommitProof {
    id: String,
    backend: Option<StateBackend>,
    run: String,
    plan: Option<String>,
}
impl Choice {
    fn matches_snapshot(&self, snapshot: &NodeSnapshot) -> bool {
        snapshot.node == self.node
            && snapshot.host.as_ref() == Some(&self.host)
            && provider_reason(Some(snapshot), Some(self.to.provider)).is_none()
            && snapshot.status.data.as_ref().is_some_and(|status| {
                !status
                    .pending_transactions
                    .iter()
                    .any(|tx| tx.provider == self.to.provider)
                    && status.cli_version.is_some()
            })
            && self.from.active
            && !self.to.active
            && matching_scope(&self.from, &self.to)
            && usable_identity(&self.from)
            && usable_identity(&self.to)
            && self.from.reauth_identity != self.to.reauth_identity
            && current_alias(snapshot, self.to.provider, self.to.scope)
                == Some(self.from.alias.as_str())
            && accounts(snapshot)
                .iter()
                .filter(|row| matching_scope(row, &self.to) && row.active)
                .count()
                == 1
            && unique_row(accounts(snapshot), &self.from)
                .is_some_and(|row| binding_equal(row, &self.from))
            && unique_row(accounts(snapshot), &self.to)
                .is_some_and(|row| binding_equal(row, &self.to))
    }

    fn matches_model(&self, model: &Model) -> bool {
        model.node_matches(&self.node)
            && (!matches!(self.node.target, acct_transport::NodeTarget::Local)
                || self.local_bin == model.preferences.local_acct_bin_path())
            && model.provider_revision(&self.node.id, self.to.provider) == self.revision
            && model
                .snapshot(&self.node.id)
                .is_some_and(|snapshot| self.matches_snapshot(snapshot))
    }

    fn preview_request(&self) -> DryRun {
        match self.to.provider {
            AccountProvider::Codex => DryRun::Codex(SwitchCodexRequest {
                node_id: self.node.id.clone(),
                alias: self.to.alias.clone(),
                scope: switch_scope(&self.to),
                source_owner: None,
                state_backend: None,
                dry_run: true,
                expected_endpoint: Some(endpoint(&self.node)),
            }),
            AccountProvider::Agy => DryRun::Agy(SwitchAgyRequest {
                node_id: self.node.id.clone(),
                alias: self.to.alias.clone(),
                force_stop_external: false,
                dry_run: true,
                expected_endpoint: Some(endpoint(&self.node)),
            }),
        }
    }

    fn bound_call(
        &self,
        confirmation: Option<&CommitProof>,
    ) -> Result<CallReceipt, BatchCallFailure> {
        use commands::batch_switch::{call_typed, Request};
        let scope = self
            .to
            .scope
            .filter(|_| self.to.provider == AccountProvider::Codex)
            .ok_or(BatchCallFailure::NotStarted(BatchProblem::Unsupported))?;
        let req = match confirmation {
            Some(p) => Request::Commit {
                id: &p.id,
                run: &p.run,
                from: &self.from,
                to: &self.to,
                plan: p.plan.as_deref(),
            },
            None => Request::Prepare {
                scope,
                from: &self.from.alias,
                to: &self.to.alias,
            },
        };
        call_typed(
            &self.node,
            &self.host,
            self.local_bin.as_deref(),
            req,
            |r| self.accepts_receipt(r, confirmation.map(|p| (p.id.as_str(), p.backend))),
        )
    }
    fn accepts_receipt(
        &self,
        r: &acct_protocol::BatchSwitchReceipt,
        expected: Option<(&str, Option<StateBackend>)>,
    ) -> bool {
        self.to.provider == AccountProvider::Codex
            && acct_protocol::valid_batch_confirmation(&r.confirmation)
            && r.committed == expected.is_some()
            && expected.is_none_or(|(id, b)| id == r.confirmation && b == r.binding.state_backend)
            && binding_equal(&self.from, &r.binding.from)
            && binding_equal(&self.to, &r.binding.to)
            && match self.to.scope {
                Some(AccountScope::Desktop) => r.binding.state_backend.is_some(),
                Some(AccountScope::Headless) => r.binding.state_backend.is_none(),
                None => false,
            }
    }
    fn supports_confirmation(&self) -> bool {
        self.to.provider == AccountProvider::Codex
            && matches!(self.host.os.as_str(), "windows" | "linux")
    }
    fn scope_effect(&self) -> &'static str {
        if self.to.provider == AccountProvider::Codex && !self.supports_confirmation() {
            return "此设备系统不支持绑定确认，只能预检。";
        }
        match (self.to.provider, self.to.scope) {
            (AccountProvider::Codex, Some(AccountScope::Headless)) => {
                "仅改变之后用 default 启动的独立 CLI 任务所选账号。"
            }
            (AccountProvider::Codex, _) => {
                "影响此设备的 Codex 桌面与普通 CLI 共用登录；已有任务不能自动接续。"
            }
            (AccountProvider::Agy, _) => {
                "AGY 仅提供预检。要切换当前登录，请在设备页单独核对运行状态和凭据存储模式。"
            }
        }
    }
}

fn choices_for(model: &Model, node: &ManagedNode) -> Vec<Choice> {
    let Some(snapshot) = model.snapshot(&node.id) else {
        return vec![];
    };
    let Some(host) = snapshot.host.as_ref() else {
        return vec![];
    };
    accounts(snapshot)
        .iter()
        .filter(|target| !target.active && usable_identity(target))
        .filter_map(|target| {
            let current = current_alias(snapshot, target.provider, target.scope)?;
            let source = accounts(snapshot)
                .iter()
                .find(|row| matching_scope(row, target) && row.active && row.alias == current)?;
            let choice = Choice {
                node: node.clone(),
                host: host.clone(),
                from: source.clone(),
                to: target.clone(),
                revision: model.provider_revision(&node.id, target.provider),
                local_bin: model.preferences.local_acct_bin_path(),
            };
            choice.matches_snapshot(snapshot).then_some(choice)
        })
        .collect()
}

// Both variants are constructed above; no commit variant is defined.
enum DryRun {
    Codex(SwitchCodexRequest),
    Agy(SwitchAgyRequest),
}
impl DryRun {
    fn run(self) -> Result<NodeCallOutcome<SwitchData>, String> {
        match self {
            Self::Codex(request) if request.dry_run => commands::switch_codex(request),
            Self::Agy(request) if request.dry_run && !request.force_stop_external => {
                commands::switch_agy(request)
            }
            _ => Err("预检请求不合法".into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Passed(Option<StateBackend>),
    Stale,
    Blocked(BatchProblem),
    Unconfirmed(BatchProblem),
    Skipped,
    Committed,
    CommittedAuditWarning,
    UnknownCommit(BatchProblem),
    NotStarted(BatchProblem),
    NotAttempted,
}
impl Outcome {
    fn text(self) -> &'static str {
        match self {
            Self::Passed(_) => "预检通过 · 尚未切换",
            Self::Stale => "设备或原/目标账号已变化，请重新选择",
            Self::Blocked(_) => "未通过预检 · 未切换",
            Self::Unconfirmed(_) => "未获得可核对的预检回执 · 未切换",
            Self::Skipped => "未预检 · 已停止剩余检查",
            Self::Committed => "设备已确认完成；请以刷新后的设备状态为准",
            Self::CommittedAuditWarning => "设备已确认切换，但本机操作记录写入失败；已停止剩余切换",
            Self::UnknownCommit(_) => "执行结果尚未确认，可能已经切换。请刷新该设备，不要重放",
            Self::NotStarted(_) => "未执行 · 未发送切换请求",
            Self::NotAttempted => "未执行；不会自动补发",
        }
    }
    fn badge(self) -> &'static str {
        match self {
            Self::Passed(_) => "通过（未执行）",
            Self::Stale => "已失效",
            Self::Blocked(_) => "未通过",
            Self::Unconfirmed(_) => "未确认",
            Self::Skipped => "未预检",
            Self::Committed => "已执行",
            Self::CommittedAuditWarning => "已执行 · 记录失败",
            Self::UnknownCommit(_) => "执行结果待核对",
            Self::NotStarted(_) | Self::NotAttempted => "未执行",
        }
    }

    fn problem(self) -> Option<BatchProblem> {
        match self {
            Self::Blocked(p)
            | Self::Unconfirmed(p)
            | Self::UnknownCommit(p)
            | Self::NotStarted(p) => Some(p),
            Self::CommittedAuditWarning => Some(BatchProblem::ReceiptLog),
            _ => None,
        }
    }
    fn from_failure(failure: BatchCallFailure) -> Self {
        match failure {
            BatchCallFailure::NotStarted(p) => Self::NotStarted(p),
            BatchCallFailure::PreviewRejected(p) => Self::Blocked(p),
            BatchCallFailure::PreviewUnconfirmed(p) => Self::Unconfirmed(p),
            BatchCallFailure::UnknownCommit(p) => Self::UnknownCommit(p),
        }
    }
}
fn blocked_result(raw: Option<&str>, exit: Option<i32>) -> Outcome {
    let (code, message) = raw.and_then(|s| s.split_once(':')).unwrap_or(("", ""));
    let reason = BatchProblem::backend(code, message.trim_start());
    if matches!(code, "PREFLIGHT_BLOCKED" | "RECOVERY_REQUIRED") || exit == Some(3) {
        Outcome::Blocked(if reason == BatchProblem::Unknown {
            BatchProblem::SafetyBlocked
        } else {
            reason
        })
    } else if reason != BatchProblem::Unknown {
        Outcome::Blocked(reason)
    } else {
        Outcome::Unconfirmed(BatchProblem::Unknown)
    }
}

fn preview(
    choice: &Choice,
    mut fresh: impl FnMut(&ManagedNode) -> Result<NodeSnapshot, String>,
    dry_run: impl FnOnce(DryRun) -> Result<NodeCallOutcome<SwitchData>, String>,
) -> Outcome {
    let Ok(before) = fresh(&choice.node) else {
        return Outcome::Unconfirmed(BatchProblem::Transport);
    };
    if !choice.matches_snapshot(&before) {
        return Outcome::Stale;
    }
    let Ok(reply) = dry_run(choice.preview_request()) else {
        return Outcome::Unconfirmed(BatchProblem::Transport);
    };
    if !reply.ok {
        return blocked_result(reply.error.as_deref(), reply.exit_code);
    }
    let Some(data) = reply.data else {
        return Outcome::Unconfirmed(BatchProblem::Protocol);
    };
    if !data.dry_run
        || data.provider != choice.to.provider
        || data.target_alias != choice.to.alias
        || data.scope != switch_scope(&choice.to)
        || reply.exit_code != Some(0)
    {
        return Outcome::Unconfirmed(BatchProblem::WrongReceipt);
    }
    let Ok(after) = fresh(&choice.node) else {
        return Outcome::Unconfirmed(BatchProblem::Transport);
    };
    if !choice.matches_snapshot(&after) {
        return Outcome::Stale;
    }
    // A second roster read detects observed changes, not all possible races. This
    // result is only informational and is never passed to an execution command.
    Outcome::Passed(data.state_backend)
}

struct ResultRow {
    choice: Choice,
    outcome: Outcome,
    checked: Instant,
    stamp: String,
    confirmation: Option<String>,
}

fn agy_route(row: &AccountEntry) -> String {
    match (row.auth_method.as_deref(), row.project_id.as_deref()) {
        (Some("consumer"), None) => "个人订阅".into(),
        (Some("gcp" | "business"), Some(project)) => format!(
            "Google Cloud 项目 {project} · 区域 {}",
            row.location.as_deref().unwrap_or("未返回")
        ),
        (_, Some(project)) => format!("已返回项目 {project} · 计费类型未确认"),
        (Some("gcp" | "business"), None) => "Google Cloud 项目授权 · 项目未返回".into(),
        _ => "计费类型未确认".into(),
    }
}

impl ResultRow {
    fn shown(&self, model: &Model) -> Outcome {
        // Refresh/expiry revokes a passing preview, not an already recorded
        // failure (or success). The original result and timestamp stay intact.
        if matches!(self.outcome, Outcome::Passed(_))
            && (self.checked.elapsed() >= PREVIEW_MAX_AGE || !self.choice.matches_model(model))
        {
            Outcome::Stale
        } else {
            self.outcome
        }
    }

    fn render(&self, ui: &mut Ui<'_>, model: &Model) {
        let backend = match self.outcome {
            Outcome::Passed(Some(StateBackend::Sqlite)) => " · SQLite",
            Outcome::Passed(Some(StateBackend::Json)) => " · JSON",
            _ => "",
        };
        ui.text(format!(
            "上次结果 {}{backend} · {} → {}：{}",
            self.stamp,
            self.choice.from.alias,
            self.choice.to.alias,
            self.outcome.text()
        ))
        .text_sm()
        .muted()
        .w_fill();
        if let Some(problem) = self.outcome.problem() {
            ui.text(problem.advice()).text_sm().w_fill();
            if ui.button("复制本次诊断").outline().small().clicked() {
                ui.copy_text(self.diagnostic());
            }
        }
        if matches!(self.outcome, Outcome::Passed(_)) && self.shown(model) == Outcome::Stale {
            ui.text("这次预检已失效，不能用于确认切换。请重新选择并预检。")
                .text_sm()
                .muted()
                .w_fill();
        }
    }

    fn diagnostic(&self) -> String {
        let mut text = format!(
            "设备：{}\n账号：{} · {} · {} → {}\n结果时间：{}\n结果：{}",
            self.choice.node.name,
            provider_name(self.choice.to.provider),
            scope_label(self.choice.to.scope),
            self.choice.from.alias,
            self.choice.to.alias,
            self.stamp,
            self.outcome.text()
        );
        if let Some(problem) = self.outcome.problem() {
            text.push('\n');
            text.push_str(problem.advice());
        }
        acct_transport::redact::redact_text(&text, &[])
    }
}

type WorkerResult = (Outcome, Option<String>);
#[derive(Default)]
pub(super) struct BatchSwitch {
    pub visible: bool,
    selected: BTreeMap<String, Choice>,
    queue: VecDeque<Choice>,
    pending: Option<(Choice, Pending<WorkerResult>)>,
    committing: bool,
    run: String,
    plan: Option<String>,
    require_reselect: bool,
    results: BTreeMap<String, ResultRow>,
}
impl BatchSwitch {
    pub fn busy(&self) -> bool {
        self.pending.is_some() || !self.queue.is_empty()
    }
    fn save_result(&mut self, choice: Choice, outcome: Outcome) {
        self.results.insert(
            choice.node.id.clone(),
            ResultRow {
                choice,
                outcome,
                checked: Instant::now(),
                stamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                confirmation: None,
            },
        );
    }

    fn ready(&self, model: &Model) -> bool {
        !self.require_reselect
            && !self.busy()
            && !model.demo
            && !model.loading
            && !model.busy(None)
            && self.selected.len() >= 2
            && self.selected.iter().all(|(id, c)| {
                self.results.get(id).is_some_and(|r| {
                    r.choice == *c
                        && r.confirmation.is_some()
                        && matches!(r.shown(model), Outcome::Passed(_))
                })
            })
    }
    pub fn update(&mut self, model: &mut Model) {
        if let Some((_, job)) = &mut self.pending {
            let Some(reply) = job.poll() else { return };
            let (choice, _) = self.pending.take().expect("polled preview");
            let failed = if self.committing {
                Outcome::UnknownCommit(BatchProblem::Unknown)
            } else {
                Outcome::Unconfirmed(BatchProblem::Unknown)
            };
            let (mut outcome, mut confirmation) = reply.unwrap_or((failed, None));
            if !self.committing
                && !choice.matches_model(model)
                && matches!(outcome, Outcome::Passed(_))
            {
                outcome = Outcome::Stale;
                confirmation = None;
            }
            if self.committing {
                model.refresh_provider(&choice.node.id, choice.to.provider);
            }
            self.finish(choice, outcome, confirmation);
        }
        // Dispatch just one target. No failure path continues to the next one.
        if let Some(choice) = self.queue.pop_front() {
            if !choice.matches_model(model) {
                self.not_started(choice, BatchProblem::SelectionChanged);
                return;
            }
            if model.busy(Some(&choice.node.id)) {
                self.not_started(choice, BatchProblem::DesktopBusy);
                return;
            }
            let id = choice.node.id.clone();
            let worker = choice.clone();
            let committing = self.committing;
            let confirmation = if committing {
                let proof = self.results.get_mut(&id).and_then(|r| {
                    let Outcome::Passed(backend) = r.shown(model) else {
                        return None;
                    };
                    Some((r.confirmation.take()?, backend))
                });
                if proof.is_none() {
                    self.not_started(choice, BatchProblem::ReviewMissing);
                    return;
                }
                proof.map(|(id, backend)| CommitProof {
                    id,
                    backend,
                    run: self.run.clone(),
                    plan: self.plan.take(),
                })
            } else {
                None
            };
            match model.spawn(Some(&id), move || {
                if committing {
                    return Ok((
                        match worker.bound_call(confirmation.as_ref()) {
                            Ok(r) if r.audit_write_failed => Outcome::CommittedAuditWarning,
                            Ok(_) => Outcome::Committed,
                            Err(e) => Outcome::from_failure(e),
                        },
                        None,
                    ));
                }
                if worker.supports_confirmation() {
                    return Ok(match worker.bound_call(None) {
                        Ok(r) => (
                            Outcome::Passed(r.receipt.binding.state_backend),
                            Some(r.receipt.confirmation),
                        ),
                        Err(e) => (Outcome::from_failure(e), None),
                    });
                }
                Ok((
                    preview(
                        &worker,
                        |node| commands::refresh_node_state(node.id.clone()),
                        DryRun::run,
                    ),
                    None,
                ))
            }) {
                Ok(job) => {
                    self.pending = Some((choice, job));
                    return;
                }
                Err(_) => {
                    self.not_started(choice, BatchProblem::WorkerUnavailable);
                }
            }
        }
        self.committing = false;
    }

    fn not_started(&mut self, choice: Choice, reason: BatchProblem) {
        self.save_result(choice, Outcome::NotStarted(reason));
        self.stop_remaining();
        self.committing = false;
    }
    fn finish(&mut self, choice: Choice, outcome: Outcome, confirmation: Option<String>) {
        let id = choice.node.id.clone();
        self.save_result(choice, outcome);
        self.results.get_mut(&id).unwrap().confirmation = confirmation;
        if !matches!(outcome, Outcome::Passed(_) | Outcome::Committed) {
            self.stop_remaining();
        }
    }

    fn stop_remaining(&mut self) {
        while let Some(choice) = self.queue.pop_front() {
            self.save_result(
                choice,
                if self.committing {
                    Outcome::NotAttempted
                } else {
                    Outcome::Skipped
                },
            );
        }
    }

    pub fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        let running = self.busy();
        if let Some(delay) = self
            .results
            .values()
            .filter_map(|r| PREVIEW_MAX_AGE.checked_sub(r.checked.elapsed()))
            .min()
        {
            ui.request_repaint_after(delay);
        }
        ui.column().fill().gap(8).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.heading("批量切号预检");
                ui.spacer();
                if ui.button("返回账号总览").outline().small().clicked() {
                    self.visible = false;
                }
            });
            ui.text("逐台选择已保存的账号。Codex 预检后可二次确认；AGY 仅可预检，请在设备页单独切换。不会跨设备复制凭据或强停进程。").w_fill();
            if running {
                ui.text(if self.committing {"正在按已确认的顺序切换；停止只取消尚未发出的请求。"} else {"正在逐台预检，尚未切换。"}).text_sm().muted();
            }
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(format!("已选择 {} 台", self.selected.len())).font_medium();
                ui.spacer();
                if ui.button("清空选择").small().outline().disabled(running || self.selected.is_empty()).clicked() {
                    self.selected.clear(); self.results.clear(); self.require_reselect=false;
                }
                if running {
                    if ui.button(if self.committing {"停止剩余切换"}else{"停止剩余预检"}).small().outline().disabled(self.queue.is_empty()).clicked() {
                        self.stop_remaining();
                    }
                } else {
                    let stale = self.selected.values().any(|c| !c.matches_model(model));
                    if ui.button("预检所选设备").small().primary()
                        .tooltip("仅发起逐台 dry-run，不切换账号；需要至少两台设备。")
                        .aria_description("仅发起逐台 dry-run，不切换账号；需要至少两台设备。")
                        .disabled(model.demo || model.loading || model.busy(None) || self.require_reselect || self.selected.len() < 2 || stale).clicked()
                    {
                        self.results.clear();
                        // Retain the order displayed in the UI, not an arbitrary map order.
                        self.queue = model.nodes.iter().filter_map(|node| self.selected.get(&node.id).cloned()).collect();
                        self.update(model);
                    }
                    if self.ready(model) && ui.button("确认切换所选设备").small().primary()
                        .aria_description("按下方顺序执行全部所选设备，第一处失败即停止；已完成的设备不会回滚。").clicked() {
                        self.committing=true; self.require_reselect=true;
                        self.run=uuid::Uuid::new_v4().to_string();
                        self.plan=Some(model.nodes.iter().filter_map(|node|self.selected.get(&node.id)).map(|c|
                            format!("{} ({} → {})",c.node.name,commands::batch_switch::mark(&c.from),commands::batch_switch::mark(&c.to))).collect::<Vec<_>>().join("；"));
                        self.queue=model.nodes.iter().filter_map(|n|self.selected.get(&n.id).cloned()).collect();
                        self.update(model);
                    }
                    if self.require_reselect {
                        ui.text("请核对结果；如需再次操作，先清空选择并刷新设备。").text_sm().muted();
                    } else if stale {
                        ui.text("选择已过期，请清除旧选择后重新选择。").text_sm().muted();
                    }
                }
            });
            ui.scroll().fill().gap(8).children(|ui| {
                for node in model.nodes.iter().filter(|node| node.enabled) {
                    ui.key(&node.id, |ui| self.render_device(ui, model, node, running));
                }
            });
            ui.text("全部所选设备都取得有效的 Codex 预检回执后才可确认。五分钟内有效；依次执行，失败即停，不回滚其他设备，也不会自动重试。").text_sm().muted().w_fill();
        });
    }

    fn render_device(&mut self, ui: &mut Ui<'_>, model: &Model, node: &ManagedNode, running: bool) {
        let choices = choices_for(model, node);
        let selected = self.selected.get(&node.id).cloned();
        let mut index = selected
            .as_ref()
            .and_then(|selected| choices.iter().position(|choice| choice == selected))
            .map_or(0, |i| i + 1);
        let mut options = vec![(0usize, "不选择此设备".to_owned())];
        options.extend(choices.iter().enumerate().map(|(i, choice)| {
            (
                i + 1,
                format!(
                    "{} · {} · {}",
                    provider_name(choice.to.provider),
                    scope_label(choice.to.scope),
                    choice.to.alias
                ),
            )
        }));
        ui.column().w_fill().bg_surface().bordered().rounded_md().p(8).gap(4).children(|ui| {
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(&node.name).font_semibold().truncate().tooltip(&node.name);
                ui.text(endpoint(node)).text_sm().muted().truncate();
                ui.spacer();
                if let Some(record) = self.results.get(&node.id) {
                    let shown = record.shown(model);
                    if matches!(shown, Outcome::Passed(_) | Outcome::Committed) {
                        ui.badge(shown.badge()).success();
                    } else {
                        ui.badge(shown.badge());
                    }
                } else if running && selected.is_some() {
                    ui.badge(if self.pending.as_ref().is_some_and(|(choice,_)| choice.node.id == node.id) {
                        if self.committing {"正在切换"} else {"正在检查"}
                    } else if self.committing {"等待切换"} else { "等待预检" });
                }
            });
            if options.len() == 1 {
                ui.text("没有同时可核对当前账号与目标身份的可选项；请刷新设备状态或使用单项切换入口。").text_sm().muted();
            }
            if ui.select(&mut index, &options).w_fill()
                .aria_label(format!("{} 的预检目标", node.name))
                .disabled(running || self.require_reselect || options.len() == 1).changed()
            {
                self.results.clear();
                if let Some(choice) = index.checked_sub(1).and_then(|i| choices.get(i)) {
                    self.selected.insert(node.id.clone(), choice.clone());
                } else {
                    self.selected.remove(&node.id);
                }
            }
            if let Some(choice) = self.selected.get(&node.id) {
                if !choice.matches_model(model) {
                    ui.text("旧选择已失效。").text_sm().muted();
                    if ui.button("清除此设备选择").small().disabled(running).clicked() {
                        self.selected.remove(&node.id);
                        self.results.remove(&node.id);
                    }
                } else {
                    ui.text(format!("当前：{} → 目标：{}", choice.from.alias, choice.to.alias)).w_fill();
                    if choice.to.provider == AccountProvider::Agy {
                        ui.text(format!("计费路由：{} → {}", agy_route(&choice.from), agy_route(&choice.to))).text_sm().muted().w_fill();
                    }
                    ui.text(choice.scope_effect()).text_sm().muted().w_fill();
                    if choice.supports_confirmation(){
                        ui.text(format!("操作记录核对码：{} → {}",commands::batch_switch::mark(&choice.from),commands::batch_switch::mark(&choice.to))).text_sm().muted().w_fill();
                    }
                }
            }
            if let Some(record) = self.results.get(&node.id) {
                record.render(ui, model);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::DesktopStore,
        test_support::{output, MockTransport},
    };
    use serde_json::json;

    fn sample(model: &Model, index: usize, provider: AccountProvider) -> Choice {
        choices_for(model, &model.nodes[index])
            .into_iter()
            .find(|c| c.to.provider == provider)
            .unwrap()
    }
    fn returned(choice: &Choice, dry_run: bool) -> NodeCallOutcome<SwitchData> {
        NodeCallOutcome {
            evidence: Vec::new(),
            ok: true,
            data: Some(SwitchData {
                dry_run,
                provider: choice.to.provider,
                target_alias: choice.to.alias.clone(),
                scope: switch_scope(&choice.to),
                state_backend: None,
                actions: vec![],
                rollback_available: false,
                sessions: vec![],
            }),
            error: None,
            exit_code: Some(0),
        }
    }

    #[test]
    fn batch_preview_two_devices_sends_only_dry_runs_without_force_or_credentials() {
        let model = Model::new(true);
        let codex = sample(&model, 0, AccountProvider::Codex);
        let agy = sample(&model, 1, AccountProvider::Agy);
        let fixture = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(fixture.path().join("desktop"));
        store
            .save_nodes(&[codex.node.clone(), agy.node.clone()])
            .unwrap();
        let transport =
            MockTransport::new(|_, request| {
                let args = request
                    .args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>();
                assert_eq!(args[1], "switch");
                assert!(args.contains(&"--dry-run".to_owned()));
                assert!(!args.contains(&"--force-stop-external".to_owned()));
                assert!(!args.contains(&"--source-owner".to_owned()));
                assert!(!args.contains(&"--state-backend".to_owned()));
                let (provider, scope, target) = if args[2] == "codex" {
                    ("codex", Some("desktop"), "backup")
                } else {
                    ("agy", None, "research")
                };
                assert_eq!(args[3], target);
                Ok(output(0, &json!({
                "schema_version":1,"ok":true,"command":"switch",
                "host":{"hostname":"fixture","os":"linux","arch":"x86_64"},
                "generated_at":"2026-12-27T00:00:00Z","warnings":[],"error":null,
                "data":{"dry_run":true,"provider":provider,"target_alias":target,
                    "scope":scope,"state_backend":null,"actions":[], "rollback_available":false}
            }).to_string()))
            });
        for choice in [&codex, &agy] {
            let status = model.snapshot(&choice.node.id).unwrap().clone();
            let mut reads = 0;
            let outcome = preview(
                choice,
                |_| {
                    reads += 1;
                    Ok(status.clone())
                },
                |request| match request {
                    DryRun::Codex(request) => {
                        commands::switch_codex_with(&store, &transport, request)
                    }
                    DryRun::Agy(request) => commands::switch_agy_with(&store, &transport, request),
                },
            );
            assert_eq!(outcome, Outcome::Passed(None));
            assert_eq!(reads, 2);
        }
        let calls = transport.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, codex.node.target);
        assert_eq!(calls[1].0, agy.node.target);
        let records = store.operations().unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.dry_run && r.ok));
    }

    #[test]
    fn preview_rejects_stale_snapshot_wrong_receipt_and_postcheck_change() {
        let model = Model::new(true);
        let choice = sample(&model, 0, AccountProvider::Codex);
        let good = model.snapshot(&choice.node.id).unwrap().clone();
        let mut stale = good.clone();
        stale.host.as_mut().unwrap().hostname = "other-host".into();
        assert_eq!(
            preview(
                &choice,
                |_| Ok(stale.clone()),
                |_| panic!("stale endpoint must not call CLI")
            ),
            Outcome::Stale
        );
        assert_eq!(
            preview(
                &choice,
                |_| Ok(good.clone()),
                |_| Ok(returned(&choice, false))
            ),
            Outcome::Unconfirmed(BatchProblem::WrongReceipt)
        );
        let mut changed = good.clone();
        let Some(acct_protocol::AccountsData::List(list)) = changed.accounts.data.as_mut() else {
            panic!("fixture list")
        };
        let target = list
            .accounts
            .iter_mut()
            .find(|a| same_slot(a, &choice.to))
            .unwrap();
        target.reauth_identity = Some("different-synthetic-id".into());
        let mut read_count = 0;
        let outcome = preview(
            &choice,
            |_| {
                read_count += 1;
                Ok(if read_count == 1 {
                    good.clone()
                } else {
                    changed.clone()
                })
            },
            |_| Ok(returned(&choice, true)),
        );
        assert_eq!(outcome, Outcome::Stale);
        assert_eq!(read_count, 2);
    }

    #[test]
    fn execution_requires_all_device_specific_receipts_and_stops_after_unknown_result() {
        let mut model = Model::new(true);
        let a = sample(&model, 0, AccountProvider::Codex);
        let b = sample(&model, 1, AccountProvider::Codex);
        model.demo = false; // Pure readiness check only, no workers or provider calls.
        let mut batch = BatchSwitch::default();
        for c in [&a, &b] {
            batch.selected.insert(c.node.id.clone(), c.clone());
            batch.finish(c.clone(), Outcome::Passed(Some(StateBackend::Sqlite)), None);
        }
        assert!(!batch.ready(&model));
        for (i, c) in [&a, &b].into_iter().enumerate() {
            batch.results.get_mut(&c.node.id).unwrap().confirmation = Some(format!("{i:048x}"));
        }
        assert!(batch.ready(&model));
        batch.committing = true;
        batch.require_reselect = true;
        batch.finish(a.clone(), Outcome::Committed, None);
        let mut third = b.clone();
        third.node.id = "not-sent".into();
        batch.queue.push_back(third);
        batch.finish(
            b.clone(),
            Outcome::UnknownCommit(BatchProblem::Timeout),
            None,
        );
        assert_eq!(batch.results[&a.node.id].outcome, Outcome::Committed);
        assert_eq!(
            batch.results[&b.node.id].outcome,
            Outcome::UnknownCommit(BatchProblem::Timeout)
        );
        assert_eq!(batch.results["not-sent"].outcome, Outcome::NotAttempted);
        assert!(batch.queue.is_empty());
        assert!(!batch.ready(&model));
    }

    #[test]
    fn bound_transport_checks_config_host_origin_target_and_receipt_before_auditing_success() {
        use acct_protocol::{BatchSwitchReceipt, BoundSwitch};
        use commands::batch_switch::{call_with, Request};
        let model = Model::new(true);
        let c = sample(&model, 0, AccountProvider::Codex);
        let dir = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(dir.path().join("ui"));
        store.save_nodes(std::slice::from_ref(&c.node)).unwrap();
        let id = "1".repeat(48);
        let receipt = |committed| BatchSwitchReceipt {
            confirmation: id.clone(),
            committed,
            binding: BoundSwitch {
                from: c.from.clone(),
                to: c.to.clone(),
                state_backend: Some(StateBackend::Sqlite),
            },
        };
        let env = |r: BatchSwitchReceipt, h: &HostInfo| {
            json!({"schema_version":1,"ok":true,"command":"batch-switch",
            "host":h,"generated_at":"2026-12-27T01:00:00Z","warnings":[],"error":null,"data":r})
            .to_string()
        };
        let good = env(receipt(false), &c.host);
        let transport = MockTransport::new(move |_, req| {
            assert_eq!(
                req.args.iter().skip(1).take(3).collect::<Vec<_>>(),
                vec!["batch-switch", "prepare", "desktop"]
            );
            Ok(output(0, &good))
        });
        let prepare = || Request::Prepare {
            scope: AccountScope::Desktop,
            from: &c.from.alias,
            to: &c.to.alias,
        };
        assert!(
            call_with(&store, &transport, &c.node, &c.host, prepare(), |r| c
                .accepts_receipt(r, None))
            .is_ok()
        );
        let mut other = c.node.clone();
        other.name = "edited".into();
        assert!(call_with(&store, &transport, &other, &c.host, prepare(), |_| true).is_err());
        assert_eq!(transport.calls().len(), 1);
        for problem in [
            "",
            "wrong-host",
            "wrong-ticket",
            "wrong-owner",
            "wrong-backend",
            "not-committed",
        ] {
            let mut r = receipt(true);
            let mut host = c.host.clone();
            match problem {
                "wrong-host" => host.hostname = "other".into(),
                "wrong-ticket" => r.confirmation = "2".repeat(48),
                "wrong-owner" => r.binding.to.reauth_identity = Some("other".into()),
                "wrong-backend" => r.binding.state_backend = Some(StateBackend::Json),
                "not-committed" => r.committed = false,
                _ => (),
            }
            let envelope = env(r, &host);
            let log = DesktopStore::with_root(store.root());
            let transport = MockTransport::new(move |_, req| {
                let records = log.operations().unwrap();
                assert_eq!(records[0].action, "batch_switch_intent");
                assert_eq!(records[1].action, "batch_switch_plan");
                assert!(records[0].summary.contains("fixture-group"));
                assert!(records[0].summary.contains("不要重试"));
                assert_eq!(req.args[1], "batch-switch");
                assert_eq!(req.args[2], "commit");
                Ok(output(0, &envelope))
            });
            let result = call_with(
                &store,
                &transport,
                &c.node,
                &c.host,
                Request::Commit {
                    id: &id,
                    run: "fixture-group",
                    from: &c.from,
                    to: &c.to,
                    plan: Some("fixture plan"),
                },
                |r| c.accepts_receipt(r, Some((&id, Some(StateBackend::Sqlite)))),
            );
            assert_eq!(result.is_ok(), problem.is_empty());
            assert_eq!(transport.calls().len(), 1);
            assert_eq!(
                store.operations().unwrap().first().unwrap().ok,
                problem.is_empty()
            );
        }
        let serialized = serde_json::to_string(&store.operations().unwrap()).unwrap();
        assert!(!serialized.contains(&id));
        assert!(!serialized.contains(c.to.reauth_identity.as_deref().unwrap()));
        let bad = DesktopStore::with_root(dir.path().join("bad"));
        bad.save_nodes(std::slice::from_ref(&c.node)).unwrap();
        std::fs::create_dir(bad.root().join("operations.jsonl")).unwrap();
        let never = MockTransport::new(|_, _| panic!("could not persist intent; must not send"));
        assert!(call_with(
            &bad,
            &never,
            &c.node,
            &c.host,
            Request::Commit {
                id: &id,
                run: "no-write",
                from: &c.from,
                to: &c.to,
                plan: None
            },
            |_| true
        )
        .is_err());
        assert!(never.calls().is_empty());
    }

    #[test]
    fn blocked_preview_does_not_retry_and_old_results_expire() {
        let model = Model::new(true);
        let choice = sample(&model, 0, AccountProvider::Codex);
        let good = model.snapshot(&choice.node.id).unwrap().clone();
        let mut reads = 0;
        let outcome = preview(
            &choice,
            |_| {
                reads += 1;
                Ok(good.clone())
            },
            |_| {
                Ok(NodeCallOutcome {
                    evidence: Vec::new(),
                    ok: false,
                    data: None,
                    error: Some("PREFLIGHT_BLOCKED: Codex processes are still running".into()),
                    exit_code: Some(3),
                })
            },
        );
        assert_eq!(outcome, Outcome::Blocked(BatchProblem::Running));
        assert_eq!(reads, 1);
        let old = ResultRow {
            choice,
            outcome: Outcome::Passed(None),
            checked: Instant::now() - Duration::from_secs(301),
            stamp: "fixture".into(),
            confirmation: None,
        };
        assert_eq!(old.shown(&model), Outcome::Stale);
    }

    #[test]
    fn failed_result_survives_expiry_and_changed_device_but_preview_is_revoked() {
        let mut model = Model::new(true);
        let c = sample(&model, 0, AccountProvider::Codex);
        let mut row = ResultRow {
            choice: c.clone(),
            outcome: Outcome::Blocked(BatchProblem::Recovery),
            checked: Instant::now() - Duration::from_secs(360),
            stamp: "12:34:56".into(),
            confirmation: None,
        };
        model.nodes[0].name = "Changed synthetic label".into();
        assert_eq!(row.shown(&model), Outcome::Blocked(BatchProblem::Recovery));
        assert_eq!(row.stamp, "12:34:56");
        assert!(row
            .outcome
            .problem()
            .unwrap()
            .advice()
            .contains("恢复与体检"));
        row.outcome = Outcome::Passed(None);
        row.confirmation = Some("1".repeat(48));
        assert_eq!(row.shown(&model), Outcome::Stale);
        assert!(!row
            .diagnostic()
            .contains(row.confirmation.as_deref().unwrap()));
    }

    #[test]
    fn batch_preserves_safe_failure_and_never_guesses_commit_was_not_started() {
        use commands::batch_switch::{call_with_typed, Request};
        let model = Model::new(true);
        let c = sample(&model, 0, AccountProvider::Codex);
        let dir = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(dir.path().join("ui"));
        store.save_nodes(std::slice::from_ref(&c.node)).unwrap();
        let req = || Request::Prepare {
            scope: AccountScope::Desktop,
            from: &c.from.alias,
            to: &c.to.alias,
        };
        let id = "1".repeat(48);
        let commit = || Request::Commit {
            id: &id,
            run: "synthetic",
            from: &c.from,
            to: &c.to,
            plan: None,
        };
        let rejected = |h: &HostInfo, code: &str, message: &str| {
            json!({
            "schema_version":1,"ok":false,"command":"batch-switch","host":h,
            "generated_at":"2026-12-27T01:00:00Z","warnings":[],
            "error":{"code":code,"message":message,"details":{"secret":"synthetic-secret"}},"data":null
        }).to_string()
        };
        let envelope = rejected(
            &c.host,
            "PREFLIGHT_BLOCKED",
            "Codex processes are still running. Close them before switching accounts",
        );
        let transport = MockTransport::new(move |_, _| Ok(output(3, &envelope)));
        assert!(matches!(
            call_with_typed(&store, &transport, &c.node, &c.host, req(), |_| panic!(
                "failed envelope"
            )),
            Err(BatchCallFailure::PreviewRejected(BatchProblem::Running))
        ));
        assert!(matches!(
            call_with_typed(&store, &transport, &c.node, &c.host, commit(), |_| panic!(
                "failed envelope"
            )),
            Err(BatchCallFailure::UnknownCommit(BatchProblem::Running))
        ));
        assert_eq!(transport.calls().len(), 2);
        let mut other = c.host.clone();
        other.hostname = "wrong-host".into();
        let envelope = rejected(&other, "RECOVERY_REQUIRED", "synthetic-secret");
        let wrong_host = MockTransport::new(move |_, _| Ok(output(3, &envelope)));
        assert!(matches!(
            call_with_typed(&store, &wrong_host, &c.node, &c.host, req(), |_| false),
            Err(BatchCallFailure::PreviewUnconfirmed(
                BatchProblem::WrongHost
            ))
        ));
        let timeout = MockTransport::new(|_, _| Err(acct_transport::TransportError::Timeout(60)));
        assert!(matches!(
            call_with_typed(&store, &timeout, &c.node, &c.host, commit(), |_| false),
            Err(BatchCallFailure::UnknownCommit(BatchProblem::Timeout))
        ));
        let mut changed = c.node.clone();
        changed.name = "changed".into();
        let never = MockTransport::new(|_, _| panic!("changed config must not send"));
        assert!(matches!(
            call_with_typed(&store, &never, &changed, &c.host, commit(), |_| false),
            Err(BatchCallFailure::NotStarted(BatchProblem::DeviceChanged))
        ));
        assert!(never.calls().is_empty());
        assert!(!serde_json::to_string(&store.operations().unwrap())
            .unwrap()
            .contains("synthetic-secret"));
        let unsafe_text = "upstream synthetic-secret Codex processes are still running";
        assert_eq!(
            BatchProblem::backend("PREFLIGHT_BLOCKED", unsafe_text),
            BatchProblem::SafetyBlocked
        );
        assert_eq!(
            BatchProblem::backend(
                "PREFLIGHT_BLOCKED",
                "AGY has active sessions or its idle state could not be confirmed"
            ),
            BatchProblem::ActivityUnknown
        );
    }

    #[test]
    fn agy_billing_label_never_guesses_subscription() {
        let model = Model::new(true);
        let mut row = sample(&model, 1, AccountProvider::Agy).to;
        row.project_id = None;
        row.auth_method = Some("consumer".into());
        assert_eq!(agy_route(&row), "个人订阅");
        row.auth_method = Some("oauth".into());
        assert_eq!(agy_route(&row), "计费类型未确认");
        row.auth_method = Some("gcp".into());
        assert!(agy_route(&row).contains("项目未返回"));
        row.project_id = Some("synthetic-project".into());
        row.location = Some("eu".into());
        assert_eq!(
            agy_route(&row),
            "Google Cloud 项目 synthetic-project · 区域 eu"
        );
    }

    #[test]
    fn confirmed_switch_with_local_receipt_write_failure_is_not_replayed() {
        use acct_protocol::{BatchSwitchReceipt, BoundSwitch};
        use commands::batch_switch::{call_with_typed, Request};
        let model = Model::new(true);
        let c = sample(&model, 0, AccountProvider::Codex);
        let dir = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(dir.path().join("audit-fixture"));
        store.save_nodes(std::slice::from_ref(&c.node)).unwrap();
        let id = "1".repeat(48);
        let receipt = BatchSwitchReceipt {
            confirmation: id.clone(),
            committed: true,
            binding: BoundSwitch {
                from: c.from.clone(),
                to: c.to.clone(),
                state_backend: Some(StateBackend::Sqlite),
            },
        };
        let response = json!({"schema_version":1,"ok":true,"command":"batch-switch","host":c.host,
            "generated_at":"2026-12-27T01:00:00Z","warnings":[],"error":null,"data":receipt})
        .to_string();
        let history = store.root().join("operations.jsonl");
        let transport = MockTransport::new(move |_, _| {
            // The intent was durably written; simulate only a local logging
            // failure when the otherwise valid successful reply is received.
            std::fs::rename(&history, history.with_extension("intent-fixture")).unwrap();
            std::fs::create_dir(&history).unwrap();
            Ok(output(0, &response))
        });
        let result = call_with_typed(
            &store,
            &transport,
            &c.node,
            &c.host,
            Request::Commit {
                id: &id,
                run: "audit-only",
                from: &c.from,
                to: &c.to,
                plan: None,
            },
            |r| c.accepts_receipt(r, Some((&id, Some(StateBackend::Sqlite)))),
        )
        .unwrap();
        assert!(result.receipt.committed && result.audit_write_failed);
        assert_eq!(transport.calls().len(), 1);
        let mut batch = BatchSwitch {
            committing: true,
            require_reselect: true,
            ..Default::default()
        };
        let next = sample(&model, 1, AccountProvider::Codex);
        batch.queue.push_back(next.clone());
        batch.finish(c.clone(), Outcome::CommittedAuditWarning, None);
        assert_eq!(
            batch.results[&c.node.id].outcome,
            Outcome::CommittedAuditWarning
        );
        assert_eq!(batch.results[&next.node.id].outcome, Outcome::NotAttempted);
        assert!(batch.queue.is_empty());
    }
}
