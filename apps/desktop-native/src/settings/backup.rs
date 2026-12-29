use super::*;
use crate::commands::maintenance::{self, BackupAction};
use acct_protocol::{
    AccountProvider, BackupData, BackupItemDecision, BackupItemDetail, BackupItemReason,
    BackupListData, CodexBackupItemDecision as CodexDecision, CodexBackupItemDetail,
    CodexBackupItemReason as CodexReason,
};
use acct_transport::NodeTarget;
use zeroize::Zeroizing;

#[derive(Clone)]
enum Action {
    Create(AccountProvider),
    Check(String),
    Restore(Box<BackupData>),
}
#[derive(Default)]
pub(super) struct Backup {
    target: Option<ManagedNode>,
    task: Task<(ManagedNode, Reply)>,
    listing: Option<BackupListData>,
    selected: Option<Action>,
    last_restore: Option<BackupData>,
    pass: Zeroizing<String>,
    repeat: Zeroizing<String>,
}
enum Reply {
    Listing(BackupListData),
    Done(Action, Box<BackupData>),
}
fn backup_reason(reason: BackupItemReason) -> &'static str {
    match reason {
        BackupItemReason::MissingSlot => "缺失的独立授权",
        BackupItemReason::AlternateGrant => "同路由的另一授权；保留本机首选",
        BackupItemReason::IndependentUnverifiedSlot => "独立待验证授权；未合并身份",
        BackupItemReason::DuplicateGrant => "授权已存在，不重复导入",
        BackupItemReason::PendingRotation => "存在待处理凭据写回",
        BackupItemReason::GrantIdentityConflict => "相同授权标识的主体冲突",
        BackupItemReason::GrantRouteConflict => "相同授权标识的计费路由冲突",
        BackupItemReason::UnverifiedIdentityConflict => "只有邮箱衍生身份，需核实真实主体后恢复",
        BackupItemReason::AliasConflict => "别名已属于其他授权，不覆盖",
        BackupItemReason::IdentityMismatch => "备份记录与授权身份不一致",
        BackupItemReason::InvalidCredential => "授权记录格式或元数据无效",
        BackupItemReason::AccountStateConflict => "启用/撤销状态与本机记录冲突",
        BackupItemReason::RevokedRoute => "已撤销路由不得通过旧备份恢复",
        BackupItemReason::RoutePreferenceConflict => "路由首选或本机槽状态冲突，不覆盖",
    }
}
fn render_backup_details(ui: &mut Ui<'_>, details: &[BackupItemDetail]) {
    if details.is_empty() {
        return;
    }
    for item in details {
        let decision = match item.decision {
            BackupItemDecision::WouldRestore => "可恢复（预览）",
            BackupItemDecision::Restored => "已恢复",
            BackupItemDecision::Skipped => "已跳过",
            BackupItemDecision::Conflict => "需要核对",
        };
        let route = match item.auth_method.as_deref() {
            Some("consumer") => "订阅",
            Some("gcp" | "business") => "Google Cloud",
            _ => "计费方式未核实",
        };
        let route = format!(
            "{}{}{}",
            route,
            item.project_id
                .as_ref()
                .map(|id| format!(" · 项目 {id}"))
                .unwrap_or_default(),
            item.location
                .as_ref()
                .map(|loc| format!(" · 地区 {loc}"))
                .unwrap_or_default()
        );
        ui.text(format!(
            "#{} {} · {} · {}",
            item.index, item.alias, route, decision
        ))
        .w_fill();
        ui.text(backup_reason(item.reason))
            .muted()
            .text_sm()
            .w_fill();
    }
}
fn render_codex_details(ui: &mut Ui<'_>, details: &[CodexBackupItemDetail]) {
    for item in details {
        let scope = match item.scope {
            acct_protocol::AccountScope::Desktop => "桌面+CLI 共享",
            acct_protocol::AccountScope::Headless => "独立 CLI",
        };
        let decision = match item.decision {
            CodexDecision::WouldRestore => "可恢复（未写入）",
            CodexDecision::Restored => "已恢复",
            CodexDecision::Skipped => "保留现有账号",
            CodexDecision::Conflict => "冲突，未写入",
            CodexDecision::Unexecuted => "未执行写入",
            CodexDecision::Unknown => "写入结果未确认",
        };
        let reason = match item.reason {
            CodexReason::MissingSlot => "目标账号不存在，可新建。",
            CodexReason::RemovedSlotVerified => {
                "已确认是原明确移除的同一授权和原目录；保留原会话及配置。"
            }
            CodexReason::AlreadyPresent => "账号已存在，不覆盖。",
            CodexReason::AliasConflict => "别名已被其他账号占用；保留本机记录。",
            CodexReason::DirectoryUnverified => {
                "已有目录、原授权刷新记录或上次恢复结果无法核实，未覆盖。请保留原会话与目录，人工核对或重新授权到新的独立别名。"
            }
            CodexReason::RemovedGrantChanged => {
                "备份授权与已移除授权版本不同；不得自动恢复旧凭据。请重新核实授权，必要时使用新独立别名。"
            }
            CodexReason::DuplicateIdentity => "同一独立账号主体已保存在本机其他槽。",
            CodexReason::SharedGrant => "授权与其他本机账号共享，不复制刷新凭据。",
            CodexReason::ArchiveGrantConflict => {
                "备份内存在共享刷新授权冲突；整批未写入，需重新核对授权归属。"
            }
            CodexReason::InvalidCredential => "备份记录授权或别名无法验证。",
            CodexReason::ActiveProcess => {
                "无法确认原目录的 Codex 进程均已停止；关闭相关 CLI/桌面进程并重新校验。"
            }
            CodexReason::TargetChanged => "写入前的目录或授权状态发生变化；重新校验备份。",
            CodexReason::TargetUnavailable => {
                "目标槽不可确认或不可写（可能有在途任务、路径或权限异常）；核对后重新校验。"
            }
            CodexReason::WriteUnconfirmed => {
                "写入返回异常，可能已有部分结果；先刷新账号名单并重新校验。"
            }
            CodexReason::EarlierWriteUnconfirmed => "前项写入未确认，为防止扩大影响停止后续写入。",
            CodexReason::EarlierTargetBlocked => {
                "前项目标未通过写入预检，为防止扩大影响停止后续写入。"
            }
        };
        ui.key(("codex-backup-item", item.index), |ui| {
            ui.text(format!(
                "#{} {} · {} · {}",
                item.index, item.alias, scope, decision
            ))
            .w_fill();
            ui.text(reason).muted().text_sm().w_fill();
            if matches!(
                item.decision,
                CodexDecision::Conflict | CodexDecision::Unknown | CodexDecision::Unexecuted
            ) && button(ui, "复制本项诊断", false)
            {
                ui.copy_text(safe_diagnostic(&format!(
                    "#{} {} · {} · {}\n{}",
                    item.index, item.alias, scope, decision, reason
                )));
            }
        });
    }
}

fn pass_problem(pass: &str) -> Option<String> {
    if pass.is_empty() {
        Some("请输入备份口令，至少 12 个 UTF-8 字节。".into())
    } else if pass.len() < 12 {
        Some(format!(
            "口令太短：当前 {} 个 UTF-8 字节，至少需要 12 个。",
            pass.len()
        ))
    } else if pass.len() > 1024 {
        Some(format!(
            "口令过长：当前 {} 个 UTF-8 字节，最多 1024 个。",
            pass.len()
        ))
    } else if pass.trim().is_empty() {
        Some("口令不能只有空白字符。".into())
    } else if pass.chars().any(char::is_control) {
        Some("口令须为单行文本，不能含换行、制表等控制字符。".into())
    } else {
        None
    }
}
fn pass_valid(pass: &str) -> bool {
    pass_problem(pass).is_none()
}
fn record_unit(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Agy => "条授权记录",
        AccountProvider::Codex => "个账号槽（桌面/独立 CLI）",
    }
}
fn preview_count(value: &BackupData) -> Option<usize> {
    if value.restored != 0 || value.skipped > value.accounts {
        return None;
    }
    let eligible = value.accounts - value.skipped;
    if value.provider == AccountProvider::Codex && !value.codex_report_valid(true) {
        return None;
    }
    if value.provider == AccountProvider::Agy
        && (value.details.len() != value.accounts
            || value
                .details
                .iter()
                .enumerate()
                .any(|(i, d)| d.index != i + 1 || d.decision == BackupItemDecision::Restored)
            || value
                .details
                .iter()
                .filter(|d| d.decision == BackupItemDecision::WouldRestore)
                .count()
                != eligible)
    {
        return None;
    }
    Some(eligible)
}
fn restore_receipt_valid(value: &BackupData) -> bool {
    if value.restored.checked_add(value.skipped) != Some(value.accounts) {
        return false;
    }
    if value.provider == AccountProvider::Agy {
        value.details.len() == value.accounts
            && value
                .details
                .iter()
                .enumerate()
                .all(|(i, d)| d.index == i + 1 && d.decision != BackupItemDecision::WouldRestore)
            && value
                .details
                .iter()
                .filter(|d| d.decision == BackupItemDecision::Restored)
                .count()
                == value.restored
    } else {
        value.codex_report_valid(false)
    }
}
fn restore_uncertain(provider: AccountProvider, reason: &str) -> String {
    let consequence = match provider {
        AccountProvider::Codex => {
            "未获得完整恢复回执。Codex 桌面与独立 CLI 槽分别写入，部分记录可能已经新增。请先刷新账号列表、重新校验备份，再决定是否恢复剩余缺失项；不会自动重试。"
        }
        AccountProvider::Agy => {
            "未获得完整恢复回执，不能确认实际新增数量。请先刷新账号列表并重新校验备份，再决定是否恢复剩余缺失项；不会自动重试。"
        }
    };
    format!("{consequence}\n{reason}")
}
fn receipt_matches(action: &Action, receipt: &BackupData) -> bool {
    match action {
        Action::Create(p) => receipt.provider == *p && !receipt.name.is_empty(),
        Action::Check(name) => {
            receipt.name == *name && receipt.restored == 0 && receipt.skipped <= receipt.accounts
        }
        Action::Restore(checked) => {
            receipt.name == checked.name
                && receipt.provider == checked.provider
                && receipt.created_at == checked.created_at
                && receipt.accounts == checked.accounts
                && restore_receipt_valid(receipt)
                && (checked.provider != AccountProvider::Codex
                    || receipt.codex_matches_preview(checked))
        }
    }
}
impl Backup {
    fn clear_passwords(&mut self) {
        self.pass = Zeroizing::new(String::new());
        self.repeat = Zeroizing::new(String::new());
    }
    pub(super) fn update(&mut self, model: &mut Model) {
        let was_active = self.task.active();
        let reply = self.task.poll(model);
        if was_active
            && !self.task.active()
            && reply.is_none()
            && matches!(&self.selected, Some(Action::Restore(_)))
        {
            if let Some(Action::Restore(checked)) = self.selected.take() {
                let message = self
                    .task
                    .message
                    .take()
                    .unwrap_or_else(|| "设备未确认恢复结果。".into());
                self.task
                    .set_error(restore_uncertain(checked.provider, &message));
                self.selected = Some(Action::Check(checked.name));
                self.clear_passwords();
                self.listing = None;
                self.last_restore = None;
                if let Some(node) = self.target.as_ref().filter(|n| model.node_matches(n)) {
                    model.refresh_node(&node.id);
                }
            }
        }
        if let Some((node, reply)) = reply {
            if self.target.as_ref() != Some(&node) || !model.node_matches(&node) {
                self.clear_passwords();
                self.selected = None;
                model.report("原设备的备份操作已返回；请重新读取目标与备份列表。");
                return;
            }
            match reply {
                Reply::Listing(listing) => self.listing = Some(listing),
                Reply::Done(action, receipt) => {
                    self.clear_passwords();
                    match action {
                        Action::Check(_) => {
                            self.last_restore = None;
                            self.task.message = Some(if preview_count(&receipt).is_some() {
                                "校验通过，未写入账号。预览按当前本机记录计算；确认后会复核并只恢复缺失项。".into()
                            } else {
                                "备份文件校验返回成功，但恢复预览不完整，尚不能确认可恢复数量。请先更新目标 acct 再校验。未写入账号。".into()
                            });
                            self.selected = Some(Action::Restore(receipt));
                        }
                        Action::Create(_) => {
                            self.selected = None;
                            self.listing = None;
                            model.report("本机加密备份创建已确认。");
                            self.task.message = Some(format!(
                                "已创建加密备份 {}（{} {}）",
                                receipt.name,
                                receipt.accounts,
                                record_unit(receipt.provider)
                            ));
                        }
                        Action::Restore(_) => {
                            self.selected = None;
                            self.last_restore = Some((*receipt).clone());
                            self.listing = None;
                            if receipt.codex_restore_partial() {
                                let message = format!(
                                    "Codex 恢复未全部完成：已确认新增 {}，未新增或尚待核对 {}。请查看逐项结果，重新校验后仅恢复缺失项。",
                                    receipt.restored, receipt.skipped
                                );
                                model.report(message.clone());
                                self.task.set_error(message);
                                self.selected = Some(Action::Check(receipt.name.clone()));
                            } else {
                                model.report(format!(
                                    "本机备份恢复：新增 {} 个，跳过 {} 个。",
                                    receipt.restored, receipt.skipped
                                ));
                                self.task.message = Some(format!(
                                    "恢复回执已确认：实际新增 {} {}，未恢复 {}。",
                                    receipt.restored,
                                    record_unit(receipt.provider),
                                    receipt.skipped
                                ));
                            }
                            model.refresh_node(&node.id);
                        }
                    }
                }
            }
        }
    }
    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.heading("本机账号备份");
        ui.text("加密备份仅对本机；恢复只补充缺失账号。口令不进入操作记录。")
            .muted()
            .w_fill();
        let node = model
            .nodes
            .iter()
            .find(|n| n.enabled && n.target == NodeTarget::Local)
            .cloned();
        if self.target != node {
            self.target = node.clone();
            self.listing = None;
            self.selected = None;
            self.last_restore = None;
            self.clear_passwords();
        }
        let Some(node) = node else {
            ui.text("启用本机后可备份或恢复账号。").muted();
            return;
        };
        let busy = self.task.active() || blocked(model, Some(&node.id)) || !ready(model, &node);
        if !ready(model, &node) {
            ui.text("本机尚未连接或 acct 不可用。").muted();
        }
        if button(ui, "读取 / 刷新备份列表", busy) {
            let n = node.clone();
            self.task
                .start(model, Some(&node.id), "读取备份列表", move || {
                    Ok((
                        n.clone(),
                        Reply::Listing(data(maintenance::backup_list(n)?)?),
                    ))
                });
        }
        ui.row().gap(6).children(|ui| {
            for (p, label) in [
                (AccountProvider::Codex, "创建 Codex 加密备份"),
                (AccountProvider::Agy, "创建 AGY 加密备份"),
            ] {
                if button(ui, label, busy) {
                    self.clear_passwords();
                    self.selected = Some(Action::Create(p));
                }
            }
        });
        if let Some(listing) = &self.listing {
            ui.text(&listing.directory).muted().w_fill();
            if listing.files.is_empty() {
                ui.text("暂无加密备份。").muted();
            }
            let mut action = None;
            for file in &listing.files {
                ui.key(("backup", &file.name), |ui| {
                    ui.text(format!(
                        "{} · {} 字节 · {}",
                        file.name, file.bytes, file.modified_at
                    ))
                    .w_fill();
                    if button(ui, "校验与恢复", busy) {
                        action = Some(Action::Check(file.name.clone()));
                    }
                });
            }
            if let Some(action) = action {
                self.clear_passwords();
                self.selected = Some(action);
            }
        }
        if let Some(done) = &self.last_restore {
            ui.separator();
            ui.heading("最近一次恢复明细");
            ui.text(format!(
                "已确认恢复 {} {}，未新增或尚待核对 {}。",
                done.restored,
                record_unit(done.provider),
                done.skipped
            ))
            .w_fill();
            if done.details.is_empty() && done.provider == AccountProvider::Agy {
                ui.text("此版本未返回逐授权明细。").muted().w_fill();
            }
            render_backup_details(ui, &done.details);
            render_codex_details(ui, &done.codex_details);
        }
        if let Some(action) = self.selected.clone() {
            ui.separator();
            match &action {
                Action::Create(p) => {
                    ui.text(format!("为 {p:?} 创建本机加密备份。"));
                }
                Action::Check(name) => {
                    ui.text(format!("校验备份 {name}，暂不恢复。")).w_fill();
                }
                Action::Restore(checked) => {
                    ui.text(format!(
                        "确认恢复 {}：备份共 {} {}，只补充缺失项。",
                        checked.name,
                        checked.accounts,
                        record_unit(checked.provider)
                    ))
                    .w_fill();
                    if let Some(count) = preview_count(checked) {
                        ui.text(format!(
                            "预览：可恢复 {}，跳过或冲突 {}；实际写入 0（尚未恢复）。",
                            count, checked.skipped
                        ))
                        .w_fill();
                    } else {
                        ui.text("预览结果不完整或不一致，不能作为写入依据。请刷新设备、更新 acct 后重新校验。").w_fill();
                    }
                }
            }
            ui.text("备份口令（12–1024 UTF-8 字节）").muted();
            ui.text_input(&mut self.pass)
                .password()
                .aria_label("备份口令")
                .w_fill()
                .disabled(busy);
            if let Some(problem) = pass_problem(&self.pass) {
                ui.text(problem).muted().w_fill();
            }
            let creating = matches!(action, Action::Create(_));
            if creating {
                ui.text("再次输入口令").muted();
                ui.text_input(&mut self.repeat)
                    .password()
                    .aria_label("再次输入口令")
                    .w_fill()
                    .disabled(busy);
                if self.repeat.is_empty() {
                    ui.text("请再次输入相同口令。").muted().w_fill();
                } else if *self.pass != *self.repeat {
                    ui.text("两次口令不一致，请重新输入。").muted().w_fill();
                }
            }
            let plan_supported = !matches!(&action,Action::Restore(checked) if preview_count(checked).is_none_or(|n|n==0));
            if let Action::Restore(checked) = &action {
                if checked.provider == AccountProvider::Agy {
                    if preview_count(checked).is_none() {
                        ui.text("此设备的 acct 未返回完整逐授权预检；请先更新 CLI，避免按邮箱误跳过不同 GCP 授权。").w_fill();
                    } else if preview_count(checked) == Some(0) {
                        ui.text("没有可恢复的缺失授权，请先核对下列原因。").w_fill();
                    }
                    render_backup_details(ui, &checked.details);
                } else {
                    if preview_count(checked).is_none() {
                        ui.text("此设备未返回完整 Codex 逐槽预检；请先更新 acct 再重新校验。不会凭旧聚合回执写入。").w_fill();
                    } else if preview_count(checked) == Some(0) {
                        ui.text("没有已核实可恢复的缺失账号槽；请查看逐项冲突原因，无需写入。")
                            .muted()
                            .w_fill();
                    }
                    render_codex_details(ui, &checked.codex_details);
                }
            }
            let valid = pass_valid(&self.pass)
                && (!creating || *self.pass == *self.repeat)
                && plan_supported;
            let label = match action {
                Action::Create(_) => "确认创建加密备份",
                Action::Check(_) => "校验备份",
                Action::Restore(_) => "确认恢复缺失账号",
            };
            if ui
                .button(label)
                .primary()
                .disabled(busy || !valid)
                .clicked()
            {
                let n = node.clone();
                let selected = action.clone();
                let pass = std::mem::take(&mut *self.pass);
                self.clear_passwords();
                let pass = Zeroizing::new(pass);
                self.task
                    .start(model, Some(&node.id), "处理加密备份", move || {
                        let request = match &selected {
                            Action::Create(p) => BackupAction::Create { provider: *p },
                            Action::Check(name) => BackupAction::Check { name: name.clone() },
                            Action::Restore(checked) => BackupAction::Restore {
                                checked: (*checked.clone()),
                            },
                        };
                        let outcome =
                            maintenance::backup_action(n.clone(), request, pass.to_string())?;
                        let receipt = if !outcome.ok
                            && matches!(selected, Action::Restore(_))
                            && outcome.data.as_ref().is_some_and(|value| {
                                value.codex_restore_partial() && value.codex_report_valid(false)
                            }) {
                            outcome.data.expect("validated partial receipt")
                        } else {
                            data(outcome)?
                        };
                        if !receipt_matches(&selected, &receipt) {
                            return Err("备份回执与目标不符，无法确认操作完成。".into());
                        }
                        Ok((n, Reply::Done(selected, Box::new(receipt))))
                    });
            }
            if button(
                ui,
                if matches!(action, Action::Restore(_)) {
                    "只校验，不恢复"
                } else {
                    "取消"
                },
                self.task.active(),
            ) {
                self.selected = None;
                self.clear_passwords();
            }
        }
        self.task.status(ui);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codex_receipt_cannot_confirm_unreviewed_or_changed_target_row() {
        use acct_protocol::AccountScope;
        let mut checked = BackupData {
            name: "fixture".into(),
            provider: AccountProvider::Codex,
            created_at: "now".into(),
            accounts: 2,
            skipped: 1,
            restored: 0,
            details: vec![],
            codex_details: vec![
                CodexBackupItemDetail {
                    index: 1,
                    alias: "first".into(),
                    scope: AccountScope::Headless,
                    decision: CodexDecision::WouldRestore,
                    reason: CodexReason::RemovedSlotVerified,
                },
                CodexBackupItemDetail {
                    index: 2,
                    alias: "second".into(),
                    scope: AccountScope::Desktop,
                    decision: CodexDecision::Conflict,
                    reason: CodexReason::AliasConflict,
                },
            ],
        };
        let action = Action::Restore(Box::new(checked.clone()));
        let mut actual = checked.clone();
        actual.restored = 1;
        actual.codex_details[0].decision = CodexDecision::Restored;
        assert!(receipt_matches(&action, &actual));
        actual.codex_details[0].reason = CodexReason::MissingSlot;
        assert!(!receipt_matches(&action, &actual));
        actual.codex_details[0].reason = CodexReason::RemovedSlotVerified;
        actual.codex_details[0].alias = "replacement".into();
        assert!(!receipt_matches(&action, &actual));
        actual.codex_details[0].alias = "first".into();
        actual.codex_details[0].scope = AccountScope::Desktop;
        assert!(!receipt_matches(&action, &actual));
        actual.codex_details[0].scope = AccountScope::Headless;
        actual.codex_details[0].decision = CodexDecision::Unexecuted;
        actual.codex_details[0].reason = CodexReason::EarlierTargetBlocked;
        actual.codex_details[1].decision = CodexDecision::Restored;
        actual.codex_details[1].reason = CodexReason::MissingSlot;
        assert!(!receipt_matches(&action, &actual));
        checked.codex_details.clear();
        assert_eq!(preview_count(&checked), None);
    }

    #[test]
    fn backup_requires_correct_receipt_and_valid_passphrase_length() {
        assert!(!pass_valid("short"));
        assert!(!pass_valid("fixture-password\n"));
        assert!(!pass_valid("            "));
        assert!(!pass_valid("fixture-password\t"));
        assert!(pass_problem("短").unwrap().contains("3"));
        assert!(pass_valid("fixture-password"));
        let r = BackupData {
            name: "fixture".into(),
            provider: AccountProvider::Agy,
            created_at: "now".into(),
            accounts: 1,
            skipped: 0,
            restored: 0,
            details: vec![],
            codex_details: vec![],
        };
        assert!(!receipt_matches(&Action::Check("other".into()), &r));
        assert!(!receipt_matches(&Action::Restore(Box::new(r.clone())), &r));
        let mut actual = r.clone();
        actual.restored = 1;
        actual.details.push(BackupItemDetail {
            index: 1,
            alias: "fixture".into(),
            auth_method: Some("gcp".into()),
            project_id: None,
            location: None,
            decision: BackupItemDecision::Restored,
            reason: BackupItemReason::MissingSlot,
        });
        assert!(receipt_matches(
            &Action::Restore(Box::new(r.clone())),
            &actual
        ));
        assert_eq!(preview_count(&r), None);
        actual.restored = 0;
        actual.details[0].decision = BackupItemDecision::WouldRestore;
        assert_eq!(preview_count(&actual), Some(1));
        assert!(
            restore_uncertain(AccountProvider::Codex, "fixture").contains("部分记录可能已经新增")
        );
        assert!(!restore_uncertain(AccountProvider::Agy, "fixture").contains("已完成"));
    }
}
