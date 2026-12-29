use super::*;
use acct_protocol::{
    BackupData, BackupListData, DesktopResumeCandidate, DesktopResumeData, DesktopResumePlan,
};

fn local_node(store: &DesktopStore, expected: &ManagedNode) -> Result<ManagedNode, String> {
    let node = checked_node(store, expected)?;
    if node.target != NodeTarget::Local {
        return Err("此操作只支持本机。".into());
    }
    Ok(node)
}

pub fn probe_managed_node(expected_node: ManagedNode) -> Result<ProbeCandidateResult, String> {
    let store = open_store()?;
    let node = checked_node(&store, &expected_node)?;
    let preferences = store.preferences().map_err(store_error)?;
    Ok(discovery::probe_node(
        &transport_for(&preferences),
        &node,
        preferences.local_acct_bin_path().as_deref(),
    ))
}

pub fn backup_list(expected_node: ManagedNode) -> Result<NodeCallOutcome<BackupListData>, String> {
    let store = open_store()?;
    let node = local_node(&store, &expected_node)?;
    let transport = transport_for(&store.preferences().map_err(store_error)?);
    Ok(outcome(
        AcctClient::for_node(&transport, &node).backup_list(),
    ))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BackupAction {
    Create { provider: AccountProvider },
    Check { name: String },
    Restore { checked: BackupData },
}

fn backup_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &ManagedNode,
    action: BackupAction,
    passphrase: &str,
) -> Result<NodeCallOutcome<BackupData>, String> {
    let node = local_node(store, expected)?;
    if !(12..=1024).contains(&passphrase.len()) || passphrase.contains(['\r', '\n']) {
        return Err("口令需要 12 到 1024 个 UTF-8 字节，不能包含换行。".into());
    }
    let client = AcctClient::for_node(transport, &node);
    let restore_expected = match &action {
        BackupAction::Restore { checked } => Some(checked.clone()),
        _ => None,
    };
    let (operation, title, response) = match action {
        BackupAction::Create { provider } => (
            "backup_create",
            "创建加密备份",
            client.backup_create(provider, passphrase),
        ),
        BackupAction::Check { name } => (
            "backup_check",
            "校验备份",
            client.backup_check(&name, passphrase),
        ),
        BackupAction::Restore { checked } => {
            if checked.provider == AccountProvider::Codex && !checked.codex_report_valid(true) {
                return Err(
                    "Codex 逐槽恢复预览不完整；请更新 acct 并重新校验。未执行恢复。".into(),
                );
            }
            let observed = outcome(client.backup_check(&checked.name, passphrase));
            if !observed.ok || observed.data.as_ref() != Some(&checked) {
                return Err("备份未通过复核，请重新校验。".into());
            }
            (
                "backup_restore",
                "恢复缺失账号",
                client.backup_restore(&checked.name, passphrase),
            )
        }
    };
    // Keep only normalized call evidence, never raw process diagnostics from
    // commands that accepted a passphrase.
    let evidence = match &response {
        Ok(reply) => NodeCallOutcome::from_response(reply.clone()).evidence,
        Err(error) => error.evidence().to_vec(),
    };
    let mut result = match response {
        Ok(reply) if reply.ok() => {
            if restore_expected.as_ref().is_some_and(|checked| {
                checked.provider == AccountProvider::Codex
                    && !reply.envelope.data.as_ref().is_some_and(|actual| {
                        actual.codex_matches_preview(checked) && !actual.codex_restore_partial()
                    })
            }) {
                NodeCallOutcome::failure(
                    "Codex 恢复回执未与已确认逐槽预览匹配；写入结果待核对。请刷新账号并重新校验，勿重复执行。",
                )
            } else {
                NodeCallOutcome::from_response(reply)
            }
        }
        Ok(reply)
            if reply.exit_code == Some(acct_protocol::ExitCode::PartialFailure as i32)
                && reply
                    .envelope
                    .error
                    .as_ref()
                    .is_some_and(|e| e.code == "CODEX_BACKUP_RESTORE_PARTIAL")
                && restore_expected.as_ref().is_some_and(|checked| {
                    reply.envelope.data.as_ref().is_some_and(|actual| {
                        actual.codex_restore_partial() && actual.codex_matches_preview(checked)
                    })
                }) =>
        {
            NodeCallOutcome {
                evidence: evidence.clone(),
                ok: false,
                data: reply.envelope.data,
                error: Some(
                    "Codex 恢复部分写入未获确认；请查看逐项结果，刷新账号列表并重新校验后再继续。"
                        .into(),
                ),
                exit_code: reply.exit_code,
            }
        }
        _ => NodeCallOutcome::failure(format!("{title}失败，请检查口令、文件和本机 acct 版本。")),
    };
    // The fallback failure constructor already contains derived evidence;
    // that must not replace the actual command's observation.
    if !evidence.is_empty() {
        result.evidence = evidence;
        if !result.ok
            && !result
                .data
                .as_ref()
                .is_some_and(BackupData::codex_restore_partial)
        {
            super::derived_evidence(
                &mut result.evidence,
                acct_transport::fleet::CallCertainty::Uncertain,
                acct_transport::fleet::CallStage::Boundary,
            );
        }
    }
    // Passphrase-bearing commands must not retain unrestricted native text.
    // Preserve actual clock/host/status, typed code and warning presence only.
    for item in &mut result.evidence {
        if let Some(error) = &mut item.error {
            error.code = super::known_error_code(&error.code).into();
            error.message = "备份或恢复命令返回错误；原始敏感内容不展示。".into();
            error.details = None;
        }
        for warning in &mut item.warnings {
            *warning = "备份或恢复命令返回警告；原始敏感内容不展示。".into();
        }
    }
    record(store, operation, &node, false, &result, title.to_owned());
    Ok(result)
}

pub fn backup_action(
    expected_node: ManagedNode,
    request: BackupAction,
    passphrase: String,
) -> Result<NodeCallOutcome<BackupData>, String> {
    let passphrase = zeroize::Zeroizing::new(passphrase);
    let store = open_store()?;
    let transport = transport_for(&store.preferences().map_err(store_error)?);
    backup_with(&store, &transport, &expected_node, request, &passphrase)
}

pub fn desktop_resume_plan(
    expected_node: ManagedNode,
    target: String,
) -> Result<NodeCallOutcome<DesktopResumePlan>, String> {
    let store = open_store()?;
    let node = local_node(&store, &expected_node)?;
    let transport = transport_for(&store.preferences().map_err(store_error)?);
    Ok(outcome(
        AcctClient::for_node(&transport, &node).desktop_resume_plan(&target),
    ))
}

pub(crate) fn resume_dispatch_text(r: &DesktopResumeData) -> &'static str {
    use acct_protocol::DesktopResumeDispatchState as D;
    match (r.dispatch_state, r.grant_release_eligible) {
        (Some(D::NotStarted), _) => "已确认没有启动原生续接任务。请检查原围栏；不要重发。",
        (Some(D::FollowUpObserved), Some(false)) if r.confirmed => {
            "已观察到新轮次，但无法核实独立原生程序来源，本次不能据此确认成功或解除原授权围栏。"
        }
        (Some(D::NativeStarted), Some(false)) => {
            "独立原生进程已启动；尚未确认轮次。无法核实程序来源，本次不会据此解除原授权围栏。"
        }
        (Some(D::SupervisorDispatched), Some(false)) => {
            "已派发监督进程，尚未确认原生启动。独立程序来源无法核实，本次可能保留原授权围栏。"
        }
        (Some(D::FollowUpObserved), _) if r.confirmed => {
            "已在原线程观察到新轮次，尚不能据此确认任务成功。"
        }
        (Some(D::NativeStarted), _) => "原生进程已启动，尚未确认新轮次或任务结果。",
        (Some(D::SupervisorDispatched), _) => "已派发监督进程，尚未确认原生任务启动。",
        _ => "未确认原生任务是否启动。请检查原线程，不要重发。",
    }
}
pub fn desktop_resume(
    expected_node: ManagedNode,
    target: String,
    candidate: DesktopResumeCandidate,
) -> Result<NodeCallOutcome<DesktopResumeData>, String> {
    let store = open_store()?;
    let node = local_node(&store, &expected_node)?;
    let transport = transport_for(&store.preferences().map_err(store_error)?);
    let result = match AcctClient::for_node(&transport, &node).desktop_resume(&target, &candidate) {
        Ok(reply) if reply.ok() => NodeCallOutcome::from_response(reply),
        Err(error)
            if error
                .to_string()
                .contains("does not support verified local task lifecycle handoff") =>
        {
            NodeCallOutcome::failure(
                "配套 acct 不支持安全的持续任务交接；旧命令未回退。请更新本机 CLI，再核对原线程后决定是否接续。",
            )
        }
        _ => NodeCallOutcome::failure("无法确认接续结果，请打开原线程查看。不要自动重试。"),
    };
    let title = result
        .data
        .as_ref()
        .map(resume_dispatch_text)
        .unwrap_or("无法确认接续结果，请检查原线程，不要重发。");
    record(
        &store,
        "desktop_resume",
        &node,
        false,
        &result,
        title.into(),
    );
    Ok(result)
}

// Previews and confirmation dialogs are bound to the exact device and
// executable resolved when the user requested the operation. Never look up a
// fresh target only by node id after the user approved an operation.
pub(crate) fn recovery_inspect_checked(
    expected: &CheckedDevice,
    provider: AccountProvider,
) -> Result<NodeCallOutcome<acct_protocol::RecoveryInspection>, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    Ok(outcome(
        AcctClient::for_node(&expected.transport(), &node).recovery_inspect(provider),
    ))
}
pub(crate) fn recovery_apply_checked(
    expected: &CheckedDevice,
    provider: AccountProvider,
    binding: &str,
) -> Result<NodeCallOutcome<acct_protocol::RecoveryApplyReceipt>, String> {
    let store = open_store()?;
    let transport = expected.transport();
    recovery_apply_checked_with(&store, &transport, expected, provider, binding)
}
fn recovery_apply_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    provider: AccountProvider,
    binding: &str,
) -> Result<NodeCallOutcome<acct_protocol::RecoveryApplyReceipt>, String> {
    let node = expected.resolve(store)?;
    if !acct_protocol::valid_recovery_review_binding(binding) {
        return Ok(NodeCallOutcome::not_dispatched(
            "共用恢复绑定无效，未发送恢复。",
            CallStage::Boundary,
        ));
    }
    let mut result =
        outcome(AcctClient::for_node(transport, &node).recovery_apply(provider, binding));
    if let Some(error) = result.error.as_deref().filter(|e| {
        e.contains("AGY pending repair recovery blocked:")
            || e.contains("AGY conflict repair is incomplete")
            || e.contains("AGY conflict repair recovery requires matching Windows file-only")
    }) {
        result.error = Some(repair_failure(error));
    }
    Ok(result)
}
// Desktop resume owns its independent native-home lease. Never invoke generic
// shared recovery or issue another resume/kill from this reviewed path.
pub(crate) fn desktop_resume_lease_inspect_checked(
    expected: &CheckedDevice,
) -> Result<NodeCallOutcome<acct_protocol::DesktopResumeLeaseInspection>, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    Ok(outcome(
        AcctClient::for_node(&expected.transport(), &node).desktop_resume_lease_inspect(),
    ))
}
pub(crate) fn desktop_resume_lease_release_checked(
    expected: &CheckedDevice,
    binding: &str,
    confirmed_stopped: bool,
) -> Result<NodeCallOutcome<acct_protocol::DesktopResumeLeaseReleaseReceipt>, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    if !acct_protocol::valid_desktop_resume_lease_binding(binding) {
        return Ok(NodeCallOutcome::not_dispatched(
            "续跑围栏检查世代无效，未发送解除请求。",
            CallStage::Boundary,
        ));
    }
    Ok(outcome(
        AcctClient::for_node(&expected.transport(), &node)
            .desktop_resume_lease_release(binding, confirmed_stopped),
    ))
}
/// Fail closed if the durable audit entry cannot be written before dispatch.
pub(crate) fn begin_desktop_resume_lease_release(
    expected: &CheckedDevice,
    binding: &str,
    confirmed_stopped: bool,
) -> Result<String, String> {
    let store = open_store()?;
    begin_desktop_resume_lease_release_with(&store, expected, binding, confirmed_stopped)
}
fn begin_desktop_resume_lease_release_with(
    store: &DesktopStore,
    expected: &CheckedDevice,
    binding: &str,
    confirmed_stopped: bool,
) -> Result<String, String> {
    let node = expected.resolve(store)?;
    if !acct_protocol::valid_desktop_resume_lease_binding(binding) {
        return Err("原检查世代无效。".into());
    }
    let record = OperationRecord::new(
        "codex_resume_lease_release_pending",
        Some(&node),
        false,
        false,
        format!("Codex 续跑围栏解除待核对 · {binding}"),
        Some(format!(
            "原连接：{}；原 acct 配置：{}；用户确认任务已停止：{}；请求可能已派发，先只读检查，勿重发。",
            acct_transport::redact::redact_text(&expected.node.target.endpoint(),&[]),expected.configured_acct_label(),
            if confirmed_stopped {
                "是"
            } else {
                "未要求"
            }
        )),
    );
    store.append_operation(&record).map_err(|_| {
        "无法保存解除操作的本机核对记录，未派发。请检查本机存储后重新只读核对。".to_owned()
    })?;
    Ok(record.id)
}
pub(crate) fn finish_desktop_resume_lease_release(
    expected: &CheckedDevice,
    operation_id: &str,
    binding: &str,
    confirmed: bool,
    message: &str,
) {
    if let Ok(store) = open_store() {
        append_operation(
            &store,
            OperationRecord::new(
                "codex_resume_lease_release",
                Some(&expected.node),
                false,
                confirmed,
                format!("Codex 续跑围栏解除 · {binding} · 原操作 {operation_id}"),
                Some(message.to_owned()),
            ),
        );
    }
}

// Only the reviewed recovery workflow may mark the final operation successful.
// The original target is retained even if the current config changes after dispatch.
pub(crate) fn record_recovery_outcome(
    expected: &CheckedDevice,
    provider: AccountProvider,
    binding: &str,
    result: &NodeCallOutcome<acct_protocol::RecoveryApplyReceipt>,
) {
    if let Ok(store) = open_store() {
        record(
            &store,
            "recover_node",
            &expected.node,
            false,
            result,
            format!(
                "恢复 {} 共用事务并复查 · {binding}",
                provider_name(provider)
            ),
        );
    }
}
pub(crate) fn service_checked(
    expected: &CheckedDevice,
    provider: AccountProvider,
    action: ServiceAction,
    lines: Option<usize>,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    let store = open_store()?;
    let transport = expected.transport();
    service_checked_with(&store, &transport, expected, provider, action, lines)
}
fn service_checked_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &CheckedDevice,
    provider: AccountProvider,
    action: ServiceAction,
    lines: Option<usize>,
) -> Result<NodeCallOutcome<ServiceData>, String> {
    let node = expected.resolve(store)?;
    let client = AcctClient::for_node(transport, &node);
    let result = outcome(match provider {
        AccountProvider::Agy => client.service_agy(action, lines),
        AccountProvider::Codex => client.service_codex(action),
    });
    record(
        store,
        "provider_service",
        &node,
        false,
        &result,
        format!(
            "{} {}",
            provider_name(provider),
            service_action_name(action)
        ),
    );
    Ok(result)
}

// This recovery requires the target CLI to recheck both native files, the exact
// saved grant, storage mode, local user and absent competing AGY processes.
fn repair_call<T: serde::de::DeserializeOwned>(
    expected: &CheckedDevice,
    args: &[&str],
) -> Result<T, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    let transport = expected.transport();
    let mut command = vec![std::ffi::OsString::from("credentials")];
    command.extend(args.iter().map(|arg| std::ffi::OsString::from(*arg)));
    let result = outcome(AcctClient::for_node(&transport, &node).call::<T>(&command, 45));
    if !result.ok {
        return Err(repair_failure(
            result.error.as_deref().unwrap_or("未返回详细错误"),
        ));
    }
    result
        .data
        .ok_or_else(|| "目标设备未返回恢复回执；请重新体检。".into())
}

fn repair_failure(raw: &str) -> String {
    let advice = if raw.contains("AGY pending repair recovery blocked:") {
        if raw.contains("agy_processes_running") || raw.contains("agy_process_status_unknown") {
            "未结修复被阻断：AGY 相关进程仍在运行或无法确认其路径。先正常结束相关工作并在任务管理器确认全部退出，再重新恢复未结事务。不要强制停止。"
        } else if raw.contains("storage_mode_mismatch") {
            "未结修复被阻断：当前 acct 与 Windows 用户纯文件模式不一致。退出 LoginFerry 与 AGY，同一用户重新启动并体检；仍不一致则注销重新登录。匹配后再恢复未结事务。"
        } else if raw.contains("credential_session_unavailable_1312")
            || raw.contains("credential_manager_entry_present")
        {
            "未结修复被阻断：凭据管理器不可访问或出现残留。请到目标 Windows 用户的交互式桌面体检，保留现有文件和事务，不要删除凭据管理器项。"
        } else if raw.contains("source_or_saved_state_changed")
            || raw.contains("required_source_missing")
            || raw.contains("old_layout_also_present")
        {
            "未结修复被阻断：原厂凭据、已保存记录或布局出现需要人工核对的变化。保留事务与所有来源，不再主动切换/恢复覆盖；先检查 AGY 布局及原始备份。"
        } else if raw.contains("file_or_permission_unavailable")
            || raw.contains("credential_or_journal_unreadable")
        {
            "未结修复被阻断：所需文件或事务不可读取。检查此 Windows 用户的目录权限、文件完整性与磁盘；不要删除事务或盲目重试。"
        } else {
            "未结修复状态无法核实。保留现有文件与事务；先用凭据体检与布局检查核对实际状态，不要反复执行恢复。"
        }
    } else if raw.contains("matching process and user file-only storage configuration")
        || raw.contains("AGY conflict repair recovery requires matching Windows file-only")
    {
        "当前 acct 会话和用户级设置未同时确认纯文件模式。先运行 Windows 凭据体检核对两项；彻底退出 LoginFerry 与 AGY，同一 Windows 用户重新启动。如仍不同，请注销重新登录。"
    } else if raw.contains("every language server") && raw.contains("before repairing") {
        "仍检测到 AGY Desktop、语言服务或 CLI。先结束正在进行的工作，在任务管理器确认相关进程退出；然后重新读取候选并预览。不需要强制停止。"
    } else if raw.contains("confirmed absence of the native AGY Credential Manager entry") {
        "纯文件模式下仍存在或无法确认原厂凭据管理器项，不能安全修复。请用同一 Windows 用户本机交互式登录，运行凭据体检；优先用原厂登录完成来源同步，不要自行删除凭据。"
    } else if raw.contains("1312") || raw.contains("AGY_CREDENTIAL_SESSION_UNAVAILABLE") {
        "当前 Windows 登录会话无法访问凭据管理器。请改用目标 Windows 同一用户的交互式桌面重新体检。"
    } else if raw.contains("Previous AGY credential layout")
        || raw.contains("exact required AGY credential source is missing")
    {
        "本机旧版和新版凭据布局混用，或必需的统一来源缺失。请保留所有文件，在设置 → 维护 → CLI 与凭据 → AGY 凭据检测，使用原厂正确登录，完成后再次体检。"
    } else if raw.contains("contradictory identity or billing metadata") {
        "同一刷新授权的身份或计费路线字段互相矛盾，无法安全分离为两个账号。请用原厂客户端核实正确计费路线，不要盲目覆盖其他已保存授权。"
    } else if raw.contains("Both conflicting sources must have a known") {
        "至少一份冲突来源尚不能确认账号或计费路线。保留文件，用原厂 AGY 登录准确账号和路线，退出后体检；不能猜测后覆盖。"
    } else if raw.contains("repair review expired") {
        "预览已过期、使用过或本机状态变了。重新读取候选，选定目标，预览后再确认。"
    } else if raw.contains("repair is incomplete") || raw.contains("RECOVERY_REQUIRED") {
        "修复事务未完成或状态变了。保留所有来源，关闭 AGY，在恢复与体检中先执行「恢复未结事务」，成功后再选择修复候选。"
    } else if raw.contains("Unknown command or argument") || raw.contains("unexpected argument") {
        "本设备的 acct 版本没有这项恢复功能。更新至支持 AGY 冲突修复的版本后重新体检。"
    } else {
        "未能确认 AGY 恢复结果。请先重新体检，核对当前账号和未结事务；不要重复提交修复。"
    };
    // Only the typed/recognized CLI category and user-facing explanation
    // leave this surface. The copy button must not send arbitrary upstream text
    // to a synchronized clipboard.
    let code = raw.split_once(':').map_or(raw, |(code, _)| code);
    let code = match code {
        "PREFLIGHT_BLOCKED"
        | "RECOVERY_REQUIRED"
        | "AGY_CREDENTIAL_SESSION_UNAVAILABLE"
        | "IO_ERROR"
        | "INVALID_CONFIG"
        | "INVALID_ARGS"
        | "NOT_IMPLEMENTED"
        | "CREDENTIAL_INVALID"
        | "COMMAND_FAILED"
        | "INTERNAL_ERROR"
        | "TIMEOUT" => code,
        _ => "UNCLASSIFIED",
    };
    format!("{advice}\n技术诊断：{code}")
}

pub(crate) fn list_agy_repair_targets(
    expected: &CheckedDevice,
) -> Result<acct_protocol::agy_repair::AgyRepairTargetsData, String> {
    repair_call(expected, &["agy-repair-targets"])
}

pub(crate) fn prepare_agy_repair(
    expected: &CheckedDevice,
    credential: &str,
) -> Result<acct_protocol::agy_repair::AgyRepairPlan, String> {
    if credential.is_empty()
        || credential.len() > 256
        || credential.starts_with('-')
        || credential.chars().any(char::is_control)
    {
        return Err("不可识别的已保存记录，请重新读取。".into());
    }
    let plan: acct_protocol::agy_repair::AgyRepairPlan = repair_call(
        expected,
        &["agy-repair-prepare", "--credential", credential],
    )?;
    if plan.target.credential_id != credential || !agy_repair_plan_ready(&plan) {
        return Err("目标设备返回的恢复预览与所选记录不匹配；请重新检查。".into());
    }
    Ok(plan)
}

pub(crate) fn agy_repair_plan_ready(plan: &acct_protocol::agy_repair::AgyRepairPlan) -> bool {
    plan.target.eligible
        && !plan.conflicts.is_empty()
        && plan.reviewed_binding.len() == 64
        && plan
            .reviewed_binding
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|n| plan.expires_at > n.as_secs())
}

pub(crate) fn apply_agy_repair(
    expected: &CheckedDevice,
    plan: &acct_protocol::agy_repair::AgyRepairPlan,
) -> Result<acct_protocol::agy_repair::AgyRepairResult, String> {
    if !agy_repair_plan_ready(plan) {
        return Err("恢复预览已过期或无效，请重新预览。".into());
    }
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    let result = repair_call::<acct_protocol::agy_repair::AgyRepairResult>(
        expected,
        &["agy-repair-apply", "--confirm", &plan.reviewed_binding],
    );
    let result = result.and_then(|r| {
        if !r.restored || r.target.credential_id != plan.target.credential_id {
            Err("恢复回执与所选记录不匹配；不要重复执行，请先体检。".into())
        } else {
            Ok(r)
        }
    });
    let receipt = if result.is_ok() {
        NodeCallOutcome::<()> {
            evidence: Vec::new(),
            ok: true,
            data: Some(()),
            error: None,
            exit_code: Some(0),
        }
    } else {
        NodeCallOutcome::failure("恢复结果未确认；请重新体检。")
    };
    record(
        &store,
        "agy_repair",
        &node,
        false,
        &receipt,
        format!("修复 AGY 凭据冲突：{}", plan.target.alias),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_release_audit_is_durable_before_dispatch_and_bound_to_original_target() {
        let root = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(root.path());
        let mut node = ManagedNode::new(
            "ssh:synthetic",
            "synthetic",
            NodeTarget::Ssh {
                host: "original.example.test".into(),
                user: None,
            },
        );
        store.save_nodes(&[node.clone()]).unwrap();
        let expected = CheckedDevice::new(&node, &store.preferences().unwrap());
        let binding = "a".repeat(64);
        assert!(begin_desktop_resume_lease_release_with(&store, &expected, "bad", false).is_err());
        assert!(store.operations().unwrap().is_empty());
        let id =
            begin_desktop_resume_lease_release_with(&store, &expected, &binding, true).unwrap();
        let reopened = DesktopStore::with_root(root.path());
        let operations = reopened.operations().unwrap();
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0].id, id);
        assert!(!operations[0].ok);
        assert_eq!(operations[0].action, "codex_resume_lease_release_pending");
        assert!(operations[0].summary.contains(&binding));
        node.target = NodeTarget::Ssh {
            host: "changed.example.test".into(),
            user: None,
        };
        store.save_nodes(&[node]).unwrap();
        assert!(
            begin_desktop_resume_lease_release_with(&store, &expected, &binding, true).is_err()
        );
        assert_eq!(reopened.operations().unwrap().len(), 1);
    }
    #[test]
    fn local_only_tools_reject_ssh_even_when_the_host_is_windows() {
        let root = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(root.path());
        let mut node = ManagedNode::new(
            "ssh:box",
            "box",
            NodeTarget::Ssh {
                host: "box".into(),
                user: None,
            },
        );
        node.os_hint = Some("wsl-windows".into());
        store.save_nodes(&[node.clone()]).unwrap();
        assert!(local_node(&store, &node).is_err());
    }
    #[test]
    fn recovery_and_service_never_dispatch_when_confirmed_target_changed() {
        use crate::test_support::MockTransport;
        let root = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(root.path());
        let mut node = ManagedNode::new(
            "ssh:box",
            "box",
            NodeTarget::Ssh {
                host: "old.example.test".into(),
                user: None,
            },
        );
        store.save_nodes(&[node.clone()]).unwrap();
        let expected = CheckedDevice::new(&node, &store.preferences().unwrap());
        node.target = NodeTarget::Ssh {
            host: "new.example.test".into(),
            user: None,
        };
        store.save_nodes(&[node]).unwrap();
        let transport = MockTransport::new(|_, _| panic!("no call allowed after endpoint drift"));
        assert!(recovery_apply_checked_with(
            &store,
            &transport,
            &expected,
            AccountProvider::Agy,
            &"a".repeat(64)
        )
        .is_err());
        assert!(service_checked_with(
            &store,
            &transport,
            &expected,
            AccountProvider::Agy,
            ServiceAction::Stop,
            None
        )
        .is_err());
        assert!(store.operations().unwrap().is_empty());
    }
    #[test]
    fn recovery_apply_requires_valid_binding_and_never_retries_legacy_recover() {
        use crate::test_support::MockTransport;
        let root = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(root.path());
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        store.save_nodes(std::slice::from_ref(&node)).unwrap();
        let checked = CheckedDevice::new(&node, &store.preferences().unwrap());
        let transport =
            MockTransport::static_output(2, "", "error: unrecognized subcommand 'apply'");
        assert!(
            !recovery_apply_checked_with(
                &store,
                &transport,
                &checked,
                AccountProvider::Codex,
                "bad"
            )
            .unwrap()
            .ok
        );
        assert!(transport.calls().is_empty());
        let binding = "a".repeat(64);
        assert!(
            !recovery_apply_checked_with(
                &store,
                &transport,
                &checked,
                AccountProvider::Codex,
                &binding
            )
            .unwrap()
            .ok
        );
        assert_eq!(
            transport.arguments(),
            vec![vec![
                "--json",
                "recovery",
                "apply",
                "codex",
                binding.as_str()
            ]]
        );
        assert!(store.operations().unwrap().is_empty()); // no raw optimistic timeline entry
    }
    #[test]
    fn repair_recovery_failure_explains_source_drift_and_never_copies_upstream_canary() {
        let diagnostic = repair_failure(
            "RECOVERY_REQUIRED: AGY pending repair recovery blocked: source_or_saved_state_changed. SYNTHETIC_SECRET_CANARY",
        );
        assert!(diagnostic.contains("保留事务"));
        assert!(diagnostic.contains("原厂凭据"));
        assert!(diagnostic.contains("RECOVERY_REQUIRED"));
        assert!(!diagnostic.contains("SYNTHETIC_SECRET_CANARY"));
    }
}
