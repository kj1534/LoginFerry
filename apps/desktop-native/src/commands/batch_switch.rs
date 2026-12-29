use super::*;
use acct_protocol::{BatchSwitchReceipt, HostInfo};
use std::ffi::OsString;

pub(crate) enum Request<'a> {
    Prepare {
        scope: AccountScope,
        from: &'a str,
        to: &'a str,
    },
    Commit {
        id: &'a str,
        run: &'a str,
        from: &'a acct_protocol::AccountEntry,
        to: &'a acct_protocol::AccountEntry,
        plan: Option<&'a str>,
    },
}

/// Safe categories for presentation. Never carry native error text, details,
/// credential identities, or confirmation tokens into the result table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchProblem {
    DeviceChanged,
    LocalStore,
    IntentLog,
    ReceiptLog,
    ReviewMissing,
    WorkerUnavailable,
    DesktopBusy,
    SelectionChanged,
    Running,
    ActivityUnknown,
    Busy,
    Recovery,
    Credential,
    CredentialSessionUnavailable,
    Verification,
    Unsupported,
    Permission,
    SafetyBlocked,
    Timeout,
    Transport,
    Protocol,
    WrongHost,
    WrongReceipt,
    Unknown,
}
impl BatchProblem {
    pub(crate) fn advice(self) -> &'static str {
        match self {
            Self::DeviceChanged => "设备配置或本机 acct 路径已变化；刷新设备并重新选择。",
            Self::LocalStore => "无法读取桌面设置；检查本机数据目录和访问权限。",
            Self::IntentLog => "无法保存本机操作意图；检查操作记录目录的写入权限和可用空间。",
            Self::ReceiptLog => "设备回执未能写入本机操作记录；请检查记录目录并核对设备状态。",
            Self::ReviewMissing => "设备确认已失效或缺失；核对状态并重新选择。",
            Self::WorkerUnavailable => "桌面未能启动操作；等待其他操作结束后核对设备。",
            Self::DesktopBusy => "桌面正在处理此设备的其他操作；等待结束后核对设备。",
            Self::SelectionChanged => {
                "账号、文件或预检确认已变化；核对当前账号与目标，再重新预检。"
            }
            Self::Running => "设备报告仍有相关进程在运行；先结束原任务并正常退出，再核对状态。",
            Self::ActivityUnknown => {
                "设备无法确认相关进程是否空闲；在该设备检查会话和进程访问权限，不要强停未知任务。"
            }
            Self::Busy => "设备仍有账号操作持锁；等待原操作结束，再核对状态。",
            Self::Recovery => "设备有未结恢复事务；打开该设备的恢复与体检，先核对事务。",
            Self::Credential => "设备的登录凭据缺失或不可用；在该账号的单项操作中核对登录。",
            Self::CredentialSessionUnavailable => {
                "Windows 当前执行会话无法访问 AGY 凭据管理器（1312）；在该设备本人的交互登录会话中打开恢复与体检。"
            }
            Self::Verification => "账号授权尚未通过验证；在该账号的单项操作中核对身份。",
            Self::Unsupported => "设备明确返回不支持此操作；检查其 acct 版本及更新。",
            Self::Permission => "设备报告读写或配置失败；检查该设备的数据目录、配置及访问权限。",
            Self::SafetyBlocked => {
                "设备拒绝安全预检或操作；打开该设备的单项切换及恢复与体检查看具体阻断。"
            }
            Self::Timeout => "设备请求超时；检查连接与实际账号状态。",
            Self::Transport => "设备请求未能完成；核对连接、SSH 登录通道和 acct 安装路径。",
            Self::Protocol => "设备回执无法解析或不符合协议；核对实际状态及 acct 版本。",
            Self::WrongHost => "回执来自无法核对的设备；检查连接目标和设备配置。",
            Self::WrongReceipt => "回执与所选账号或操作不符；重新读取实际账号状态。",
            Self::Unknown => "设备未提供可识别的具体原因；在该设备打开恢复与体检，核对账号状态。",
        }
    }

    pub(crate) fn backend(code: &str, message: &str) -> Self {
        match code {
            "PREFLIGHT_BLOCKED" => {
                if message.starts_with("Codex processes are still running")
                    || message.starts_with("Close the running agy.exe sessions")
                    || message.starts_with("External AGY processes are still running")
                    || message.starts_with("An AGY daemon process is still running")
                {
                    Self::Running
                } else if message.starts_with("Could not inspect Codex process")
                    || message == "AGY has active sessions or its idle state could not be confirmed"
                {
                    Self::ActivityUnknown
                } else if message == "Another account operation is already running" {
                    Self::Busy
                } else if matches!(
                    message,
                    "The batch selection changed or cannot be confirmed; prepare it again"
                        | "The source desktop alias changed"
                        | "The target desktop alias changed"
                        | "Codex files changed during switch preparation"
                        | "The desktop account selection changed"
                ) {
                    Self::SelectionChanged
                } else if message == "Sign in to Codex desktop before switching accounts" {
                    Self::Credential
                } else if message
                    == "The source desktop grant is not bound to its saved slot; resolve it on the device"
                {
                    Self::Verification
                } else {
                    Self::SafetyBlocked
                }
            }
            "RECOVERY_REQUIRED" => Self::Recovery,
            "ACCOUNT_NOT_FOUND" => Self::SelectionChanged,
            "CREDENTIAL_INVALID" | "CREDENTIAL_MISSING" | "AUTH_REQUIRED" => Self::Credential,
            "AGY_CREDENTIAL_SESSION_UNAVAILABLE" => Self::CredentialSessionUnavailable,
            "VERIFICATION_REQUIRED" | "ACTION_REQUIRED" => Self::Verification,
            "NOT_IMPLEMENTED" => Self::Unsupported,
            "IO_ERROR" | "INVALID_CONFIG" => Self::Permission,
            "TIMEOUT" => Self::Timeout,
            _ => Self::Unknown,
        }
    }

    fn transport(error: &TransportError) -> Self {
        match error.root_cause() {
            TransportError::Timeout(_) => Self::Timeout,
            TransportError::Protocol { .. } => Self::Protocol,
            TransportError::UnsupportedTarget => Self::Unsupported,
            _ => Self::Transport,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchCallFailure {
    NotStarted(BatchProblem),
    PreviewRejected(BatchProblem),
    PreviewUnconfirmed(BatchProblem),
    UnknownCommit(BatchProblem),
}

pub(crate) struct CallReceipt {
    pub(crate) receipt: BatchSwitchReceipt,
    pub(crate) audit_write_failed: bool,
}
/// Display-only correlation mark; never a grant digest or a confirmation.
pub(crate) fn mark(row: &acct_protocol::AccountEntry) -> String {
    use sha2::{Digest, Sha256};
    let encoded = serde_json::to_vec(&(
        "LoginFerry.audit-slot.v1",
        row.provider,
        row.scope,
        &row.alias,
        &row.reauth_identity,
    ))
    .expect("slot metadata serializes");
    format!("{:x}", Sha256::digest(encoded))[..16].to_owned()
}
// Retain the old entry point for callers that only need success/failure.
#[allow(dead_code)]
pub(crate) fn call(
    node: &ManagedNode,
    host: &HostInfo,
    local_bin: Option<&Path>,
    req: Request<'_>,
    accept: impl FnOnce(&BatchSwitchReceipt) -> bool,
) -> Result<BatchSwitchReceipt, String> {
    legacy_result(call_typed(node, host, local_bin, req, accept))
}

pub(crate) fn call_typed(
    node: &ManagedNode,
    host: &HostInfo,
    local_bin: Option<&Path>,
    req: Request<'_>,
    accept: impl FnOnce(&BatchSwitchReceipt) -> bool,
) -> Result<CallReceipt, BatchCallFailure> {
    let store = open_store().map_err(|_| BatchCallFailure::NotStarted(BatchProblem::LocalStore))?;
    let prefs = store
        .preferences()
        .map_err(|_| BatchCallFailure::NotStarted(BatchProblem::LocalStore))?;
    if matches!(node.target, NodeTarget::Local)
        && prefs.local_acct_bin_path().as_deref() != local_bin
    {
        return Err(BatchCallFailure::NotStarted(BatchProblem::DeviceChanged));
    }
    call_with_typed(&store, &transport_for(&prefs), node, host, req, accept)
}
#[allow(dead_code)]
pub(crate) fn call_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    req: Request<'_>,
    accept: impl FnOnce(&BatchSwitchReceipt) -> bool,
) -> Result<BatchSwitchReceipt, String> {
    legacy_result(call_with_typed(store, transport, node, host, req, accept))
}

fn legacy_result(
    result: Result<CallReceipt, BatchCallFailure>,
) -> Result<BatchSwitchReceipt, String> {
    match result {
        Ok(r) if !r.audit_write_failed => Ok(r.receipt),
        Ok(_) => Err(BatchProblem::ReceiptLog.advice().into()),
        Err(
            BatchCallFailure::NotStarted(p)
            | BatchCallFailure::PreviewRejected(p)
            | BatchCallFailure::PreviewUnconfirmed(p),
        ) => Err(p.advice().into()),
        Err(BatchCallFailure::UnknownCommit(p)) => {
            Err(format!("{} 执行结果尚未确认，不要重试。", p.advice()))
        }
    }
}

pub(crate) fn call_with_typed<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    req: Request<'_>,
    accept: impl FnOnce(&BatchSwitchReceipt) -> bool,
) -> Result<CallReceipt, BatchCallFailure> {
    use BatchCallFailure::*;
    let nodes = store
        .nodes()
        .map_err(|_| NotStarted(BatchProblem::LocalStore))?;
    if !node.enabled || nodes.iter().find(|n| n.id == node.id) != Some(node) {
        return Err(NotStarted(BatchProblem::DeviceChanged));
    }
    let preview = matches!(req, Request::Prepare { .. });
    let mut args: Vec<OsString> = vec!["batch-switch".into()];
    let mut correlation = String::new();
    match req {
        Request::Prepare { scope, from, to } => {
            let scope = match scope {
                AccountScope::Headless => "headless",
                AccountScope::Desktop => "desktop",
            };
            args.extend(["prepare", scope, "--from", from, "--to", to].map(OsString::from));
        }
        Request::Commit {
            id,
            run,
            from,
            to,
            plan,
        } if acct_protocol::valid_batch_confirmation(id) => {
            // Before the first target, persist the complete sequence. Before
            // every send persist its intent. A crash after either append is
            // deliberately ambiguous; never infer a retry from this log.
            if let Some(summary) = plan {
                store
                    .append_operation(&OperationRecord::new(
                        "batch_switch_plan",
                        None,
                        false,
                        true,
                        format!("批次 {run} · 确认顺序：{summary}"),
                        None,
                    ))
                    .map_err(|_| NotStarted(BatchProblem::IntentLog))?;
            }
            correlation = format!("批次 {run} · {} → {}", mark(from), mark(to));
            store
                .append_operation(&OperationRecord::new(
                    "batch_switch_intent",
                    Some(node),
                    false,
                    false,
                    format!("{correlation} · 准备发出；没有后续回执时请核对设备，不要重试"),
                    None,
                ))
                .map_err(|_| NotStarted(BatchProblem::IntentLog))?;
            args.extend(["commit", "--confirm", id].map(OsString::from))
        }
        _ => return Err(NotStarted(BatchProblem::ReviewMissing)),
    }
    let response = AcctClient::for_node(transport, node).call::<BatchSwitchReceipt>(&args, 60);
    let exit_code = response.as_ref().ok().and_then(|r| r.exit_code);
    let evidence = match &response {
        Ok(reply) => reply.evidence.clone(),
        Err(error) => error.evidence().to_vec(),
    };
    let unconfirmed = |reason| {
        if preview {
            PreviewUnconfirmed(reason)
        } else {
            UnknownCommit(reason)
        }
    };
    let result = match response {
        Ok(r) if r.envelope.host != *host => Err(unconfirmed(BatchProblem::WrongHost)),
        Ok(r) if r.ok() => match r.envelope.data.filter(accept) {
            Some(receipt) => Ok(receipt),
            None => Err(unconfirmed(BatchProblem::WrongReceipt)),
        },
        Ok(r) => {
            if let Some(error) = r.envelope.error {
                let reason = BatchProblem::backend(&error.code, &error.message);
                // A commit can fail even after a write or a rollback. An error
                // envelope alone does not prove the operation never started.
                Err(if preview {
                    PreviewRejected(reason)
                } else {
                    UnknownCommit(reason)
                })
            } else {
                Err(unconfirmed(BatchProblem::Protocol))
            }
        }
        Err(error) => Err(unconfirmed(BatchProblem::transport(&error))),
    };
    let advice = match &result {
        Ok(_) => None,
        Err(NotStarted(p) | PreviewRejected(p) | PreviewUnconfirmed(p) | UnknownCommit(p)) => {
            Some(p.advice())
        }
    };
    let mut audit_write_failed = false;
    if preview {
        let outcome = NodeCallOutcome {
            evidence: evidence.clone(),
            ok: result.is_ok(),
            data: result.as_ref().ok(),
            error: advice.map(str::to_owned),
            exit_code,
        };
        record(
            store,
            "batch_switch",
            node,
            true,
            &outcome,
            "准备本机切换".into(),
        );
    } else {
        let state = if result.is_ok() {
            "设备已确认执行成功"
        } else {
            "没有可信回执，请核对设备，不要重试"
        };
        audit_write_failed = store
            .append_operation(&OperationRecord::new(
                "batch_switch_receipt",
                Some(node),
                false,
                result.is_ok(),
                format!(
                    "{correlation} · {state}{}",
                    advice.map(|a| format!("；{a}")).unwrap_or_default()
                ),
                None,
            ))
            .is_err();
    }
    result.map(|receipt| CallReceipt {
        receipt,
        audit_write_failed,
    })
}
