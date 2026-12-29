//! Provider, connection and account binding checks shared by every workbench action.
use acct_protocol::{AccountEntry, AccountProvider, AccountScope, AccountsData, SwitchScope};
use acct_transport::{discovery::DeviceState, fleet::NodeSnapshot, ManagedNode};

pub(super) fn provider_name(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Codex => "Codex",
        AccountProvider::Agy => "AGY",
    }
}
pub(super) fn scope_label(scope: Option<AccountScope>) -> &'static str {
    match scope {
        Some(AccountScope::Desktop) => "桌面与 CLI 共用",
        Some(AccountScope::Headless) => "独立 CLI 账号",
        None => "常规登录",
    }
}
pub(super) fn same_node(a: &ManagedNode, b: &ManagedNode) -> bool {
    a.id == b.id
        && a.target == b.target
        && a.acct_bin == b.acct_bin
        && a.os_hint == b.os_hint
        && a.enabled
        && b.enabled
}
pub(super) fn endpoint(node: &ManagedNode) -> String {
    let raw = node.target.endpoint();
    if node.os_hint.as_deref() == Some("wsl-windows") {
        format!("wsl-windows://{raw}")
    } else {
        raw
    }
}
pub(super) fn accounts(snapshot: &NodeSnapshot) -> &[AccountEntry] {
    if let Some(AccountsData::List(list)) = snapshot.accounts.data.as_ref() {
        &list.accounts
    } else {
        &[]
    }
}
pub(super) fn provider_reason(
    snapshot: Option<&NodeSnapshot>,
    provider: Option<AccountProvider>,
) -> Option<&'static str> {
    let Some(s) = snapshot else {
        return Some("请先刷新设备状态");
    };
    if !s.node.enabled {
        return Some("设备已停用");
    }
    if s.connectivity.state != DeviceState::Ready || !s.status.ok || s.status.data.is_none() {
        return Some("设备状态未确认，请先刷新设备");
    }
    if let Some(provider) = provider {
        use acct_protocol::{ProviderReadProblem as Problem, ReadKnowledge, RecoveryState};
        let Some(evidence) = crate::quota_history::provider_overview(s, provider) else {
            return Some("设备未提供独立账号/恢复状态证据，请升级 acct 并刷新；旧版只读。");
        };
        if let Some(problem) = evidence.roster_problem {
            return Some(match problem {
                Problem::InvalidCredential => "账号凭据无效。请在原设备核对登录。",
                Problem::StorageConflict => "凭据来源或存储模式冲突。请打开设备运维 → 恢复与体检。",
                Problem::SessionUnavailable => {
                    "AGY 登录会话无法访问凭据管理器（1312），请使用原交互式 Windows 会话。"
                }
                Problem::InvalidPathOrConfig => "账号目录或配置无效。请核对原设备路径。",
                Problem::PermissionDenied => "账号文件读取权限不足。请核对原用户权限。",
                Problem::Busy => "账号状态正在变化。请等待并重新读取。",
                Problem::RecoveryPending => "此供应商有待恢复事务。请先只读检查。",
                Problem::ReadUnavailable => "无法核对此供应商的账号列表。请重新读取。",
            });
        }
        if evidence.roster == ReadKnowledge::Unknown {
            return Some("此供应商账号列表未确认，请重新读取。");
        }
        match evidence.recovery.shared_state() {
            RecoveryState::Pending => {
                return Some("此供应商有待恢复事务，请打开设备运维 → 恢复与体检。")
            }
            RecoveryState::Unknown => {
                return Some("此供应商恢复状态未知，请打开设备运维 → 恢复与体检，先只读检查。")
            }
            RecoveryState::Clear => {}
        }
        if evidence.processes != ReadKnowledge::Known || evidence.process_problem.is_some() {
            return Some("此供应商进程状态未确认，请刷新并核对真实进程。");
        }
    }
    if provider == Some(AccountProvider::Codex)
        && s.provider_error(AccountProvider::Codex).is_some()
    {
        return Some("Codex 账号名单未确认。请重新读取 Codex 状态，不影响 AGY。");
    }
    if provider == Some(AccountProvider::Agy) {
        if let Some(error) = s.provider_error(AccountProvider::Agy) {
            return Some(match error.code.as_str() {
                "AGY_CREDENTIAL_SESSION_UNAVAILABLE" => {
                    "AGY 登录会话无法访问凭据管理器（1312），请使用交互式会话或已配置纯文件模式"
                }
                "CREDENTIAL_INVALID" => "AGY 凭据状态无效，账号列表尚未确认，请核对登录",
                _ => "AGY 当前登录与账号列表尚未确认，请先检查凭据存储模式",
            });
        }
    }
    if provider.is_some()
        && (!s.accounts.ok || !matches!(s.accounts.data.as_ref(), Some(AccountsData::List(_))))
    {
        return Some("账号列表未确认，请先刷新设备");
    }
    None
}
// An unreadable AGY roster cannot identify an existing alias safely. Keep all
// credential mutations blocked and give the user a read-only recovery path.
pub(super) fn agy_recovery_hint(snapshot: Option<&NodeSnapshot>) -> Option<&'static str> {
    let error = snapshot?.provider_error(AccountProvider::Agy)?;
    Some(match error.code.as_str() {
        "AGY_CREDENTIAL_SESSION_UNAVAILABLE" => {
            "先在运维详情运行 Windows 凭据体检。请使用目标设备的交互式 Windows 会话，或核对已配置的纯文件模式，再刷新状态。"
        }
        "CREDENTIAL_INVALID" => {
            "先在目标设备的原生 AGY 客户端重新登录正确账号，再刷新状态。此时不要用保存当前或新别名覆盖旧账号。"
        }
        _ => {
            "当前凭据来源不一致或未确认。先让正在进行的任务结束并退出 AGY Desktop 与 CLI；打开恢复与体检查看具体来源。Windows 纯文件模式可从已保存的正确账号预览修复；无可用记录时请用原厂客户端登录后重新检查。"
        }
    })
}
pub(super) fn current_alias(
    snapshot: &NodeSnapshot,
    provider: AccountProvider,
    scope: Option<AccountScope>,
) -> Option<&str> {
    if !crate::quota_history::provider_read_ready(snapshot, provider) {
        return None;
    }
    if provider == AccountProvider::Agy {
        let status = snapshot.status.data.as_ref()?;
        if !snapshot.status.ok || snapshot.provider_error(AccountProvider::Agy).is_some() {
            return None;
        }
        return status.providers.agy.active.as_deref();
    }
    if snapshot.provider_error(provider).is_some() {
        return None;
    }
    if scope == Some(AccountScope::Headless) {
        return accounts(snapshot)
            .iter()
            .find(|a| a.provider == provider && a.scope == scope && a.active)
            .map(|a| a.alias.as_str());
    }
    snapshot
        .status
        .data
        .as_ref()?
        .providers
        .codex
        .active
        .as_deref()
}
pub(super) fn switch_scope(account: &AccountEntry) -> Option<SwitchScope> {
    match (account.provider, account.scope) {
        (AccountProvider::Agy, _) => None,
        (_, Some(AccountScope::Headless)) => Some(SwitchScope::HeadlessDefault),
        _ => Some(SwitchScope::Desktop),
    }
}
pub(super) fn same_slot(a: &AccountEntry, b: &AccountEntry) -> bool {
    a.provider == b.provider && a.scope == b.scope && a.alias == b.alias
}
pub(super) fn route_equal(a: &AccountEntry, b: &AccountEntry) -> bool {
    same_slot(a, b)
        && a.email == b.email
        && a.codex_home == b.codex_home
        && a.auth_method == b.auth_method
        && a.project_id == b.project_id
        && a.location == b.location
}
pub(super) fn binding_equal(a: &AccountEntry, b: &AccountEntry) -> bool {
    route_equal(a, b)
        && a.quota_identity == b.quota_identity
        && a.reauth_identity == b.reauth_identity
        && a.reauth_pending == b.reauth_pending
        && a.active == b.active
}
pub(super) fn reauth_equal(a: &AccountEntry, b: &AccountEntry) -> bool {
    route_equal(a, b)
        && a.reauth_identity.as_ref().is_some_and(|v| !v.is_empty())
        && a.reauth_identity == b.reauth_identity
}
pub(super) fn reauth_receipt(a: &AccountEntry, b: &AccountEntry) -> bool {
    same_slot(a, b)
        && a.reauth_identity.as_ref().is_some_and(|v| !v.is_empty())
        && a.reauth_identity == b.reauth_identity
}
pub(super) fn unique_row<'a>(
    rows: &'a [AccountEntry],
    expected: &AccountEntry,
) -> Option<&'a AccountEntry> {
    let mut matched = rows.iter().filter(|a| same_slot(a, expected));
    let result = matched.next()?;
    if matched.next().is_some() {
        None
    } else {
        Some(result)
    }
}
pub(super) fn alias_matches(node: &ManagedNode, a: &str, b: &str) -> bool {
    if node.os_hint.as_deref() == Some("windows")
        || (matches!(node.target, acct_transport::NodeTarget::Local) && cfg!(windows))
    {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}
pub(super) fn alias_valid(
    alias: &str,
    scope: Option<AccountScope>,
    node: &ManagedNode,
) -> Result<(), &'static str> {
    let value = alias.trim();
    if value.is_empty() {
        return Err("请填写账号别名");
    }
    if scope == Some(AccountScope::Headless) {
        let lower = value.to_ascii_lowercase();
        if value.starts_with('-')
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            || [".", "..", "default", "active"].contains(&lower.as_str())
        {
            return Err("独立 CLI 账号的别名只允许英文字母、数字和 . _ -，不能以 - 开头，也不能叫 .、..、default 或 active");
        }
        if node.os_hint.as_deref() == Some("windows")
            || (matches!(node.target, acct_transport::NodeTarget::Local) && cfg!(windows))
        {
            let base = lower.split('.').next().unwrap_or("");
            let serial = |p: &str| {
                base.strip_prefix(p)
                    .is_some_and(|v| v.len() == 1 && (b'1'..=b'9').contains(&v.as_bytes()[0]))
            };
            if lower.ends_with('.')
                || ["con", "prn", "aux", "nul"].contains(&base)
                || serial("com")
                || serial("lpt")
            {
                return Err("Windows 上的独立 CLI 账号别名不能使用系统保留名或以 . 结尾");
            }
        }
        return Ok(());
    }
    if value.chars().count() > 40
        || !value.chars().next().is_some_and(char::is_alphanumeric)
        || !value
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        return Err("别名最多 40 个字符，只能使用字母、数字、汉字和 . _ - @，且不能以符号开头");
    }
    Ok(())
}
// Reauthorization refers to an exact observed identity and alias rather than
// creating a name. Previously accepted aliases (including '+' and suffixes)
// need not satisfy the new-name UI restrictions.
pub(super) fn reauth_alias_valid(alias: &str, expected: &AccountEntry) -> Result<(), &'static str> {
    if alias != expected.alias
        || alias.trim().is_empty()
        || alias.trim() != alias
        || alias.starts_with('-')
        || alias.chars().any(char::is_control)
        || expected
            .reauth_identity
            .as_ref()
            .is_none_or(|v| v.is_empty())
    {
        return Err("原账号身份或别名无法确认，请刷新状态后重新选择。");
    }
    Ok(())
}
pub(super) fn fixed_error_info(e: &acct_protocol::ErrorInfo) -> &'static str {
    if e.code == "PREFLIGHT_BLOCKED"
        && e.details
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(serde_json::Value::as_str)
            == Some("shared_login_quota_unsafe")
    {
        return crate::model::AGY_SHARED_UNSAFE;
    }
    // Only recognized messages below become static UI copy. Never expose the
    // error's arbitrary message/details (they can contain provider URLs).
    fixed_error(Some(&format!("{}: {}", e.code, e.message)))
}
pub(super) fn fixed_error(raw: Option<&str>) -> &'static str {
    if raw.is_some_and(|s| {
        s.contains("does not support verified local task lifecycle handoff")
            || s.contains("Local lifecycle handoff is not established")
    }) {
        return "当前本机 acct 与桌面端的持续任务交接能力不匹配。请更新配套 CLI 后重新核对；没有沿用旧版不受保护的启动或接续方式。";
    }
    if raw.is_some_and(|s| {
        s.contains("不支持直接查额")
            || s.contains("unexpected argument '--direct'")
            || s.contains("不支持按网关查额")
            || s.contains("unexpected argument '--gateway'")
    }) {
        return "请更新此设备的 acct";
    }
    let raw = raw.unwrap_or("");
    let (code, detail) = raw
        .split_once(':')
        .map_or((raw, ""), |(code, detail)| (code, detail.trim_start()));
    if raw.starts_with("command timed out") {
        return "设备请求超时，执行结果尚未确认。请先查看实际状态，再决定是否重试。";
    }
    if raw.starts_with("failed to run a command") || raw.starts_with("could not open a terminal") {
        return "无法执行目标设备的程序。请确认设备在线、登录通道可用及 acct 安装路径正确。";
    }
    if raw.starts_with("acct returned no JSON envelope") || raw.contains("unexpected acct envelope")
    {
        return "设备未返回可识别的 acct 回执。请核对版本与实际操作结果，不要直接重试写入。";
    }
    match code {
        "CREDENTIAL_INVALID" | "CREDENTIAL_MISSING" | "AUTH_REQUIRED" => "需重新登录",
        "AGY_CREDENTIAL_SESSION_UNAVAILABLE" => {
            "当前 Windows 登录会话无法访问 AGY 凭据管理器（1312）"
        }
        "QUOTA_FORBIDDEN" => "无权读取额度，请核对权限",
        "QUOTA_RATE_LIMITED" => "请求过于频繁，稍后重试",
        "QUOTA_TIMEOUT" => "读取额度超时；请稍后再查。",
        "TIMEOUT" => "设备请求超时，执行结果尚未确认。请先查看实际状态，再决定是否重试。",
        "QUOTA_RESPONSE"=>"额度接口返回无法识别的数据；请核对客户端或 acct 版本。",
        "QUOTA_NETWORK" => "网络连接失败，请检查网络",
        "INVALID_ARGS"
            if detail.contains("A multi-account AGY import cannot have a single alias") =>
        {
            "多账号导入不支持统一别名；请保留各账号名称后重新导入。"
        }
        "INVALID_ARGS" => "操作参数或目标不匹配，请核对账号与输入",
        "ACCOUNT_NOT_FOUND" => "请刷新状态，核对账号",
        "IO_ERROR" => "设备读写失败，请检查目录权限与连接",
        "INVALID_CONFIG" => "设备配置无效，请核对设备设置",
        "NOT_IMPLEMENTED" => "此设备的 acct 不支持该操作，请更新后重试",
        "LOGIN_NO_CREDENTIAL" => "原生授权后未找到新凭据，请核对登录状态",
        "LOGIN_SAVE_FAILED" => "凭据保存失败，请核对目录权限和账号名单",
        "LOGIN_PROVIDER_EXIT" => "原生登录程序提前退出，请核对登录状态",
        "LOGIN_PROVIDER_START_FAILED" => "无法启动原生登录程序，请检查客户端安装",
        "PARTIAL_FAILURE" => "部分操作未完成，请核对实际账号列表后再决定是否重试",
        "RECOVERY_REQUIRED" => "有待恢复事务，请先恢复",
        "PREFLIGHT_BLOCKED" => preflight_message(detail),
        "COMMAND_FAILED"|"INTERNAL_ERROR"=>"目标设备报告操作失败，执行结果尚未确认。请在设备终端查看具体诊断，核对实际状态后再处理。",
        "ACTION_REQUIRED" | "VERIFICATION_REQUIRED" => "请先验证账号",
        _ => "目标设备未返回明确结果。请核对实际状态，尤其不要自动重复执行写操作。",
    }
}
fn preflight_message(detail: &str) -> &'static str {
    if detail.starts_with("Shared AGY login quota is unavailable safely") {
        return crate::model::AGY_SHARED_UNSAFE;
    }
    if detail == "Another account operation is already running" {
        return "目标设备的账号操作或独立任务仍持有操作锁。等待原操作或任务结束后再试。";
    }
    if detail.starts_with("Codex processes are still running") {
        return "当前共用 Codex 登录正由桌面端或普通 CLI 使用。涉及共用登录的切换或原生查额须等待相关进程退出；不要强停正在执行的任务。";
    }
    if detail.starts_with("Could not inspect Codex process") {
        return "无法确认 Codex 相关进程状态。请检查目标设备的进程访问权限，再决定是否操作。";
    }
    if detail.starts_with("Close the running agy.exe sessions") {
        return "检测到独立 AGY CLI 仍在运行：它可能正在执行任务。先在该终端结束工作并正常退出，再重新预检。当前桌面端不自动强停未绑定的进程，避免误中断预检后启动的任务。";
    }
    if detail.contains("External AGY processes are still running")
        || detail.contains("An AGY daemon process is still running")
        || detail.starts_with("Close the running agy.exe sessions")
        || detail.contains("Close the shared AGY client before reauthorizing")
        || detail.starts_with("AGY has active sessions")
    {
        return "目标设备有 AGY 客户端或服务运行，或无法确认其空闲。请在该设备结束相关会话并重新检查；不要强停任务。";
    }
    if detail.starts_with("Close Antigravity Desktop, its language servers, and AGY CLI sessions before switching in file-only mode") {
        return "纯文件模式下，仍检测到 AGY 桌面、语言服务或 CLI 进程。保存正在进行的工作，完全退出这些进程后重新预检；该模式禁止用强制停止绕过。若已关闭窗口，检查任务管理器是否仍有相关进程。";
    }
    if detail.contains("storage configuration do not agree or cannot be confirmed") {
        if detail.contains("session=credential_manager, user=enabled") {
            return "当前 LoginFerry 执行会话使用凭据管理器，但 Windows 用户配置为纯文件。通常是程序仍继承旧的环境。退出 LoginFerry 与 AGY，使用同一登录用户重新启动 LoginFerry；仍异常则先注销并重新登录 Windows，再运行凭据体检。强制停止不会修复此模式差异。";
        }
        if detail.contains("session=file_only, user=disabled")
            || detail.contains("session=file_only, user=unset")
        {
            return "当前 LoginFerry 执行会话使用纯文件，但 Windows 用户配置未启用。完全退出 LoginFerry 与 AGY，再由同一 Windows 用户重新启动并体检；若你确实想使用纯文件，请先核对原厂用户级模式配置。强制停止不能解除此差异。";
        }
        return "运行 acct 的 Windows 会话与用户级 AGY 存储模式不同，或用户配置不可读。打开恢复与体检 → Windows 凭据体检查看两项实际模式；完全退出 LoginFerry 与 AGY，再由同一 Windows 用户启动，必要时注销重新登录后预检。强制停止不会修复模式差异。";
    }
    if detail == "The AGY account is disabled" {
        return "目标 AGY 账号已停用；请确认其启用状态。";
    }
    if detail.starts_with("Resolve the pending AGY credential rotation") {
        return "目标 AGY 槽位有待确认的凭据轮换。请先完成轮换恢复，不要再次授权覆盖。";
    }
    if detail.contains("grant is shared with")
        || detail.contains("shares a refresh grant")
        || detail.contains("grant is saved for desktop use")
        || detail.contains("grant is reserved for the shared login")
        || detail.contains("did not establish a distinct grant")
    {
        return "目标授权与另一共用登录或独立槽位共享轮换凭据。请建立独立授权，避免其中一端失效。";
    }
    if detail
        .contains("current shared Codex login and its saved account use different authorizations")
        || detail.contains("grants have incomparable versions")
    {
        return "当前共用登录与已保存账号的授权不一致，不能安全覆盖。请在对应账号菜单重新授权。";
    }
    if detail.contains("account selection changed")
        || detail.contains("account changed")
        || detail.contains("identity changed")
        || detail.contains("home changed")
        || detail.contains("record changed")
        || detail.contains("login selection changed before authorization")
        || detail.contains("source desktop alias changed")
        || detail.contains("target desktop alias changed")
    {
        return "操作涉及的原账号、目标账号或登录目录已变化。请刷新账号列表核对真实身份和位置后重新选择；不要沿用旧操作。";
    }
    if detail.contains("Codex files changed during switch preparation")
        || detail.contains("config.toml changed")
        || detail.contains("Verification found changes during the switch")
    {
        return "切换期间检测到登录文件、工作区或配置变化；请在目标设备核对实际状态及待恢复事务后再操作。";
    }
    "目标设备未说明具体原因；本次未能完成检查。请在对应设备终端查看 acct 的诊断，确认实际状态再处理。"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn account(identity: Option<&str>, quota: Option<&str>) -> AccountEntry {
        serde_json::from_value(json!({"provider":"agy","alias":"spare","scope":null,"codex_home":null,"email":null,"active":true,
            "reauth_identity":identity,"quota_identity":quota})).unwrap()
    }
    #[test]
    fn reauth_uses_exact_identity_not_quota_eligibility() {
        let original = account(Some("slot"), None);
        let pending = account(Some("slot"), Some("new-quota"));
        assert!(reauth_equal(&original, &pending));
        assert!(reauth_receipt(&original, &pending));
        assert!(!reauth_receipt(&original, &account(Some("wrong"), None)));
        assert!(!reauth_equal(&account(None, Some("slot")), &pending));
        assert!(unique_row(&[original.clone(), original.clone()], &original).is_none());
    }
    #[test]
    fn unreadable_agy_roster_has_read_only_recovery_hint_and_still_blocks_mutation() {
        let model = crate::model::Model::new(true);
        let mut snapshot = model.snapshots.values().next().unwrap().clone();
        for code in [
            "AGY_CREDENTIAL_SESSION_UNAVAILABLE",
            "CREDENTIAL_INVALID",
            "PREFLIGHT_BLOCKED",
        ] {
            snapshot.status.data.as_mut().unwrap().providers.agy.error =
                acct_protocol::agy_status_error(code);
            assert!(provider_reason(Some(&snapshot), Some(AccountProvider::Agy)).is_some());
            assert!(agy_recovery_hint(Some(&snapshot)).is_some());
        }
        snapshot.status.data.as_mut().unwrap().providers.agy.error = None;
        assert!(agy_recovery_hint(Some(&snapshot)).is_none());
    }

    #[test]
    fn preflight_message_describes_actual_guard_and_never_echoes_unknown_payload() {
        for (raw,needle) in [
            ("PREFLIGHT_BLOCKED: Another account operation is already running","操作锁"),
            ("PREFLIGHT_BLOCKED: Codex processes are still running. Close them before switching accounts","当前共用 Codex"),
            ("PREFLIGHT_BLOCKED: Could not inspect Codex process PID 1","进程访问权限"),
            ("PREFLIGHT_BLOCKED: The current shared Codex login and its saved account use different authorizations. Reauthorize the saved account explicitly before switching","授权不一致"),
            ("PREFLIGHT_BLOCKED: The Codex desktop account selection changed","已变化"),
            ("PREFLIGHT_BLOCKED: The AGY account is disabled","已停用"),
            ("PREFLIGHT_BLOCKED: arbitrary-provider-log","目标设备未说明具体原因"),
            ("PREFLIGHT_BLOCKED","目标设备未说明具体原因"),
            ("TIMEOUT","结果尚未确认"),
            ("INTERNAL_ERROR: arbitrary-provider-log","结果尚未确认"),
        ]{
            let text=fixed_error(Some(raw));
            assert!(text.contains(needle),"{raw}: {text}");
            assert!(!text.contains("arbitrary-provider-log"));
        }
        let e = acct_protocol::ErrorInfo {
            code: "PREFLIGHT_BLOCKED".into(),
            message: "opaque".into(),
            details: Some(json!({"reason":"shared_login_quota_unsafe"})),
        };
        assert_eq!(fixed_error_info(&e), crate::model::AGY_SHARED_UNSAFE);
    }
    #[test]
    fn filtered_quota_requires_upgrade_when_legacy_acct_rejects_exact_flag() {
        for reason in [
            "此设备上的 acct 不支持按网关查额，请更新至 0.3.1 或更高版本",
            "error: unexpected argument '--gateway' found",
            "INVALID_ARGS: unexpected argument '--gateway'",
            "此设备上的 acct 不支持直接查额",
            "error: unexpected argument '--direct' found",
        ] {
            assert_eq!(fixed_error(Some(reason)), "请更新此设备的 acct");
        }
        assert_ne!(
            fixed_error(Some("QUOTA_NETWORK: offline")),
            "请更新此设备的 acct"
        );
    }

    #[test]
    fn aliases_preserve_scope_and_windows_reservations() {
        let mut node = ManagedNode::new("test", "fixture", acct_transport::NodeTarget::Local);
        node.os_hint = Some("windows".into());
        assert!(alias_valid("账户@example.test", Some(AccountScope::Desktop), &node).is_ok());
        for value in ["active", "default", "-foo", "NUL", "com1.txt", "bad."] {
            assert!(alias_valid(value, Some(AccountScope::Headless), &node).is_err());
        }
        assert!(alias_matches(&node, "CW", "cw"));
    }
    #[test]
    fn agy_storage_mode_mismatch_and_process_stop_have_distinct_actionable_messages() {
        let mode=fixed_error(Some("PREFLIGHT_BLOCKED: The current Windows session and user AGY storage configuration do not agree or cannot be confirmed (session=credential_manager, user=enabled)"));
        assert!(
            mode.contains("凭据管理器") && mode.contains("纯文件") && mode.contains("重新启动")
        );
        assert!(mode.contains("强制停止不会修复"));
        let file=fixed_error(Some("PREFLIGHT_BLOCKED: Close Antigravity Desktop, its language servers, and AGY CLI sessions before switching in file-only mode; their inherited storage mode cannot be confirmed"));
        assert!(file.contains("任务管理器") && file.contains("禁止用强制停止"));
        let cli=fixed_error(Some("PREFLIGHT_BLOCKED: Close the running agy.exe sessions or pass --force-stop-external to stop them"));
        assert!(cli.contains("独立 AGY CLI") && cli.contains("正常退出"));
    }
}
