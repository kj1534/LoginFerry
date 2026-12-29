//! Explicit CLI maintenance. Target binding and reviewed update plan are
//! verified again by the target CLI; no arbitrary shell/installer text.
use super::{open_store, outcome, AcctClient, CheckedDevice, NodeCallOutcome};
use acct_protocol::{
    maintenance_cli::{
        CliActivityState, CliInstallSource, CliMaintenanceInspection, CliTool, CliUpdateMethod,
        CliUpgradeResult,
    },
    AgyCredentialLayoutData,
};
use std::ffi::OsString;

pub(crate) struct ToolInspection {
    pub tool: CliTool,
    pub result: NodeCallOutcome<CliMaintenanceInspection>,
}

fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

pub(crate) fn inspect_cli_tools(expected: &CheckedDevice) -> Result<Vec<ToolInspection>, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    let transport = expected.transport();
    let client = AcctClient::for_node(&transport, &node);
    let mut items = Vec::new();
    for tool in CliTool::ALL {
        let mut result = outcome(client.call::<CliMaintenanceInspection>(
            &args(&["maintenance", "inspect", tool.as_str()]),
            45,
        ));
        if result.ok
            && result
                .data
                .as_ref()
                .is_none_or(|item| item.tool != tool || item.activity.tool != tool)
        {
            result = NodeCallOutcome::failure("目标返回的 CLI 检查结果与请求不匹配。");
        }
        items.push(ToolInspection { tool, result });
    }
    Ok(items)
}

fn stable_version(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u64>().is_ok()
        })
}
fn valid_review(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn cli_review_ready(reviewed: &CliMaintenanceInspection) -> bool {
    let method = matches!(
        (
            reviewed.tool,
            reviewed.install_source,
            reviewed.update_method
        ),
        (
            CliTool::Codex | CliTool::Pi,
            CliInstallSource::OfficialNpm,
            CliUpdateMethod::Npm
        ) | (
            CliTool::Agy,
            CliInstallSource::OfficialAgy,
            CliUpdateMethod::NativeAgy
        )
    );
    reviewed.installed == Some(true)
        && reviewed.activity.tool == reviewed.tool
        && reviewed.activity.state == CliActivityState::IdleObserved
        && reviewed.activity.managed_busy == Some(false)
        && reviewed.activity.process_count == Some(0)
        && reviewed.version.as_deref().is_some_and(stable_version)
        && reviewed.executable.as_deref().is_some_and(|s| {
            !s.trim().is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
        })
        && reviewed
            .reviewed_binding
            .as_deref()
            .is_some_and(valid_review)
        && method
}
pub(crate) fn upgrade_cli_tool(
    expected: &CheckedDevice,
    reviewed: &CliMaintenanceInspection,
) -> Result<CliUpgradeResult, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    if !cli_review_ready(reviewed) {
        return Err("当前 CLI 安装来源、运行状态或更新方式尚未核实，请重新检查。".into());
    }
    let binding = reviewed
        .reviewed_binding
        .as_deref()
        .filter(|b| valid_review(b))
        .ok_or("更新预检凭据缺失或无效；请重新检查。")?;
    let transport = expected.transport();
    let client = AcctClient::for_node(&transport, &node);
    let reply = outcome(client.call::<CliUpgradeResult>(
        &args(&[
            "maintenance",
            "upgrade",
            reviewed.tool.as_str(),
            "--confirm",
            binding,
        ]),
        600,
    ));
    let result = if reply.ok {
        reply.data
    } else {
        return Err(reply
            .error
            .unwrap_or_else(|| "更新结果未确认；请重新检查当前安装，不自动重试。".into()));
    }
    .ok_or("更新回执缺失，请重新检查当前版本，不自动重试。")?;
    if result.tool != reviewed.tool
        || reviewed.version.as_deref() != Some(result.previous_version.as_str())
        || result.install_source != reviewed.install_source
        || result.changed != (result.version != result.previous_version)
    {
        return Err("更新回执与预检目标或版本不匹配，请重新检查真实版本。".into());
    }
    Ok(result)
}

pub(crate) fn agy_credential_layout(
    expected: &CheckedDevice,
) -> Result<AgyCredentialLayoutData, String> {
    let store = open_store()?;
    let node = expected.resolve(&store)?;
    let transport = expected.transport();
    let client = AcctClient::for_node(&transport, &node);
    let reply =
        outcome(client.call::<AgyCredentialLayoutData>(&args(&["credentials", "agy-layout"]), 45));
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "未能检查 AGY 布局；请核对目标设备的 acct 版本。".into()));
    }
    reply.data.ok_or_else(|| "AGY 布局响应缺失。".into())
}
