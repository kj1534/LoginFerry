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

#[tauri::command(rename_all = "snake_case")]
pub async fn probe_managed_node(
    expected_node: ManagedNode,
) -> Result<ProbeCandidateResult, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = checked_node(&store, &expected_node)?;
        let preferences = store.preferences().map_err(store_error)?;
        Ok(discovery::probe_node(
            &transport_for(&preferences),
            &node,
            preferences.local_acct_bin_path().as_deref(),
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn backup_list(
    expected_node: ManagedNode,
) -> Result<NodeCallOutcome<BackupListData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = local_node(&store, &expected_node)?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        Ok(outcome(
            AcctClient::for_node(&transport, &node).backup_list(),
        ))
    })
    .await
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
    // Do not retain native process diagnostics from a command that accepted a passphrase.
    let result = match response {
        Ok(reply) if reply.ok() => NodeCallOutcome::from_response(reply),
        _ => NodeCallOutcome::failure(format!("{title}失败，请检查口令、文件和本机 acct 版本。")),
    };
    record(store, operation, &node, false, &result, title.to_owned());
    Ok(result)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn backup_action(
    expected_node: ManagedNode,
    request: BackupAction,
    passphrase: String,
) -> Result<NodeCallOutcome<BackupData>, String> {
    let passphrase = zeroize::Zeroizing::new(passphrase);
    run_blocking(move || {
        let store = open_store()?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        backup_with(&store, &transport, &expected_node, request, &passphrase)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn desktop_resume_plan(
    expected_node: ManagedNode,
    target: String,
) -> Result<NodeCallOutcome<DesktopResumePlan>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = local_node(&store, &expected_node)?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        Ok(outcome(
            AcctClient::for_node(&transport, &node).desktop_resume_plan(&target),
        ))
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn desktop_resume(
    expected_node: ManagedNode,
    target: String,
    candidate: DesktopResumeCandidate,
) -> Result<NodeCallOutcome<DesktopResumeData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = local_node(&store, &expected_node)?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        let result =
            match AcctClient::for_node(&transport, &node).desktop_resume(&target, &candidate) {
                Ok(reply) if reply.ok() => NodeCallOutcome::from_response(reply),
                _ => NodeCallOutcome::failure("无法确认接续结果，请打开原线程查看。"),
            };
        let title = if result.data.as_ref().is_some_and(|r| r.confirmed) {
            "已确认 Codex 原线程开始新轮次"
        } else {
            "接续结果待核对，未自动重试"
        };
        record(
            &store,
            "desktop_resume",
            &node,
            false,
            &result,
            title.into(),
        );
        Ok(result)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
