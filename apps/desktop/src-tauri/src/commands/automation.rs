use super::*;
use acct_protocol::{AgyRetrySettings, AutoSaveData};

pub(super) fn save_if_new<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &ManagedNode,
    provider: AccountProvider,
) -> Result<NodeCallOutcome<AutoSaveData>, String> {
    let node = checked_node(store, expected)?;
    if node.target != NodeTarget::Local
        || !store.preferences().map_err(store_error)?.auto_save_logins
    {
        return Err("请在桌面设置中开启自动保存本机登录。".into());
    }
    let result = outcome(AcctClient::for_node(transport, &node).account_save_if_new(provider));
    if !result.ok || result.data.as_ref().is_some_and(|data| data.saved) {
        record(
            store,
            "account_save",
            &node,
            false,
            &result,
            format!(
                "自动保存 {} 登录 {}",
                provider_name(provider),
                result
                    .data
                    .as_ref()
                    .and_then(|data| data.alias.as_deref())
                    .unwrap_or_default()
            ),
        );
    }
    Ok(result)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_save_if_new(
    expected_node: ManagedNode,
    provider: AccountProvider,
) -> Result<NodeCallOutcome<AutoSaveData>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        save_if_new(&store, &transport, &expected_node, provider)
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn agy_retry_settings(
    expected_node: ManagedNode,
    settings: Option<AgyRetrySettings>,
) -> Result<NodeCallOutcome<AgyRetrySettings>, String> {
    run_blocking(move || {
        let store = open_store()?;
        let node = checked_node(&store, &expected_node)?;
        let transport = transport_for(&store.preferences().map_err(store_error)?);
        let client = AcctClient::for_node(&transport, &node);
        if let Some(value) = settings {
            let result = outcome(client.agy_retry_set(value.enabled, value.timeout_secs));
            record(
                &store,
                "agy_retry_set",
                &node,
                false,
                &result,
                if value.enabled {
                    format!("设置 AGY 异常等待上限为 {} 秒", value.timeout_secs)
                } else {
                    "停用 AGY 异常等待上限".into()
                },
            );
            Ok(result)
        } else {
            Ok(outcome(client.agy_retry_status()))
        }
    })
    .await
}
