use super::*;
use acct_protocol::{error_codes as codes, AgyRetrySettings, AutoSaveData};

#[derive(Debug, Clone, Serialize)]
pub struct AutoSaveOutcome {
    #[serde(flatten)]
    pub result: NodeCallOutcome<AutoSaveData>,
    pub failure_code: Option<&'static str>,
    #[serde(skip)]
    pub(crate) reservation: Option<crate::store::AutoSaveReservation>,
}

pub(super) fn save_if_new<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected: &ManagedNode,
    provider: AccountProvider,
) -> Result<AutoSaveOutcome, String> {
    let node = checked_node(store, expected)?;
    if node.target != NodeTarget::Local
        || !store.preferences().map_err(store_error)?.auto_save_logins
    {
        return Err("请在桌面设置中开启自动保存本机登录。".into());
    }
    let response = AcctClient::for_node(transport, &node).account_save_if_new(provider);
    let (failure_code, message) = match &response {
        Ok(response) if response.ok() => match response.envelope.data.as_ref() {
            Some(data) if (data.saved && data.alias.as_ref().is_some_and(|alias| !alias.trim().is_empty() && !alias.chars().any(char::is_control)))
                || (!data.saved && data.alias.is_none()) => (None, ""),
            _ => (Some("receipt_invalid"), "未收到有效的自动保存回执，请刷新设备状态。"),
        },
        Ok(response) => match response.envelope.error.as_ref().map(|error| error.code.as_str()) {
            Some(codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE) => (Some("credential_session_unavailable"), "当前 Windows 会话无法访问 AGY 凭据管理器（1312）；请使用已配置的纯文件模式或交互式桌面会话。"),
            Some(codes::CREDENTIAL_INVALID) => (Some("credential_invalid"), "当前凭据无效或格式无法识别，请核对登录状态。"),
            Some(codes::RECOVERY_REQUIRED) => (Some("recovery_required"), "上次切换尚未完成，请先核对待恢复事务。"),
            Some(codes::PREFLIGHT_BLOCKED) => (Some("preflight_blocked"), "当前凭据状态未通过检查，请在设备页核对存储模式和一致性。"),
            Some(codes::NOT_IMPLEMENTED) => (Some("unsupported"), "设备尚不支持自动保存登录，请更新 acct。"),
            Some(codes::IO_ERROR) => (Some("io_failed"), "自动保存登录时无法读写本机数据，请核对权限。"),
            _ => (Some("operation_failed"), "自动保存登录未完成，请核对设备状态。"),
        },
        Err(error) if matches!(error.root_cause(), TransportError::InvalidTarget(_)) => (Some("invalid_target"), "无法调用当前设备的 acct，请核对配置。"),
        Err(error) if matches!(error.root_cause(), TransportError::Protocol { .. }) => (Some("receipt_invalid"), "未收到有效的自动保存回执，请刷新设备状态。"),
        Err(error) if matches!(error.root_cause(), TransportError::Io(_)) => (Some("io_failed"), "自动保存登录时无法读写本机数据，请核对权限。"),
        Err(error) if matches!(error.root_cause(), TransportError::Timeout(_)) => (Some("unavailable"), "自动保存请求超时，可能已执行；请刷新核对，暂不重复操作。"),
        Err(_) => (Some("operation_failed"), "自动保存登录未完成，请核对设备状态。"),
    };
    let mut result = outcome(response);
    if failure_code.is_some() {
        result.ok = false;
        result.data = None;
        result.error = Some(message.into());
    }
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
    Ok(AutoSaveOutcome {
        result,
        failure_code,
        reservation: None,
    })
}

fn save_guarded<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    expected_node: &ManagedNode,
    provider: AccountProvider,
    host: Option<&acct_protocol::HostInfo>,
) -> Result<AutoSaveOutcome, String> {
    // Persist before any account command can be delivered. A process crash,
    // dropped worker/channel or unconfirmed response leaves the marker set.
    let reservation = store
        .begin_auto_save(provider)
        .map_err(|_| "自动保存保护记录存在或无法写入；未发送保存请求。".to_owned())?;
    let mut out = save_if_new(store, transport, expected_node, provider)?;
    if quota_context_changed(host, &out.result.evidence) {
        out.result.ok = false;
        out.result.data = None;
        out.result.error =
            Some("自动保存返回的设备身份或版本已变化；可能已执行，请重新读取。".into());
        derived_evidence(
            &mut out.result.evidence,
            CallCertainty::Uncertain,
            CallStage::Boundary,
        );
        out.failure_code = Some("receipt_invalid");
    }
    let actual_success = out.result.ok
        && out.failure_code.is_none()
        && out.result.evidence.iter().any(|e| {
            e.source == acct_transport::fleet::CallSource::Actual
                && e.certainty == CallCertainty::ConfirmedSuccess
                && e.stage == CallStage::Response
                && e.host.is_some()
        })
        && out
            .result
            .evidence
            .last()
            .is_some_and(|e| e.certainty == CallCertainty::ConfirmedSuccess);
    let not_dispatched = out
        .result
        .evidence
        .last()
        .is_some_and(|e| e.certainty == CallCertainty::NotDispatched);
    // Release only after the model has actually received this evidence.
    // If the worker or its channel disappears, the durable marker survives.
    if actual_success || not_dispatched {
        out.reservation = Some(reservation);
    } else if out.result.ok {
        // A success flag without actual evidence cannot release an in-flight guard.
        out.result.ok = false;
        out.result.data = None;
        out.result.error = Some("自动保存回执缺少执行证据；请刷新后核对，勿重复操作。".into());
        derived_evidence(
            &mut out.result.evidence,
            CallCertainty::Uncertain,
            CallStage::Boundary,
        );
        out.failure_code = Some("receipt_invalid");
    }
    Ok(out)
}

pub fn account_save_if_new(
    expected_node: ManagedNode,
    provider: AccountProvider,
    host: Option<acct_protocol::HostInfo>,
) -> Result<AutoSaveOutcome, String> {
    let store = open_store()?;
    let transport = transport_for(&store.preferences().map_err(store_error)?);
    save_guarded(&store, &transport, &expected_node, provider, host.as_ref())
}

pub(crate) fn clear_confirmed_save_pending(
    reservation: crate::store::AutoSaveReservation,
) -> Result<(), String> {
    open_store()?
        .finish_auto_save(reservation)
        .map_err(|_| "无法安全更新本机自动保存保护记录。".into())
}

pub(crate) fn release_auto_save_pending(provider: AccountProvider) -> Result<(), String> {
    let store = open_store()?;
    if store
        .preferences()
        .map_err(|_| "无法读取本机自动保存设置。".to_owned())?
        .auto_save_logins
    {
        return Err("请先保存关闭自动保存的设置，再解除暂停。".into());
    }
    store
        .clear_auto_save_pending(provider)
        .map_err(|_| "无法安全解除本机自动保存保护记录。".into())
}

pub fn agy_retry_settings(
    expected_node: ManagedNode,
    settings: Option<AgyRetrySettings>,
) -> Result<NodeCallOutcome<AgyRetrySettings>, String> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockTransport;
    use serde_json::json;

    #[test]
    fn guarded_save_disconnect_survives_reopen_and_has_no_implicit_retry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("desktop");
        let store = DesktopStore::with_root(root.clone());
        let local = ManagedNode::new("local-fixture", "fixture", NodeTarget::Local);
        store.save_nodes(std::slice::from_ref(&local)).unwrap();
        store
            .save_preferences(&DesktopPreferences {
                auto_save_logins: true,
                ..Default::default()
            })
            .unwrap();
        let lost = MockTransport::new(|_, _| Err(TransportError::Timeout(3)));
        let result = save_guarded(&store, &lost, &local, AccountProvider::Codex, None).unwrap();
        assert!(result.reservation.is_none());
        let reopened = DesktopStore::with_root(root.clone());
        assert!(reopened.auto_save_pending(AccountProvider::Codex).unwrap());
        assert!(!reopened.auto_save_pending(AccountProvider::Agy).unwrap());
        let reply = json!({"schema_version":1, "ok":true, "command":"accounts",
            "host":{"hostname":"fixture","os":"windows","arch":"x86_64"},
            "generated_at":"2026-12-27T00:00:00Z",
            "data":{"saved":false,"alias":null}, "warnings":[], "error":null})
        .to_string();
        let success = MockTransport::static_output(0, &reply, "");
        assert!(save_guarded(&reopened, &success, &local, AccountProvider::Codex, None).is_err());
        assert!(success.calls().is_empty());
        reopened
            .clear_auto_save_pending(AccountProvider::Codex)
            .unwrap(); // synthetic explicit reconciliation
        let mut done =
            save_guarded(&reopened, &success, &local, AccountProvider::Codex, None).unwrap();
        assert!(done.reservation.is_some() && done.result.ok);
        // Receipt produced but not yet consumed by the UI still leaves durable intent.
        assert!(reopened.auto_save_pending(AccountProvider::Codex).unwrap());
        assert!(reopened
            .clear_auto_save_pending(AccountProvider::Codex)
            .is_err()); // another process cannot clear a live reservation
        reopened
            .finish_auto_save(done.reservation.take().unwrap())
            .unwrap();
        assert!(!DesktopStore::with_root(root.clone())
            .auto_save_pending(AccountProvider::Codex)
            .unwrap());
    }

    #[test]
    fn save_if_new_checks_preference_and_exact_synthetic_receipt() {
        let temp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(temp.path().join("desktop"));
        let local = ManagedNode::new("local-fixture", "fixture", NodeTarget::Local);
        store.save_nodes(std::slice::from_ref(&local)).unwrap();
        let reply = |data| {
            json!({
                "schema_version":1, "ok":true, "command":"accounts",
                "host":{"hostname":"fixture","os":"windows","arch":"x86_64"},
                "generated_at":"2026-12-27T00:00:00Z","data":data,"warnings":[],"error":null
            })
            .to_string()
        };
        let transport = MockTransport::static_output(
            0,
            &reply(json!({"saved":true,"alias":"fixture@example.test"})),
            "",
        );
        assert!(save_if_new(&store, &transport, &local, AccountProvider::Codex).is_err());
        assert!(transport.calls().is_empty());
        let prefs = DesktopPreferences {
            auto_save_logins: true,
            ..Default::default()
        };
        store.save_preferences(&prefs).unwrap();
        let out = save_if_new(&store, &transport, &local, AccountProvider::Codex).unwrap();
        assert!(out.result.ok && out.failure_code.is_none());
        assert_eq!(
            out.result.data.unwrap().alias.as_deref(),
            Some("fixture@example.test")
        );
        assert_eq!(
            transport.arguments(),
            vec![vec!["--json", "accounts", "save-if-new", "codex"]]
        );
        let invalid =
            MockTransport::static_output(0, &reply(json!({"saved":true,"alias":null})), "");
        let out = save_if_new(&store, &invalid, &local, AccountProvider::Agy).unwrap();
        assert!(!out.result.ok && out.result.data.is_none());
        assert_eq!(out.failure_code, Some("receipt_invalid"));
        let noop = MockTransport::static_output(0, &reply(json!({"saved":false,"alias":null})), "");
        let out = save_if_new(&store, &noop, &local, AccountProvider::Agy).unwrap();
        assert!(out.result.ok && !out.result.data.unwrap().saved);
    }
}
