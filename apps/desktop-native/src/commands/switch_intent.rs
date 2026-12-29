use super::*;
use acct_protocol::{
    valid_switch_intent_inspection, valid_switch_intent_receipt, HostInfo, HostRelation,
    SwitchIntentInspection, SwitchIntentReceipt, SwitchIntentRequest,
};
use acct_transport::fleet::CallSource;

// C1 evidence is continuity within the checked transport, not transport authentication.
pub(crate) fn confirmed_response<T>(
    result: &NodeCallOutcome<T>,
    host: &HostInfo,
    commands: &[&str],
) -> bool {
    result.ok && confirmed_evidence(&result.evidence, host, commands)
}
pub(crate) fn confirmed_evidence(
    evidence: &[CallEvidence],
    host: &HostInfo,
    commands: &[&str],
) -> bool {
    let mut actual = evidence.iter().filter(|e| e.source == CallSource::Actual);
    let Some(proof) = actual.next() else {
        return false;
    };
    actual.next().is_none()
        && proof.stage == CallStage::Response
        && proof.certainty == CallCertainty::ConfirmedSuccess
        && proof.exit_code == Some(0)
        && proof
            .command
            .as_deref()
            .is_some_and(|c| commands.contains(&c))
        && proof
            .host
            .as_ref()
            .is_some_and(|h| host.relation(h) == HostRelation::Confirmed)
        && !evidence.iter().any(|e| {
            e.stage == CallStage::Boundary
                || matches!(
                    e.certainty,
                    CallCertainty::Uncertain | CallCertainty::Partial
                )
        })
}

fn reject<T>(mut result: NodeCallOutcome<T>, message: &str) -> NodeCallOutcome<T> {
    result.ok = false;
    result.data = None;
    result.error = Some(message.into());
    result.evidence.push(CallEvidence::derived(
        CallCertainty::Uncertain,
        CallStage::Boundary,
        None,
        Some(acct_protocol::ErrorInfo {
            code: "HOST_CONTEXT_CHANGED".into(),
            message: message.into(),
            details: None,
        }),
    ));
    result
}

fn checked_receipt(
    result: NodeCallOutcome<SwitchIntentReceipt>,
    host: &HostInfo,
    label: &str,
    valid: impl FnOnce(&SwitchIntentReceipt) -> bool,
) -> NodeCallOutcome<SwitchIntentReceipt> {
    if result.ok
        && (!confirmed_response(&result, host, &[label])
            || !result
                .data
                .as_ref()
                .is_some_and(|r| valid_switch_intent_receipt(r) && valid(r)))
    {
        return reject(result, "设备执行上下文或切换回执与原选择不一致。");
    }
    result
}

pub(crate) fn prepare(
    device: &CheckedDevice,
    host: &HostInfo,
    request: &SwitchIntentRequest,
    selected: impl FnOnce(&SwitchIntentReceipt) -> bool,
) -> Result<NodeCallOutcome<SwitchIntentReceipt>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    let transport = device.transport();
    let result = prepare_with(&store, &transport, &node, host, request, selected);
    Ok(result)
}

fn prepare_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    request: &SwitchIntentRequest,
    selected: impl FnOnce(&SwitchIntentReceipt) -> bool,
) -> NodeCallOutcome<SwitchIntentReceipt> {
    if host.relation(host) != HostRelation::Confirmed {
        return NodeCallOutcome::not_dispatched(
            "目标设备身份不能强核对，请更新并刷新。",
            CallStage::Boundary,
        );
    }
    let result = checked_receipt(
        outcome(AcctClient::for_node(transport, node).switch_intent_prepare(request)),
        host,
        "switch-intent codex prepare",
        |r| !r.committed && &r.binding.request == request && selected(r),
    );
    record(
        store,
        "switch_codex_intent_prepare",
        node,
        true,
        &result,
        "Codex 设备端切换预检".into(),
    );
    result
}

fn same_receipt(expected: &SwitchIntentReceipt, actual: &SwitchIntentReceipt) -> bool {
    expected.confirmation == actual.confirmation
        && expected.expires_at == actual.expires_at
        && expected.binding == actual.binding
}

pub(crate) fn commit(
    device: &CheckedDevice,
    host: &HostInfo,
    prepared: &SwitchIntentReceipt,
) -> Result<NodeCallOutcome<SwitchIntentReceipt>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    let transport = device.transport();
    Ok(commit_with(
        &store,
        &transport,
        &node,
        host,
        prepared,
        &device.configured_acct_label(),
    ))
}

fn commit_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    prepared: &SwitchIntentReceipt,
    program: &str,
) -> NodeCallOutcome<SwitchIntentReceipt> {
    if !valid_switch_intent_receipt(prepared)
        || prepared.committed
        || host.relation(host) != HostRelation::Confirmed
    {
        return NodeCallOutcome::not_dispatched(
            "原设备预检无效，请重新核对。",
            CallStage::Boundary,
        );
    }
    // A bounded, existing local timeline gives the user the original ID even
    // if the worker/app dies after dispatch. This is a recovery note, NOT a
    // durable cross-restart latch or proof that a request was sent.
    let endpoint = if node.os_hint.as_deref() == Some("wsl-windows") {
        format!("wsl-windows://{}", node.target.endpoint())
    } else {
        node.target.endpoint()
    };
    let pending = OperationRecord::new(
        "switch_codex_intent_pending", Some(node), false, false,
        format!("Codex 切换待核对 · {}", prepared.confirmation),
        Some(format!("发送前记录，不代表已发送或成功。\n原连接：{endpoint}\n原 acct 配置：{program}\n原设备同一用户、同一 acct 数据目录，只读查询参数：\n--json switch-intent codex inspect {}\n先核对实际登录，不要重发 commit。", prepared.confirmation)),
    );
    if store.append_operation(&pending).is_err() {
        return NodeCallOutcome::not_dispatched(
            "无法保存原切换编号，未发送提交。请修复本地操作历史后重新核对。",
            CallStage::Boundary,
        );
    }
    let result = checked_receipt(
        outcome(AcctClient::for_node(transport, node).switch_intent_commit(&prepared.confirmation)),
        host,
        "switch-intent codex commit",
        |r| r.committed && same_receipt(prepared, r),
    );
    record(
        store,
        "switch_codex_intent_commit",
        node,
        false,
        &result,
        format!("Codex 设备端切换提交 · {}", prepared.confirmation),
    );
    result
}

pub(crate) fn inspect(
    device: &CheckedDevice,
    host: &HostInfo,
    prepared: &SwitchIntentReceipt,
) -> Result<NodeCallOutcome<SwitchIntentInspection>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    let transport = device.transport();
    Ok(inspect_with(&store, &transport, &node, host, prepared))
}

fn inspect_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    prepared: &SwitchIntentReceipt,
) -> NodeCallOutcome<SwitchIntentInspection> {
    if !valid_switch_intent_receipt(prepared)
        || prepared.committed
        || host.relation(host) != HostRelation::Confirmed
    {
        return NodeCallOutcome::not_dispatched("原设备预检无效。", CallStage::Boundary);
    }
    let mut result = outcome(
        AcctClient::for_node(transport, node).switch_intent_inspect(&prepared.confirmation),
    );
    if result.ok
        && (!confirmed_response(&result, host, &["switch-intent codex inspect"])
            || !result.data.as_ref().is_some_and(|r| {
                valid_switch_intent_inspection(r)
                    && r.confirmation == prepared.confirmation
                    && r.receipt.as_ref().is_none_or(|v| same_receipt(prepared, v))
            }))
    {
        result = reject(result, "回执查询与原设备或原预检不一致。");
    }
    record(
        store,
        "switch_codex_intent_inspect",
        node,
        true,
        &result,
        format!("Codex 查询原切换回执 · {}", prepared.confirmation),
    );
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockTransport;
    use acct_protocol::{HostEvidence, SwitchIntentState};
    use serde_json::json;

    fn host() -> HostInfo {
        HostInfo {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            evidence: Some(HostEvidence {
                acct_version: "0.4.0".into(),
                instance_context: Some("a".repeat(64)),
                principal_context: Some("b".repeat(64)),
            }),
        }
    }
    fn receipt(committed: bool) -> SwitchIntentReceipt {
        serde_json::from_value(json!({
            "confirmation":"f".repeat(48), "expires_at":1800000000u64,
            "binding":{
                "request":{"scope":"desktop","target_alias":"spare","source_owner":null,
                    "state_backend":"sqlite","apply_saved":false},
                "current":{"alias":"unsaved","owner":"1".repeat(64),"home":"/fixture",
                    "saved":false,"reauth_pending":false,"email":"unsaved@example.test"},
                "target":{"alias":"spare","owner":"2".repeat(64),"home":"/fixture",
                    "saved":true,"reauth_pending":false,"email":"spare@example.test"},
                "effective_backend":"sqlite","effective_source_owner":"3".repeat(64),
                "context_id":"d".repeat(64),
            },
            "result":{"dry_run":!committed,"provider":"codex","target_alias":"spare",
                "scope":"desktop","state_backend":"sqlite","actions":[],"rollback_available":true},
            "committed":committed
        }))
        .unwrap()
    }
    fn wire(host: &HostInfo, data: impl serde::Serialize) -> String {
        serde_json::to_string(&acct_protocol::Envelope::success(
            "switch-intent",
            host.clone(),
            "2026-12-28T06:00:00Z",
            data,
        ))
        .unwrap()
    }
    fn fixture() -> (tempfile::TempDir, DesktopStore, ManagedNode) {
        let tmp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(tmp.path().join("desktop"));
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        (tmp, store, node)
    }
    #[test]
    fn intent_commands_do_not_repeat_or_fallback_and_match_original_receipt() {
        let (_tmp, store, node) = fixture();
        let expected = receipt(false);
        let transport = MockTransport::static_output(0, &wire(&host(), &expected), "");
        assert!(
            prepare_with(
                &store,
                &transport,
                &node,
                &host(),
                &expected.binding.request,
                |_| true,
            )
            .ok
        );
        assert_eq!(
            transport.arguments()[0],
            [
                "--json",
                "switch-intent",
                "codex",
                "prepare",
                "spare",
                "--scope",
                "desktop",
                "--state-backend",
                "sqlite"
            ]
        );

        let committed = receipt(true);
        let transport = MockTransport::static_output(0, &wire(&host(), &committed), "");
        assert!(commit_with(&store, &transport, &node, &host(), &expected, "acct").ok);
        assert_eq!(
            transport.arguments()[0],
            [
                "--json",
                "switch-intent",
                "codex",
                "commit",
                expected.confirmation.as_str()
            ]
        );

        let mut wrong = committed.clone();
        wrong.binding.current.as_mut().unwrap().owner = "3".repeat(64);
        let transport = MockTransport::static_output(0, &wire(&host(), &wrong), "");
        let result = commit_with(&store, &transport, &node, &host(), &expected, "acct");
        assert!(!result.ok && result.data.is_none());
        assert_eq!(result.evidence.last().unwrap().stage, CallStage::Boundary);
        assert_eq!(transport.calls().len(), 1);

        let mut other = host();
        other.evidence.as_mut().unwrap().instance_context = Some("c".repeat(64));
        let transport = MockTransport::static_output(0, &wire(&other, &committed), "");
        assert!(!commit_with(&store, &transport, &node, &host(), &expected, "acct").ok);
        assert_eq!(transport.calls().len(), 1);

        let transport = MockTransport::new(|_, _| Err(TransportError::Timeout(1)));
        let result = commit_with(&store, &transport, &node, &host(), &expected, "acct");
        assert!(!result.ok && result.data.is_none());
        assert_eq!(transport.calls().len(), 1);
        assert!(store.operations().unwrap().iter().any(|r| r.action
            == "switch_codex_intent_pending"
            && r.summary.contains(&expected.confirmation)
            && r.detail
                .as_ref()
                .is_some_and(|v| v.contains("switch-intent codex inspect")
                    && v.contains(&expected.confirmation))));

        let transport =
            MockTransport::static_output(2, "", "error: unrecognized subcommand 'switch-intent'");
        assert!(
            !prepare_with(
                &store,
                &transport,
                &node,
                &host(),
                &expected.binding.request,
                |_| true,
            )
            .ok
        );
        assert_eq!(transport.calls().len(), 1);

        let inspection = SwitchIntentInspection {
            confirmation: expected.confirmation.clone(),
            state: SwitchIntentState::Consumed,
            receipt: None,
        };
        let transport = MockTransport::static_output(0, &wire(&host(), &inspection), "");
        assert_eq!(
            inspect_with(&store, &transport, &node, &host(), &expected).data,
            Some(inspection)
        );
        assert_eq!(
            transport.arguments()[0],
            [
                "--json",
                "switch-intent",
                "codex",
                "inspect",
                expected.confirmation.as_str()
            ]
        );
        assert_eq!(transport.calls().len(), 1);
    }
}
