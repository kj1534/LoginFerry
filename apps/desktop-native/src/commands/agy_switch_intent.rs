use super::*;
use acct_protocol::{
    valid_agy_switch_intent_inspection, valid_agy_switch_intent_receipt, AgySwitchIntentInspection,
    AgySwitchIntentReceipt, AgySwitchIntentRequest, HostInfo, HostRelation,
};

fn reject<T>(mut result: NodeCallOutcome<T>) -> NodeCallOutcome<T> {
    result.ok = false;
    result.data = None;
    result.error = Some("AGY 设备或切换回执与原预检不一致；请核对原设备，不要重复提交。".into());
    result.evidence.push(CallEvidence::derived(
        CallCertainty::Uncertain,
        CallStage::Boundary,
        None,
        Some(acct_protocol::ErrorInfo {
            code: "HOST_CONTEXT_CHANGED".into(),
            message: "AGY switch receipt context or reviewed binding differs".into(),
            details: None,
        }),
    ));
    result
}
// A failure receipt can come from a different context too. Preserve a
// genuine no-dispatch proof and transport uncertainty, but never attribute a
// foreign or nonmatching actual reply to the reviewed device.
fn failure_context_matches<T>(result: &NodeCallOutcome<T>, host: &HostInfo, label: &str) -> bool {
    use acct_transport::fleet::CallSource;
    let mut actual = result
        .evidence
        .iter()
        .filter(|e| e.source == CallSource::Actual);
    let Some(proof) = actual.next() else {
        return true;
    };
    if actual.next().is_some()
        || proof.command.as_deref() != Some(label)
        || proof.exit_code != result.exit_code
        || proof
            .host
            .as_ref()
            .is_some_and(|h| host.relation(h) != HostRelation::Confirmed)
    {
        return false;
    }
    match (proof.certainty, proof.stage) {
        (CallCertainty::NotDispatched, CallStage::Response | CallStage::Route) => true,
        (CallCertainty::ConfirmedFailure | CallCertainty::Partial, CallStage::Response) => {
            proof
                .host
                .as_ref()
                .is_some_and(|h| host.relation(h) == HostRelation::Confirmed)
                && proof.exit_code.is_some_and(|code| code != 0)
        }
        // A malformed/transport reply is already uncertain, never a confirmed
        // device rejection. Foreign host evidence above still fails closed.
        (CallCertainty::Uncertain, CallStage::Decode | CallStage::Dispatch) => true,
        _ => false,
    }
}
fn checked_receipt(
    result: NodeCallOutcome<AgySwitchIntentReceipt>,
    host: &HostInfo,
    label: &str,
    valid: impl FnOnce(&AgySwitchIntentReceipt) -> bool,
) -> NodeCallOutcome<AgySwitchIntentReceipt> {
    if !result.ok && !failure_context_matches(&result, host, label) {
        return reject(result);
    }
    if result.ok
        && (!super::switch_intent::confirmed_response(&result, host, &[label])
            || !result
                .data
                .as_ref()
                .is_some_and(|r| valid_agy_switch_intent_receipt(r) && valid(r)))
    {
        return reject(result);
    }
    result
}
fn same_receipt(a: &AgySwitchIntentReceipt, b: &AgySwitchIntentReceipt) -> bool {
    a.confirmation == b.confirmation && a.expires_at == b.expires_at && a.binding == b.binding
}
/// A confirmed credential switch does not prove the native process plan fully
/// recovered. Only fixed known warnings are translated; arbitrary upstream
/// warning bodies are retained in typed evidence, never copied into the UI/log.
pub(crate) fn committed_followup(
    receipt: &AgySwitchIntentReceipt,
    evidence: &[CallEvidence],
) -> Option<String> {
    if !receipt.committed {
        return None;
    }
    let actual_warnings = evidence
        .iter()
        .filter(|e| e.source == acct_transport::fleet::CallSource::Actual)
        .flat_map(|e| e.warnings.iter());
    let warning_count = actual_warnings.clone().count();
    let known = |text: &str| {
        matches!(text,
        acct_protocol::AGY_SWITCH_WARNING_RELOAD_INCOMPLETE
        | "The previously reviewed Antigravity language servers did not all reload; inspect the original desktop"
        | "Antigravity did not restart its language server within 3 seconds"
    )
    };
    if receipt.result.actions.iter().any(|s| known(s)) || actual_warnings.clone().any(|s| known(s))
    {
        return Some("登录已切换，但未确认原桌面语言服务器全部重载。请在原设备核对 AGY Desktop、语言服务器及原会话，必要时手动正常重启；不要为了重载重复切号。".into());
    }
    if receipt.result.actions.iter().any(|s| {
        s == "Confirmed the committed switch and cleaned up its pending journal"
            || s == acct_protocol::AGY_SWITCH_WARNING_PROCESS_UNCONFIRMED
    }) {
        return Some("已确认登录切换并清理遗留事务，但不能据此认定原进程已全部恢复。请核对原设备进程与会话，不要重复切号。".into());
    }
    if warning_count > 0 {
        return Some(format!("设备回执包含 {warning_count} 条警示，不能据此认定进程全部恢复。请核对原设备登录、进程及会话，勿重复切换。"));
    }
    None
}
pub(crate) fn prepare(
    device: &CheckedDevice,
    host: &HostInfo,
    request: &AgySwitchIntentRequest,
    selected: impl FnOnce(&AgySwitchIntentReceipt) -> bool,
) -> Result<NodeCallOutcome<AgySwitchIntentReceipt>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    Ok(prepare_with(
        &store,
        &device.transport(),
        &node,
        host,
        request,
        selected,
    ))
}
fn prepare_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    request: &AgySwitchIntentRequest,
    selected: impl FnOnce(&AgySwitchIntentReceipt) -> bool,
) -> NodeCallOutcome<AgySwitchIntentReceipt> {
    if host.relation(host) != HostRelation::Confirmed {
        return NodeCallOutcome::not_dispatched(
            "原设备身份未确认，请升级并刷新。",
            CallStage::Boundary,
        );
    }
    let result = checked_receipt(
        outcome(AcctClient::for_node(transport, node).agy_switch_intent_prepare(request)),
        host,
        "switch-intent agy prepare",
        |r| !r.committed && &r.binding.request == request && selected(r),
    );
    record(
        store,
        "switch_agy_intent_prepare",
        node,
        true,
        &result,
        "AGY 设备端切换预检".into(),
    );
    result
}
pub(crate) fn commit(
    device: &CheckedDevice,
    host: &HostInfo,
    prepared: &AgySwitchIntentReceipt,
) -> Result<NodeCallOutcome<AgySwitchIntentReceipt>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    Ok(commit_with(
        &store,
        &device.transport(),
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
    prepared: &AgySwitchIntentReceipt,
    program: &str,
) -> NodeCallOutcome<AgySwitchIntentReceipt> {
    if !valid_agy_switch_intent_receipt(prepared)
        || prepared.committed
        || host.relation(host) != HostRelation::Confirmed
    {
        return NodeCallOutcome::not_dispatched(
            "原设备预检无效，请重新核对。",
            CallStage::Boundary,
        );
    }
    let endpoint = if node.os_hint.as_deref() == Some("wsl-windows") {
        format!("wsl-windows://{}", node.target.endpoint())
    } else {
        node.target.endpoint()
    };
    let pending=OperationRecord::new("switch_agy_intent_pending",Some(node),false,false,
        format!("AGY 切换待核对 · {}",prepared.confirmation),
        Some(format!("发送前记录，不代表已发送或成功。\n原连接：{endpoint}\n原 acct 配置：{program}\n原设备同一用户、同一 acct 数据目录，只读查询参数：\n--json switch-intent agy inspect {}\n先核对实际登录，不要重发 commit。",prepared.confirmation)));
    if store.append_operation(&pending).is_err() {
        return NodeCallOutcome::not_dispatched(
            "无法保存原切换编号，未发送提交。请修复本地操作历史后重新核对。",
            CallStage::Boundary,
        );
    }
    let result = checked_receipt(
        outcome(
            AcctClient::for_node(transport, node).agy_switch_intent_commit(&prepared.confirmation),
        ),
        host,
        "switch-intent agy commit",
        |r| r.committed && same_receipt(prepared, r),
    );
    record(store, "switch_agy_intent_commit", node, false, &result, {
        let summary = format!("AGY 设备端切换提交 · {}", prepared.confirmation);
        if let Some(note) = result
            .data
            .as_ref()
            .filter(|_| result.ok)
            .and_then(|r| committed_followup(r, &result.evidence))
        {
            format!("{summary} · {note}")
        } else {
            summary
        }
    });
    result
}
pub(crate) fn inspect(
    device: &CheckedDevice,
    host: &HostInfo,
    prepared: &AgySwitchIntentReceipt,
) -> Result<NodeCallOutcome<AgySwitchIntentInspection>, String> {
    let store = open_store()?;
    let node = device.resolve(&store)?;
    Ok(inspect_with(
        &store,
        &device.transport(),
        &node,
        host,
        prepared,
    ))
}
fn inspect_with<T: Transport + ?Sized>(
    store: &DesktopStore,
    transport: &T,
    node: &ManagedNode,
    host: &HostInfo,
    prepared: &AgySwitchIntentReceipt,
) -> NodeCallOutcome<AgySwitchIntentInspection> {
    if !valid_agy_switch_intent_receipt(prepared)
        || prepared.committed
        || host.relation(host) != HostRelation::Confirmed
    {
        return NodeCallOutcome::not_dispatched("原预检无效。", CallStage::Boundary);
    }
    let mut result = outcome(
        AcctClient::for_node(transport, node).agy_switch_intent_inspect(&prepared.confirmation),
    );
    let invalid = if result.ok {
        !super::switch_intent::confirmed_response(&result, host, &["switch-intent agy inspect"])
            || !result.data.as_ref().is_some_and(|r| {
                valid_agy_switch_intent_inspection(r)
                    && r.confirmation == prepared.confirmation
                    && r.receipt.as_ref().is_none_or(|v| same_receipt(prepared, v))
            })
    } else {
        !failure_context_matches(&result, host, "switch-intent agy inspect")
    };
    if invalid {
        result = reject(result);
    }
    record(store, "switch_agy_intent_inspect", node, true, &result, {
        let summary = format!("AGY 查询原切换回执 · {}", prepared.confirmation);
        if let Some(note) = result
            .data
            .as_ref()
            .filter(|_| result.ok)
            .and_then(|r| r.receipt.as_ref())
            .and_then(|r| committed_followup(r, &result.evidence))
        {
            format!("{summary} · {note}")
        } else {
            summary
        }
    });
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
    fn receipt(committed: bool) -> AgySwitchIntentReceipt {
        serde_json::from_value(json!({
            "confirmation":"f".repeat(48),"expires_at":1800000000u64,
            "binding":{
                "request":{"target_alias":"spare","credential_id":"22222222-2222-2222-2222-222222222222",
                    "force_stop_external":true,"reload_desktop_servers":false,"apply_saved":false},
                "current":{"alias":"first","credential_id":"11111111-1111-1111-1111-111111111111",
                    "owner":"2".repeat(64),"email":"fixture@example.test","saved":true,"reauth_pending":false,
                    "route":{"method":"consumer","project_id":null,"location":null,"license":"unknown"}},
                "target":{"alias":"spare","credential_id":"22222222-2222-2222-2222-222222222222",
                    "owner":"1".repeat(64),"email":"fixture@example.test","saved":true,"reauth_pending":false,
                    "route":{"method":"gcp","project_id":"demo-project","location":"us","license":"payg"}},
                "layout":"linux_unified","sources":[{"source":"legacy_cli","present":false},{"source":"legacy_desktop","present":false},
                    {"source":"unified_cli","present":true},{"source":"unified_desktop","present":false}],
                "processes":{"external_pids":[99],"desktop_pids":[],"language_server_pids":[],"restart_daemon":true},
                "shared_home":"/fixture/gemini","context_id":"c".repeat(64)
            },
            "result":{"dry_run":!committed,"provider":"agy","target_alias":"spare","scope":null,
                "state_backend":null,"actions":[],"rollback_available":true},
            "committed":committed
        })).unwrap()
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
    #[test]
    fn foreign_failure_is_boundary_uncertain_and_parser_refusal_stays_not_dispatched() {
        let expected = host();
        let mut foreign = expected.clone();
        foreign.evidence.as_mut().unwrap().instance_context = Some("c".repeat(64));
        let receipt = receipt(false);
        let wire = |host: &HostInfo| {
            serde_json::to_string(&acct_protocol::Envelope::<AgySwitchIntentReceipt>::failure(
                "switch-intent",
                host.clone(),
                "2026-12-28T06:00:00Z",
                acct_protocol::ErrorInfo {
                    code: "PREFLIGHT_BLOCKED".into(),
                    message: "fixture".into(),
                    details: None,
                },
                None,
            ))
            .unwrap()
        };
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        for (h, changed) in [(&expected, false), (&foreign, true)] {
            let transport = MockTransport::static_output(3, &wire(h), "");
            let outcome = outcome(
                AcctClient::for_node(&transport, &node)
                    .agy_switch_intent_prepare(&receipt.binding.request),
            );
            let guarded =
                checked_receipt(outcome, &expected, "switch-intent agy prepare", |_| true);
            assert!(!guarded.ok);
            assert_eq!(
                guarded.evidence.last().unwrap().stage == CallStage::Boundary,
                changed
            );
            assert_eq!(guarded.evidence[0].host.as_ref(), Some(h));
        }
        let mut not_sent =
            NodeCallOutcome::<AgySwitchIntentReceipt>::not_dispatched("fixture", CallStage::Route);
        not_sent.evidence[0].source = acct_transport::fleet::CallSource::Actual;
        not_sent.evidence[0].command = Some("switch-intent agy commit".into());
        let checked = checked_receipt(not_sent, &expected, "switch-intent agy commit", |_| false);
        assert_eq!(
            checked.evidence.last().unwrap().certainty,
            CallCertainty::NotDispatched
        );
    }
    #[test]
    fn committed_credential_receipt_preserves_only_safe_process_followup() {
        let mut r = receipt(true);
        r.result
            .actions
            .push(acct_protocol::AGY_SWITCH_WARNING_RELOAD_INCOMPLETE.into());
        let warning = committed_followup(&r, &[]).unwrap();
        assert!(
            warning.contains("登录已切换")
                && warning.contains("未确认")
                && warning.contains("不要")
                && warning.contains("重复切号")
        );
        r.result.actions.clear();
        r.result
            .actions
            .push(acct_protocol::AGY_SWITCH_WARNING_PROCESS_UNCONFIRMED.into());
        let warning = committed_followup(&r, &[]).unwrap();
        assert!(warning.contains("不能据此认定") && warning.contains("不要重复切号"));
        r.result.actions.clear();
        let mut proof = CallEvidence::derived(
            CallCertainty::ConfirmedSuccess,
            CallStage::Response,
            Some("switch-intent agy commit"),
            None,
        );
        proof.source = acct_transport::fleet::CallSource::Actual;
        proof.warnings = vec!["SYNTHETIC_PRIVATE_WARNING_BODY".into()];
        let warning = committed_followup(&r, &[proof]).unwrap();
        assert!(warning.contains("1 条警示") && !warning.contains("SYNTHETIC_PRIVATE"));
        assert!(committed_followup(&receipt(false), &[]).is_none());
    }

    #[test]
    fn agy_intent_receipts_bind_route_owner_processes_and_unknown_never_replays() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(tmp.path().join("desktop"));
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        let expected = receipt(false);
        assert!(valid_agy_switch_intent_receipt(&expected));
        let prepare = MockTransport::static_output(0, &wire(&host(), &expected), "");
        assert!(
            prepare_with(
                &store,
                &prepare,
                &node,
                &host(),
                &expected.binding.request,
                |_| true
            )
            .ok
        );
        assert_eq!(prepare.calls().len(), 1);
        let actual = receipt(true);
        let commit = MockTransport::static_output(0, &wire(&host(), &actual), "");
        assert!(commit_with(&store, &commit, &node, &host(), &expected, "acct").ok);
        assert_eq!(
            commit.arguments()[0],
            [
                "--json",
                "switch-intent",
                "agy",
                "commit",
                expected.confirmation.as_str()
            ]
        );
        let mut changed = actual.clone();
        changed.binding.target.route.location = Some("eu".into());
        let commit = MockTransport::static_output(0, &wire(&host(), &changed), "");
        assert!(!commit_with(&store, &commit, &node, &host(), &expected, "acct").ok);
        assert_eq!(commit.calls().len(), 1);
        let timeout = MockTransport::new(|_, _| Err(TransportError::Timeout(1)));
        assert!(!commit_with(&store, &timeout, &node, &host(), &expected, "acct").ok);
        assert_eq!(timeout.calls().len(), 1);
        assert!(store
            .operations()
            .unwrap()
            .iter()
            .any(|r| r.action == "switch_agy_intent_pending"
                && r.summary.contains(&expected.confirmation)));
        let legacy =
            MockTransport::static_output(2, "", "error: unrecognized subcommand 'switch-intent'");
        assert!(
            !prepare_with(
                &store,
                &legacy,
                &node,
                &host(),
                &expected.binding.request,
                |_| true
            )
            .ok
        );
        assert_eq!(legacy.calls().len(), 1);
        let inspection = AgySwitchIntentInspection {
            confirmation: expected.confirmation.clone(),
            state: SwitchIntentState::Consumed,
            receipt: None,
        };
        let inspect = MockTransport::static_output(0, &wire(&host(), &inspection), "");
        assert_eq!(
            inspect_with(&store, &inspect, &node, &host(), &expected).data,
            Some(inspection)
        );
        assert_eq!(
            inspect.arguments()[0],
            [
                "--json",
                "switch-intent",
                "agy",
                "inspect",
                expected.confirmation.as_str()
            ]
        );
        assert_eq!(inspect.calls().len(), 1);
    }
}
