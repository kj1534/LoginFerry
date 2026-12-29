use std::collections::BTreeMap;

use acct_protocol::{AccountScope, SwitchScope};
use serde_json::{json, Value};

use super::*;
use crate::test_support::{output, MockTransport};

fn store() -> (tempfile::TempDir, DesktopStore) {
    let temp = tempfile::tempdir().unwrap();
    let store = DesktopStore::with_root(temp.path().join("AccountSwitcher").join("desktop"));
    (temp, store)
}

fn envelope(command: &str, data: Value) -> String {
    json!({
        "schema_version": 1,
        "ok": true,
        "command": command,
        "host": { "hostname": "fixture", "os": "linux", "arch": "x86_64",
            "evidence":{"acct_version":"0.4.0","instance_context":"a".repeat(64),"principal_context":"b".repeat(64)} },
        "generated_at": "2026-12-10T06:00:00Z",
        "data": data,
        "warnings": [],
        "error": null,
    })
    .to_string()
}

fn failure_envelope(command: &str, code: &str, message: &str) -> String {
    json!({
        "schema_version": 1,
        "ok": false,
        "command": command,
        "host": { "hostname": "fixture", "os": "linux", "arch": "x86_64",
            "evidence":{"acct_version":"0.4.0","instance_context":"a".repeat(64),"principal_context":"b".repeat(64)} },
        "generated_at": "2026-12-10T06:00:00Z",
        "data": null,
        "warnings": [],
        "error": { "code": code, "message": message, "details": null },
    })
    .to_string()
}

fn switch_data(dry_run: bool) -> Value {
    json!({
        "dry_run": dry_run,
        "provider": "codex",
        "target_alias": "primary",
        "scope": "headless-default",
        "state_backend": "sqlite",
        "actions": ["备份当前状态", "写入目标槽位"],
        "rollback_available": !dry_run,
    })
}

fn status_data() -> Value {
    json!({
        "cli_version":"0.4.0",
        "independent_providers": crate::model::synthetic_independent_evidence(),
        "accounts":[
            {"provider":"codex","alias":"primary","scope":"desktop","codex_home":"/fixture/shared","email":null,"active":true},
            {"provider":"codex","alias":"primary","scope":"headless","codex_home":"/home/a","email":null,"active":true},
            {"provider":"agy","alias":"active","scope":null,"codex_home":null,"email":null,"active":true,"project_id":"fixture-project","auth_method":"gcp","location":"global"}
        ],
        "providers": {
            "codex": { "active": "primary", "headless_slots": [{ "alias": "primary", "codex_home": "/home/a" }] },
            "agy": { "active": "active" },
            "magpie": { "configured": true, "gateway": "http://gw:3425/v1", "error": null,
                "gateways":[{"url":"http://gw:3425/v1"}] }
        },
        "recovery_required": false,
        "pending_transactions": [],
        "services": [],
        "processes": [{"name":"codex","running":false,"pids":[]},
            {"name":"agy","running":false,"pids":[]},{"name":"antigravity-cli-daemon.service","running":false,"pids":[]}],
    })
}

fn quota_data() -> Value {
    json!({ "codex": [], "agy": [], "magpie": null })
}

fn codex_quota(alias: &str, source: &str, error: Option<Value>) -> Value {
    json!({
        "alias": alias,
        "scope": "headless",
        "codex_home": "/home/a",
        "email": null,
        "plan": null,
        "source": source,
        "snapshot_at": null,
        "ordinary_usage_allowed": null,
        "windows": { "5h": null, "7d": null },
        "fallback_reason": null,
        "error": error,
    })
}

fn agy_quota(alias: &str) -> Value {
    json!({
        "alias": alias,
        "active": true,
        "source": "agy_usage_cli",
        "agy_version": null,
        "snapshot_at": null,
        "buckets": {
            "gemini_5h": null,
            "gemini_weekly": null,
            "third_party_5h": null,
            "third_party_weekly": null,
        },
        "error": null,
    })
}

fn magpie_quota() -> Value {
    json!({
        "gateway": "http://gw:3425/v1",
        "models": ["auto/example"],
        "quotas": [],
        "annotations": [],
        "error": null,
    })
}

fn accounts_data() -> Value {
    json!({ "accounts": [] })
}

fn doctor_data() -> Value {
    json!({ "checks": [] })
}

#[test]
fn independent_overview_blocks_only_unknown_or_pending_provider() {
    use acct_protocol::{ProviderReadProblem, ReadKnowledge, RecoveryState};
    for bad in [AccountProvider::Codex, AccountProvider::Agy] {
        let good = if bad == AccountProvider::Codex {
            AccountProvider::Agy
        } else {
            AccountProvider::Codex
        };
        let key = if bad == AccountProvider::Codex {
            "codex"
        } else {
            "agy"
        };
        let mut status = status_data();
        status["independent_providers"][key]["roster"] = json!(ReadKnowledge::Unknown);
        status["independent_providers"][key]["roster_problem"] =
            json!(ProviderReadProblem::ReadUnavailable);
        status["accounts"]
            .as_array_mut()
            .unwrap()
            .retain(|r| r["provider"] != key);
        status["providers"][key]["active"] = Value::Null;
        if bad == AccountProvider::Codex {
            status["providers"][key]["headless_slots"] = json!([]);
        } else {
            status["providers"][key]["error"] = json!(acct_protocol::provider_read_problem_error(
                bad,
                ProviderReadProblem::ReadUnavailable
            ));
        }
        let transport = MockTransport::static_output(0, &envelope("status", status), "");
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        let snapshot = FleetService::new(&transport).query_node_state(&node);
        assert_eq!(
            transport.arguments(),
            vec![vec![
                "--json",
                "status",
                "--overview",
                "--independent-providers"
            ]]
        );
        assert!(!crate::quota_history::provider_ready(&snapshot, bad));
        assert!(crate::quota_history::provider_ready(&snapshot, good));
        assert!(snapshot.provider_error(bad).is_some());
        assert!(!crate::quota_history::rows(&snapshot)
            .iter()
            .any(|r| r.provider == bad));
        assert!(crate::quota_history::rows(&snapshot)
            .iter()
            .any(|r| r.provider == good));

        let mut status = status_data();
        status["independent_providers"][key]["recovery"]["sources"][0]["state"] =
            json!(RecoveryState::Pending);
        status["independent_providers"][key]["recovery"]["sources"][0]["reason"] =
            json!("marker_present");
        status["independent_providers"][key]["recovery"]["sources"][0]["advice"] =
            json!("review_transaction");
        status["independent_providers"][key]["recovery"]["sources"][0]["marker_count"] = json!(1);
        status["independent_providers"][key]["recovery"]["sources"][1]["state"] =
            json!(RecoveryState::Pending);
        status["independent_providers"][key]["recovery"]["sources"][1]["reason"] =
            json!("owned_fence");
        status["independent_providers"][key]["recovery"]["sources"][1]["advice"] =
            json!("review_transaction");
        status["independent_providers"][key]["recovery"]["sources"][1]["marker_count"] = json!(1);
        status["independent_providers"][key]["recovery"]["review_binding"] = json!("a".repeat(64));
        status["recovery_required"] = json!(true);
        status["pending_transactions"] = json!([{
            "provider": key,
            "id": if bad == AccountProvider::Codex { "codex-transaction-journal" } else { "agy-transaction.json" },
            "stage": "pending"
        }]);
        let transport = MockTransport::static_output(0, &envelope("status", status), "");
        let snapshot = FleetService::new(&transport).query_node_state(&node);
        assert!(crate::quota_history::provider_read_ready(&snapshot, bad));
        assert!(!crate::quota_history::provider_ready(&snapshot, bad));
        assert!(crate::quota_history::provider_ready(&snapshot, good));
        assert_eq!(
            crate::quota_history::shared_state(&snapshot, bad),
            RecoveryState::Pending
        );
        assert!(crate::quota_history::provider_overview(&snapshot, bad)
            .unwrap()
            .recovery
            .can_review_shared_recovery());
        assert_eq!(transport.calls().len(), 1);
    }
    // Canonical Magpie unknown detail cannot poison either provider.
    let mut status = status_data();
    status["independent_providers"]["magpie"] = json!(ReadKnowledge::Unknown);
    status["providers"]["magpie"] = json!({"configured":null,"gateway":null,"gateways":[],
        "error":{"code":"IO_ERROR","message":"Magpie configuration could not be read; check its configured sources and permissions","details":null}});
    let transport = MockTransport::static_output(0, &envelope("status", status), "");
    let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
    let snapshot = FleetService::new(&transport).query_node_state(&node);
    assert!(crate::quota_history::provider_ready(
        &snapshot,
        AccountProvider::Codex
    ));
    assert!(crate::quota_history::provider_ready(
        &snapshot,
        AccountProvider::Agy
    ));
    assert_eq!(
        snapshot
            .status
            .data
            .unwrap()
            .independent_providers
            .unwrap()
            .magpie,
        ReadKnowledge::Unknown
    );
    assert_eq!(transport.calls().len(), 1);

    let transport = MockTransport::static_output(
        2,
        "",
        "error: unexpected argument '--independent-providers' found",
    );
    let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
    let snapshot = FleetService::new(&transport).query_node_state(&node);
    assert_eq!(transport.calls().len(), 1);
    assert!(!crate::quota_history::provider_ready(
        &snapshot,
        AccountProvider::Codex
    ));
    assert!(!crate::quota_history::provider_ready(
        &snapshot,
        AccountProvider::Agy
    ));
}

#[test]
fn lists_the_seeded_local_node() {
    let (_temp, store) = store();
    let nodes = list_nodes_with(&store).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id, "local");
    assert_eq!(nodes[0].target, acct_transport::NodeTarget::Local);
}

#[test]
fn upsert_inserts_updates_and_validates_nodes() {
    let (_temp, store) = store();
    let mut node = ManagedNode::new(
        "wsl:Ubuntu",
        "Ubuntu",
        acct_transport::NodeTarget::Wsl {
            distribution: "Ubuntu".into(),
            user: None,
        },
    );
    let nodes = upsert_node_with(&store, node.clone()).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[1].id, "wsl:Ubuntu");

    node.name = "Ubuntu 24.04".into();
    node.enabled = false;
    let nodes = upsert_node_with(&store, node.clone()).unwrap();
    assert_eq!(nodes.len(), 2, "同一 id 是更新而不是新增");
    assert_eq!(nodes[1], node);
    assert_eq!(store.nodes().unwrap(), nodes, "变更已落盘");

    let mut blank = node.clone();
    blank.id = " ".into();
    assert!(upsert_node_with(&store, blank).unwrap_err().contains("id"));
    let mut unnamed = node.clone();
    unnamed.name = "".into();
    assert!(upsert_node_with(&store, unnamed)
        .unwrap_err()
        .contains("名称"));
    let mut invalid = node;
    invalid.target = acct_transport::NodeTarget::Ssh {
        host: "-oProxyCommand=evil".into(),
        user: None,
    };
    assert!(upsert_node_with(&store, invalid)
        .unwrap_err()
        .contains("invalid SSH host"));
}

fn login_request() -> AccountSaveRequest {
    AccountSaveRequest {
        agy_attempt: None,
        login_intent: None,
        expected_login: None,
        node_id: "local".into(),
        provider: AccountProvider::Codex,
        alias: "primary".into(),
        scope: Some(AccountScope::Headless),
    }
}

#[test]
fn checked_account_save_never_falls_back_to_unbound_or_different_device() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let transport = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({"action":"save","provider":"codex","alias":"primary","scope":"desktop"}),
        ),
        "",
    );
    let mut request = login_request();
    request.scope = Some(AccountScope::Desktop);
    assert!(account_save_with(
        &store,
        &transport,
        &CheckedDevice::new(&node, &DesktopPreferences::default()),
        request.clone()
    )
    .is_err());
    request.expected_login = Some("ab".repeat(32));
    let mut changed = node.clone();
    changed.acct_bin = Some("different-acct".into());
    assert!(account_save_with(
        &store,
        &transport,
        &CheckedDevice::new(&changed, &DesktopPreferences::default()),
        request.clone()
    )
    .is_err());
    assert!(transport.calls().is_empty());
    assert!(
        account_save_with(
            &store,
            &transport,
            &CheckedDevice::new(&node, &DesktopPreferences::default()),
            request
        )
        .unwrap()
        .ok
    );
    let args = transport.arguments();
    assert_eq!(args.len(), 1);
    assert!(args[0]
        .windows(2)
        .any(|pair| pair[0] == "--expected-login" && pair[1] == "ab".repeat(32)));
}

#[test]
fn browser_login_only_accepts_its_own_scope_and_never_returns_authorization_data() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    for (scope, accepted) in [("headless", true), ("desktop", false)] {
        let transport = MockTransport::static_output(
            0,
            &envelope(
                "accounts",
                json!({
                    "action": "login", "provider": "codex", "alias": "primary", "scope": scope,
                    "action_url": "https://example.test/authorize?code=one-time",
                }),
            ),
            "one-time",
        );
        let result = account_login_with(&store, &transport, &node, login_request()).unwrap();
        assert_eq!(result.result.ok, accepted);
        assert!(result.result.data.is_none());
        assert_eq!(
            result.failure_code,
            (!accepted).then_some(LoginFailureCode::ReceiptMismatch)
        );
        assert_eq!(serde_json::to_value(&result).unwrap()["ok"], accepted);
        assert!(!serde_json::to_string(&result).unwrap().contains("one-time"));
        assert_eq!(
            transport.arguments()[0],
            ["--json", "accounts", "login", "codex", "primary", "--scope", "headless"]
        );
    }
    let denied = MockTransport::static_output(
        1,
        &failure_envelope("accounts", "CREDENTIAL_INVALID", "one-time"),
        "",
    );
    let result = account_login_with(&store, &denied, &node, login_request()).unwrap();
    assert!(!result.result.ok);
    assert_eq!(
        result.failure_code,
        Some(LoginFailureCode::CredentialInvalid)
    );
    assert!(!serde_json::to_string(&result).unwrap().contains("one-time"));
    assert!(!serde_json::to_string(&store.operations().unwrap())
        .unwrap()
        .contains("one-time"));
}

#[test]
fn agy_browser_uses_explicit_subscription_and_uuid_receipt_without_gcp_fallback() {
    use acct_protocol::{AgyLoginBilling, SharedLoginIntent};
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let mut request = login_request();
    request.provider = AccountProvider::Agy;
    request.scope = None;
    request.login_intent = Some(SharedLoginIntent::Agy {
        billing: AgyLoginBilling::Subscription,
        expected_identity: None,
    });
    let identity = "00000000-1234-4567-890a-abcdef012345";
    let receipt = |id: &str| {
        envelope(
            "accounts",
            json!({"action":"login","provider":"agy","alias":"primary","scope":null,"login_identity":id}),
        )
    };
    let transport = MockTransport::static_output(0, &receipt(identity), "");
    let result = account_login_with(&store, &transport, &node, request.clone()).unwrap();
    assert!(result.result.ok);
    assert_eq!(result.login_identity.as_deref(), Some(identity));
    assert!(transport.arguments()[0]
        .windows(2)
        .any(|w| w == ["--agy-billing", "subscription"]));
    let invalid = MockTransport::static_output(0, &receipt(&"ab".repeat(32)), "");
    assert_eq!(
        account_login_with(&store, &invalid, &node, request.clone())
            .unwrap()
            .failure_code,
        Some(LoginFailureCode::ReceiptMismatch)
    );

    let old =
        MockTransport::static_output(2, "", "error: unexpected argument '--agy-billing' found");
    let result = account_login_with(&store, &old, &node, request.clone()).unwrap();
    assert_eq!(
        result.failure_code,
        Some(LoginFailureCode::UnsupportedLoginOptions)
    );
    assert_eq!(old.calls().len(), 1);
    request.login_intent = Some(SharedLoginIntent::Agy {
        billing: AgyLoginBilling::Gcp {
            project_id: "fixture-project".into(),
            location: None,
        },
        expected_identity: None,
    });
    let never = MockTransport::static_output(0, &receipt(identity), "");
    assert!(account_login_with(&store, &never, &node, request.clone())
        .unwrap_err()
        .contains("交互式终端"));
    request.login_intent = None;
    assert!(account_login_with(&store, &never, &node, request).is_err());
    assert!(never.calls().is_empty());
}

#[test]
fn gcp_login_terminal_keeps_exact_intent_on_checked_device() {
    use acct_protocol::{AgyLoginBilling, SharedLoginIntent};
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let target = CheckedDevice::new(&node, &DesktopPreferences::default());
    let intent = SharedLoginIntent::Agy {
        billing: AgyLoginBilling::Gcp {
            project_id: "fixture-project".into(),
            location: Some("eu".into()),
        },
        expected_identity: Some("00000000-1234-4567-890a-abcdef012345".into()),
    };
    let mut request = TerminalOpenRequest {
        agy_attempt: None,
        login_intent: Some(intent.clone()),
        node_id: node.id.clone(),
        provider: Some(AccountProvider::Agy),
        alias: Some("fixture".into()),
        scope: None,
    };
    let mut launched = false;
    open_node_terminal_checked_with::<()>(&store, &target, request.clone(), |actual, action, _| {
        assert_eq!(actual, &node);
        assert_eq!(
            action,
            Some(&TerminalAction::login_bound(
                AccountProvider::Agy,
                "fixture",
                None,
                Some(intent)
            ))
        );
        launched = true;
        Ok(())
    })
    .unwrap();
    assert!(launched);
    request.login_intent = None;
    assert!(
        open_node_terminal_checked_with::<()>(&store, &target, request, |_, _, _| panic!(
            "unbound AGY terminal must not launch"
        ))
        .is_err()
    );
}

#[test]
fn agy_login_reason_codes_are_fixed_and_require_no_recheck_on_proven_pre_save_failure() {
    for (reason, expected) in [
        (
            "agy_login_billing_mismatch",
            LoginFailureCode::AgyBillingMismatch,
        ),
        ("agy_login_grant_overlap", LoginFailureCode::AgyGrantOverlap),
        (
            "agy_login_selection_changed",
            LoginFailureCode::AgySelectionChanged,
        ),
        (
            "agy_login_terminal_required",
            LoginFailureCode::AgyTerminalRequired,
        ),
    ] {
        let error = acct_protocol::ErrorInfo {
            code: "PREFLIGHT_BLOCKED".into(),
            message: "synthetic-private-marker".into(),
            details: Some(json!({"reason":reason})),
        };
        let code = LoginFailureCode::classify_login(&error);
        assert_eq!(code, expected);
        assert!(!code.requires_recheck());
        assert!(!code.message().contains("synthetic-private-marker"));
    }
}

#[test]
fn bound_shared_login_distinguishes_blocking_causes_and_checks_identity_receipt() {
    use acct_protocol::SharedLoginIntent;
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let mut request = login_request();
    request.scope = Some(AccountScope::Desktop);
    request.login_intent = Some(SharedLoginIntent::New);
    for (code,message,expected,contains) in [
        ("PREFLIGHT_BLOCKED","Codex processes are still running. Close them before switching accounts",LoginFailureCode::CodexRunning,"当前共用 Codex"),
        ("PREFLIGHT_BLOCKED","Another account operation is already running",LoginFailureCode::AccountOperationBusy,"操作锁"),
        ("PREFLIGHT_BLOCKED","The new authorization selected the current shared Codex identity, not a new account",LoginFailureCode::CurrentIdentity,"不是新账号"),
        ("PREFLIGHT_BLOCKED","This Codex identity already has an account alias. Reauthorize that exact account instead",LoginFailureCode::DuplicateIdentity,"已保存"),
        ("PREFLIGHT_BLOCKED","The new Codex authorization shares a refresh grant with the current login",LoginFailureCode::SharedGrant,"轮换授权"),
        ("PREFLIGHT_BLOCKED","The Codex login selection changed before authorization",LoginFailureCode::LoginSelectionChanged,"所选新别名"),
        ("PREFLIGHT_BLOCKED","The shared Codex identity changed during new account authorization",LoginFailureCode::CurrentChanged,"期间发生变化"),
        ("INVALID_ARGS","unexpected argument '--expect-new'",LoginFailureCode::UnsupportedLoginOptions,"更新 acct"),
    ]{
        let transport=MockTransport::static_output(3,&failure_envelope("accounts",code,message),"private-callback");
        let result=account_login_with(&store,&transport,&node,request.clone()).unwrap();
        assert_eq!(result.failure_code,Some(expected));assert!(result.result.error.unwrap().contains(contains));
        assert!(!expected.requires_recheck());assert!(transport.arguments()[0].iter().any(|arg|arg=="--expect-new"));
    }
    let owner = "a".repeat(64);
    for (intent, proof, accepted) in [
        (SharedLoginIntent::New, Some(owner.clone()), true),
        (SharedLoginIntent::New, None, false),
        (
            SharedLoginIntent::Reauthorize(owner.clone()),
            Some("b".repeat(64)),
            false,
        ),
        (
            SharedLoginIntent::Reauthorize(owner.clone()),
            Some(owner.clone()),
            true,
        ),
    ] {
        request.login_intent = Some(intent);
        let transport = MockTransport::static_output(
            0,
            &envelope(
                "accounts",
                json!({"action":"login","provider":"codex","scope":"desktop","alias":"primary","login_identity":proof}),
            ),
            "",
        );
        let result = account_login_with(&store, &transport, &node, request.clone()).unwrap();
        assert_eq!(result.result.ok, accepted);
        assert_eq!(result.login_identity, accepted.then_some(owner.clone()));
    }
}

#[test]
fn browser_login_preserves_the_failure_stage_without_echoing_private_details() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    for (code, expected, stage) in [
        (
            "LOGIN_NO_CREDENTIAL",
            LoginFailureCode::CredentialMissing,
            "新凭据",
        ),
        (
            "LOGIN_SAVE_FAILED",
            LoginFailureCode::SaveFailed,
            "写入权限",
        ),
        (
            "LOGIN_PROVIDER_EXIT",
            LoginFailureCode::ProviderExited,
            "提前退出",
        ),
        (
            "LOGIN_PROVIDER_START_FAILED",
            LoginFailureCode::ProviderStartFailed,
            "未能启动",
        ),
        (
            "AGY_CREDENTIAL_SESSION_UNAVAILABLE",
            LoginFailureCode::CredentialSessionUnavailable,
            "1312",
        ),
        (
            "COMMAND_FAILED",
            LoginFailureCode::OperationFailed,
            "登录命令未完成",
        ),
        ("OTHER", LoginFailureCode::ReceiptInvalid, "登录回执"),
    ] {
        let transport = MockTransport::static_output(
            1,
            &failure_envelope("accounts", code, "private-callback"),
            "private-callback",
        );
        let result = account_login_with(&store, &transport, &node, login_request()).unwrap();
        assert!(!result.result.ok);
        assert_eq!(result.result.exit_code, Some(1));
        assert_eq!(result.failure_code, Some(expected));
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("private-callback"));
        assert!(result.result.error.unwrap().contains(stage));
    }
    assert!(!serde_json::to_string(&store.operations().unwrap())
        .unwrap()
        .contains("private-callback"));
}

#[test]
fn browser_login_classifies_transport_failures_without_echoing_private_details() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    for (error, expected) in [
        (TransportError::Timeout(300), LoginFailureCode::Timeout),
        (
            TransportError::InvalidTarget("private-callback".into()),
            LoginFailureCode::AcctTargetInvalid,
        ),
        (
            TransportError::Io("private-callback".into()),
            LoginFailureCode::IoFailed,
        ),
        (
            TransportError::protocol("private-callback", "private-callback"),
            LoginFailureCode::ReceiptInvalid,
        ),
    ] {
        let transport = MockTransport::new(move |_, _| {
            // The mock is called exactly once; use a fresh owned error per invocation.
            Err(match &error {
                TransportError::Timeout(seconds) => TransportError::Timeout(*seconds),
                TransportError::InvalidTarget(message) => {
                    TransportError::InvalidTarget(message.clone())
                }
                TransportError::Io(message) => TransportError::Io(message.clone()),
                TransportError::Protocol { message, stderr } => {
                    TransportError::protocol(message, stderr)
                }
                _ => unreachable!(),
            })
        });
        let result = account_login_with(&store, &transport, &node, login_request()).unwrap();
        assert!(!result.result.ok);
        assert_eq!(result.failure_code, Some(expected));
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("private-callback"));
    }
    let invalid = MockTransport::static_output(
        0,
        "https://example.test/authorize?code=private-callback",
        "private-callback",
    );
    let result = account_login_with(&store, &invalid, &node, login_request()).unwrap();
    assert_eq!(result.failure_code, Some(LoginFailureCode::ReceiptInvalid));
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("private-callback"));
    assert!(!serde_json::to_string(&store.operations().unwrap())
        .unwrap()
        .contains("private-callback"));
}

#[test]
fn account_poll_without_explicit_provider_never_dispatches() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let transport = MockTransport::static_output(0, &envelope("accounts", accounts_data()), "");
    let error = list_node_accounts_with(&store, &transport, &node, None).unwrap_err();
    assert_eq!(error, "请选择 Codex 或 AGY 后读取账号。");
    assert!(transport.arguments().is_empty());
    assert!(store.operations().unwrap().is_empty());
}

#[test]
fn login_poll_only_lists_accounts_and_rejects_stale_connections() {
    let (_temp, store) = store();
    let mut node = store.nodes().unwrap().remove(0);
    let transport = MockTransport::static_output(0, &envelope("accounts", accounts_data()), "");
    assert!(
        list_node_accounts_with(&store, &transport, &node, Some(AccountProvider::Codex))
            .unwrap()
            .ok
    );
    node.acct_bin = Some("another-acct".into());
    assert!(
        list_node_accounts_with(&store, &transport, &node, Some(AccountProvider::Codex)).is_err()
    );
    assert!(account_login_with(&store, &transport, &node, login_request()).is_err());
    let remote = ManagedNode::new(
        "other",
        "Ubuntu",
        NodeTarget::Wsl {
            distribution: "Ubuntu".into(),
            user: None,
        },
    );
    upsert_node_with(&store, remote.clone()).unwrap();
    let mut request = login_request();
    request.node_id = remote.id.clone();
    assert!(account_login_with(&store, &transport, &remote, request).is_err());
    assert_eq!(transport.arguments().len(), 1);
    assert_eq!(
        transport.arguments()[0],
        ["--json", "accounts", "list", "codex", "--disk-only"]
    );
    assert!(store.operations().unwrap().is_empty());
}

#[test]
fn checked_login_does_not_rediscover_a_different_binary_or_device_between_list_and_start() {
    let (_tmp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences::default();
    let expected = CheckedDevice::new(&local, &prefs);
    let mut request = login_request();
    request.scope = Some(AccountScope::Desktop);
    let terminal = |id: &str| TerminalOpenRequest {
        agy_attempt: None,
        login_intent: Some(acct_protocol::SharedLoginIntent::New),
        node_id: id.into(),
        provider: Some(AccountProvider::Codex),
        alias: Some("new".into()),
        scope: Some(AccountScope::Desktop),
    };
    let listing = MockTransport::static_output(0, &envelope("accounts", accounts_data()), "");
    assert!(
        list_checked_accounts_with(&store, &listing, &expected, AccountProvider::Codex)
            .unwrap()
            .ok
    );
    store
        .save_preferences(&DesktopPreferences {
            local_acct_bin: Some("C:\\fixture-other.exe".into()),
            ..prefs.clone()
        })
        .unwrap();
    let never = MockTransport::new(|_, _| panic!("changed configuration must not dispatch"));
    assert!(list_checked_accounts_with(&store, &never, &expected, AccountProvider::Codex).is_err());
    assert!(account_login_checked_with(&store, &never, &expected, request.clone()).is_err());
    assert!(open_node_terminal_checked_with::<()>(
        &store,
        &expected,
        terminal(&local.id),
        |_, _, _| panic!("changed exe must not open a terminal")
    )
    .is_err());
    store.save_preferences(&prefs).unwrap();
    let remote = ManagedNode::new(
        "other",
        "old host",
        NodeTarget::Ssh {
            host: "old-host".into(),
            user: Some("fixture".into()),
        },
    );
    store.save_nodes(&[local.clone(), remote.clone()]).unwrap();
    let remote_checked = CheckedDevice::new(&remote, &prefs);
    assert!(
        list_checked_accounts_with(&store, &listing, &remote_checked, AccountProvider::Codex)
            .unwrap()
            .ok
    );
    open_node_terminal_checked_with::<()>(
        &store,
        &remote_checked,
        terminal("other"),
        |node, action, bin| {
            assert_eq!(node.target, remote.target);
            assert!(action.is_some());
            assert!(bin.is_none());
            Ok(())
        },
    )
    .unwrap();
    for stale in [
        ManagedNode {
            target: NodeTarget::Ssh {
                host: "new-host".into(),
                user: Some("fixture".into()),
            },
            ..remote.clone()
        },
        ManagedNode {
            enabled: false,
            ..remote.clone()
        },
    ] {
        store.save_nodes(&[local.clone(), stale]).unwrap();
        assert!(list_checked_accounts_with(
            &store,
            &never,
            &remote_checked,
            AccountProvider::Codex
        )
        .is_err());
        assert!(open_node_terminal_checked_with::<()>(
            &store,
            &remote_checked,
            terminal("other"),
            |_, _, _| panic!("redirected/disabled target must not launch")
        )
        .is_err());
    }
    assert!(never.calls().is_empty());
}

#[test]
fn editing_a_device_name_does_not_contact_the_device() {
    let (_temp, store) = store();
    let transport = MockTransport::new(|_, _| panic!("device rename issued a command"));
    let mut node = store.nodes().unwrap().remove(0);
    node.name = "新设备名".into();
    let result =
        upsert_node_and_inspect(&store, &DesktopPreferences::default(), &transport, node).unwrap();
    assert_eq!(result.nodes[0].name, "新设备名");
    assert!(result.snapshot.is_none() && result.rejected_probe.is_none());
    assert!(transport.calls().is_empty());
}

#[test]
fn adding_by_ssh_or_scanning_requires_a_fresh_acct_probe_even_when_disabled() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use acct_transport::{ExecOutput, ExecRequest};

    // SSH discovery runs a read-only shell probe before acct can be invoked.
    #[derive(Default)]
    struct SshProbe {
        path: &'static str,
        calls: AtomicUsize,
    }

    impl Transport for SshProbe {
        fn exec(&self, _: &NodeTarget, _: &ExecRequest) -> Result<ExecOutput, TransportError> {
            panic!("discovery must not run acct")
        }

        fn exec_script(
            &self,
            target: &NodeTarget,
            script: &str,
            _: u64,
        ) -> Result<ExecOutput, TransportError> {
            assert!(matches!(target, NodeTarget::Ssh { host, .. } if host == "demo"));
            assert!(!script.is_empty());
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(output(
                0,
                &format!(
                    "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\n\
                     ACCT_PROBE acctPath={}\nACCT_PROBE harnesses=codex\n",
                    self.path
                ),
            ))
        }
    }

    let (_temp, store) = store();
    let prefs = DesktopPreferences::default();
    let missing = SshProbe::default();
    let installed = SshProbe {
        path: "/usr/bin/acct",
        ..Default::default()
    };
    let mut node = ManagedNode::new(
        "ssh:demo",
        "工作站",
        NodeTarget::Ssh {
            host: "demo".into(),
            user: None,
        },
    );
    node.os_hint = Some("linux".into());
    for enabled in [false, true] {
        node.enabled = enabled;
        let rejected = upsert_node_and_inspect(&store, &prefs, &missing, node.clone()).unwrap();
        assert_eq!(
            rejected.rejected_probe.unwrap().connectivity.unwrap().state,
            DeviceState::MissingAcct
        );
        assert_eq!(store.nodes().unwrap().len(), 1);
    }
    let old = discovery::probe_node(&installed, &node, None);
    assert!(importable(&old));
    assert!(import_checked_nodes(&store, &prefs, &missing, vec![old]).is_err());
    assert_eq!(missing.calls.load(Ordering::Relaxed), 3);
    assert_eq!(store.nodes().unwrap().len(), 1);
    let saved = upsert_node_and_inspect(&store, &prefs, &installed, node.clone()).unwrap();
    assert_eq!(saved.nodes.len(), 2);
    assert_eq!(saved.nodes[1].acct_bin.as_deref(), Some("/usr/bin/acct"));
    node.acct_bin = Some("/missing".into());
    let edit = upsert_node_and_inspect(&store, &prefs, &missing, node).unwrap();
    assert_eq!(
        edit.rejected_probe.unwrap().connectivity.unwrap().state,
        DeviceState::MissingAcct
    );
    assert_eq!(store.nodes().unwrap(), saved.nodes);
}

#[test]
fn querying_a_row_never_queries_other_accounts_status_or_doctor() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let transport = MockTransport::static_output(0, &envelope("quota", quota_data()), "");
    let prefs = DesktopPreferences::default();
    for query in [
        QuotaQuery::Codex {
            alias: "cw".into(),
            scope: AccountScope::Headless,
        },
        QuotaQuery::Codex {
            alias: "cw".into(),
            scope: AccountScope::Desktop,
        },
        QuotaQuery::Agy {
            alias: "guest".into(),
        },
        QuotaQuery::Magpie,
    ] {
        assert!(query_quota_with(&prefs, &transport, &local, query).ok);
    }
    let args = transport.arguments();
    assert_eq!(args.len(), 4);
    assert!(args[..3]
        .iter()
        .all(|call| call.iter().any(|arg| arg == "--direct")));
    assert_eq!(
        args[0][..7],
        [
            "--json",
            "quota",
            "codex",
            "--account",
            "cw",
            "--scope",
            "headless"
        ]
    );
    assert_eq!(
        args[1][..7],
        [
            "--json",
            "quota",
            "codex",
            "--account",
            "cw",
            "--scope",
            "desktop"
        ]
    );
    assert_eq!(
        args[2][..7],
        [
            "--json",
            "quota",
            "agy",
            "--account",
            "guest",
            "--scope",
            "all"
        ]
    );
    assert_eq!(
        args[3][..5],
        ["--json", "quota", "magpie", "--scope", "all"]
    );
}

#[test]
fn quota_batch_projects_only_selected_rows_and_preserves_partial_errors() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences::default();
    let mut failed = agy_quota("spare");
    failed["error"] = json!({"code":"CREDENTIAL_INVALID","message":"fixture","details":null});
    let mut reply: Value = serde_json::from_str(&envelope("quota", json!({
        "codex": [], "agy": [agy_quota("active"), failed, agy_quota("unselected")], "magpie": null
    }))).unwrap();
    reply["ok"] = json!(false);
    reply["error"] = json!({"code":"PARTIAL_FAILURE","message":"one failed","details":null});
    let transport = MockTransport::static_output(5, &reply.to_string(), "");
    let query = QuotaBatchQuery::Agy {
        aliases: vec!["active".into(), "spare".into()],
    };
    let QuotaBatchResult::Rows { rows } =
        query_quota_batch_with(&prefs, &transport, &local, query.clone()).unwrap()
    else {
        panic!("expected selected rows")
    };
    assert_eq!(rows.len(), 2);
    assert!(rows[0].outcome.ok);
    let data = rows[0].outcome.data.as_ref().unwrap();
    assert_eq!(data.agy.len(), 1);
    assert_eq!(data.agy[0].alias, "active");
    assert!(!rows[1].outcome.ok);
    assert_eq!(
        rows[1].outcome.data.as_ref().unwrap().agy[0]
            .error
            .as_ref()
            .unwrap()
            .code,
        "CREDENTIAL_INVALID"
    );
    let args = transport.arguments();
    assert_eq!(args.len(), 1);
    assert_eq!(
        args[0][..9],
        [
            "--json",
            "quota",
            "agy",
            "--account",
            "active",
            "--account",
            "spare",
            "--scope",
            "all"
        ]
    );
    assert!(args[0].iter().any(|arg| arg == "--direct"));

    let low = DesktopPreferences {
        default_quota_timeout_secs: 30,
        ..prefs.clone()
    };
    let transport = MockTransport::new(|_, _| panic!("short-budget probe must not query acct"));
    assert!(matches!(
        query_quota_batch_with(&low, &transport, &local, query.clone()).unwrap(),
        QuotaBatchResult::RequiresSingle
    ));
    assert!(transport.calls().is_empty());
    for aliases in [
        vec![],
        vec!["active".into(), "ACTIVE".into()],
        vec!["active".into(), "--all".into()],
    ] {
        assert!(query_quota_batch_with(
            &prefs,
            &transport,
            &local,
            QuotaBatchQuery::Agy { aliases }
        )
        .is_err());
    }

    let invalid =
        MockTransport::static_output(2, &failure_envelope("quota", "INVALID_ARGS", "fixture"), "");
    let QuotaBatchResult::Rows { rows } =
        query_quota_batch_with(&prefs, &invalid, &local, query.clone()).unwrap()
    else {
        panic!("expected unavailable rows")
    };
    assert!(rows
        .iter()
        .all(|row| !row.outcome.ok && row.outcome.data.is_none()));
    assert_eq!(invalid.calls().len(), 1);

    let duplicate = MockTransport::static_output(
        0,
        &envelope(
            "quota",
            json!({
                "codex": [], "agy": [agy_quota("active"), agy_quota("active")], "magpie": null
            }),
        ),
        "",
    );
    let QuotaBatchResult::Rows { rows } =
        query_quota_batch_with(&prefs, &duplicate, &local, query).unwrap()
    else {
        panic!("expected invalid rows")
    };
    assert!(rows
        .iter()
        .all(|row| !row.outcome.ok && row.outcome.data.is_none()));
}

#[test]
fn quota_batch_fallback_queries_only_transient_isolated_aliases() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences {
        offline_codex_fallback: true,
        ..DesktopPreferences::default()
    };
    let transport = MockTransport::new(|_, req| {
        let entries = if req.args.iter().any(|item| item == "--offline") {
            assert!(req.args.iter().any(|item| item == "cw"));
            assert!(!req
                .args
                .iter()
                .any(|item| item == "good" || item == "invalid"));
            vec![
                codex_quota("cw", "rollout_cache", None),
                codex_quota("invalid", "rollout_cache", None),
            ]
        } else {
            vec![
                codex_quota(
                    "cw",
                    "live_http",
                    Some(json!({"code":"QUOTA_TIMEOUT","message":"fixture","details":null})),
                ),
                codex_quota("good", "live_http", None),
                codex_quota(
                    "invalid",
                    "live_http",
                    Some(json!({"code":"CREDENTIAL_INVALID","message":"fixture","details":null})),
                ),
            ]
        };
        let mut reply: Value = serde_json::from_str(&envelope(
            "quota",
            json!({
                "codex": entries, "agy": [], "magpie": null
            }),
        ))
        .unwrap();
        let offline = req.args.iter().any(|item| item == "--offline");
        if !offline {
            reply["ok"] = json!(false);
            reply["error"] = json!({"code":"PARTIAL_FAILURE","message":"fixture","details":null});
        }
        Ok(output(if offline { 0 } else { 5 }, &reply.to_string()))
    });
    let query = QuotaBatchQuery::Codex {
        aliases: vec!["cw".into(), "good".into(), "invalid".into()],
        scope: AccountScope::Headless,
    };
    let QuotaBatchResult::Rows { rows } =
        query_quota_batch_with(&prefs, &transport, &local, query).unwrap()
    else {
        panic!("expected selected rows")
    };
    assert_eq!(transport.calls().len(), 2);
    assert_eq!(
        rows[0].outcome.data.as_ref().unwrap().codex[0].source,
        acct_protocol::CodexQuotaSource::RolloutCache
    );
    assert!(rows[1].outcome.ok);
    assert!(!rows[2].outcome.ok);

    let legacy = MockTransport::static_output(2, "", "error: unexpected argument '--direct' found");
    let query = QuotaBatchQuery::Codex {
        aliases: vec!["cw".into(), "good".into()],
        scope: AccountScope::Desktop,
    };
    let QuotaBatchResult::Rows { rows } =
        query_quota_batch_with(&prefs, &legacy, &local, query).unwrap()
    else {
        panic!("expected unsupported rows")
    };
    assert!(rows
        .iter()
        .all(|row| !row.outcome.ok && row.outcome.data.is_none()));
    assert_eq!(legacy.calls().len(), 1);
}

#[test]
fn outdated_clients_auth_failures_and_desktop_aliases_do_not_read_the_current_login_cache() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences {
        offline_codex_fallback: true,
        ..DesktopPreferences::default()
    };
    let query = |scope| QuotaQuery::Codex {
        alias: "cw".into(),
        scope,
    };
    let legacy = MockTransport::static_output(2, "", "error: unexpected argument '--direct' found");
    let failure = query_quota_with(&prefs, &legacy, &local, query(AccountScope::Headless));
    assert!(failure
        .error
        .as_deref()
        .is_some_and(|message| message.contains("不支持直接查额")));
    assert_eq!(legacy.calls().len(), 1);

    for (scope, code) in [
        (AccountScope::Headless, "CREDENTIAL_INVALID"),
        (AccountScope::Headless, "QUOTA_FORBIDDEN"),
        (AccountScope::Headless, "QUOTA_RATE_LIMITED"),
        (AccountScope::Desktop, "QUOTA_TIMEOUT"),
    ] {
        let mut item = codex_quota(
            "cw",
            "live_http",
            Some(json!({ "code": code, "message": "failed", "details": null })),
        );
        item["scope"] = json!(scope);
        let data = json!({ "codex": [item], "agy": [], "magpie": null });
        let transport = MockTransport::static_output(0, &envelope("quota", data), "");
        let result = query_quota_with(&prefs, &transport, &local, query(scope));
        let data = result.data.unwrap();
        assert_eq!(data.codex[0].error.as_ref().unwrap().code, code);
        assert_eq!(transport.calls().len(), 1);
    }
}

#[test]
fn selected_magpie_gateways_are_not_widened_or_retried_on_old_cli() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences::default();
    let gateways = vec![
        "https://one.example.test/v1".to_owned(),
        "https://two.example.test/v1".to_owned(),
    ];
    let query = || QuotaQuery::MagpieGateways {
        gateways: gateways.clone(),
    };
    let transport = MockTransport::static_output(0, &envelope("quota", quota_data()), "");
    assert!(query_quota_with(&prefs, &transport, &local, query()).ok);
    let args = transport.arguments();
    assert_eq!(args.len(), 1);
    assert_eq!(args[0][..3], ["--json", "quota", "magpie"]);
    assert_eq!(
        args[0]
            .windows(2)
            .filter(|pair| pair[0] == "--gateway")
            .map(|pair| pair[1].clone())
            .collect::<Vec<_>>(),
        gateways
    );
    let legacy =
        MockTransport::static_output(2, "", "error: unexpected argument '--gateway' found");
    let result = query_quota_with(&prefs, &legacy, &local, query());
    assert!(!result.ok);
    assert!(result.error.unwrap().contains("不支持按网关查额"));
    assert_eq!(legacy.calls().len(), 1);

    let empty = MockTransport::static_output(0, "", "");
    let result = query_quota_with(
        &prefs,
        &empty,
        &local,
        QuotaQuery::MagpieGateways { gateways: vec![] },
    );
    assert!(!result.ok);
    assert!(empty.calls().is_empty());
}

#[test]
fn transient_errors_only_use_cached_readings_from_the_same_isolated_slot() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences {
        offline_codex_fallback: true,
        ..DesktopPreferences::default()
    };
    let transport = MockTransport::new(|_, req| {
        let entries = if req.args.iter().any(|item| item == "--offline") {
            vec![
                codex_quota("other", "rollout_cache", None),
                codex_quota("cw", "rollout_cache", None),
            ]
        } else {
            vec![codex_quota(
                "cw",
                "live_http",
                Some(
                    json!({ "code": "QUOTA_NETWORK", "message": "network error", "details": null }),
                ),
            )]
        };
        Ok(output(
            0,
            &envelope(
                "quota",
                json!({ "codex": entries, "agy": [], "magpie": null }),
            ),
        ))
    });
    let query = QuotaQuery::Codex {
        alias: "cw".into(),
        scope: AccountScope::Headless,
    };
    let response = query_quota_with(&prefs, &transport, &local, query);
    let data = response.data.unwrap();
    assert_eq!(data.codex.len(), 1);
    assert_eq!(data.codex[0].alias, "cw");
    assert_eq!(
        data.codex[0].source,
        acct_protocol::CodexQuotaSource::RolloutCache
    );
    assert_eq!(transport.calls().len(), 2);
}

#[test]
fn delete_removes_the_node_and_rejects_unknown_ids() {
    let (_temp, store) = store();
    let nodes = delete_node_with(&store, "local").unwrap();
    assert!(nodes.is_empty());
    assert!(store.nodes().unwrap().is_empty());
    assert!(delete_node_with(&store, "local")
        .unwrap_err()
        .contains("未知节点"));
}

#[test]
fn import_dedupes_by_endpoint_and_skips_unreachable_candidates() {
    let (_temp, store) = store();
    let results = vec![
        ProbeCandidateResult {
            candidate: DiscoveryCandidate {
                id: "local".into(),
                name: "Local".into(),
                target: acct_transport::NodeTarget::Local,
            },
            ok: true,
            os: Some("windows".into()),
            arch: Some("x86_64".into()),
            acct_available: true,
            acct_version: Some("acct 0.1.0".into()),
            acct_bin_hint: Some("C:\\acct.exe".into()),
            harnesses: Vec::new(),
            connectivity: None,
            error: None,
        },
        ProbeCandidateResult {
            candidate: DiscoveryCandidate {
                id: "wsl:Ubuntu".into(),
                name: "Ubuntu".into(),
                target: acct_transport::NodeTarget::Wsl {
                    distribution: "Ubuntu".into(),
                    user: None,
                },
            },
            ok: true,
            os: Some("wsl".into()),
            arch: Some("x86_64".into()),
            acct_available: true,
            acct_version: Some("acct 0.1.0".into()),
            acct_bin_hint: Some("/home/example/.local/bin/acct".into()),
            harnesses: vec!["codex".into(), "agy".into()],
            connectivity: None,
            error: None,
        },
        ProbeCandidateResult {
            candidate: DiscoveryCandidate {
                id: "ssh:offline".into(),
                name: "offline".into(),
                target: acct_transport::NodeTarget::Ssh {
                    host: "offline".into(),
                    user: None,
                },
            },
            ok: false,
            os: None,
            arch: None,
            acct_available: false,
            acct_version: None,
            acct_bin_hint: None,
            harnesses: Vec::new(),
            connectivity: None,
            error: Some("command timed out after 12s".into()),
        },
    ];

    let nodes = import_discovered_nodes_with(&store, &results).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.id.as_str())
            .collect::<Vec<_>>(),
        ["local", "wsl:Ubuntu"],
        "本机节点已存在，离线设备不导入"
    );
    assert_eq!(
        nodes[1].acct_bin.as_deref(),
        Some("/home/example/.local/bin/acct")
    );
    assert_eq!(nodes[1].os_hint.as_deref(), Some("linux"));

    // 重复导入同一批候选不会产生副本。
    let nodes = import_discovered_nodes_with(&store, &results).unwrap();
    assert_eq!(nodes.len(), 2);

    // 即使端点已存在，也必须先校验探测后得到的完整节点。
    let mut invalid = results[1].clone();
    invalid.acct_bin_hint = Some("bad\npath".into());
    assert!(import_discovered_nodes_with(&store, &[invalid]).is_err());
    assert_eq!(store.nodes().unwrap(), nodes);
}

fn schedule_data(enabled: bool) -> Value {
    json!({
        "enabled": enabled,
        "backend": "systemd_user",
        "task_name": "acct-warmup-codex.timer",
        "interval_mins": 240,
        "cron": null,
        "all": true,
        "accounts": [],
        "next_run_at": null,
        "last_run_at": null,
        "command": "acct --json warmup codex --all",
        "warning": null,
    })
}

fn job_resume_data() -> Value {
    json!({
        "job_id": "job-1",
        "provider": "codex",
        "alias": "primary",
        "home_dir": "/home/a",
        "created_at": "2026-12-11T00:00:00Z",
        "slot_available": true,
        "remaining_pct": 82.0,
        "resume_command": "acct run codex --for-job job-1 -- cospan continue --id job-1 --wait",
        "restart_hint": "cospan restart job-1",
    })
}

fn jobs_data() -> Value {
    json!({ "bindings": [job_resume_data()] })
}

fn wakeup_plan_data() -> Value {
    json!({
        "jobs": [job_resume_data()],
        "accounts": [{
            "provider": "codex",
            "alias": "primary",
            "scope": "headless",
            "available": true,
            "remaining_pct": 82.0,
        }],
        "earliest_reset_at": null,
        "wait_secs": 0,
    })
}

#[test]
fn schedule_commands_delegate_and_record_enable_and_disable() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(0, &envelope("schedule", schedule_data(true)), "");
    let target = CheckedDevice::new(
        &store.nodes().unwrap().remove(0),
        &DesktopPreferences::default(),
    );
    let status = schedule_warmup_status_with(&store, &transport, &target).unwrap();
    assert!(status.ok);
    assert_eq!(status.data.unwrap().interval_mins, Some(240));
    let expected_targets = ["primary", "secondary"]
        .map(|alias| acct_protocol::WarmupTargetExpectation {
            alias: alias.into(),
            owner: "a".repeat(64),
            home_sha256: "b".repeat(64),
        })
        .to_vec();
    let expected_json = serde_json::to_string(&expected_targets).unwrap();
    let enabled = schedule_warmup_enable_with(
        &store,
        &transport,
        &target,
        ScheduleWarmupEnableRequest {
            jitter_mins: 15,
            after_reset: false,
            node_id: "local".into(),
            interval_mins: None,
            cron: Some("0 9 * * 1".into()),
            aliases: vec!["primary".into(), "secondary".into()],
            all: false,
            expected_targets,
        },
    )
    .unwrap();
    assert!(enabled.ok);
    let disabled = schedule_warmup_disable_with(&store, &transport, &target).unwrap();
    assert!(disabled.ok);

    assert_eq!(
        transport.arguments(),
        [
            vec!["--json", "schedule", "warmup", "status"],
            vec![
                "--json",
                "schedule",
                "warmup",
                "enable",
                "--jitter-mins",
                "15",
                "--cron",
                "0 9 * * 1",
                "--accounts",
                "primary",
                "--accounts",
                "secondary",
                "--expect-targets-json",
                expected_json.as_str()
            ],
            vec!["--json", "schedule", "warmup", "disable"],
        ]
    );
    let operations = store.operations().unwrap();
    assert_eq!(operations.len(), 2);
    assert_eq!(operations[0].action, "schedule_warmup_disable");
    assert_eq!(operations[1].action, "schedule_warmup_enable");
    assert!(operations[1].summary.contains("0 9 * * 1"));
    assert!(operations[1].summary.contains("primary、secondary"));
    let timeline = serde_json::to_string(&operations).unwrap();
    assert!(!timeline.contains(&"a".repeat(64)) && !timeline.contains(&"b".repeat(64)));
    assert!(!timeline.contains("expect-targets-json"));
}

#[test]
fn all_warmup_actions_fail_closed_when_confirmed_target_or_local_program_changes() {
    let (_temp, store) = store();
    let prefs = DesktopPreferences::default();
    let original = store.nodes().unwrap().remove(0);
    let transport =
        MockTransport::static_output(0, &envelope("schedule", schedule_data(false)), "");
    let instance = "a".repeat(32);
    let enable = ScheduleWarmupEnableRequest {
        node_id: original.id.clone(),
        after_reset: false,
        interval_mins: Some(240),
        cron: None,
        jitter_mins: 0,
        aliases: vec![],
        all: true,
        expected_targets: vec![acct_protocol::WarmupTargetExpectation {
            alias: "primary".into(),
            owner: "a".repeat(64),
            home_sha256: "b".repeat(64),
        }],
    };
    let warm = WarmupRequest {
        node_id: original.id.clone(),
        aliases: vec![],
        all: true,
        explicit_manual: true,
    };
    let rejected = |expected: &CheckedDevice| {
        let mut enable = enable.clone();
        let mut warm = warm.clone();
        enable.node_id = expected.node.id.clone();
        warm.node_id = expected.node.id.clone();
        assert!(schedule_warmup_status_with(&store, &transport, expected).is_err());
        assert!(schedule_warmup_enable_with(&store, &transport, expected, enable).is_err());
        assert!(schedule_warmup_disable_with(&store, &transport, expected).is_err());
        assert!(schedule_warmup_fleet_with(
            &store, &transport, expected, "primary", &instance, None
        )
        .is_err());
        assert!(warmup_codex_with(&store, &prefs, &transport, expected, warm).is_err());
        let mut save = login_request();
        save.node_id = expected.node.id.clone();
        save.expected_login = Some("ab".repeat(32));
        assert!(account_save_with(&store, &transport, expected, save).is_err());
        assert!(transport.calls().is_empty());
        assert!(store.operations().unwrap().is_empty());
    };
    let current = CheckedDevice::new(&original, &prefs);
    // Original local configuration has become stale.
    store
        .save_preferences(&DesktopPreferences {
            local_acct_bin: Some("new-acct.exe".into()),
            ..prefs.clone()
        })
        .unwrap();
    rejected(&current);
    store.save_preferences(&prefs).unwrap();
    let remote = ManagedNode::new(
        "ssh-test",
        "old",
        NodeTarget::Ssh {
            host: "old.example.test".into(),
            user: None,
        },
    );
    let target = CheckedDevice::new(&remote, &prefs);
    store
        .save_nodes(&[original.clone(), remote.clone()])
        .unwrap();
    for changed in [
        ManagedNode {
            target: NodeTarget::Ssh {
                host: "new.example.test".into(),
                user: None,
            },
            ..remote.clone()
        },
        ManagedNode {
            acct_bin: Some("new-acct".into()),
            ..remote.clone()
        },
        ManagedNode {
            enabled: false,
            ..remote.clone()
        },
    ] {
        store.save_nodes(&[original.clone(), changed]).unwrap();
        rejected(&target);
    }
}

#[test]
fn fleet_role_dispatch_includes_original_instance_and_membership_precondition() {
    let (_temp, store) = store();
    let target = CheckedDevice::new(
        &store.nodes().unwrap().remove(0),
        &DesktopPreferences::default(),
    );
    let transport =
        MockTransport::static_output(0, &envelope("schedule", schedule_data(false)), "");
    let instance = "a".repeat(32);
    let authority = "b".repeat(32);
    for old in [None, Some(authority.as_str())] {
        assert!(
            schedule_warmup_fleet_with(&store, &transport, &target, "primary", &instance, old)
                .unwrap()
                .ok
        );
    }
    let args = transport.arguments();
    for (args, old) in args.iter().zip(["none", authority.as_str()]) {
        assert!(args
            .windows(2)
            .any(|p| p[0] == "--expect-instance" && p[1] == instance));
        assert!(args
            .windows(2)
            .any(|p| p[0] == "--expect-authority" && p[1] == old));
    }
}
#[test]
fn jobs_and_wakeup_commands_delegate_without_recording() {
    let (_temp, store) = store();
    let transport = MockTransport::new(|_, request| {
        let args = request
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        Ok(match args.get(1).map(String::as_str) {
            Some("jobs") if args.get(2).map(String::as_str) == Some("resume") => {
                output(0, &envelope("jobs", job_resume_data()))
            }
            Some("jobs") => output(0, &envelope("jobs", jobs_data())),
            _ => output(0, &envelope("wakeup", wakeup_plan_data())),
        })
    });

    let list = jobs_list_with(&store, &transport, "local", Some(5)).unwrap();
    assert!(list.ok);
    assert_eq!(list.data.unwrap().bindings.len(), 1);
    let resume = jobs_resume_with(&store, &transport, "local", "job-1", true).unwrap();
    assert!(resume.ok);
    let resume = resume.data.unwrap();
    assert_eq!(resume.job_id, "job-1");
    assert!(resume.resume_command.contains("cospan continue"));
    assert_eq!(resume.restart_hint.as_deref(), Some("cospan restart job-1"));
    let plan = wakeup_plan_with(&store, &transport, "local", true).unwrap();
    assert!(plan.ok);
    assert_eq!(plan.data.unwrap().jobs.len(), 1);

    assert_eq!(
        transport.arguments(),
        [
            vec!["--json", "jobs", "list", "--limit", "5"],
            vec!["--json", "jobs", "resume", "job-1", "--offline"],
            vec!["--json", "wakeup", "plan", "--offline"],
        ]
    );
    assert!(store.operations().unwrap().is_empty());
}

#[test]
fn checked_account_and_switch_actions_refuse_stale_device_before_any_dispatch() {
    let (_temp, store) = store();
    let local = store.nodes().unwrap().remove(0);
    let prefs = DesktopPreferences {
        local_acct_bin: Some("fixture-old-local-acct".into()),
        ..DesktopPreferences::default()
    };
    store.save_preferences(&prefs).unwrap();
    let mut remote = ManagedNode::new(
        "fixture-remote",
        "Fixture remote",
        NodeTarget::Ssh {
            host: "old.example.test".into(),
            user: Some("fixture".into()),
        },
    );
    remote.acct_bin = Some("/opt/fixture-old/acct".into());
    remote.os_hint = Some("linux".into());
    store.save_nodes(&[local.clone(), remote.clone()]).unwrap();
    let local_expected = CheckedDevice::new(&local, &prefs);
    let remote_expected = CheckedDevice::new(&remote, &prefs);
    let transport = MockTransport::new(|_, request| {
        let args = request
            .args
            .iter()
            .map(|a| a.to_str().unwrap())
            .collect::<Vec<_>>();
        let (command, data) = match args.as_slice() {
            ["--json", "accounts", action, "codex", "primary", rest @ ..] => {
                let (alias, old, scope) = if *action == "rename" {
                    assert_eq!(rest, &["renamed", "--scope", "headless"]);
                    ("renamed", Some("primary"), "headless")
                } else {
                    assert_eq!(rest, &["--scope", "desktop"]);
                    ("primary", None, "desktop")
                };
                (
                    "accounts",
                    json!({"action":action,"provider":"codex","alias":alias,
                        "scope":scope,"previous_alias":old,"verified":*action=="verify"}),
                )
            }
            ["--json", "switch", provider, "primary", rest @ ..] => {
                let dry_run = rest.contains(&"--dry-run");
                let mut data = switch_data(dry_run);
                data["provider"] = json!(provider);
                if *provider == "agy" {
                    data["scope"] = Value::Null;
                    data["state_backend"] = Value::Null;
                } else {
                    assert_eq!(&rest[..2], &["--scope", "headless-default"]);
                }
                ("switch", data)
            }
            _ => panic!("unexpected arguments"),
        };
        Ok(output(0, &envelope(command, data)))
    });
    let dispatch = |expected: &CheckedDevice, id: &str, dry_run: bool| {
        let account = |result: Result<NodeCallOutcome<AccountsData>, String>,
                       action: AccountAction,
                       alias: &str| {
            result.map(|reply| {
                reply.ok
                    && matches!(reply.data, Some(AccountsData::Action(receipt))
                    if receipt.action == action
                        && receipt.provider == AccountProvider::Codex
                        && receipt.alias == alias)
            })
        };
        let switch = |result: Result<NodeCallOutcome<SwitchData>, String>,
                      provider: AccountProvider| {
            result.map(|reply| {
                reply.ok
                    && reply.data.is_some_and(|receipt| {
                        receipt.provider == provider
                            && receipt.target_alias == "primary"
                            && receipt.dry_run == dry_run
                    })
            })
        };
        [
            account(
                account_verify_checked_with(
                    &store,
                    &transport,
                    expected,
                    AccountVerifyRequest {
                        node_id: id.into(),
                        provider: AccountProvider::Codex,
                        alias: "primary".into(),
                        scope: Some(AccountScope::Desktop),
                    },
                ),
                AccountAction::Verify,
                "primary",
            ),
            account(
                account_rename_checked_with(
                    &store,
                    &transport,
                    expected,
                    AccountRenameRequest {
                        node_id: id.into(),
                        provider: AccountProvider::Codex,
                        old_alias: "primary".into(),
                        new_alias: "renamed".into(),
                        scope: Some(AccountScope::Headless),
                    },
                ),
                AccountAction::Rename,
                "renamed",
            ),
            account(
                account_remove_checked_with(
                    &store,
                    &transport,
                    expected,
                    AccountRemoveRequest {
                        node_id: id.into(),
                        provider: AccountProvider::Codex,
                        alias: "primary".into(),
                        scope: Some(AccountScope::Desktop),
                    },
                ),
                AccountAction::Remove,
                "primary",
            ),
            switch(
                switch_codex_checked_with(
                    &store,
                    &transport,
                    expected,
                    SwitchCodexRequest {
                        node_id: id.into(),
                        alias: "primary".into(),
                        scope: Some(SwitchScope::HeadlessDefault),
                        source_owner: None,
                        state_backend: None,
                        dry_run,
                        expected_endpoint: Some(expected.node.target.endpoint()),
                    },
                ),
                AccountProvider::Codex,
            ),
            switch(
                switch_agy_checked_with(
                    &store,
                    &transport,
                    expected,
                    SwitchAgyRequest {
                        node_id: id.into(),
                        alias: "primary".into(),
                        force_stop_external: false,
                        dry_run,
                        expected_endpoint: Some(expected.node.target.endpoint()),
                    },
                ),
                AccountProvider::Agy,
            ),
        ]
    };
    let rejected = |expected: &CheckedDevice, id: &str| {
        let prior = transport.calls().len();
        let records = store.operations().unwrap().len();
        assert!(dispatch(expected, id, false).iter().all(Result::is_err));
        assert_eq!(transport.calls().len(), prior);
        assert_eq!(store.operations().unwrap().len(), records);
    };

    // The local executable preference is independently bound, even when the
    // node itself still points at the same local endpoint.
    store
        .save_preferences(&DesktopPreferences {
            local_acct_bin: Some("fixture-new-local-acct".into()),
            ..prefs.clone()
        })
        .unwrap();
    rejected(&local_expected, &local.id);
    store.save_preferences(&prefs).unwrap();
    rejected(&remote_expected, &local.id);
    assert!(transport.calls().is_empty());

    // Matching preview/operation binding forwards exact request parameters to
    // the original node. A later commit cannot be redirected by reusing its id.
    assert!(dispatch(&remote_expected, &remote.id, true)
        .into_iter()
        .all(|result| result.unwrap()));
    let before = transport.calls();
    assert_eq!(before.len(), 5);
    assert!(before.iter().all(|(target, request)| {
        target == &remote.target && request.acct_bin == remote.acct_bin_path()
    }));
    assert_eq!(transport.arguments()[3].last().unwrap(), "--dry-run");
    assert_eq!(transport.arguments()[4].last().unwrap(), "--dry-run");
    for changed in [
        ManagedNode {
            target: NodeTarget::Ssh {
                host: "other.example.test".into(),
                user: Some("fixture".into()),
            },
            ..remote.clone()
        },
        ManagedNode {
            acct_bin: Some("/opt/fixture-other/acct".into()),
            ..remote.clone()
        },
        ManagedNode {
            os_hint: Some("windows".into()),
            ..remote.clone()
        },
        ManagedNode {
            enabled: false,
            ..remote.clone()
        },
    ] {
        store.save_nodes(&[local.clone(), changed]).unwrap();
        rejected(&remote_expected, &remote.id);
    }
    assert_eq!(transport.calls(), before);
    assert_eq!(store.operations().unwrap().len(), 5);
    store.save_nodes(&[local.clone(), remote.clone()]).unwrap();
    assert!(dispatch(&remote_expected, &remote.id, false)
        .into_iter()
        .all(|result| result.unwrap()));
    assert!(dispatch(&local_expected, &local.id, false)
        .into_iter()
        .all(|result| result.unwrap()));
    let calls = transport.calls();
    assert_eq!(calls.len(), 15);
    assert!(calls[5..10].iter().all(|(target, request)| {
        target == &remote.target && request.acct_bin == remote.acct_bin_path()
    }));
    assert!(calls[10..].iter().all(|(target, request)| {
        target == &local.target && request.acct_bin == local.acct_bin_path()
    }));
    assert!(!transport.arguments()[8].contains(&"--dry-run".into()));
    assert!(!transport.arguments()[9].contains(&"--dry-run".into()));
    assert_eq!(store.operations().unwrap().len(), 15);
}

#[test]
fn switch_codex_delegates_to_acct_and_records_the_operation() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(0, &envelope("switch", switch_data(true)), "");
    let result = switch_codex_with(
        &store,
        &transport,
        SwitchCodexRequest {
            node_id: "local".into(),
            alias: "primary".into(),
            scope: Some(SwitchScope::HeadlessDefault),
            source_owner: Some("owner".into()),
            state_backend: Some(StateBackend::Sqlite),
            dry_run: true,
            expected_endpoint: None,
        },
    )
    .unwrap();

    assert!(result.ok);
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(
        result.data.map(|data| data.target_alias),
        Some("primary".into())
    );
    assert_eq!(
        transport.arguments()[0],
        [
            "--json",
            "switch",
            "codex",
            "primary",
            "--scope",
            "headless-default",
            "--source-owner",
            "owner",
            "--state-backend",
            "sqlite",
            "--dry-run",
        ]
    );

    let operations = store.operations().unwrap();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].action, "switch_codex");
    assert_eq!(operations[0].node_id.as_deref(), Some("local"));
    assert!(operations[0].dry_run);
    assert!(operations[0].ok);
    assert_eq!(operations[0].detail, None);
    assert!(operations[0].summary.contains("primary"));
    assert!(operations[0].summary.contains("预演"));
}

#[test]
fn failed_switch_keeps_the_error_in_the_timeline() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(
        3,
        &failure_envelope(
            "switch",
            "PREFLIGHT_BLOCKED",
            "Codex processes are still running. Close them before switching accounts",
        ),
        "",
    );
    let result = switch_codex_with(
        &store,
        &transport,
        SwitchCodexRequest {
            node_id: "local".into(),
            alias: "primary".into(),
            scope: None,
            source_owner: None,
            state_backend: None,
            dry_run: false,
            expected_endpoint: None,
        },
    )
    .unwrap();

    assert!(!result.ok);
    assert_eq!(result.exit_code, Some(3));
    assert_eq!(
        result.error.as_deref(),
        Some("PREFLIGHT_BLOCKED: Codex processes are still running. Close them before switching accounts")
    );
    let operations = store.operations().unwrap();
    assert!(!operations[0].ok);
    assert!(!operations[0].dry_run);
    assert!(operations[0]
        .detail
        .as_deref()
        .is_some_and(|text| text.contains("PREFLIGHT_BLOCKED")
            && text.contains("进程仍在运行")
            && text.contains("退出 Codex")));
}

#[test]
fn switch_agy_forwards_the_force_stop_flag() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(
        0,
        &envelope(
            "switch",
            json!({
                "dry_run": false,
                "provider": "agy",
                "target_alias": "active",
                "scope": null,
                "state_backend": null,
                "actions": [],
                "rollback_available": true,
            }),
        ),
        "",
    );
    let result = switch_agy_with(
        &store,
        &transport,
        SwitchAgyRequest {
            node_id: "local".into(),
            alias: "active".into(),
            force_stop_external: true,
            dry_run: false,
            expected_endpoint: None,
        },
    )
    .unwrap();
    assert!(result.ok);
    assert_eq!(
        transport.arguments()[0],
        ["--json", "switch", "agy", "active", "--force-stop-external"]
    );
    assert_eq!(store.operations().unwrap()[0].action, "switch_agy");
}

#[test]
fn warmup_uses_the_configured_quota_timeout() {
    let (_temp, store) = store();
    let preferences = DesktopPreferences {
        default_quota_timeout_secs: 45,
        ..DesktopPreferences::default()
    };
    let transport = MockTransport::static_output(
        0,
        &envelope(
            "warmup",
            json!({ "results": [{ "alias": "primary", "windows": { "5h": null, "7d": null }, "error": null }] }),
        ),
        "",
    );
    let result = warmup_codex_with(
        &store,
        &preferences,
        &transport,
        &CheckedDevice::new(&store.nodes().unwrap().remove(0), &preferences),
        WarmupRequest {
            explicit_manual: true,
            node_id: "local".into(),
            aliases: vec!["primary".into()],
            all: false,
        },
    )
    .unwrap();

    assert!(result.ok);
    let calls = transport.calls();
    assert_eq!(
        calls[0]
            .1
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        ["--json", "warmup", "codex", "--manual", "primary"]
    );
    assert_eq!(calls[0].1.timeout_secs, Some(45));
    assert_eq!(store.operations().unwrap()[0].action, "warmup_codex");
}

#[test]
fn account_commands_forward_every_argument_and_record() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({
                "action": "import",
                "provider": "codex",
                "alias": "imported",
                "scope": null,
                "previous_alias": null,
                "verified": null,
            }),
        ),
        "",
    );
    let result = account_import_with(
        &store,
        &transport,
        AccountImportRequest {
            node_id: "local".into(),
            provider: AccountProvider::Codex,
            path: "C:\\tmp\\auth.json".into(),
            alias: Some("imported".into()),
        },
    )
    .unwrap();
    assert!(result.ok);
    assert_eq!(
        transport.arguments()[0],
        [
            "--json",
            "accounts",
            "import",
            "codex",
            "C:\\tmp\\auth.json",
            "--alias",
            "imported"
        ]
    );
    assert_eq!(store.operations().unwrap()[0].action, "account_import");
}

#[test]
fn fleet_refresh_falls_back_to_the_offline_codex_cache_only() {
    let (_temp, store) = store();
    let transport = MockTransport::new(|_, request| {
        let args = request
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let command = args.get(1).cloned().unwrap_or_default();
        let offline = args.iter().any(|arg| arg == "--offline");
        Ok(match (command.as_str(), offline) {
            ("status", _) => output(0, &envelope("status", status_data())),
            // 在线查额是部分失败：Codex 条目带错误，AGY 与 Magpie 仍然有效。
            ("quota", false) => output(
                5,
                &envelope(
                    "quota",
                    json!({
                        "codex": [codex_quota(
                            "primary",
                            "live_rpc",
                            Some(json!({ "code": "COMMAND_FAILED", "message": "live RPC 不可达", "details": null }))
                        )],
                        "agy": [agy_quota("active")],
                        "magpie": magpie_quota(),
                    }),
                ),
            ),
            ("quota", true) => {
                assert_eq!(args.get(2).map(String::as_str), Some("codex"));
                output(
                    0,
                    &envelope(
                        "quota",
                        json!({ "codex": [codex_quota("primary", "rollout_cache", None)], "agy": [], "magpie": null }),
                    ),
                )
            }
            ("accounts", _) => output(0, &envelope("accounts", accounts_data())),
            _ => output(0, &envelope("doctor", doctor_data())),
        })
    });
    let nodes = store.nodes().unwrap();

    // 回落默认关闭，这里显式打开以验证回落机制本身。
    let fallback = DesktopPreferences {
        offline_codex_fallback: true,
        ..DesktopPreferences::default()
    };
    let snapshot = fleet_refresh_with(&fallback, &transport, &nodes);
    assert_eq!(snapshot.nodes.len(), 1);
    let node = &snapshot.nodes[0];
    assert!(node.reachable);
    assert!(node.status.ok);
    assert!(!node.quota.ok, "在线查询仍是部分失败");
    assert_eq!(
        node.quota.error.as_deref(),
        Some("acct reported a partial failure"),
        "原有错误保留"
    );
    assert_eq!(node.quota.exit_code, Some(5), "在线查询的退出码保留");
    let quota = node.quota.data.as_ref().unwrap();
    assert_eq!(
        quota.codex[0].source,
        acct_protocol::CodexQuotaSource::RolloutCache
    );
    assert!(quota.codex[0].error.is_none());
    assert_eq!(quota.agy.len(), 1, "AGY 数据不得被回落覆盖");
    assert_eq!(quota.agy[0].alias, "active");
    assert!(quota.magpie.is_some(), "Magpie 数据不得被回落覆盖");

    let offline_calls = transport
        .arguments()
        .into_iter()
        .filter(|args| args.iter().any(|arg| arg == "--offline"))
        .collect::<Vec<_>>();
    assert_eq!(offline_calls.len(), 1, "只补一次离线查询");
    assert_eq!(offline_calls[0].get(2).map(String::as_str), Some("codex"));
    assert_eq!(snapshot.summary.online_nodes, 1);
    assert_eq!(snapshot.summary.codex_slots_count, 1);

    let strict = DesktopPreferences {
        offline_codex_fallback: false,
        ..DesktopPreferences::default()
    };
    let snapshot = fleet_refresh_with(&strict, &transport, &nodes);
    assert!(
        snapshot.nodes[0].quota.data.as_ref().unwrap().codex[0]
            .error
            .is_some(),
        "关闭回落偏好后保留在线错误"
    );
    assert_eq!(
        transport
            .arguments()
            .iter()
            .filter(|args| args.iter().any(|arg| arg == "--offline"))
            .count(),
        1,
        "关闭回落偏好后不再补离线查询"
    );
}

#[test]
fn refresh_passes_through_both_agy_weekly_windows_on_partial_success() {
    let transport = MockTransport::new(|_, request| {
        let command = request.args[1].to_str().unwrap();
        let (code, data) = match command {
            "status" => (0, status_data()),
            "accounts" => (0, accounts_data()),
            "doctor" => (0, doctor_data()),
            "quota" => {
                let mut agy = agy_quota("active");
                agy["buckets"]["gemini_weekly"] = json!({
                    "remaining_pct": 30.0, "reset_at": "2026-12-14T12:00:00Z", "reset_in_secs": 84100
                });
                agy["buckets"]["third_party_weekly"] = json!({
                    "remaining_pct": 0.0, "reset_at": "2026-12-16T03:00:00Z", "reset_in_secs": 224500
                });
                (5, json!({"agy": [agy], "codex": []}))
            }
            _ => unreachable!(),
        };
        Ok(output(code, &envelope(command, data)))
    });
    let node = ManagedNode::new("local", "Local", NodeTarget::Local);
    let snapshot = refresh_node_with(&DesktopPreferences::default(), &transport, &node);
    let payload = serde_json::to_value(snapshot).unwrap();
    assert_eq!(payload["quota"]["ok"], false);
    let buckets = &payload["quota"]["data"]["agy"][0]["buckets"];
    assert_eq!(buckets["gemini_weekly"]["reset_at"], "2026-12-14T12:00:00Z");
    assert_eq!(buckets["third_party_weekly"]["remaining_pct"], 0.0);
    assert_eq!(buckets["third_party_weekly"]["reset_in_secs"], 224500);
}

#[test]
fn refresh_node_works_for_disabled_nodes_and_keeps_the_flag() {
    let (_temp, _store) = store();
    let mut node = ManagedNode::new("local", "本机 Windows", acct_transport::NodeTarget::Local);
    node.enabled = false;
    let transport = MockTransport::new(|_, request| {
        let args = request
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        Ok(match args.get(1).map(String::as_str) {
            Some("status") => output(0, &envelope("status", status_data())),
            Some("quota") => output(0, &envelope("quota", quota_data())),
            Some("accounts") => output(0, &envelope("accounts", accounts_data())),
            _ => output(0, &envelope("doctor", doctor_data())),
        })
    });

    let snapshot = refresh_node_with(&DesktopPreferences::default(), &transport, &node);
    assert!(snapshot.reachable);
    assert!(!snapshot.node.enabled, "刷新不得改写持久化的启用标记");
    assert_eq!(snapshot.node.id, "local");
}

#[test]
fn unknown_nodes_are_rejected_before_any_call() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(0, &envelope("switch", switch_data(false)), "");
    let error = switch_codex_with(
        &store,
        &transport,
        SwitchCodexRequest {
            node_id: "missing".into(),
            alias: "primary".into(),
            scope: None,
            source_owner: None,
            state_backend: None,
            dry_run: false,
            expected_endpoint: None,
        },
    )
    .unwrap_err();
    assert!(error.contains("未知节点"));
    assert!(transport.calls().is_empty());
    assert!(store.operations().unwrap().is_empty());
}

#[test]
fn detect_local_acct_reports_the_path_and_version() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp
        .path()
        .join(if cfg!(windows) { "acct.exe" } else { "acct" });
    std::fs::write(&binary, b"fixture").unwrap();
    let transport = LocalTransport::new(Some(binary.clone()));
    let expected = std::path::absolute(&binary)
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let probe = detect_local_acct_with(&transport, |_| Some("acct 0.1.0".into()));
    assert_eq!(
        probe,
        LocalAcctProbe {
            found: true,
            path: Some(expected.clone()),
            version: Some("acct 0.1.0".into()),
            error: None,
        }
    );

    // `--version` 失败只丢掉版本，找到的路径仍要回显。
    let probe = detect_local_acct_with(&transport, |_| None);
    assert!(probe.found);
    assert_eq!(probe.path, Some(expected));
    assert_eq!(probe.version, None);
    assert_eq!(probe.error, None);
}

#[test]
fn detect_local_acct_reports_a_missing_binary_without_running_anything() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing").join("acct.exe");
    let transport = LocalTransport::new(Some(missing));
    let probe = detect_local_acct_with(&transport, |_| panic!("未找到可执行文件时不得执行"));
    assert!(!probe.found);
    assert_eq!(probe.path, None);
    assert_eq!(probe.version, None);
    assert!(probe
        .error
        .as_deref()
        .unwrap()
        .contains("configured acct executable"));
}

#[test]
fn detect_local_acct_reads_the_version_line_from_a_real_executable() {
    let temp = tempfile::tempdir().unwrap();
    let script = temp
        .path()
        .join(if cfg!(windows) { "acct.cmd" } else { "acct" });
    #[cfg(windows)]
    std::fs::write(
        &script,
        "@echo off\r\necho acct 9.9.9 access_token=fixture\r\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'acct 9.9.9 access_token=fixture'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(
        read_acct_version(&script).as_deref(),
        Some("acct 9.9.9 access_token=[hidden]")
    );

    // 没有输出的程序不提供版本。
    assert_eq!(read_acct_version(&temp.path().join("missing-acct")), None);
}

#[test]
fn the_local_transport_uses_the_configured_acct_binary() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp
        .path()
        .join(if cfg!(windows) { "acct.exe" } else { "acct" });
    std::fs::write(&binary, b"fixture").unwrap();
    let preferences = DesktopPreferences {
        local_acct_bin: Some(binary.to_string_lossy().into_owned()),
        ..DesktopPreferences::default()
    };
    let transport = transport_for(&preferences);
    assert_eq!(
        transport.local().resolve(None).unwrap(),
        std::path::absolute(&binary).unwrap()
    );
}

#[test]
fn chrome_and_terminal_requests_are_guarded() {
    let (_temp, store) = store();
    let result = open_in_chrome_profile_with(
        &DesktopPreferences::default(),
        ChromeOpenRequest {
            email: "work@example.com".into(),
            url: Some("https://evil.example.com/?access_token=fixture".into()),
        },
    );
    assert!(!result.ok);
    assert_eq!(result.error_code.as_deref(), Some("invalid_url"));
    assert!(!result.message.contains("fixture"));

    let selected = store.nodes().unwrap().remove(0);
    let error = open_node_terminal_checked_with::<()>(
        &store,
        &CheckedDevice::new(&selected, &DesktopPreferences::default()),
        TerminalOpenRequest {
            agy_attempt: None,
            login_intent: None,
            node_id: "missing".into(),
            provider: Some(AccountProvider::Codex),
            alias: Some("primary".into()),
            scope: None,
        },
        |_, _, _| panic!("wrong request id must never open terminal"),
    )
    .unwrap_err();
    assert!(error.contains("目标设备已变化"));
}

#[test]
fn magpie_annotations_round_trip_through_the_configured_path() {
    let (temp, store) = store();
    let path = temp.path().join("custom-annotations.toml");
    let preferences = DesktopPreferences {
        magpie_annotations_path: Some(path.to_string_lossy().into_owned()),
        ..DesktopPreferences::default()
    };
    let empty = get_magpie_annotations_with(&store, &preferences);
    assert!(!empty.exists);
    assert_eq!(empty.path, path.display().to_string());

    let text = "[[annotations]]\nmodel = \"gemini-4-carbon\"\nmultiplier = \"0.5x\"\n";
    let saved = save_magpie_annotations_with(&store, &preferences, text).unwrap();
    assert!(saved.exists);
    assert_eq!(saved.annotations.len(), 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

    let invalid =
        save_magpie_annotations_with(&store, &preferences, "[[annotations]]\nmodel = \"x\"\n")
            .unwrap_err();
    assert!(invalid.contains("multiplier"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        text,
        "非法输入不得覆盖已有文件"
    );
}

#[test]
fn preferences_round_trip_through_the_command_layer() {
    let (_temp, store) = store();
    let defaults = get_preferences_with(&store).unwrap();
    assert_eq!(defaults, DesktopPreferences::default());

    let updated = DesktopPreferences {
        local_acct_bin: Some("C:\\acct.exe".into()),
        default_quota_timeout_secs: 60,
        offline_codex_fallback: false,
        ..DesktopPreferences::default()
    };
    let saved = update_preferences_with(&store, updated.clone()).unwrap();
    assert_eq!(saved, updated);
    assert_eq!(get_preferences_with(&store).unwrap(), updated);
    assert!(list_operations_with(&store).unwrap().is_empty());
}

#[test]
fn account_verify_rename_and_remove_forward_an_explicit_scope() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({
                "action": "verify",
                "provider": "codex",
                "alias": "shared",
                "scope": "desktop",
                "previous_alias": null,
                "verified": true,
            }),
        ),
        "",
    );
    let verified = account_verify_with(
        &store,
        &transport,
        AccountVerifyRequest {
            node_id: "local".into(),
            provider: AccountProvider::Codex,
            alias: "shared".into(),
            scope: Some(AccountScope::Desktop),
        },
    )
    .unwrap();
    assert!(verified.ok);
    account_rename_with(
        &store,
        &transport,
        AccountRenameRequest {
            node_id: "local".into(),
            provider: AccountProvider::Codex,
            old_alias: "shared".into(),
            new_alias: "renamed".into(),
            scope: Some(AccountScope::Headless),
        },
    )
    .unwrap();
    account_remove_with(
        &store,
        &transport,
        AccountRemoveRequest {
            node_id: "local".into(),
            provider: AccountProvider::Codex,
            alias: "shared".into(),
            scope: Some(AccountScope::Desktop),
        },
    )
    .unwrap();
    // 省略 scope 时保持原有别名推断行为，不追加参数。
    account_verify_with(
        &store,
        &transport,
        AccountVerifyRequest {
            node_id: "local".into(),
            provider: AccountProvider::Codex,
            alias: "shared".into(),
            scope: None,
        },
    )
    .unwrap();

    assert_eq!(
        transport.arguments(),
        [
            vec!["--json", "accounts", "verify", "codex", "shared", "--scope", "desktop"],
            vec![
                "--json", "accounts", "rename", "codex", "shared", "renamed", "--scope", "headless"
            ],
            vec!["--json", "accounts", "remove", "codex", "shared", "--scope", "desktop"],
            vec!["--json", "accounts", "verify", "codex", "shared"],
        ]
    );
    let actions = store
        .operations()
        .unwrap()
        .into_iter()
        .map(|record| record.action)
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        [
            "account_verify",
            "account_remove",
            "account_rename",
            "account_verify"
        ]
    );
}

#[test]
fn account_scope_requests_deserialize_without_the_new_field() {
    let request: AccountVerifyRequest = serde_json::from_value(json!({
        "node_id": "local",
        "provider": "codex",
        "alias": "shared",
    }))
    .unwrap();
    assert_eq!(request.scope, None);
}

#[test]
fn import_rejects_invalid_or_conflicting_candidates() {
    let (_temp, store) = store();
    let candidate = |id: &str, host: &str| ProbeCandidateResult {
        candidate: DiscoveryCandidate {
            id: id.into(),
            name: host.into(),
            target: acct_transport::NodeTarget::Ssh {
                host: host.into(),
                user: None,
            },
        },
        ok: true,
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        acct_available: true,
        acct_version: Some("acct 0.1.0".into()),
        acct_bin_hint: None,
        harnesses: Vec::new(),
        connectivity: None,
        error: None,
    };

    let blank = ProbeCandidateResult {
        candidate: DiscoveryCandidate {
            id: " ".into(),
            name: "blank".into(),
            target: acct_transport::NodeTarget::Local,
        },
        ..candidate("local", "office")
    };
    assert!(import_discovered_nodes_with(&store, &[blank])
        .unwrap_err()
        .contains("id"));

    let mut invalid = candidate("ssh:evil", "office");
    invalid.candidate.target = acct_transport::NodeTarget::Ssh {
        host: "-oProxyCommand=evil".into(),
        user: None,
    };
    assert!(import_discovered_nodes_with(&store, &[invalid])
        .unwrap_err()
        .contains("invalid SSH host"));

    let conflict = [
        candidate("ssh:office", "office"),
        candidate("ssh:office", "remote"),
    ];
    assert!(import_discovered_nodes_with(&store, &conflict)
        .unwrap_err()
        .contains("节点 id 已被占用"));
    assert_eq!(store.nodes().unwrap().len(), 1, "校验失败不得写入部分结果");
}

#[test]
fn a_timeline_write_failure_does_not_mask_a_successful_cli_result() {
    let (_temp, store) = store();
    std::fs::create_dir_all(store.root().join("operations.jsonl")).unwrap();
    let transport = MockTransport::static_output(0, &envelope("switch", switch_data(false)), "");
    let result = switch_codex_with(
        &store,
        &transport,
        SwitchCodexRequest {
            node_id: "local".into(),
            alias: "primary".into(),
            scope: None,
            source_owner: None,
            state_backend: None,
            dry_run: false,
            expected_endpoint: None,
        },
    )
    .expect("时间线落盘失败不得把已生效的切号变成 IPC 错误");
    assert!(result.ok);
    assert_eq!(result.exit_code, Some(0));
}

#[test]
fn chrome_profile_overrides_are_normalized_and_deduplicated() {
    let (_temp, store) = store();
    let preferences = DesktopPreferences {
        chrome_profile_overrides: BTreeMap::from([
            (" Work@Example.com ".to_owned(), "Profile 1".to_owned()),
            ("work@example.com".to_owned(), "Profile 2".to_owned()),
            ("".to_owned(), "Profile 3".to_owned()),
            ("home@example.com".to_owned(), " ".to_owned()),
        ]),
        ..DesktopPreferences::default()
    };
    let saved = update_preferences_with(&store, preferences).unwrap();
    assert_eq!(
        saved.chrome_profile_overrides,
        BTreeMap::from([("work@example.com".to_owned(), "Profile 2".to_owned())])
    );
    assert_eq!(get_preferences_with(&store).unwrap(), saved);
    assert_eq!(
        saved.chrome_profile_override(" WORK@example.COM "),
        Some("Profile 2")
    );
    assert_eq!(saved.chrome_profile_override("other@example.com"), None);
}

#[test]
fn switch_rejects_stale_endpoint_before_calling_acct() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(0, &envelope("switch", switch_data(false)), "");
    let error = switch_codex_with(
        &store,
        &transport,
        SwitchCodexRequest {
            node_id: "local".into(),
            alias: "primary".into(),
            scope: Some(SwitchScope::Desktop),
            source_owner: None,
            state_backend: None,
            dry_run: false,
            expected_endpoint: Some("ssh:other-host".into()),
        },
    )
    .unwrap_err();
    assert!(error.contains("连接目标已变更"));
    assert!(transport.calls().is_empty());
}

#[test]
fn release_repo_preference_defaults_serializes_and_normalizes() {
    // 旧 `preferences.json` 没有这个字段，必须按未配置处理。
    let legacy: DesktopPreferences =
        serde_json::from_value(json!({ "default_quota_timeout_secs": 60 })).unwrap();
    assert_eq!(legacy.release_repo, None);
    assert_eq!(legacy.release_repo_override(), None);
    assert_eq!(
        serde_json::to_value(&legacy).unwrap()["release_repo"],
        Value::Null
    );

    let (_temp, store) = store();
    let blank = DesktopPreferences {
        release_repo: Some(" \t ".into()),
        ..DesktopPreferences::default()
    };
    let saved = update_preferences_with(&store, blank).unwrap();
    assert_eq!(saved.release_repo, None, "纯空白按未配置落盘");
    assert_eq!(saved.release_repo_override(), None);

    let padded = DesktopPreferences {
        release_repo: Some("  owner/repo  ".into()),
        ..DesktopPreferences::default()
    };
    let saved = update_preferences_with(&store, padded).unwrap();
    assert_eq!(saved.release_repo.as_deref(), Some("owner/repo"));
    assert_eq!(saved.release_repo_override(), Some("owner/repo"));
    assert_eq!(get_preferences_with(&store).unwrap(), saved);
    let raw: Value = serde_json::from_str(
        &std::fs::read_to_string(store.root().join("preferences.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(raw["release_repo"], json!("owner/repo"));
}

/* ---------------------------- 服务与安装 ---------------------------- */

fn service_data(action: &str) -> Value {
    json!({
        "action": action,
        "service": { "name": "codex-service", "running": true },
        "version": "0.1.0",
        "logs": [],
    })
}

#[test]
fn service_codex_delegates_every_action_and_records_the_operation() {
    let (_temp, store) = store();
    for (action, expected) in [
        (ServiceAction::Status, "status"),
        (ServiceAction::Stop, "stop"),
        (ServiceAction::Start, "start"),
    ] {
        let transport =
            MockTransport::static_output(0, &envelope("service", service_data(expected)), "");
        let result = service_codex_with(
            &store,
            &transport,
            ServiceCodexRequest {
                node_id: "local".into(),
                action,
                state_backend: None,
                expected_endpoint: Some("local".into()),
            },
        )
        .unwrap();
        assert!(result.ok);
        assert_eq!(result.data.as_ref().map(|data| data.action), Some(action));
        let mut expected_args = vec!["--json", "service", "codex", expected];
        if action == ServiceAction::Start {
            expected_args.push("--local-handoff");
        }
        assert_eq!(transport.arguments()[0], expected_args);
    }

    let operations = store.operations().unwrap();
    assert_eq!(operations.len(), 3);
    assert!(operations
        .iter()
        .all(|record| record.action == "service_codex" && record.ok));
    assert_eq!(operations[0].node_id.as_deref(), Some("local"));
    // 最新的排在最前。
    assert!(operations[0].summary.contains("start"));
    assert!(operations[2].summary.contains("status"));
}

#[test]
fn service_codex_rejects_stale_endpoint_before_calling_acct() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(0, &envelope("service", service_data("stop")), "");
    for action in [
        ServiceAction::Stop,
        ServiceAction::Start,
        ServiceAction::Status,
    ] {
        let error = service_codex_with(
            &store,
            &transport,
            ServiceCodexRequest {
                node_id: "local".into(),
                action,
                state_backend: None,
                expected_endpoint: Some("ssh:other-host".into()),
            },
        )
        .unwrap_err();
        assert!(error.contains("连接目标已变更"));
    }
    assert!(transport.calls().is_empty());
    assert!(store.operations().unwrap().is_empty());
}

#[test]
fn service_codex_keeps_a_failed_action_in_the_timeline() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(
        4,
        &failure_envelope(
            "service",
            "COMMAND_FAILED",
            "Could not find a Codex desktop launcher",
        ),
        "",
    );
    let result = service_codex_with(
        &store,
        &transport,
        ServiceCodexRequest {
            node_id: "local".into(),
            action: ServiceAction::Start,
            state_backend: None,
            expected_endpoint: None,
        },
    )
    .unwrap();
    assert!(!result.ok);
    assert_eq!(
        result.error.as_deref(),
        Some("COMMAND_FAILED: Could not find a Codex desktop launcher")
    );
    assert_eq!(
        transport.arguments()[0],
        ["--json", "service", "codex", "start", "--local-handoff"]
    );
    let operations = store.operations().unwrap();
    assert_eq!(operations[0].action, "service_codex");
    assert!(!operations[0].ok);
    assert!(operations[0]
        .detail
        .as_deref()
        .is_some_and(|text| text.contains("COMMAND_FAILED")
            && text.contains("未找到 Codex 桌面启动程序")
            && text.contains("是否已安装")));
}

#[test]
fn codex_service_status_selects_sources_for_the_requested_state_backend() {
    let (_temp, store) = store();
    let mut data = service_data("status");
    data["details"] = json!({
        "pids": [42],
        "sources": [{ "owner": "sqlite-owner" }],
        "warnings": ["sqlite warning"],
        "json_state": {
            "sources": [{ "owner": "json-owner" }],
            "warnings": ["json warning"],
        },
    });
    for (backend, owner, warning) in [
        (None, "sqlite-owner", "sqlite warning"),
        (Some(StateBackend::Sqlite), "sqlite-owner", "sqlite warning"),
        (Some(StateBackend::Json), "json-owner", "json warning"),
    ] {
        let transport = MockTransport::static_output(0, &envelope("service", data.clone()), "");
        let result = service_codex_with(
            &store,
            &transport,
            ServiceCodexRequest {
                node_id: "local".into(),
                action: ServiceAction::Status,
                state_backend: backend,
                expected_endpoint: None,
            },
        )
        .unwrap();
        let details = result.data.unwrap().details.unwrap();
        assert_eq!(details["sources"], json!([{ "owner": owner }]));
        assert_eq!(details["warnings"], json!([warning]));
        assert_eq!(details["pids"], json!([42]));
        assert_eq!(
            transport.arguments()[0],
            ["--json", "service", "codex", "status"]
        );
    }
}

fn install_candidate() -> DiscoveryCandidate {
    DiscoveryCandidate {
        id: "wsl:Ubuntu".into(),
        name: "Ubuntu".into(),
        target: acct_transport::NodeTarget::Wsl {
            distribution: "Ubuntu".into(),
            user: None,
        },
    }
}

fn install_request(repo: Option<&str>) -> InstallAcctRequest {
    InstallAcctRequest {
        candidate: install_candidate(),
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        repo: repo.map(str::to_owned),
        tag: None,
    }
}

fn installed_result(asset: &str) -> InstallAcctResult {
    InstallAcctResult {
        installed_path: "/home/example/.local/bin/acct".into(),
        version: Some("acct 0.1.0".into()),
        probe: ProbeCandidateResult {
            candidate: install_candidate(),
            ok: true,
            os: Some("linux".into()),
            arch: Some("x86_64".into()),
            acct_available: true,
            acct_version: Some("acct 0.1.0".into()),
            acct_bin_hint: Some("/home/example/.local/bin/acct".into()),
            harnesses: Vec::new(),
            connectivity: None,
            error: None,
        },
        asset: asset.into(),
        sha256: "a".repeat(64),
    }
}

const INSTALL_ASSET: &str = "acct-x86_64-unknown-linux-musl.tar.gz";

#[test]
fn install_fills_the_release_repo_from_preferences_and_records_the_operation() {
    let (_temp, store) = store();
    let preferences = DesktopPreferences {
        release_repo: Some("  owner/repo  ".into()),
        ..DesktopPreferences::default()
    };

    let mut seen = Vec::new();
    let installed =
        install_remote_acct_using(&store, &preferences, install_request(None), |request| {
            seen.push(request);
            Ok(installed_result(INSTALL_ASSET))
        })
        .unwrap();
    assert_eq!(installed.installed_path, "/home/example/.local/bin/acct");
    assert_eq!(seen[0].repo.as_deref(), Some("owner/repo"));
    assert_eq!(seen[0].tag, None, "未指定版本时安装最新发布");

    let operations = store.operations().unwrap();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].action, "install_acct");
    assert_eq!(operations[0].node_id.as_deref(), Some("wsl:Ubuntu"));
    assert!(operations[0].ok);
    assert!(!operations[0].dry_run);
    assert!(operations[0].summary.contains(INSTALL_ASSET));
    assert_eq!(operations[0].detail, None);
}

#[test]
fn install_keeps_an_explicit_repo_and_falls_back_on_blank_or_missing_values() {
    let (_temp, store) = store();
    let preferences = DesktopPreferences {
        release_repo: Some("owner/repo".into()),
        ..DesktopPreferences::default()
    };

    let mut seen = Vec::new();
    install_remote_acct_using(
        &store,
        &preferences,
        install_request(Some("other/project")),
        |request| {
            seen.push(request);
            Ok(installed_result(INSTALL_ASSET))
        },
    )
    .unwrap();
    assert_eq!(seen[0].repo.as_deref(), Some("other/project"));

    let mut seen = Vec::new();
    install_remote_acct_using(
        &store,
        &preferences,
        install_request(Some("  ")),
        |request| {
            seen.push(request);
            Ok(installed_result(INSTALL_ASSET))
        },
    )
    .unwrap();
    assert_eq!(
        seen[0].repo.as_deref(),
        Some("owner/repo"),
        "空白仓库回落到偏好"
    );

    // 偏好与请求都没有仓库时保持 `None`，由 transport 继续按环境变量或 git remote 推断。
    let mut seen = Vec::new();
    install_remote_acct_using(
        &store,
        &DesktopPreferences::default(),
        install_request(None),
        |request| {
            seen.push(request);
            Ok(installed_result(INSTALL_ASSET))
        },
    )
    .unwrap();
    assert_eq!(seen[0].repo, None);
}

#[test]
fn install_failures_are_recorded_without_leaking_secrets() {
    let (_temp, store) = store();
    let preferences = DesktopPreferences {
        release_repo: Some("owner/repo".into()),
        ..DesktopPreferences::default()
    };
    let error = install_remote_acct_using(&store, &preferences, install_request(None), |_| {
        Err(TransportError::protocol(
            "could not download https://github.com/owner/repo?token=fixture-secret",
            "HTTP 404 access_token=fixture",
        ))
    })
    .unwrap_err();
    assert!(error.message.contains("could not download"));
    assert!(!serde_json::to_string(&error).unwrap().contains("fixture"));

    let operations = store.operations().unwrap();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].action, "install_acct");
    assert!(!operations[0].ok);
    assert_eq!(operations[0].node_id.as_deref(), Some("wsl:Ubuntu"));
    let detail = operations[0].detail.as_deref().unwrap();
    assert!(detail.contains("could not download"), "{detail}");
    assert!(!detail.contains("fixture"), "{detail}");
    let raw = std::fs::read_to_string(store.root().join("operations.jsonl")).unwrap();
    assert!(!raw.contains("fixture"));
}

/* ---------------------------- 原生路径选择 ---------------------------- */

fn pick_options(
    kind: PickPathKind,
    title: Option<&str>,
    default_path: Option<&str>,
) -> PickPathOptions {
    pick_path_options(
        kind,
        title.map(str::to_owned),
        default_path.map(str::to_owned),
    )
}

#[test]
fn pick_path_kind_round_trips_through_snake_case_json() {
    assert_eq!(
        serde_json::from_value::<PickPathKind>(json!("file")).unwrap(),
        PickPathKind::File
    );
    assert_eq!(
        serde_json::from_value::<PickPathKind>(json!("directory")).unwrap(),
        PickPathKind::Directory
    );
    assert_eq!(
        serde_json::to_value(PickPathKind::File).unwrap(),
        json!("file")
    );
    assert_eq!(
        serde_json::to_value(PickPathKind::Directory).unwrap(),
        json!("directory")
    );
    for invalid in [
        json!("folder"),
        json!("File"),
        json!(""),
        json!(null),
        json!(1),
    ] {
        assert!(
            serde_json::from_value::<PickPathKind>(invalid.clone()).is_err(),
            "{invalid} 不应被接受"
        );
    }
}

#[test]
fn pick_path_options_trim_title_and_drop_blank_input() {
    let options = pick_options(PickPathKind::File, Some("  选择 acct 程序  "), None);
    assert_eq!(options.title.as_deref(), Some("选择 acct 程序"));
    assert_eq!(options.directory, None);
    assert_eq!(options.file_name, None);

    let blank = pick_options(PickPathKind::File, Some("   "), Some("   "));
    assert_eq!(blank.title, None);
    assert_eq!(blank.directory, None);
    assert_eq!(blank.file_name, None);
}

#[test]
fn pick_path_options_turn_a_file_into_its_parent_directory() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("acct.exe");
    std::fs::write(&file, b"fixture").unwrap();

    // 文件：起始目录取父目录，并预填文件名。
    let options = pick_options(
        PickPathKind::File,
        None,
        Some(file.to_string_lossy().as_ref()),
    );
    assert_eq!(options.directory.as_deref(), Some(temp.path()));
    assert_eq!(options.file_name.as_deref(), Some("acct.exe"));

    // 目录：起始目录退回父目录，不预填文件名。
    let options = pick_options(
        PickPathKind::Directory,
        None,
        Some(file.to_string_lossy().as_ref()),
    );
    assert_eq!(options.directory.as_deref(), Some(temp.path()));
    assert_eq!(options.file_name, None);
}

#[test]
fn pick_path_options_keep_an_existing_directory_and_walk_missing_ancestors() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("Profile 1");
    std::fs::create_dir_all(&directory).unwrap();

    let options = pick_options(
        PickPathKind::Directory,
        None,
        Some(directory.to_string_lossy().as_ref()),
    );
    assert_eq!(options.directory.as_deref(), Some(directory.as_path()));
    assert_eq!(options.file_name, None);

    // 不存在的末级路径退回最近一层存在的父目录。
    let missing = directory.join("not-created-yet");
    let options = pick_options(
        PickPathKind::File,
        None,
        Some(missing.to_string_lossy().as_ref()),
    );
    assert_eq!(options.directory.as_deref(), Some(directory.as_path()));
    assert_eq!(options.file_name, None);

    // 多级缺失：沿 `ancestors()` 一路退到最深的那个真实目录，不猜具体文件名。
    let deep = temp.path().join("ghost").join("deeper").join("acct.exe");
    let options = pick_options(
        PickPathKind::File,
        None,
        Some(deep.to_string_lossy().as_ref()),
    );
    assert_eq!(options.directory.as_deref(), Some(temp.path()));
    assert_eq!(options.file_name, None);
}

#[test]
fn pick_path_options_keep_the_default_path_verbatim() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("ghost");
    std::fs::create_dir_all(&directory).unwrap();
    let file = temp.path().join("acct.exe");
    std::fs::write(&file, b"fixture").unwrap();

    // 路径只拿 `trim()` 判断是否空白，本身不 trim：`ghost ` 与 `ghost` 是两个不同路径。
    // Windows 的取属性会忽略末尾空白，`ghost ` 原样就能解析成真目录；
    // 其他系统上它不存在，起点退回它的父目录。两者都不该等于 `ghost`。
    let trailing_directory = format!("{} ", directory.display());
    let options = pick_options(
        PickPathKind::Directory,
        None,
        Some(trailing_directory.as_str()),
    );
    assert_ne!(options.directory.as_deref(), Some(directory.as_path()));

    // 同理 `acct.exe ` 不是 acct.exe：不得预填这个文件名。
    let trailing_file = format!("{} ", file.display());
    let options = pick_options(PickPathKind::File, None, Some(trailing_file.as_str()));
    assert_ne!(options.file_name.as_deref(), Some("acct.exe"));
}

#[test]
fn pick_filesystem_path_returns_the_selected_path_or_cancel() {
    let temp = tempfile::tempdir().unwrap();
    let chosen = temp.path().join("acct.exe");
    std::fs::write(&chosen, b"fixture").unwrap();

    let mut seen = None;
    let selected = pick_filesystem_path_with(
        PickPathKind::File,
        Some(" 选择 acct 程序 ".into()),
        None,
        |options| {
            seen = Some(options);
            Some(chosen.clone())
        },
    )
    .unwrap();
    assert_eq!(selected, Some(chosen.to_string_lossy().into_owned()));
    let seen = seen.expect("picker 必须收到归一化后的参数");
    assert_eq!(seen.kind, PickPathKind::File);
    assert_eq!(seen.title.as_deref(), Some("选择 acct 程序"));

    // 用户点取消：`None` 是正常结果，不是错误。
    let cancelled = pick_filesystem_path_with(PickPathKind::Directory, None, None, |options| {
        assert_eq!(options.kind, PickPathKind::Directory);
        assert_eq!(options.title, None);
        None
    })
    .unwrap();
    assert_eq!(cancelled, None);

    // 选中结果原样返回：以空白结尾的文件名不能被 `trim()` 吃掉。
    let trailing = temp.path().join("acct.exe ");
    let verbatim =
        pick_filesystem_path_with(PickPathKind::File, None, None, |_| Some(trailing.clone()))
            .unwrap();
    assert_eq!(verbatim, Some(trailing.to_string_lossy().into_owned()));
    assert!(
        verbatim.unwrap().ends_with(' '),
        "返回值不得改动文件名末尾的空白"
    );
}

#[test]
fn legacy_partial_exit_keeps_data_and_marks_the_operation_failed() {
    let (_temp, store) = store();
    let transport = MockTransport::static_output(5, &envelope("warmup", json!({"results":[]})), "");
    let result = warmup_codex_with(
        &store,
        &DesktopPreferences::default(),
        &transport,
        &CheckedDevice::new(
            &store.nodes().unwrap().remove(0),
            &DesktopPreferences::default(),
        ),
        WarmupRequest {
            explicit_manual: false,
            node_id: "local".into(),
            aliases: vec![],
            all: true,
        },
    )
    .unwrap();
    assert!(!result.ok);
    assert!(result.data.is_some());
    assert_eq!(result.exit_code, Some(5));
    assert!(result.error.unwrap().contains("partial"));
    assert!(!store.operations().unwrap()[0].ok);
}

#[test]
fn node_validation_rejects_invalid_input_before_persistence() {
    let (_temp, store) = store();
    let original = store.nodes().unwrap();
    for (id, name, bin) in [
        (" bad", "ok", "acct"),
        ("node", "bad\nname", "acct"),
        ("node", "ok", "acct\0"),
    ] {
        let mut node = ManagedNode::new(id, name, NodeTarget::Local);
        node.acct_bin = Some(bin.into());
        assert!(upsert_node_with(&store, node).is_err());
    }
    assert_eq!(store.nodes().unwrap(), original);
}

#[test]
fn missing_explicit_annotations_path_reaches_local_doctor_and_quota() {
    let (temp, store) = store();
    let path = temp.path().join("missing.toml");
    let preferences = DesktopPreferences {
        magpie_annotations_path: Some(path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let transport = MockTransport::new(|_, request| {
        let command = request.args[3].to_str().unwrap();
        let data = match command {
            "status" => status_data(),
            "doctor" => doctor_data(),
            "quota" => quota_data(),
            "accounts" => accounts_data(),
            _ => unreachable!(),
        };
        Ok(output(0, &envelope(command, data)))
    });
    let snapshot = fleet_refresh_with(&preferences, &transport, &store.nodes().unwrap());
    assert!(snapshot.nodes[0].quota.ok && snapshot.nodes[0].doctor.ok);
    for (_, request) in transport.calls() {
        assert_eq!(request.args[1], "--config");
        assert_eq!(request.args[2], path.as_os_str());
    }
}

#[test]
fn annotation_save_rejects_a_retargeted_path_and_accepts_legacy_requests() {
    let (_dir, store) = store();
    let prefs = DesktopPreferences::default();
    let mut request: MagpieAnnotationsSaveRequest =
        serde_json::from_value(json!({"text": "annotations = []"})).unwrap();
    let original = save_checked_annotations(&store, &prefs, &request).unwrap();
    request.expected_path = Some(original.path.clone());
    save_checked_annotations(&store, &prefs, &request).unwrap();
    request.expected_path = Some("other.toml".into());
    request.text.clear();
    assert!(save_checked_annotations(&store, &prefs, &request).is_err());
    assert_eq!(store.read_magpie_annotations(&prefs).text, original.text);
}

#[test]
fn exact_agy_receipt_and_project_note_reject_mismatched_device_result() {
    let (_temp, store) = store();
    let node = store.nodes().unwrap().remove(0);
    let checked = CheckedDevice::new(&node, &DesktopPreferences::default());
    let attempt = "00000000-1234-4567-890a-abcdef012345";
    let other = "00000000-1234-4567-890a-abcdef012346";
    let result =
        MockTransport::static_output(0, &envelope("accounts", json!({"attempt":other})), "");
    let receipt = agy_login_receipt_with(&store, &result, &checked, attempt).unwrap();
    assert!(!receipt.ok);
    assert_eq!(result.calls().len(), 1);
    let never = MockTransport::new(|_, _| panic!("invalid attempt must not reach the device"));
    assert!(agy_login_receipt_with(&store, &never, &checked, "bad-id").is_err());
    let reply =
        MockTransport::static_output(0, &envelope("accounts", json!({"attempt":attempt})), "");
    assert!(
        agy_login_receipt_with(&store, &reply, &checked, attempt)
            .unwrap()
            .ok
    );
    let wrong = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({"project_id":"other-project","project_name":"Expected display"}),
        ),
        "",
    );
    assert!(
        !agy_project_note_with(
            &store,
            &wrong,
            &checked,
            "exact-project",
            Some("Expected display")
        )
        .unwrap()
        .ok
    );
    let wrong_name = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({"project_id":"exact-project","project_name":"Wrong display"}),
        ),
        "",
    );
    assert!(
        !agy_project_note_with(
            &store,
            &wrong_name,
            &checked,
            "exact-project",
            Some("Expected display")
        )
        .unwrap()
        .ok
    );
    let correct = MockTransport::static_output(
        0,
        &envelope(
            "accounts",
            json!({"project_id":"exact-project","project_name":"Expected display"}),
        ),
        "",
    );
    assert!(
        agy_project_note_with(
            &store,
            &correct,
            &checked,
            "exact-project",
            Some("Expected display")
        )
        .unwrap()
        .ok
    );
}

#[test]
fn typed_call_evidence_preserves_details_but_summary_never_echoes_raw_output() {
    use acct_transport::fleet::{CallCertainty, CallEvidence, CallSource, CallStage};
    let error = acct_protocol::ErrorInfo {
        code: "PREFLIGHT_BLOCKED".into(),
        message: "synthetic-private-path/secret".into(),
        details: Some(serde_json::json!({"reason":"fixture-denied"})),
    };
    let actual = CallEvidence {
        source: CallSource::Actual,
        certainty: CallCertainty::Partial,
        stage: CallStage::Response,
        command: Some("accounts".into()),
        host: None,
        generated_at: Some("2026-12-28T00:00:00Z".into()),
        received_at: Some("2026-12-28T00:00:01Z".into()),
        exit_code: Some(5),
        error: Some(error.clone()),
        warnings: vec!["synthetic-warning".into()],
    };
    let mut outcome: NodeCallOutcome<QuotaData> = NodeCallOutcome {
        evidence: vec![actual.clone()],
        ok: false,
        data: None,
        error: Some("synthetic-private-path/secret".into()),
        exit_code: Some(5),
    };
    let summary = call_failure(&outcome);
    assert!(summary.contains("部分"));
    assert!(!summary.contains("synthetic"));
    derived_evidence(
        &mut outcome.evidence,
        CallCertainty::Uncertain,
        CallStage::Boundary,
    );
    let summary = call_failure(&outcome);
    assert!(summary.contains("可能已执行") && summary.contains("勿重复操作"));
    assert_eq!(outcome.evidence[0], actual);
    assert_eq!(outcome.evidence[0].error, Some(error));
    assert_eq!(outcome.evidence[0].warnings, ["synthetic-warning"]);
    assert!(!summary.contains("synthetic"));
    let mut projected = outcome;
    derived_evidence(
        &mut projected.evidence,
        CallCertainty::NotDispatched,
        CallStage::Route,
    );
    assert!(call_failure(&projected).contains("未发送"));
}

#[test]
fn quota_context_rejects_same_labels_different_instance_and_mixed_fallback() {
    use acct_protocol::{HostEvidence, HostInfo};
    use acct_transport::fleet::{CallCertainty, CallEvidence, CallSource, CallStage};
    let a = HostInfo {
        hostname: "fixture".into(),
        os: "windows".into(),
        arch: "x64".into(),
        evidence: Some(HostEvidence {
            acct_version: "0.4.0".into(),
            instance_context: Some("a".repeat(64)),
            principal_context: Some("c".repeat(64)),
        }),
    };
    let mut b = a.clone();
    b.evidence.as_mut().unwrap().instance_context = Some("b".repeat(64));
    let call = |h: HostInfo| CallEvidence {
        source: CallSource::Actual,
        certainty: CallCertainty::ConfirmedSuccess,
        stage: CallStage::Response,
        command: Some("quota".into()),
        host: Some(h),
        generated_at: None,
        received_at: None,
        exit_code: Some(0),
        error: None,
        warnings: vec![],
    };
    let observations = vec![call(a.clone()), call(b.clone())];
    assert!(!quota_context_changed(Some(&a), &observations[..1]));
    assert!(quota_context_changed(Some(&a), &observations[1..]));
    assert!(quota_context_changed(None, &observations)); // independently acquired online/offline
    let mut out = NodeCallOutcome {
        evidence: observations.clone(),
        ok: true,
        data: Some(QuotaData::default()),
        error: None,
        exit_code: Some(0),
    };
    reject_quota_context(&mut out);
    assert!(!out.ok && out.data.is_none());
    assert_eq!(&out.evidence[..2], observations.as_slice());
    assert_eq!(out.evidence.last().unwrap().stage, CallStage::Boundary);
    assert_eq!(known_error_code("PRIVATECANARY123"), "UNCLASSIFIED");
}

#[test]
fn offline_fallback_does_not_resurrect_a_rejected_host_boundary() {
    use acct_transport::fleet::{CallCertainty, CallEvidence, CallSource, CallStage};
    let model = crate::model::Model::new(true);
    let node = model.nodes[0].clone();
    let mut snapshot = model.snapshot(&node.id).unwrap().clone();
    let a = snapshot.host.as_ref().unwrap().clone();
    let mut b = a.clone();
    b.evidence = Some(acct_protocol::HostEvidence {
        acct_version: "0.4.0".into(),
        instance_context: Some("b".repeat(64)),
        principal_context: Some("c".repeat(64)),
    });
    let actual = CallEvidence {
        source: CallSource::Actual,
        certainty: CallCertainty::ConfirmedSuccess,
        stage: CallStage::Response,
        command: Some("quota".into()),
        host: Some(b),
        generated_at: None,
        received_at: None,
        exit_code: Some(0),
        error: None,
        warnings: vec![],
    };
    snapshot.quota = NodeCallOutcome {
        evidence: vec![actual.clone()],
        ok: true,
        data: Some(QuotaData::default()),
        error: None,
        exit_code: Some(0),
    };
    assert!(quota_context_changed(Some(&a), &snapshot.quota.evidence));
    reject_quota_context(&mut snapshot.quota);
    let prior = snapshot.quota.evidence.clone();
    let transport = MockTransport::new(|_, _| {
        panic!("rejected device context must not send an offline fallback")
    });
    let prefs = DesktopPreferences {
        offline_codex_fallback: true,
        ..Default::default()
    };
    apply_offline_fallback(&prefs, &transport, &mut snapshot);
    assert!(transport.calls().is_empty());
    assert!(!snapshot.quota.ok && snapshot.quota.data.is_none());
    assert_eq!(snapshot.quota.evidence, prior);
}
