use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

use super::*;

const NOW: &str = "2026-12-10T06:00:00Z";
const CODEX_HOME: &str = "/example/slots/primary";

fn assert_round_trip<T: DeserializeOwned + Serialize>(wire: Value) -> T {
    let value: T = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&value).unwrap(), wire);
    value
}

fn host() -> HostInfo {
    HostInfo {
        hostname: "HOST".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        evidence: None,
    }
}

#[test]
fn host_evidence_is_additive_and_legacy_wire_stays_identical() {
    let old = json!({"hostname": "HOST", "os": "windows", "arch": "x86_64"});
    assert_eq!(assert_round_trip::<HostInfo>(old), host());
    let partial = json!({"hostname": "HOST", "os": "windows", "arch": "x86_64",
        "evidence": {"acct_version": "0.4.0", "instance_context": "a".repeat(64)}});
    let partial = assert_round_trip::<HostInfo>(partial);
    assert_eq!(partial.evidence.as_ref().unwrap().principal_context, None);
    assert_eq!(partial.relation(&partial), HostRelation::Weak);
    assert_eq!(host().relation(&partial), HostRelation::Changed);
    assert_eq!(partial.relation(&host()), HostRelation::Changed);
}

#[test]
fn host_relation_distinguishes_same_labels_but_different_execution_context() {
    let mut strong = host();
    strong.evidence = Some(HostEvidence {
        acct_version: "0.4.0".into(),
        instance_context: Some("a".repeat(64)),
        principal_context: Some("b".repeat(64)),
    });
    assert_eq!(strong.relation(&strong.clone()), HostRelation::Confirmed);
    assert_eq!(host().relation(&host()), HostRelation::Weak);
    for changed in [
        {
            let mut h = strong.clone();
            h.hostname = "OTHER".into();
            h
        },
        {
            let mut h = strong.clone();
            h.os = "linux".into();
            h
        },
        {
            let mut h = strong.clone();
            h.arch = "aarch64".into();
            h
        },
        {
            let mut h = strong.clone();
            h.evidence.as_mut().unwrap().acct_version = "0.4.1".into();
            h
        },
        {
            let mut h = strong.clone();
            h.evidence.as_mut().unwrap().instance_context = Some("c".repeat(64));
            h
        },
        {
            let mut h = strong.clone();
            h.evidence.as_mut().unwrap().principal_context = Some("d".repeat(64));
            h
        },
        {
            let mut h = strong.clone();
            h.evidence.as_mut().unwrap().principal_context = None;
            h
        },
        host(),
    ] {
        assert_eq!(strong.relation(&changed), HostRelation::Changed);
        assert_eq!(changed.relation(&strong), HostRelation::Changed);
    }
    // Empty or malformed context markers must not borrow strong semantics.
    let mut malformed = strong.clone();
    malformed.evidence.as_mut().unwrap().instance_context = Some(String::new());
    assert_eq!(malformed.relation(&malformed), HostRelation::Weak);
    let full = serde_json::to_value(&strong).unwrap();
    assert_eq!(assert_round_trip::<HostInfo>(full), strong);
}

#[test]
fn exit_codes_match_process_status() {
    let codes = [
        ExitCode::Success,
        ExitCode::GeneralError,
        ExitCode::ConfigOrArgError,
        ExitCode::PreflightBlocked,
        ExitCode::CredentialInvalid,
        ExitCode::PartialFailure,
    ];
    assert_eq!(codes.map(|code| code as u8), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn success_envelope_has_exact_keys_and_version() {
    let envelope = Envelope::success("quota", host(), NOW, QuotaData::default());
    let wire = json!({
        "schema_version": 1,
        "ok": true,
        "command": "quota",
        "host": { "hostname": "HOST", "os": "windows", "arch": "x86_64" },
        "generated_at": NOW,
        "data": { "codex": [], "agy": [], "magpie": null },
        "warnings": [],
        "error": null
    });
    assert_eq!(assert_round_trip::<Envelope<QuotaData>>(wire), envelope);
}

#[test]
fn failure_envelope_has_null_data_and_structured_error() {
    let error = ErrorInfo {
        code: error_codes::PREFLIGHT_BLOCKED.into(),
        message: "Codex desktop process is currently running".into(),
        details: Some(json!({ "pids": [12345] })),
    };
    let envelope = Envelope::<SwitchData>::failure("switch", host(), NOW, error, None);
    let wire = json!({
        "schema_version": 1,
        "ok": false,
        "command": "switch",
        "host": { "hostname": "HOST", "os": "windows", "arch": "x86_64" },
        "generated_at": NOW,
        "data": null,
        "warnings": [],
        "error": {
            "code": "PREFLIGHT_BLOCKED",
            "message": "Codex desktop process is currently running",
            "details": { "pids": [12345] }
        }
    });
    assert_eq!(assert_round_trip::<Envelope<SwitchData>>(wire), envelope);
}

#[test]
fn partial_failure_keeps_successful_results_and_warnings() {
    let data = assert_round_trip::<WarmupData>(json!({
        "results": [
            {
                "alias": "primary",
                "windows": {
                    "5h": { "remaining_pct": 98.0, "reset_at": NOW, "reset_in_secs": 0 },
                    "7d": { "remaining_pct": 72.0, "reset_at": null, "reset_in_secs": null }
                },
                "error": null
            },
            {
                "alias": "secondary",
                "windows": { "5h": null, "7d": null },
                "error": { "code": "CREDENTIAL_INVALID", "message": "Login required", "details": null }
            }
        ]
    }));
    let error = ErrorInfo {
        code: error_codes::PARTIAL_FAILURE.into(),
        message: "One account failed".into(),
        details: None,
    };
    let mut envelope = Envelope::failure("warmup", host(), NOW, error, Some(data));
    envelope.warnings.push("Secondary needs login".into());
    let wire = serde_json::to_value(&envelope).unwrap();
    assert_eq!(wire["ok"], false);
    assert_eq!(wire["error"]["code"], "PARTIAL_FAILURE");
    assert_eq!(wire["data"]["results"][0]["alias"], "primary");
    assert_eq!(
        wire["data"]["results"][1]["error"]["code"],
        "CREDENTIAL_INVALID"
    );
    assert_eq!(wire["warnings"], json!(["Secondary needs login"]));
    assert_eq!(assert_round_trip::<Envelope<WarmupData>>(wire), envelope);
}

#[test]
fn quota_payload_matches_all_provider_keys() {
    let quota = assert_round_trip::<QuotaData>(json!({
        "codex": [{
            "alias": "primary",
            "scope": "headless",
            "codex_home": CODEX_HOME,
            "email": "user@example.com",
            "plan": "plus",
            "source": "live_rpc",
            "snapshot_at": NOW,
            "ordinary_usage_allowed": true,
            "windows": {
                "5h": { "remaining_pct": 82.0, "reset_at": "2026-12-10T09:15:00Z", "reset_in_secs": 11700 },
                "7d": { "remaining_pct": 64.0, "reset_at": "2026-12-15T00:00:00Z", "reset_in_secs": 410400 }
            },
            "fallback_reason": null,
            "error": null
        }],
        "agy": [{
            "alias": "active",
            "active": true,
            "source": "agy_usage_cli",
            "agy_version": "1.5.27",
            "snapshot_at": NOW,
            "buckets": {
                "gemini_5h": { "remaining_pct": 76.5, "reset_at": "2026-12-10T08:13:57Z", "reset_in_secs": 8037 },
                "gemini_weekly": { "remaining_pct": 12.2, "reset_at": "2026-12-14T11:11:53Z", "reset_in_secs": 364313 },
                "third_party_5h": { "remaining_pct": 100.0, "reset_at": null, "reset_in_secs": null },
                "third_party_weekly": { "remaining_pct": 50.0, "reset_at": "2026-12-14T11:15:20Z", "reset_in_secs": 364520 }
            },
            "error": null
        }],
        "magpie": {
            "gateway": "http://gateway.example:3425/v1",
            "models": ["auto/deepseek-v4.1-flash"],
            "quotas": [{
                "provider": "workbuddy-ai",
                "name": "pool-1",
                "kind": "pool",
                "plan": "standard",
                "read_at": NOW,
                "windows": [{
                    "name": "24h-promo",
                    "used": 5000000,
                    "remaining": 95000000,
                    "limit": 100000000,
                    "unit": "tokens",
                    "display": "95M / 100M",
                    "resets_at": "2026-12-11T00:00:00Z",
                    "aside": false
                }],
                "error": null
            }],
            "annotations": [{
                "model": "auto/deepseek-v4.1-flash",
                "multiplier": "0x",
                "promo_until": "2026-12-14",
                "note": "Limited-time promo",
                "source": "annotated"
            }],
            "error": null
        }
    }));

    assert_eq!(quota.codex[0].source, CodexQuotaSource::LiveRpc);
    assert_eq!(quota.codex[0].scope, AccountScope::Headless);
    assert_eq!(quota.agy[0].source, AgyQuotaSource::AgyUsageCli);
    assert!(quota.magpie_gateways.is_empty());
    assert_eq!(quota.magpie.as_ref().unwrap().gateway_name, None);
    assert_eq!(
        quota.magpie.unwrap().annotations[0].source,
        MagpieAnnotationSource::Annotated
    );
    assert!(serde_json::from_value::<MagpieAnnotationSource>(json!("live")).is_err());
    assert!(serde_json::from_value::<AgyQuotaSource>(json!("error")).is_err());
}

#[test]
fn magpie_gateways_round_trip_with_optional_names() {
    let status = assert_round_trip::<MagpieStatus>(json!({
        "configured": true,
        "gateway": "https://office.example/v1",
        "error": null,
        "gateways": [
            {"url": "https://office.example/v1", "name": "Office"},
            {"url": "http://localhost:3425/v1"}
        ]
    }));
    assert_eq!(status.gateway.as_ref(), Some(&status.gateways[0].url));
    assert_eq!(status.gateways[1].name, None);

    let first = json!({
        "gateway": "https://office.example/v1",
        "gateway_name": "Office",
        "models": ["auto/example"],
        "quotas": [],
        "annotations": [],
        "error": null
    });
    let quota = assert_round_trip::<QuotaData>(json!({
        "codex": [],
        "agy": [],
        "magpie": first,
        "magpie_gateways": [
            first,
            {
                "gateway": "http://localhost:3425/v1",
                "models": [],
                "quotas": [],
                "annotations": [],
                "error": null
            }
        ]
    }));
    assert_eq!(quota.magpie.as_ref(), quota.magpie_gateways.first());
    assert_eq!(quota.magpie_gateways[1].gateway_name, None);
}

#[test]
fn codex_quota_keeps_fallback_and_unavailable_fields() {
    let cache = json!({
        "alias": "desktop",
        "scope": "desktop",
        "codex_home": "/example/desktop",
        "email": null,
        "plan": null,
        "source": "rollout_cache",
        "snapshot_at": NOW,
        "ordinary_usage_allowed": null,
        "windows": {
            "5h": { "remaining_pct": 25.0, "reset_at": null, "reset_in_secs": null },
            "7d": null
        },
        "fallback_reason": "RPC timeout",
        "error": null
    });
    assert_eq!(
        assert_round_trip::<CodexQuotaEntry>(cache.clone()).source,
        CodexQuotaSource::RolloutCache
    );
    let mut failed = cache;
    failed["snapshot_at"] = Value::Null;
    failed["windows"]["5h"] = Value::Null;
    failed["error"] =
        json!({ "code": "IO_ERROR", "message": "Snapshot unavailable", "details": null });
    assert_eq!(
        assert_round_trip::<CodexQuotaEntry>(failed).source,
        CodexQuotaSource::RolloutCache
    );
    assert!(serde_json::from_value::<CodexQuotaSource>(json!("error")).is_err());
}

#[test]
fn status_includes_provider_and_recovery_health() {
    assert_round_trip::<StatusData>(json!({
        "providers": {
            "codex": { "active": "desktop", "headless_slots": [{ "alias": "primary", "codex_home": CODEX_HOME }] },
            "agy": { "active": "daily" },
            "magpie": { "configured": true, "gateway": "http://gateway.example:3425/v1", "error": null }
        },
        "recovery_required": true,
        "pending_transactions": [{ "provider": "codex", "id": "txn-1", "stage": "prepared" }],
        "services": [{ "name": "antigravity-cli-daemon", "running": true }],
        "processes": [{ "name": "codex", "running": true, "pids": [12345] }]
    }));
}

#[test]
fn doctor_includes_all_documented_check_kinds() {
    let checks: Vec<Value> = [
        "codex_binary",
        "codex_version",
        "agy_binary",
        "agy_version",
        "headless_codex_config",
        "desktop_sqlite_schema",
        "pi_magpie_config",
        "legacy_conflicts",
        "pending_transactions",
    ]
    .into_iter()
    .map(|check| {
        if check == "agy_version" {
            return json!({
                "check": check,
                "status": "fail",
                "message": "Upgrade AGY",
                "details": { "installed": "1.5.26", "required": "1.5.27" }
            });
        }
        json!({ "check": check, "status": "pass", "message": "Ready", "details": null })
    })
    .collect();
    assert_round_trip::<DoctorData>(json!({ "checks": checks }));
}

#[test]
fn jobs_use_documented_binding_keys() {
    assert_round_trip::<JobsListData>(json!({
        "bindings": [
            { "job_id": "job-1", "provider": "codex", "alias": "primary", "home_dir": CODEX_HOME, "created_at": NOW },
            { "job_id": "job-2", "provider": "agy", "alias": "daily", "home_dir": "/example/agy/slot-1", "sub": "google-sub", "credential_id": "slot-1", "created_at": NOW }
        ]
    }));
    let legacy: JobsListData = serde_json::from_value(json!({
        "bindings": [{ "job_id": "legacy-1", "alias": "primary", "codex_home": CODEX_HOME, "created_at": NOW }]
    }))
    .unwrap();
    assert_eq!(legacy.bindings[0].provider, AccountProvider::Codex);
    assert_eq!(legacy.bindings[0].home_dir, CODEX_HOME);
    assert_eq!(legacy.bindings[0].sub, None);
    assert_eq!(legacy.bindings[0].credential_id, None);
    assert_eq!(legacy.bindings[0].resume_command, None);
}

#[test]
fn wave3_types_round_trip_with_backward_compat() {
    assert_round_trip::<ScheduleWarmupData>(json!({
        "enabled": true,
        "backend": "schtasks",
        "task_name": "AccountSwitcher-Warmup-Codex",
        "interval_mins": 240,
        "all": true,
        "accounts": []
    }));
    let reset = assert_round_trip::<ScheduleWarmupData>(json!({
        "after_reset": true,
        "jitter_mins": 70,
        "enabled": true,
        "backend": "schtasks",
        "task_name": "AccountSwitcher-Warmup-Codex",
        "interval_mins": 5,
        "all": false,
        "accounts": ["isolated"]
    }));
    assert!(reset.after_reset);
    assert_round_trip::<WakeupPlanData>(json!({
        "jobs": [{
            "job_id": "codex-1",
            "provider": "codex",
            "alias": "cw",
            "home_dir": CODEX_HOME,
            "created_at": NOW,
            "slot_available": false,
            "remaining_pct": 0.0,
            "earliest_reset_at": NOW,
            "wait_secs": 1200,
            "resume_command": "acct run codex --for-job codex-1 -- cospan continue --id codex-1 --wait",
            "restart_hint": "acct run codex backup -- cospan restart codex-1",
            "alternative_alias": "981209"
        }],
        "accounts": [{
            "provider": "codex",
            "alias": "981209",
            "scope": "headless",
            "available": true,
            "remaining_pct": 75.0,
            "reset_at": NOW,
            "reset_in_secs": 1200
        }],
        "earliest_reset_at": NOW,
        "wait_secs": 1200
    }));
}

#[test]
fn accounts_support_untagged_lists_and_every_action() {
    let list = assert_round_trip::<AccountsData>(json!({
        "accounts": [{
            "provider": "codex", "alias": "primary", "scope": "headless",
            "codex_home": CODEX_HOME, "email": "user@example.com", "active": true
        }]
    }));
    assert!(matches!(list, AccountsData::List(_)));
    for action in ["login", "save", "import", "verify", "rename", "remove"] {
        let result = assert_round_trip::<AccountsData>(json!({
            "action": action,
            "provider": "agy",
            "alias": "primary",
            "scope": null,
            "previous_alias": (action == "rename").then_some("old"),
            "verified": (action == "verify").then_some(true)
        }));
        assert!(matches!(result, AccountsData::Action(_)));
    }
}

#[test]
fn imported_aliases_are_optional_and_preserve_exact_names() {
    let data = assert_round_trip::<AccountsData>(json!({
        "action": "import",
        "provider": "agy",
        "alias": "one, two, three",
        "scope": null,
        "previous_alias": null,
        "verified": null,
        "imported_aliases": ["one, two", "three"]
    }));
    let AccountsData::Action(action) = data else {
        panic!("expected import receipt");
    };
    assert_eq!(action.imported_aliases.unwrap(), ["one, two", "three"]);
}

#[test]
fn switch_and_recover_payloads_keep_action_details() {
    assert_round_trip::<SwitchData>(json!({
        "dry_run": true,
        "provider": "codex",
        "target_alias": "primary",
        "scope": "headless-default",
        "state_backend": "sqlite",
        "actions": ["Set default headless slot"],
        "rollback_available": true
    }));
    assert_round_trip::<RecoverData>(json!({
        "provider": "agy",
        "recovered": true,
        "status": "rolled_back",
        "message": "Restored previous slot",
        "details": { "transaction_id": "txn-2" }
    }));
}

#[test]
fn service_supports_every_documented_action() {
    for action in [
        "status",
        "start",
        "stop",
        "restart",
        "logs",
        "upgrade",
        "enable_linger",
    ] {
        assert_round_trip::<ServiceData>(json!({
            "action": action,
            "service": { "name": "antigravity-cli-daemon", "running": action != "stop" },
            "version": "1.5.27",
            "logs": if action == "logs" { vec!["Service ready"] } else { vec![] }
        }));
    }
}

#[test]
fn safe_agy_action_url_enforces_shared_host_and_param_policy() {
    assert_eq!(
        safe_agy_action_url("https://accounts.google.com/v3/signin/challenge?hl=en&pli=1"),
        Some("https://accounts.google.com/v3/signin/challenge?hl=en&pli=1".into())
    );
    for rejected in [
        "http://accounts.google.com/challenge",
        "https://evil.example.com/challenge",
        "https://user@accounts.google.com/challenge",
        "https://accounts.google.com:8443/challenge",
        "https://accounts.google.com/challenge?state=abc",
        "https://accounts.google.com/challenge?rapt=xyz",
        "https://accounts.google.com/challenge?session=123",
        "https://accounts.google.com/challenge?client_secret=123",
        "https://accounts.google.com/challenge?accessToken=123",
        "https://accounts.google.com/challenge?refreshToken=123",
        "https://accounts.google.com/challenge?%72%61%70%74=123",
        "https://accounts.google.com/challenge#access_token=tok",
        "https://accounts.google.com/challenge?q=ya29.secret",
        "https://accounts.google.com/ya29.secret/challenge",
        "https://accounts.google.com/ya29.secret/../challenge",
    ] {
        assert_eq!(safe_agy_action_url(rejected), None, "{rejected}");
    }
}

#[test]
fn quota_provider_failures_are_optional_and_keep_structured_details() {
    let data = assert_round_trip::<QuotaData>(json!({
        "codex": [], "agy": [], "magpie": null,
        "codex_error": {"code":"INVALID_CONFIG", "message":"Bad slot","details":null},
        "agy_error": {"code":"PREFLIGHT_BLOCKED", "message":"Busy", "details":{"count":1}}
    }));
    assert_eq!(data.codex_error.unwrap().code, error_codes::INVALID_CONFIG);
    assert_eq!(data.agy_error.unwrap().details.unwrap()["count"], 1);
}
