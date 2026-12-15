use super::*;
use crate::codex::resume::plan_for;
use chrono::Utc;
use std::path::PathBuf;

const ID: &str = "01234567-89ab-cdef-abcd-1234567890ab";

fn rollout(f: &Fixture, update: impl FnOnce(&mut [Value])) -> PathBuf {
    let dir = f.service.home.join("sessions/2026/01/01");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("rollout-2026-01-01T01-01-01-{ID}.jsonl"));
    let mut rows = [
        json!({"type":"session_meta","payload":{
            "source":"vscode","originator":"Codex Desktop","id":ID,"session_id":ID,"creator_user_id":"user-alpha","creator_account_id":"alpha","cwd":f.tmp.path()
        }}),
        json!({"type":"event_msg","payload":{"type":"task_started","turn_id":"turn-1"}}),
        json!({"type":"response_item","payload":{"type":"message","text":"private original prompt"}}),
        json!({"type":"event_msg","timestamp":Utc::now().to_rfc3339(),"payload":{"type":"turn_aborted","reason":"interrupted","turn_id":"turn-1"}}),
    ];
    update(&mut rows);
    fs::write(
        &path,
        rows.iter().map(|r| format!("{r}\n")).collect::<String>(),
    )
    .unwrap();
    path
}

#[test]
fn plans_only_confirmed_desktop_interruptions_from_one_matched_owner() {
    let fixture = Fixture::new(StateBackend::Json);
    let service = &fixture.service;
    let before = fixture.targets();
    rollout(&fixture, |_| {});
    let plan = plan_for(service, "Beta").unwrap();
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].thread_id, ID);
    assert!(!serde_json::to_string(&plan)
        .unwrap()
        .contains("private original prompt"));
    for (index, key, bad, reason) in [
        (
            0,
            "creator_user_id",
            json!("user-beta"),
            "identity_mismatch",
        ),
        (0, "creator_account_id", json!("beta"), "identity_mismatch"),
        (0, "creator_user_id", json!("another"), "identity_mismatch"),
        (0, "creator_account_id", Value::Null, "identity_unknown"),
        (
            0,
            "parent_thread_id",
            json!("parent"),
            "unsupported_session",
        ),
        (0, "cwd", json!("../project"), "workdir_unavailable"),
        (1, "turn_id", json!("different-start"), "turn_unconfirmed"),
        (3, "reason", json!("replaced"), "turn_unconfirmed"),
        (3, "reason", json!("budget_limited"), "turn_unconfirmed"),
        (3, "turn_id", Value::Null, "turn_unconfirmed"),
        (3, "type", json!("user_message"), "turn_unconfirmed"),
    ] {
        rollout(&fixture, |rows| rows[index]["payload"][key] = bad);
        let plan = plan_for(service, "Beta").unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.skipped[0].reason, reason);
    }
    rollout(&fixture, |rows| {
        rows[0]["payload"]["creator_user_id"] = json!("user-other");
        rows[0]["payload"]["creator_account_id"] = json!("other");
    });
    let plan = plan_for(service, "Beta").unwrap();
    assert!(plan.candidates.is_empty());
    assert_eq!(plan.skipped[0].reason, "identity_mismatch");
    rollout(&fixture, |rows| {
        rows[3]["payload"]["type"] = json!("task_complete")
    });
    let empty = plan_for(service, "Beta").unwrap();
    assert!(empty.candidates.is_empty() && empty.skipped.is_empty());
    assert!(before == fixture.targets());
}

#[test]
fn ignores_only_accounting_and_settings_after_a_definite_terminal_record() {
    use std::io::Write;
    let fixture = Fixture::new(StateBackend::Json);
    for terminal in ["task_complete", "turn_aborted"] {
        let path = rollout(&fixture, |rows| {
            rows[3]["payload"]["type"] = json!(terminal)
        });
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(
            file,
            "{}",
            json!({"type":"token_usage_record","payload":{}})
        )
        .unwrap();
        for kind in ["token_count", "thread_settings_applied"] {
            writeln!(
                file,
                "{}",
                json!({"type":"event_msg","payload":{"type":kind}})
            )
            .unwrap();
        }
        let plan = plan_for(&fixture.service, "Beta").unwrap();
        assert_eq!(
            plan.candidates.len(),
            usize::from(terminal == "turn_aborted")
        );
        assert!(plan.skipped.is_empty());
        writeln!(
            file,
            "{}",
            json!({"type":"event_msg","payload":{"type":"task_started","turn_id":"new"}})
        )
        .unwrap();
        let plan = plan_for(&fixture.service, "Beta").unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.skipped[0].reason, "turn_unconfirmed");
    }
}

#[cfg(unix)]
#[test]
fn launch_requires_matching_switch_unchanged_thread_and_never_retries_unknown_outcome() {
    use crate::codex::resume::execute_with;
    use std::os::unix::fs::PermissionsExt;
    // A switch away from the creator can be refused by native CLI policy.
    // Switching back is also valid even though the current login differs.
    for (creator, confirmed) in [("alpha", true), ("alpha", false), ("beta", true)] {
        let fixture = Fixture::new(StateBackend::Json);
        let path = rollout(&fixture, |rows| {
            let meta = &mut rows[0]["payload"];
            meta["creator_user_id"] = json!(format!("user-{creator}"));
            meta["creator_account_id"] = json!(creator);
            meta["account_scoped"] = json!(true);
        });
        let original = fs::read(&path).unwrap();
        let service = &fixture.service;
        let exec = fixture.tmp.path().join("synthetic-follow-up");
        let marker = fixture.tmp.path().join("called");
        let mut script = String::from("#!/bin/sh\nset -e\nprintf '%s\\n' \"$@\" >> called\n");
        if confirmed {
            script.push_str(r#"printf '%s\n' '{"type":"event_msg","payload":{"type":"task_started","turn_id":"turn-2"}}' >> "$CODEX_HOME"/sessions/2026/01/01/rollout-2026-01-01T01-01-01-01234567-89ab-cdef-abcd-1234567890ab.jsonl
"#);
        } else {
            script.push_str("exit 42\n");
        }
        fs::write(&exec, script).unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o700)).unwrap();
        let candidate = plan_for(service, "Beta").unwrap().candidates.remove(0);
        let submit = |target: &str, confirmation: &str| {
            execute_with(service, target, ID, "turn-1", confirmation, Some(&exec))
        };
        assert!(submit("Beta", &candidate.confirmation).is_err());
        fixture.switch("Beta");
        assert!(submit("Alpha", &candidate.confirmation).is_err());
        assert!(submit("Beta", "stale").is_err());
        fs::write(
            &path,
            [original.as_slice(), b"{\"type\":\"event_msg\"}\n"].concat(),
        )
        .unwrap();
        assert!(submit("Beta", &candidate.confirmation).is_err());
        assert!(!marker.exists());
        fs::write(&path, &original).unwrap();
        let result = submit("Beta", &candidate.confirmation).unwrap();
        assert_eq!(result.confirmed, confirmed);
        let args = fs::read_to_string(&marker).unwrap();
        assert!(args.contains(&format!("exec\n--json\nresume\n{ID}\n")));
        assert!(!args.contains("private original prompt"));
        assert!(!args.contains("cli_resume_account_check"));
        assert!(fs::read(&path).unwrap().starts_with(&original));
        assert!(submit("Beta", &candidate.confirmation).is_err());
        assert_eq!(args, fs::read_to_string(&marker).unwrap());
    }
}
