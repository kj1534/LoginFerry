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
        (
            0,
            "cwd",
            json!("//remote/share/project"),
            "workdir_unavailable",
        ),
        (1, "turn_id", json!("different-start"), "turn_unconfirmed"),
        (3, "reason", json!("replaced"), "turn_unconfirmed"),
        (3, "reason", json!("budget_limited"), "turn_unconfirmed"),
        (3, "reason", json!("review_ended"), "turn_unconfirmed"),
        (3, "reason", json!("user_stopped"), "turn_unconfirmed"),
        (3, "root_turn_id", json!("other-root"), "turn_unconfirmed"),
        (1, "root_turn_id", json!("other-root"), "turn_unconfirmed"),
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

#[test]
fn follow_up_receipt_requires_ordered_input_binding_and_consistent_complete_tail() {
    use crate::codex::resume::{confirmed_follow_up, FOLLOW_UP};
    let event = |payload| json!({"type":"event_msg","payload":payload});
    let start = event(json!({"type":"task_started","turn_id":"turn-2"}));
    let implicit = event(json!({"type":"user_message","message":FOLLOW_UP}));
    let explicit = event(json!({"type":"user_message","message":FOLLOW_UP,"turn_id":"turn-2"}));
    let different_id = event(json!({"type":"user_message","message":FOLLOW_UP,"turn_id":"turn-3"}));
    let different_input =
        event(json!({"type":"user_message","message":"different synthetic input"}));
    let other_start = event(json!({"type":"task_started","turn_id":"turn-3"}));
    let complete = event(json!({"type":"task_complete","turn_id":"turn-2"}));
    let other_complete = event(json!({"type":"task_complete","turn_id":"turn-3"}));
    let aborted = event(json!({"type":"turn_aborted","turn_id":"turn-2","reason":"interrupted"}));
    let check = |records: &[&Value]| {
        let raw = records
            .iter()
            .map(|record| format!("{record}\n"))
            .collect::<String>();
        confirmed_follow_up(raw.as_bytes(), "turn-1")
    };

    assert!(check(&[&start, &implicit]));
    assert!(check(&[&explicit, &start])); // an explicit ID can be matched forward
    assert!(!check(&[&implicit, &start]));
    assert!(!check(&[&different_id, &start]));
    assert!(!check(&[&start, &different_id]));
    assert!(!check(&[&start, &implicit, &different_input]));
    assert!(!check(&[&start, &implicit, &other_start]));
    assert!(!check(&[&start, &implicit, &other_complete]));
    assert!(!check(&[&start, &implicit, &aborted]));
    assert!(!check(&[&start, &implicit, &complete, &implicit]));
    let accounting = event(json!({"type":"token_count"}));
    assert!(check(&[&start, &implicit, &complete, &accounting]));
    // An incomplete trailing JSON record has no evidentiary value yet.
    let partial = format!("{start}\n{implicit}\n{{\"type\":");
    assert!(confirmed_follow_up(partial.as_bytes(), "turn-1"));
}

#[derive(Clone, Copy)]
enum FakeOutcome {
    Started,
    Refused,
    StartOnly,
    DifferentInput,
    FailedAfterStart,
}

fn fake_exec(fixture: &Fixture, mode: FakeOutcome) -> PathBuf {
    let start = !matches!(mode, FakeOutcome::Refused);
    let input = !matches!(mode, FakeOutcome::Refused | FakeOutcome::StartOnly);
    let failed = matches!(mode, FakeOutcome::Refused | FakeOutcome::FailedAfterStart);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let exec = fixture.tmp.path().join("synthetic-follow-up");
        let mut script = String::from("#!/bin/sh\nset -e\nprintf '%s\\n' \"$@\" >> called\n");
        if start {
            script.push_str(r#"printf '%s\n' '{"type":"event_msg","payload":{"type":"task_started","turn_id":"turn-2"}}' >> "$CODEX_HOME"/sessions/2026/01/01/rollout-2026-01-01T01-01-01-01234567-89ab-cdef-abcd-1234567890ab.jsonl
"#);
        }
        if input {
            let text = if matches!(mode, FakeOutcome::DifferentInput) {
                "different synthetic input"
            } else {
                "$7"
            };
            script.push_str(&format!(
                "printf '{{\"type\":\"event_msg\",\"payload\":{{\"type\":\"user_message\",\"message\":\"%s\"}}}}\\n' \"{text}\" >> \"$CODEX_HOME\"/sessions/2026/01/01/rollout-2026-01-01T01-01-01-{ID}.jsonl\n"
            ));
        }
        script.push_str(if failed { "exit 42\n" } else { "exit 0\n" });
        fs::write(&exec, script).unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o700)).unwrap();
        exec
    }
    #[cfg(windows)]
    {
        let exec = fixture.tmp.path().join("synthetic-follow-up.cmd");
        let mut script = String::from("@echo off\r\necho %*>>called\r\n");
        if start {
            script.push_str(&format!(
                ">>\"%CODEX_HOME%\\sessions\\2026\\01\\01\\rollout-2026-01-01T01-01-01-{ID}.jsonl\" echo {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_started\",\"turn_id\":\"turn-2\"}}}}\r\n"
            ));
        }
        if input {
            let text = if matches!(mode, FakeOutcome::DifferentInput) {
                "different synthetic input"
            } else {
                "%~7"
            };
            script.push_str(&format!(
                ">>\"%CODEX_HOME%\\sessions\\2026\\01\\01\\rollout-2026-01-01T01-01-01-{ID}.jsonl\" echo {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"user_message\",\"message\":\"{text}\"}}}}\r\n"
            ));
        }
        script.push_str(if failed {
            "exit /b 42\r\n"
        } else {
            "exit /b 0\r\n"
        });
        fs::write(&exec, script).unwrap();
        exec
    }
}

#[test]
fn launch_requires_matching_switch_unchanged_thread_and_never_retries_unknown_outcome() {
    use crate::codex::resume::execute_with;
    use FakeOutcome::*;
    // The creator may match either complete login. Native refusal is not
    // overridden, even when account_scoped is recorded in the source.
    for (creator, mode, confirmed) in [
        ("alpha", Started, true),
        ("alpha", Refused, false),
        ("beta", Started, true),
        ("alpha", StartOnly, false),
        ("alpha", DifferentInput, false),
        ("alpha", FailedAfterStart, false),
    ] {
        let fixture = Fixture::new(StateBackend::Json);
        let path = rollout(&fixture, |rows| {
            let meta = &mut rows[0]["payload"];
            meta["creator_user_id"] = json!(format!("user-{creator}"));
            meta["creator_account_id"] = json!(creator);
            meta["account_scoped"] = json!(true);
        });
        let original = fs::read(&path).unwrap();
        let service = &fixture.service;
        let exec = fake_exec(&fixture, mode);
        assert!(exec.is_absolute());
        let marker = fixture.tmp.path().join("called");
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

        fs::write(&path, &original).unwrap();
        // The guard runs immediately before the second check. Change content
        // without changing file length at that boundary.
        let race_path = path.clone();
        let mut changed = original.clone();
        let offset = changed
            .windows(b"private original prompt".len())
            .position(|w| w == b"private original prompt")
            .unwrap();
        changed[offset] = b'P';
        let guarded = fixture.restart(StateBackend::Json, move || {
            fs::write(&race_path, &changed)?;
            Ok(())
        });
        assert!(execute_with(
            &guarded,
            "Beta",
            ID,
            "turn-1",
            &candidate.confirmation,
            Some(&exec)
        )
        .is_err());
        assert!(!marker.exists());
        fs::write(&path, &original).unwrap();
        let result = submit("Beta", &candidate.confirmation).unwrap();
        assert_eq!(result.confirmed, confirmed);
        let args = fs::read_to_string(&marker).unwrap();
        #[cfg(unix)]
        assert!(args.contains(&format!("exec\n--json\nresume\n{ID}\n")));
        #[cfg(windows)]
        assert!(args.contains(&format!("exec --json resume {ID}")));
        assert!(!args.contains("private original prompt"));
        assert!(!args.contains("cli_resume_account_check"));
        assert!(fs::read(&path).unwrap().starts_with(&original));
        assert!(submit("Beta", &candidate.confirmation).is_err());
        assert_eq!(args, fs::read_to_string(&marker).unwrap());
    }
}

#[test]
fn duplicate_rollout_id_is_ambiguous_even_when_one_file_is_old() {
    use crate::codex::resume::execute_with;
    let fixture = Fixture::new(StateBackend::Json);
    let path = rollout(&fixture, |_| {});
    let dir = fixture.service.home.join("sessions/2025/12/31");
    fs::create_dir_all(&dir).unwrap();
    let duplicate = dir.join(path.file_name().unwrap());
    let duplicate_old = || {
        fs::copy(&path, &duplicate).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&duplicate)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(48 * 3600)),
            )
            .unwrap();
    };
    duplicate_old();
    let plan = plan_for(&fixture.service, "Beta").unwrap();
    assert!(plan.candidates.is_empty());
    assert!(plan
        .skipped
        .iter()
        .any(|s| s.thread_id == ID && s.reason == "ambiguous_rollout"));
    fs::remove_file(&duplicate).unwrap();
    let candidate = plan_for(&fixture.service, "Beta")
        .unwrap()
        .candidates
        .remove(0);
    fixture.switch("Beta");
    duplicate_old();
    let exec = fake_exec(&fixture, FakeOutcome::Started);
    assert!(execute_with(
        &fixture.service,
        "Beta",
        ID,
        "turn-1",
        &candidate.confirmation,
        Some(&exec)
    )
    .is_err());
    assert!(!fixture.tmp.path().join("called").exists());
}
