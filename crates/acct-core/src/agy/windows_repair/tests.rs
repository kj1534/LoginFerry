use super::*;
use std::{
    cell::{Cell, RefCell},
    time::Duration,
};
use tempfile::TempDir;

#[derive(Default)]
struct MockCred {
    blob: RefCell<Option<Vec<u8>>>,
    reads: Cell<u32>,
}
impl WindowsCredStore for MockCred {
    fn read(&self, _: &str) -> Result<Option<Vec<u8>>, CoreError> {
        panic!("file-only repair must not read WCM")
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), CoreError> {
        panic!("repair must not write WCM")
    }
    fn delete(&self, _: &str) -> Result<(), CoreError> {
        panic!("repair must not delete WCM")
    }
}
#[derive(Default)]
struct MockProcesses<'a> {
    running: Cell<bool>,
    hook: Option<&'a dyn Fn() -> Result<(), CoreError>>,
}
impl WindowsProcessControl for MockProcesses<'_> {
    fn list_processes(&self) -> Result<Vec<windows::WindowsProcessInfo>, CoreError> {
        if let Some(hook) = self.hook {
            hook()?;
        }
        Ok(if self.running.get() {
            vec![windows::WindowsProcessInfo {
                pid: 123,
                creation_time: 124,
                parent_pid: 0,
                name: "antigravity.exe".into(),
                image_path: "C:\\fixture\\antigravity.exe".into(),
            }]
        } else {
            vec![]
        })
    }
    fn terminate(&self, _: &windows::WindowsStopTarget) -> Result<(), CoreError> {
        panic!("repair must not terminate AGY")
    }
    fn sleep(&self, _: Duration) {
        panic!("repair must not wait for a process")
    }
    fn now_millis(&self) -> u64 {
        0
    }
}
fn mode() -> ConfiguredFileMode {
    ConfiguredFileMode::Enabled
}
fn mock_token(
    refresh: &str,
    sub: &str,
    email: &str,
    project: &str,
    region: &str,
) -> AgyOAuthTokenFile {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({"sub":sub})).unwrap());
    slots::parse_cli_token(&serde_json::to_vec(&serde_json::json!({"id_token_email":email,"id_token":format!("synthetic.{payload}.sig"),"auth_method":"gcp","project_id":project,"location":region,"token":{"refresh_token":refresh,"access_token":"synthetic-access","expiry":"2025-01-01T00:00:00Z"}})).unwrap()).unwrap()
}
struct Fixture {
    _temp: TempDir,
    paths: Paths,
    selected: String,
    token: AgyOAuthTokenFile,
    sources: [Vec<u8>; 2],
}
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let paths = Paths::from_dirs(home, temp.path().join("data"), None, None)
        .with_agy_app_storage(Some(temp.path().join("app.json")));
    let selected = mock_token(
        "saved-target",
        "three",
        "target@example.test",
        "fixture-target",
        "eu",
    );
    let mut vault = AgyVault::default();
    let selected_id = vault
        .archive_outgoing_slot("three", None, selected.clone())
        .unwrap();
    vault.accounts[0].alias = "chosen".into();
    vault.credentials[0].health = CredentialHealth::Valid;
    AgyStore::new(&paths).save(&vault).unwrap();
    let source1 = mock_token("source-cli", "one", "one@example.test", "fixture-cli", "us");
    let source2 = mock_token(
        "source-desktop",
        "two",
        "two@example.test",
        "fixture-desktop",
        "global",
    );
    let raw = [
        encode_json(&source1).unwrap(),
        encode_json(&source2).unwrap(),
    ];
    for (p, bytes) in file_paths(&paths).iter().zip(&raw) {
        atomic_write(p, bytes).unwrap();
    }
    atomic_write(&paths.agy_app_storage_path().unwrap(),br#"{"agy.onboarding.lastLoginUsername":"synthetic-old","agy.onboarding.lastLoginIsGcpTos":"false","untouched":42}"#).unwrap();
    Fixture {
        _temp: temp,
        paths,
        selected: selected_id,
        token: selected,
        sources: raw,
    }
}
fn prepare_plan(f: &Fixture, c: &MockCred, p: &MockProcesses<'_>) -> AgyRepairPlan {
    prepare(&f.paths, &f.selected, c, p, StorageMode::FileOnly, mode).unwrap()
}
fn verify_old_sources(f: &Fixture) {
    assert_eq!(sources(&f.paths).unwrap(), f.sources);
}
fn assert_vault_grants(f: &Fixture, n: usize) {
    let v = AgyStore::new(&f.paths).load().unwrap();
    assert_eq!(v.credentials.len(), n);
    if n == 3 {
        verify_preserved(&v, &f.sources).unwrap();
    }
    assert_eq!(v.slot(&f.selected).unwrap().token_payload, f.token);
}

#[test]
fn roster_remains_read_only_even_when_conflicting_or_running() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    p.running.set(true);
    let before = required_bytes(&vault_path(&f.paths)).unwrap();
    let roster = list(&f.paths).unwrap();
    assert_eq!(roster.targets.len(), 1);
    assert_eq!(roster.targets[0].credential_id, f.selected);
    assert!(roster.targets[0].eligible);
    assert_eq!(c.reads.get(), 0);
    assert!(prepare(&f.paths, &f.selected, &c, &p, StorageMode::FileOnly, mode).is_err());
    assert_eq!(required_bytes(&vault_path(&f.paths)).unwrap(), before);
    verify_old_sources(&f);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn reviewed_file_only_repair_preserves_both_distinct_grants_and_cannot_replay() {
    let f = fixture();
    let c = MockCred::default();
    c.blob.replace(Some(b"synthetic-residual".to_vec()));
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    assert!(valid_hex(&plan.reviewed_binding));
    assert!(!plan.conflicts.is_empty());
    assert!(plan.target.eligible);
    assert_eq!(plan.target.alias, "chosen");
    assert!(
        apply(
            &f.paths,
            &"00".repeat(32),
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    let result = apply(
        &f.paths,
        &plan.reviewed_binding,
        &c,
        &p,
        StorageMode::FileOnly,
        mode,
    )
    .unwrap();
    assert!(result.restored);
    assert_eq!(result.archived_sources, 2);
    let target_bytes = serde_json::to_vec(&f.token).unwrap();
    assert_eq!(
        sources(&f.paths).unwrap(),
        [target_bytes.clone(), target_bytes.clone()]
    );
    assert_vault_grants(&f, 3);
    assert_eq!(
        AgyStore::new(&f.paths)
            .load()
            .unwrap()
            .active
            .unwrap()
            .credential_id,
        f.selected
    );
    let app = agy::read_app_storage(&f.paths).unwrap().unwrap();
    assert_eq!(app.state[agy::APP_STORAGE_USERNAME], "target@example.test");
    assert_eq!(app.state[agy::APP_STORAGE_GCP_TOS], "true");
    assert_eq!(app.state["untouched"], 42);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    assert_eq!(c.blob.borrow().as_deref(), Some(b"synthetic-residual".as_slice()));
}

#[test]
fn stale_expired_and_replaced_reviews_cannot_write() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    let next = prepare_plan(&f, &c, &p);
    assert_ne!(plan.reviewed_binding, next.reviewed_binding);
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    let store = AgyStore::new(&f.paths);
    let mut ledger = ReviewLedger::load(&store).unwrap();
    ledger.active.as_mut().unwrap().issued = clock().unwrap() - TTL - 1;
    ledger.save(&store).unwrap();
    assert!(
        apply(
            &f.paths,
            &next.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    let plan = prepare_plan(&f, &c, &p);
    let changed = encode_json(&mock_token(
        "newer-cli",
        "one",
        "one@example.test",
        "fixture-cli",
        "us",
    ))
    .unwrap();
    atomic_write(&file_paths(&f.paths)[0], &changed).unwrap();
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    assert_eq!(sources(&f.paths).unwrap(), [changed, f.sources[1].clone()]);
    assert_vault_grants(&f, 1);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn recheck_process_config_and_identity_before_any_native_write_without_wcm() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    c.blob.replace(Some(b"synthetic-residual".to_vec()));
    p.running.set(true);
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    p.running.set(false);
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            || ConfiguredFileMode::Unset
        )
        .is_err()
    );
    verify_old_sources(&f);
    assert_vault_grants(&f, 1);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
    let mut vault = AgyStore::new(&f.paths).load().unwrap();
    vault.credentials[0].token_payload.project_id = Some("other-project".into());
    AgyStore::new(&f.paths).save(&vault).unwrap();
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    verify_old_sources(&f);
}

#[test]
fn failure_after_first_file_write_rolls_back_but_keeps_outgoing_archives() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    let fired = Cell::new(false);
    let target_bytes = serde_json::to_vec(&f.token).unwrap();
    let hook = || {
        if !fired.get() && sources(&f.paths).unwrap()[1] == target_bytes {
            fired.set(true);
            return Err(blocked("synthetic failure after first native write"));
        }
        Ok(())
    };
    let p = MockProcesses {
        hook: Some(&hook),
        ..Default::default()
    };
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    assert!(fired.get());
    verify_old_sources(&f);
    assert_vault_grants(&f, 3);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
    assert!(AgyStore::new(&f.paths).load().unwrap().active.is_none());
}

#[test]
fn unknown_drift_preserves_journal_and_never_overwrites_source() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    let unexpected = encode_json(&mock_token(
        "unknown-new",
        "four",
        "new@example.test",
        "fixture-new",
        "global",
    ))
    .unwrap();
    let fired = Cell::new(false);
    let target_bytes = serde_json::to_vec(&f.token).unwrap();
    let hook = || {
        if !fired.get() && sources(&f.paths).unwrap()[1] == target_bytes {
            fired.set(true);
            atomic_write(&file_paths(&f.paths)[0], &unexpected).unwrap();
            return Err(blocked("synthetic outside write"));
        }
        Ok(())
    };
    let p = MockProcesses {
        hook: Some(&hook),
        ..Default::default()
    };
    assert!(matches!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        ),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(fired.get());
    assert_eq!(
        sources(&f.paths).unwrap(),
        [unexpected.clone(), target_bytes.clone()]
    );
    assert_vault_grants(&f, 3);
    let record = agy::read_tx(&f.paths.data_dir).unwrap().unwrap();
    let _lock = AgyStore::new(&f.paths).lock().unwrap();
    let native = slots::native_lease(&f.paths, slots::SharedNativeScope::Windows, true).unwrap();
    assert!(
        guarded_restore(
            &f.paths,
            &record,
            &Local {
                processes: &p,
                mode: StorageMode::FileOnly,
                configured: &mode
            },
            &native,
        )
        .is_err()
    );
    assert_eq!(sources(&f.paths).unwrap()[0], unexpected);
    assert!(agy::has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn committed_recovery_is_cleanup_only_and_requires_proven_exact_grant() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    let local = Local {
        processes: &p,
        mode: StorageMode::FileOnly,
        configured: &mode,
    };
    let snapshot = inspect(&f.paths, &f.selected, &local).unwrap();
    let mut payload = new_payload(&snapshot);
    reviewed_app(&f.paths, &snapshot)
        .unwrap()
        .unwrap()
        .record(&mut payload);
    apply(
        &f.paths,
        &plan.reviewed_binding,
        &c,
        &p,
        StorageMode::FileOnly,
        mode,
    )
    .unwrap();
    let store = AgyStore::new(&f.paths);
    let _lock = store.lock().unwrap();
    transaction(&f.paths, &store, AgyTxPhase::Starting, &payload).unwrap();
    let record = agy::read_tx(&f.paths.data_dir).unwrap().unwrap();
    let target_before = sources(&f.paths).unwrap();
    let vault_before = required_bytes(&vault_path(&f.paths)).unwrap();
    let native = slots::native_lease(&f.paths, slots::SharedNativeScope::Windows, true).unwrap();
    guarded_restore(&f.paths, &record, &local, &native).unwrap();
    assert_eq!(sources(&f.paths).unwrap(), target_before);
    assert_eq!(required_bytes(&vault_path(&f.paths)).unwrap(), vault_before);
    transaction(&f.paths, &store, AgyTxPhase::Starting, &payload).unwrap();
    let record = agy::read_tx(&f.paths.data_dir).unwrap().unwrap();
    let mut ledger = ReviewLedger::load(&store).unwrap();
    ledger.recovery_digest = Some("aa".repeat(32));
    ledger.save(&store).unwrap();
    assert!(guarded_restore(&f.paths, &record, &local, &native).is_err());
    assert!(agy::has_pending_tx(&f.paths.data_dir).unwrap());
    assert_eq!(sources(&f.paths).unwrap(), target_before);
}

#[test]
fn unfenced_repair_recovery_proves_original_scope_before_creating_fence() {
    let f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let plan = prepare_plan(&f, &c, &p);
    let local = Local {
        processes: &p,
        mode: StorageMode::FileOnly,
        configured: &mode,
    };
    let snapshot = inspect(&f.paths, &f.selected, &local).unwrap();
    let mut payload = new_payload(&snapshot);
    reviewed_app(&f.paths, &snapshot)
        .unwrap()
        .unwrap()
        .record(&mut payload);
    apply(
        &f.paths,
        &plan.reviewed_binding,
        &c,
        &p,
        StorageMode::FileOnly,
        mode,
    )
    .unwrap();
    let store = AgyStore::new(&f.paths);
    let _lock = store.lock().unwrap();
    // Synthetic historical Writing journal with original consumed proof,
    // native state equivalent to the exact intended forward write.
    transaction(&f.paths, &store, AgyTxPhase::Writing, &payload).unwrap();
    let record = agy::read_tx(&f.paths.data_dir).unwrap().unwrap();
    let before = sources(&f.paths).unwrap();
    let vault_before = required_bytes(&vault_path(&f.paths)).unwrap();
    let changed = f
        .paths
        .clone()
        .with_agy_app_storage(Some(f._temp.path().join("unrelated-app.json")));
    {
        let native =
            slots::native_lease(&changed, slots::SharedNativeScope::Windows, true).unwrap();
        assert!(guarded_restore(&changed, &record, &local, &native).is_err());
        assert!(!native.has_pending().unwrap());
    }
    assert_eq!(sources(&f.paths).unwrap(), before);
    assert_eq!(required_bytes(&vault_path(&f.paths)).unwrap(), vault_before);
    assert!(agy::has_pending_tx(&f.paths.data_dir).unwrap());
    let native = slots::native_lease(&f.paths, slots::SharedNativeScope::Windows, true).unwrap();
    assert!(!native.has_pending().unwrap());
    guarded_restore(&f.paths, &record, &local, &native).unwrap();
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
    assert!(native.has_pending().unwrap());
    verify_old_sources(&f);
    slots::clear_native_pending(&f.paths, &native).unwrap();
    assert!(!native.has_pending().unwrap());
}

#[test]
fn same_identity_multiple_outgoing_grants_do_not_merge_or_prevent_exact_rollback() {
    let mut f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    let mut v = AgyStore::new(&f.paths).load().unwrap();
    v.credentials[0].health = CredentialHealth::Unverified;
    AgyStore::new(&f.paths).save(&v).unwrap();
    // All three grants share the same visible route. The two live sources
    // conflict only in their distinct refresh grants.
    f.sources = [
        encode_json(&mock_token(
            "same-a",
            "three",
            "target@example.test",
            "fixture-target",
            "eu",
        ))
        .unwrap(),
        encode_json(&mock_token(
            "same-b",
            "three",
            "target@example.test",
            "fixture-target",
            "eu",
        ))
        .unwrap(),
    ];
    for (path, raw) in file_paths(&f.paths).iter().zip(&f.sources) {
        atomic_write(path, raw).unwrap();
    }
    let plan = prepare_plan(&f, &c, &p);
    assert_eq!(plan.target.health, AgyRepairHealth::Unverified);
    let fired = Cell::new(false);
    let bytes = serde_json::to_vec(&f.token).unwrap();
    let hook = || {
        if !fired.get() && sources(&f.paths).unwrap()[1] == bytes {
            fired.set(true);
            return Err(blocked("synthetic failure"));
        }
        Ok(())
    };
    let p = MockProcesses {
        hook: Some(&hook),
        ..Default::default()
    };
    assert!(
        apply(
            &f.paths,
            &plan.reviewed_binding,
            &c,
            &p,
            StorageMode::FileOnly,
            mode
        )
        .is_err()
    );
    assert!(fired.get());
    verify_old_sources(&f);
    assert_vault_grants(&f, 3);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
    // A new ambiguous display choice is refused, but the journal's exact ID
    // was and remains uniquely identified for restoration.
    assert!(list(&f.paths).unwrap().targets.iter().all(|r| !r.eligible));
}

#[test]
fn one_refresh_grant_with_contradictory_identity_cannot_be_split() {
    let mut f = fixture();
    let c = MockCred::default();
    let p = MockProcesses::default();
    f.sources = [
        encode_json(&mock_token(
            "same-refresh",
            "one",
            "one@example.test",
            "fixture-cli",
            "us",
        ))
        .unwrap(),
        encode_json(&mock_token(
            "same-refresh",
            "two",
            "two@example.test",
            "fixture-desktop",
            "global",
        ))
        .unwrap(),
    ];
    for (path, raw) in file_paths(&f.paths).iter().zip(&f.sources) {
        atomic_write(path, raw).unwrap();
    }
    assert!(prepare(&f.paths, &f.selected, &c, &p, StorageMode::FileOnly, mode).is_err());
    verify_old_sources(&f);
    assert_vault_grants(&f, 1);
    assert!(!agy::has_pending_tx(&f.paths.data_dir).unwrap());
}
